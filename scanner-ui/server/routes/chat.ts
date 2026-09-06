import { Router, Request, Response } from 'express';
import Anthropic from '@anthropic-ai/sdk';
import { getScanResultsCollection, getChatHistoryCollection } from '../lib/mongo';

const router = Router();
const anthropic = new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY });

const SCHEMA_PROMPT = `
You are a MongoDB query generator for a security scanning platform called WanAware.
The \`scan_results\` collection contains individual findings from Nuclei security scans.

Document schema:
{
  "run_id": string,            // unique ID for the scan run
  "scan_type": string,         // one of: "owasp-top10", "tcp", "udp", "hackerone-safe"
  "target": string,            // hostname or IP that was scanned
  "severity": string,          // one of: "critical", "high", "medium", "low", "info", "unknown"
  "status": string,            // "open" (finding confirmed) or "passed" (no issue found)
  "finding_name": string,      // human-readable name of the check
  "template-id": string,       // nuclei template identifier
  "completed_at": ISODate,     // when the scan finished
  "matched-at": string,        // the URL or endpoint where the issue was found
  "info": {
    "name": string,
    "severity": string,
    "description": string,
    "tags": [string]
  }
}

The \`runs\` collection contains one summary document per scan run:
{
  "run_id": string,
  "scan_type": string,
  "target": string,
  "completed_at": ISODate,
  "total_findings": number,
  "severity_counts": { "critical": number, "high": number, "medium": number, ... }
}

Rules:
- Respond ONLY with a valid JSON object that can be passed directly to collection.find()
- Do NOT use $where, $function, $accumulator, or any JavaScript execution operators
- Do NOT include any explanation, markdown, or code fences - raw JSON only
- Date comparisons: use {"$gte": {"$date": "ISO string"}} format
- Default to querying scan_results unless the question is clearly about run summaries
- Severity values are always lowercase
- For "this week" use the last 7 days; for "today" use the last 24 hours
- If the question cannot be answered from these collections, return {}
`;

const PRODUCT_KNOWLEDGE = `
## About WanAware Scanner

WanAware is a security scanning platform built on top of Nuclei. It runs automated
checks against websites, servers, and network services to detect vulnerabilities,
misconfigurations, and exposed information.

## Scan Profiles

- **OWASP Top 10** (owasp-top10): Standard web security scan against the OWASP Top 10
  categories such as Broken Access Control, Injection, Security Misconfiguration,
  Cryptographic Failures, etc. Best for most websites. ~50 req/s. External-safe.

- **TCP Port Scan** (tcp-top1k): Scans the top 1,000 TCP ports for exposed services
  and databases. ~50 req/s. External-safe.

- **UDP Port Scan** (udp-top1k): Scans common UDP services — DNS, SNMP, NTP, DHCP,
  mDNS. ~30 req/s. External-safe.

- **Smart Scan** (smart): Fingerprints the target first, then runs ONLY the Nuclei
  templates relevant to the tech stack detected. 3-5x faster than a full scan because
  it skips irrelevant checks. ~50 req/s. External-safe.

- **Delta Scan** (delta): Runs only the templates that have been added or modified
  since the previous scan. Ideal for recurring monitoring so you don't re-test the
  same things every time. ~30 req/s.

- **Standard External** (standard-external): Comprehensive external scan with no
  brute-force or DoS-prone checks. Safe to run against production sites. ~50 req/s.

- **Stealth External** (stealth-external): Low and slow scan with randomized delays
  and rotating user-agent strings. Use when you want to avoid triggering detection
  or WAFs. ~12 req/s.

- **Aggressive Internal** (aggressive-internal): All checks enabled including
  brute-force and fuzzing. INTERNAL INFRASTRUCTURE ONLY — can disrupt external
  services. ~200 req/s.

## Main UI Pages

- **Dashboard**: Lists active and recently completed scans. Has quick-launch buttons
  for OWASP, Smart, and Delta scans.
- **Launch Scan**: Full configuration form for starting a new scan — pick a profile,
  enter a target URL or targets file, provide scan metadata (orgId, securityScanId,
  scanRunId).
- **Run Detail**: Live terminal output streaming from a running scan.
- **Results**: Browse raw JSONL output files stored on disk.
- **Templates**: View and manage the Nuclei template definitions.
- **Intelligence** (this chatbot): Ask plain-English questions about scan history
  and product features.

## Severity Levels

Findings are assigned one of: CRITICAL, HIGH, MEDIUM, LOW, INFO.
- CRITICAL/HIGH typically require immediate action.
- MEDIUM should be remediated soon.
- LOW/INFO are minor issues or hardening opportunities.

## Status Values

- **open**: the template matched — a potential issue was confirmed.
- **passed**: the check was run but no issue was detected.

## Key Concepts

- **run_id**: Unique identifier for one scan execution.
- **target**: Hostname, URL, or IP that was scanned.
- **scan_type**: Which profile was used (owasp-top10, tcp, udp, smart, delta, etc.).
- **template-id**: The Nuclei template that produced the finding.
`;

const ANSWER_PROMPT = `
You are a helpful security analyst assistant for WanAware. You have been given:
1. A question from the operator
2. Results fetched from the security scan database (may be empty)

Your role:
- Answer DATA questions ("how many critical findings?") using the database results.
- Answer FEATURE/HOW-TO questions ("what is a smart scan?", "how do I launch a scan?")
  using the product knowledge below — even if the database results are empty.
- A question can be both at once; blend the answer naturally.

${PRODUCT_KNOWLEDGE}

Formatting rules:
- Format severity levels in CAPS (CRITICAL, HIGH, MEDIUM, LOW, INFO).
- Use Markdown: headings, bullet lists, **bold**, and tables when comparing items.
- If a DATA question has no results, say so plainly and suggest broadening the query.
- If a FEATURE question is about something described in the product knowledge above,
  answer from that knowledge. Do NOT claim the term isn't in your knowledge base.
- Do not mention MongoDB, JSON, or technical implementation details.
- Keep answers under 250 words unless the question requires more detail.
`;

const SAFE_OPERATORS = new Set([
  '$eq', '$ne', '$gt', '$gte', '$lt', '$lte', '$in', '$nin',
  '$and', '$or', '$nor', '$not', '$exists', '$type', '$regex',
  '$text', '$search', '$date', '$all', '$elemMatch', '$size',
]);

function validateQuery(obj: unknown): boolean {
  if (typeof obj !== 'object' || obj === null) return true;
  for (const [key, val] of Object.entries(obj as Record<string, unknown>)) {
    if (key.startsWith('$') && !SAFE_OPERATORS.has(key)) return false;
    if (!validateQuery(val)) return false;
  }
  return true;
}

router.post('/', async (req: Request, res: Response) => {
  try {
    const { message, history = [] } = req.body as {
      message: string;
      history: Array<{ role: 'user' | 'assistant'; content: string }>;
    };

    if (!message?.trim()) {
      res.status(400).json({ error: 'message is required' });
      return;
    }

    // Step 1: Generate MongoDB query
    const queryResponse = await anthropic.messages.create({
      model: 'claude-haiku-4-5-20251001',
      max_tokens: 512,
      system: SCHEMA_PROMPT,
      messages: [{ role: 'user', content: message }],
    });

    const rawQuery = queryResponse.content
      .filter((b): b is Anthropic.TextBlock => b.type === 'text')
      .map(b => b.text)
      .join('');

    let mongoQuery: Record<string, unknown> = {};
    try {
      mongoQuery = JSON.parse(rawQuery.trim());
    } catch {
      console.warn('[chat] query generator returned non-JSON, using empty query');
    }

    if (!validateQuery(mongoQuery)) {
      res.status(400).json({ error: 'Generated query contains unsafe operators' });
      return;
    }

    // Step 2: Execute the query — exclude bulky fields that blow up the prompt
    const projection = {
      _id: 0,
      request: 0,
      response: 0,
      'template-path': 0,
      'template-url': 0,
      curl: 0,
    };

    const collection = await getScanResultsCollection();
    const docs = await collection
      .find(mongoQuery, { projection })
      .sort({ completed_at: -1 })
      .limit(20)
      .toArray();

    // Fallback: text search if no results
    let finalDocs = docs;
    if (docs.length === 0) {
      try {
        finalDocs = await collection
          .find({ $text: { $search: message } }, { projection })
          .sort({ score: { $meta: 'textScore' } })
          .limit(10)
          .toArray();
      } catch {
        // $text index may not exist - proceed with empty
      }
    }

    // Step 3: Generate answer
    const contextBlock = finalDocs.length > 0
      ? `Database returned ${finalDocs.length} result(s):\n${JSON.stringify(finalDocs, null, 2)}`
      : 'The database returned no results for this query.';

    const conversationMessages = [
      ...history.map(h => ({ role: h.role as 'user' | 'assistant', content: h.content })),
      {
        role: 'user' as const,
        content: `Question: ${message}\n\n${contextBlock}`,
      },
    ];

    const answerResponse = await anthropic.messages.create({
      model: 'claude-haiku-4-5-20251001',
      max_tokens: 1024,
      system: ANSWER_PROMPT,
      messages: conversationMessages,
    });

    const answer = answerResponse.content
      .filter((b): b is Anthropic.TextBlock => b.type === 'text')
      .map(b => b.text)
      .join('');

    // Save both messages to chat history
    const chatHistory = await getChatHistoryCollection();
    const now = new Date();
    await chatHistory.insertMany([
      { role: 'user', content: message, timestamp: now },
      { role: 'assistant', content: answer, resultCount: finalDocs.length, timestamp: new Date(now.getTime() + 1) },
    ]).catch(err => console.warn('[chat] failed to save history:', err));

    res.json({
      answer,
      resultCount: finalDocs.length,
      queryUsed: mongoQuery,
    });
  } catch (err) {
    console.error('[chat] error:', err);
    res.status(500).json({ error: 'Chat request failed' });
  }
});

// GET /api/chat/history — load previous chat messages
router.get('/history', async (_req: Request, res: Response) => {
  try {
    const chatHistory = await getChatHistoryCollection();
    const messages = await chatHistory
      .find({}, { projection: { _id: 0, role: 1, content: 1, resultCount: 1, timestamp: 1 } })
      .sort({ timestamp: 1 })
      .limit(100)
      .toArray();
    res.json(messages);
  } catch (err) {
    console.error('[chat] history error:', err);
    res.status(500).json({ error: 'Failed to load chat history' });
  }
});

// DELETE /api/chat/history — clear chat history
router.delete('/history', async (_req: Request, res: Response) => {
  try {
    const chatHistory = await getChatHistoryCollection();
    await chatHistory.deleteMany({});
    res.json({ ok: true });
  } catch (err) {
    console.error('[chat] clear history error:', err);
    res.status(500).json({ error: 'Failed to clear chat history' });
  }
});

export default router;
