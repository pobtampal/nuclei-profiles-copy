import { Router, Request, Response } from 'express';
import * as fs from 'fs';
import * as path from 'path';
import * as readline from 'readline';

const router = Router();

const RESULTS_DIR = process.env.RESULTS_DIR
  ? path.resolve(process.env.RESULTS_DIR)
  : path.resolve(process.cwd(), '..', 'out');

const ACTIONABLE_SEVERITIES = new Set(['critical', 'high', 'medium']);

// ---------------------------------------------------------------------------
// Normalise a raw nuclei JSONL record
// ---------------------------------------------------------------------------

interface RawNucleiRecord {
  'template-id'?: string;
  info?: {
    name?: string;
    severity?: string;
    description?: string;
    remediation?: string;
    reference?: string | string[];
    tags?: string | string[];
    classification?: {
      'cwe-id'?: string | string[];
      'cvss-metrics'?: string;
      'cvss-score'?: number | string;
    };
    metadata?: {
      remediation?: string;
      false_positive_notes?: string;
      verified?: boolean;
    };
  };
  host?: string;
  url?: string;
  'matched-at'?: string;
  'extracted-results'?: string[];
  'matcher-name'?: string;
  'curl-command'?: string;
  timestamp?: string;
  type?: string;
}

interface FindingRecord {
  templateId: string;
  templateName: string;
  severity: string;
  host: string;
  matched: string;
  extractedResults: string[];
  actionable: boolean;
  timestamp: string;
  protocol: string;
  description?: string;
  remediation?: string;
  curlCommand?: string;
  falsePositiveNotes?: string;
  matcherName?: string;
  /** Normalized to upper-case string[] — nuclei may emit string or array. */
  cweIds?: string[];
  /** Numeric 0–10. Coerced from string if needed. */
  cvssScore?: number;
  /** Raw CVSS vector string, e.g. "CVSS:3.1/AV:N/AC:L/...". */
  cvssMetrics?: string;
  /** info.reference — links to write-ups, vendor advisories, CVE pages. */
  references?: string[];
  /** info.tags — normalised to lower-case string[]. */
  tags?: string[];
  /** info.metadata.verified — author confirmed real-world exploitability. */
  verified?: boolean;
}

/** Trim trailing whitespace/newlines from YAML block scalars. */
function clean(s: string | undefined): string | undefined {
  if (!s) return undefined;
  const t = s.trim();
  return t.length > 0 ? t : undefined;
}

/** Normalise cwe-id which nuclei emits as either string or string[]. */
function cweIdsFrom(v: string | string[] | undefined): string[] | undefined {
  if (!v) return undefined;
  const arr = Array.isArray(v) ? v : [v];
  const cleaned = arr
    .map(s => String(s).trim().toUpperCase())
    .filter(s => /^CWE-\d+$/.test(s));
  return cleaned.length > 0 ? cleaned : undefined;
}

function cvssScoreFrom(v: number | string | undefined): number | undefined {
  if (v === undefined || v === null || v === '') return undefined;
  const n = typeof v === 'number' ? v : parseFloat(v);
  return Number.isFinite(n) ? n : undefined;
}

/** Normalise tags which nuclei emits as either CSV string or array. */
function tagsFrom(v: string | string[] | undefined): string[] | undefined {
  if (!v) return undefined;
  const arr = Array.isArray(v) ? v : v.split(',');
  const cleaned = arr.map(s => String(s).trim().toLowerCase()).filter(Boolean);
  return cleaned.length > 0 ? cleaned : undefined;
}

/** Normalise reference to a list of non-empty URLs. */
function referencesFrom(v: string | string[] | undefined): string[] | undefined {
  if (!v) return undefined;
  const arr = Array.isArray(v) ? v : [v];
  const cleaned = arr.map(s => String(s).trim()).filter(Boolean);
  return cleaned.length > 0 ? cleaned : undefined;
}

function normalise(raw: RawNucleiRecord): FindingRecord {
  const severity = (raw.info?.severity ?? 'info').toLowerCase();
  // Wanaware templates put remediation in info.metadata.remediation;
  // community templates use info.remediation. Prefer metadata, fall back.
  const remediation = clean(raw.info?.metadata?.remediation) ?? clean(raw.info?.remediation);
  return {
    templateId:        raw['template-id']         ?? '',
    templateName:      raw.info?.name             ?? '',
    severity,
    host:              raw.host                   ?? '',
    matched:           raw['matched-at'] ?? raw.url ?? raw.host ?? '',
    extractedResults:  raw['extracted-results']   ?? [],
    actionable:        ACTIONABLE_SEVERITIES.has(severity),
    timestamp:         raw.timestamp              ?? '',
    protocol:          raw.type                   ?? '',
    description:       clean(raw.info?.description),
    remediation,
    curlCommand:       clean(raw['curl-command']),
    falsePositiveNotes: clean(raw.info?.metadata?.false_positive_notes),
    matcherName:       clean(raw['matcher-name']),
    cweIds:            cweIdsFrom(raw.info?.classification?.['cwe-id']),
    cvssScore:         cvssScoreFrom(raw.info?.classification?.['cvss-score']),
    cvssMetrics:       clean(raw.info?.classification?.['cvss-metrics']),
    references:        referencesFrom(raw.info?.reference),
    tags:              tagsFrom(raw.info?.tags),
    verified:          raw.info?.metadata?.verified === true || undefined,
  };
}

interface StreamResult {
  findings: FindingRecord[];
  total: number;
  /** Severity counts over the full file (not the filtered/paginated view). */
  severityCounts: Record<string, number>;
  /** Tag → count over the full file, top 30 by count. */
  tagCounts: { tag: string; count: number }[];
}

/** Stream-parse a JSONL file: computes file-level aggregates AND applies view filters/pagination. */
async function streamFindings(
  filePath: string,
  severities: Set<string> | null,
  actionableOnly: boolean,
  search: string,
  tagFilter: string | null,
  limit: number,
  offset: number,
): Promise<StreamResult> {
  const matched: FindingRecord[] = [];
  const severityCounts: Record<string, number> = {};
  const tagCountMap = new Map<string, number>();

  await new Promise<void>((resolve, reject) => {
    const rl = readline.createInterface({
      input: fs.createReadStream(filePath, { encoding: 'utf8' }),
      crlfDelay: Infinity,
    });

    rl.on('line', (line) => {
      if (!line.trim().startsWith('{')) return;
      try {
        const raw = JSON.parse(line) as RawNucleiRecord;
        const f = normalise(raw);

        // File-level aggregates: count every parsed finding, before view filters.
        severityCounts[f.severity] = (severityCounts[f.severity] || 0) + 1;
        for (const t of f.tags ?? []) {
          tagCountMap.set(t, (tagCountMap.get(t) || 0) + 1);
        }

        // View filters apply to the returned page only.
        if (severities && !severities.has(f.severity)) return;
        if (actionableOnly && !f.actionable) return;
        if (tagFilter && !(f.tags ?? []).includes(tagFilter)) return;
        if (search) {
          const q = search.toLowerCase();
          const hit =
            f.host.toLowerCase().includes(q) ||
            f.templateId.toLowerCase().includes(q) ||
            f.matched.toLowerCase().includes(q) ||
            f.templateName.toLowerCase().includes(q);
          if (!hit) return;
        }

        matched.push(f);
      } catch { /* skip malformed lines */ }
    });

    rl.on('close', resolve);
    rl.on('error', reject);
  });

  const tagCounts = [...tagCountMap.entries()]
    .map(([tag, count]) => ({ tag, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 30);

  return {
    total:    matched.length,
    findings: matched.slice(offset, offset + limit),
    severityCounts,
    tagCounts,
  };
}

// ---------------------------------------------------------------------------
// GET /api/results
// ---------------------------------------------------------------------------

router.get('/', (_req: Request, res: Response): void => {
  try {
    if (!fs.existsSync(RESULTS_DIR)) {
      res.json({ files: [] });
      return;
    }

    const files = fs.readdirSync(RESULTS_DIR)
      .filter(f => f.endsWith('.jsonl'))
      .map(f => {
        const full = path.join(RESULTS_DIR, f);
        const stat = fs.statSync(full);
        return {
          name:  f,
          path:  f,
          size:  stat.size,
          mtime: stat.mtime.toISOString(),
        };
      })
      .sort((a, b) => b.mtime.localeCompare(a.mtime));

    res.json({ files });
  } catch (err) {
    res.status(500).json({ error: (err as Error).message });
  }
});

// ---------------------------------------------------------------------------
// GET /api/results/:filename
// ---------------------------------------------------------------------------

router.get('/:filename', async (req: Request, res: Response): Promise<void> => {
  try {
    const { filename } = req.params;

    // Path traversal guard
    if (filename.includes('..') || filename.includes('/') || filename.includes('\\')) {
      res.status(400).json({ error: 'Invalid filename' });
      return;
    }

    const filePath = path.resolve(RESULTS_DIR, filename);
    // Assert resolved path is inside RESULTS_DIR
    if (!filePath.startsWith(RESULTS_DIR + path.sep) && filePath !== RESULTS_DIR) {
      res.status(400).json({ error: 'Path traversal not allowed' });
      return;
    }

    if (!fs.existsSync(filePath)) {
      res.status(404).json({ error: 'File not found' });
      return;
    }

    // Parse query params
    const severityParam = req.query.severity as string | undefined;
    const severities = severityParam
      ? new Set(severityParam.split(',').map(s => s.trim().toLowerCase()))
      : null;

    const actionableOnly = req.query.actionable === 'true';
    const search  = (req.query.search  as string) ?? '';
    const tagFilter = (req.query.tag as string)?.toLowerCase().trim() || null;
    const limit   = Math.min(500, parseInt((req.query.limit  as string) ?? '100', 10));
    const offset  = Math.max(0,   parseInt((req.query.offset as string) ?? '0',   10));

    const { findings, total, severityCounts, tagCounts } = await streamFindings(
      filePath, severities, actionableOnly, search, tagFilter, limit, offset,
    );

    res.json({ total, limit, offset, findings, severityCounts, tagCounts });
  } catch (err) {
    res.status(500).json({ error: (err as Error).message });
  }
});

export default router;
