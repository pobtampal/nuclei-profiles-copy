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
  };
  host?: string;
  url?: string;
  'matched-at'?: string;
  'extracted-results'?: string[];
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
}

function normalise(raw: RawNucleiRecord): FindingRecord {
  const severity = (raw.info?.severity ?? 'info').toLowerCase();
  return {
    templateId:       raw['template-id']         ?? '',
    templateName:     raw.info?.name             ?? '',
    severity,
    host:             raw.host                   ?? '',
    matched:          raw['matched-at'] ?? raw.url ?? raw.host ?? '',
    extractedResults: raw['extracted-results']   ?? [],
    actionable:       ACTIONABLE_SEVERITIES.has(severity),
    timestamp:        raw.timestamp              ?? '',
    protocol:         raw.type                  ?? '',
  };
}

/** Stream-parse a JSONL file, applying filters and pagination. */
async function streamFindings(
  filePath: string,
  severities: Set<string> | null,
  actionableOnly: boolean,
  search: string,
  limit: number,
  offset: number,
): Promise<{ findings: FindingRecord[]; total: number }> {
  const all: FindingRecord[] = [];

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

        if (severities && !severities.has(f.severity)) return;
        if (actionableOnly && !f.actionable) return;
        if (search) {
          const q = search.toLowerCase();
          const hit =
            f.host.toLowerCase().includes(q) ||
            f.templateId.toLowerCase().includes(q) ||
            f.matched.toLowerCase().includes(q) ||
            f.templateName.toLowerCase().includes(q);
          if (!hit) return;
        }

        all.push(f);
      } catch { /* skip malformed lines */ }
    });

    rl.on('close', resolve);
    rl.on('error', reject);
  });

  return {
    total:    all.length,
    findings: all.slice(offset, offset + limit),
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
    const limit   = Math.min(500, parseInt((req.query.limit  as string) ?? '100', 10));
    const offset  = Math.max(0,   parseInt((req.query.offset as string) ?? '0',   10));

    const { findings, total } = await streamFindings(
      filePath, severities, actionableOnly, search, limit, offset,
    );

    res.json({ total, limit, offset, findings });
  } catch (err) {
    res.status(500).json({ error: (err as Error).message });
  }
});

export default router;
