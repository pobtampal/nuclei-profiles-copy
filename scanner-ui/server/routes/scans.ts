import { Router, Request, Response } from 'express';
import * as path from 'path';
import * as runner from '../lib/runner';

const router = Router();

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const ALLOWED_FLAGS = new Set([
  '-silent', '-v', '-debug', '-stats', '-no-color',
  '-timeout', '-retries', '-rate-limit',
]);

type ProfileId =
  | 'owasp-top10' | 'tcp-top1k' | 'udp-top1k'
  | 'smart' | 'delta'
  | 'aggressive-internal' | 'standard-external' | 'stealth-external';

interface ProfileDef {
  command: string;
  args: string[];
  /** Whether target must be passed as CLI flags (nuclei) vs env vars (bash scripts) */
  cliTarget: boolean;
  outputSuffix: string;
}

const PROFILES: Record<ProfileId, ProfileDef> = {
  'owasp-top10':          { command: 'bash', args: ['profiles/run-owasp-top10.sh'], cliTarget: false, outputSuffix: 'by_owasp' },
  'tcp-top1k':            { command: 'bash', args: ['profiles/run-tcp-top1k.sh'],   cliTarget: false, outputSuffix: 'by_tcp'   },
  'udp-top1k':            { command: 'bash', args: ['profiles/run-udp-top1k.sh'],   cliTarget: false, outputSuffix: 'by_udp'   },
  'delta':                { command: 'bash', args: ['profiles/run-delta-scan.sh'],  cliTarget: false, outputSuffix: 'by_delta' },
  'smart':                { command: 'nuclei', args: ['-w', 'owasp-top10-smart.workflow.yaml', '-jsonl'], cliTarget: true, outputSuffix: 'raw' },
  'aggressive-internal':  { command: 'nuclei', args: ['-config', 'profiles/aggressive-internal.config.yaml', '-jsonl'], cliTarget: true, outputSuffix: 'raw' },
  'standard-external':    { command: 'nuclei', args: ['-config', 'profiles/standard-external.config.yaml', '-jsonl'], cliTarget: true, outputSuffix: 'raw' },
  'stealth-external':     { command: 'nuclei', args: ['-config', 'profiles/stealth-external.config.yaml', '-jsonl'], cliTarget: true, outputSuffix: 'raw' },
};

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

const SAFE_ID_RE = /^[a-zA-Z0-9_-]+$/;

function isProfileId(v: string): v is ProfileId {
  return v in PROFILES;
}

function validateFlags(flags: unknown[]): string | null {
  for (const f of flags) {
    if (typeof f !== 'string') return `Flag must be a string: ${String(f)}`;
    if (!ALLOWED_FLAGS.has(f)) return `Flag not in allowlist: ${f}`;
  }
  return null;
}

function validatePath(value: string, label: string): string | null {
  if (value.includes('..')) return `${label} must not contain path traversal`;
  if (!SAFE_ID_RE.test(path.basename(value).replace(/[./]/g, '_'))) return null; // basename check relaxed for file paths
  return null;
}

// ---------------------------------------------------------------------------
// POST /api/scans/launch
// ---------------------------------------------------------------------------

router.post('/launch', (req: Request, res: Response): void => {
  try {
    const {
      profile,
      targetUrl,
      targetsFile,
      orgId,
      securityScanId,
      scanRunId,
      extraFlags = [],
    } = req.body as {
      profile: string;
      targetUrl?: string;
      targetsFile?: string;
      orgId: string;
      securityScanId: string;
      scanRunId: string;
      extraFlags?: string[];
    };

    // Validate profile
    if (!profile || !isProfileId(profile)) {
      res.status(400).json({ error: `Unknown profile: ${profile}` });
      return;
    }

    // Require at least one target
    if (!targetUrl && !targetsFile) {
      res.status(400).json({ error: 'Provide targetUrl or targetsFile' });
      return;
    }

    // Validate required fields
    if (!orgId || !securityScanId || !scanRunId) {
      res.status(400).json({ error: 'orgId, securityScanId, and scanRunId are required' });
      return;
    }
    if (!SAFE_ID_RE.test(scanRunId)) {
      res.status(400).json({ error: 'scanRunId must be alphanumeric with dashes/underscores only' });
      return;
    }

    // Validate extra flags against allowlist (server-side — never trust client)
    const flagError = validateFlags(extraFlags);
    if (flagError) {
      res.status(400).json({ error: flagError });
      return;
    }

    // Validate file path (no traversal)
    if (targetsFile) {
      const pathError = validatePath(targetsFile, 'targetsFile');
      if (pathError) {
        res.status(400).json({ error: pathError });
        return;
      }
    }

    const def = PROFILES[profile];

    // Build args — each value is a separate array element, never shell-interpolated
    const args = [...def.args];

    if (def.cliTarget) {
      // Direct nuclei invocations: pass target as CLI flags
      if (targetUrl) {
        args.push('-u', targetUrl);
      } else if (targetsFile) {
        args.push('-list', targetsFile);
      }
      // Add output file for direct nuclei runs
      args.push('-o', `out/${scanRunId}.raw.jsonl`);
    }

    // Append validated extra flags
    for (const f of extraFlags) {
      args.push(f);
    }

    // Env vars for bash script profiles
    const env: Record<string, string> = {
      TARGET_URL:        targetUrl    ?? '',
      TARGETS_FILE:      targetsFile  ?? '',
      ORG_ID:            orgId,
      SECURITY_SCAN_ID:  securityScanId,
      SCAN_RUN_ID:       scanRunId,
    };

    const outputFile = `out/${scanRunId}.${def.outputSuffix}.jsonl`;
    const label = `${profile} → ${targetUrl ?? targetsFile ?? ''}`;

    const runId = runner.spawnRun({ label, command: def.command, args, env, outputFile });

    res.json({ runId });
  } catch (err) {
    res.status(500).json({ error: (err as Error).message });
  }
});

// ---------------------------------------------------------------------------
// GET /api/scans/runs
// ---------------------------------------------------------------------------

router.get('/runs', (_req: Request, res: Response): void => {
  const runs = runner.listRuns().map(r => {
    const { lines: _lines, ...summary } = r;
    return summary;
  });
  res.json(runs);
});

// ---------------------------------------------------------------------------
// GET /api/scans/runs/:id
// ---------------------------------------------------------------------------

router.get('/runs/:id', (req: Request, res: Response): void => {
  const record = runner.getRun(req.params.id);
  if (!record) {
    res.status(404).json({ error: 'Run not found' });
    return;
  }
  res.json(record);
});

// ---------------------------------------------------------------------------
// GET /api/scans/runs/:id/stream  (SSE)
// ---------------------------------------------------------------------------

router.get('/runs/:id/stream', (req: Request, res: Response): void => {
  runner.streamRun(req.params.id, res);
});

// ---------------------------------------------------------------------------
// DELETE /api/scans/runs/:id
// ---------------------------------------------------------------------------

router.delete('/runs/:id', (req: Request, res: Response): void => {
  const ok = runner.killRun(req.params.id);
  if (!ok) {
    res.status(404).json({ error: 'Run not found or already finished' });
    return;
  }
  res.json({ ok: true });
});

export default router;
