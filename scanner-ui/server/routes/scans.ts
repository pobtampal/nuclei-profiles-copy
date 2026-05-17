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
  | 'aggressive-internal' | 'standard-external' | 'stealth-external'
  | 'cname-uri-host';

interface ProfileDef {
  command: string;
  args: string[];
  /** Whether target must be passed as CLI flags (nuclei) vs env vars (bash scripts) */
  cliTarget: boolean;
  outputSuffix: string;
  /**
   * Optional asset-aware dispatcher. Returns extra args (typically `-t` flags)
   * to inject based on the resolved target shape. Lets a single profile pick
   * the DNS / HTTP / TCP lanes that fit the asset instead of always running
   * everything. Production routing eventually moves to the Go portal service;
   * this is the local-test stand-in.
   */
  dispatch?: (input: { targetUrl?: string; targetsFile?: string }) => string[];
}

// ---------------------------------------------------------------------------
// Asset-aware dispatcher (cname-uri-host profile)
// ---------------------------------------------------------------------------

type Lane = 'dns' | 'http' | 'tcp';

const LANE_PATHS: Record<Lane, string[]> = {
  dns: [
    'custom-nuclei-templates/dns',                         // wanaware DNS/DMARC + dangling-cname
    'custom-nuclei-templates/cname',                       // wanaware CNAME takeover + fingerprint
    'nuclei-templates/dns/detect-dangling-cname.yaml',
    'nuclei-templates/dns/azure-takeover-detection.yaml',
  ],
  http: [
    'custom-nuclei-templates/api',                         // wanaware API + .env exposure + graphql + openapi
    'custom-nuclei-templates/web',                         // wanaware Web/* (admin panels, headers, source maps, etc.)
    'nuclei-templates/http/exposures/configs',
    'nuclei-templates/http/exposures/tokens',
  ],
  tcp: [
    'custom-nuclei-templates/network',                     // wanaware network + memcached + redis + mongo + etc.
  ],
};

const ALL_LANES: Lane[] = ['dns', 'http', 'tcp'];

/** Pick lanes based on the shape of a single target. */
function selectLanes(target: string): Lane[] {
  // host:port → service / TCP probe
  if (/^[a-z0-9.-]+:\d+$/i.test(target))            return ['tcp'];
  // bare IPv4 → TCP probe (no DNS, no scheme)
  if (/^\d+\.\d+\.\d+\.\d+$/.test(target))          return ['tcp'];
  // URL → HTTP, plus DNS so CNAME/DMARC checks fire on the hostname
  if (/^https?:\/\//i.test(target))                 return ['http', 'dns'];
  // bare FQDN / hostname → DNS only
  if (/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/i.test(target)) return ['dns'];
  // unknown shape — run everything
  return ALL_LANES;
}

function lanesToArgs(lanes: Lane[]): string[] {
  return lanes.flatMap(lane => LANE_PATHS[lane].flatMap(p => ['-t', p]));
}

function dispatchCnameUriHost(input: { targetUrl?: string; targetsFile?: string }): string[] {
  // Target lists may mix asset types — run all lanes rather than guessing.
  if (input.targetsFile) return lanesToArgs(ALL_LANES);
  if (input.targetUrl)   return lanesToArgs(selectLanes(input.targetUrl));
  return lanesToArgs(ALL_LANES);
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
  'cname-uri-host':       {
    command: 'nuclei',
    // Template `-t` paths are NOT static here — they're chosen per target by
    // `dispatchCnameUriHost`. The base args carry only the runtime config.
    args: ['-config', 'profiles/cname-uri-host.config.yaml', '-jsonl'],
    cliTarget: true,
    outputSuffix: 'raw',
    dispatch: dispatchCnameUriHost,
  },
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

    // Asset-aware dispatch: inject `-t` flags chosen by target shape
    if (def.dispatch) {
      args.push(...def.dispatch({ targetUrl, targetsFile }));
    }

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

    const target = targetUrl || targetsFile || '';
    const runId = runner.spawnRun({ label, command: def.command, args, env, outputFile, target, scanType: profile });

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
