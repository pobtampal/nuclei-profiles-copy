import express from 'express';
import { readdir, readFile } from 'fs/promises';
import path from 'path';
import { fileURLToPath } from 'url';
import { createInterface } from 'readline';
import { createReadStream } from 'fs';
import { spawn } from 'child_process';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
app.use(express.json());
const PORT = process.env.PORT || 3001;
const OUT_DIR = process.env.OUT_DIR || path.join(__dirname, '..', 'out');
const REPO_ROOT = path.join(__dirname, '..');

// ---------------------------------------------------------------------------
// Scan launcher
// ---------------------------------------------------------------------------

const SCAN_SCRIPTS = {
  owasp:  'profiles/run-owasp-top10.sh',
  tcp:    'profiles/run-tcp-top1k.sh',
  udp:    'profiles/run-udp-top1k.sh',
  delta:  'profiles/run-delta-scan.sh',
};

const activeScans = new Map(); // runId -> { status, lines, exitCode, startedAt }

function generateRunId(type) {
  const now = new Date();
  const d = now.toISOString().slice(0, 10).replace(/-/g, '');
  const t = now.toTimeString().slice(0, 8).replace(/:/g, '');
  return `${type}-${d}-${t}`;
}

// POST /api/scan/run
app.post('/api/scan/run', (req, res) => {
  const { scanType, targetUrl, orgId, securityScanId, smart, deltaDays } = req.body || {};

  if (!SCAN_SCRIPTS[scanType]) return res.status(400).json({ error: `Unknown scanType: ${scanType}` });
  if (!targetUrl || typeof targetUrl !== 'string' || !targetUrl.trim()) {
    return res.status(400).json({ error: 'targetUrl is required' });
  }

  const runId = generateRunId(scanType);
  const scriptPath = path.join(REPO_ROOT, SCAN_SCRIPTS[scanType]);

  const env = { ...process.env, TARGET_URL: targetUrl.trim(), SCAN_RUN_ID: runId };
  if (orgId)          env.ORG_ID = orgId;
  if (securityScanId) env.SECURITY_SCAN_ID = securityScanId;
  if (smart)          env.SMART = 'true';
  if (deltaDays)      env.DELTA_DAYS = String(deltaDays);

  const child = spawn('bash', [scriptPath], { env, cwd: REPO_ROOT });
  const lines = [];

  function pushLines(buf) {
    buf.toString().split('\n').filter(l => l.trim()).forEach(l => lines.push(l));
  }
  child.stdout.on('data', pushLines);
  child.stderr.on('data', pushLines);

  const scanState = { status: 'running', lines, exitCode: null, startedAt: new Date().toISOString() };
  activeScans.set(runId, scanState);

  child.on('close', code => {
    scanState.status = code === 0 ? 'complete' : 'error';
    scanState.exitCode = code;
  });

  res.json({ runId });
});

// GET /api/scan/status/:runId
app.get('/api/scan/status/:runId', (req, res) => {
  const scan = activeScans.get(req.params.runId);
  if (!scan) return res.status(404).json({ error: 'Scan not found' });
  res.json({
    runId: req.params.runId,
    status: scan.status,
    exitCode: scan.exitCode,
    startedAt: scan.startedAt,
    lines: scan.lines.slice(-300),
  });
});

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function scanTypeFromFilename(filename) {
  if (filename.includes('.by_owasp.')) return 'owasp';
  if (filename.includes('.by_tcp.')) return 'tcp';
  if (filename.includes('.by_udp.')) return 'udp';
  if (filename.includes('.by_delta.')) return 'delta';
  return 'unknown';
}

function runIdFromFilename(filename) {
  const m = filename.match(/^(.+?)\.(by_owasp|by_tcp|by_udp|by_delta)\.jsonl$/);
  return m ? m[1] : filename.replace('.jsonl', '');
}

function runDate(runId) {
  const m = runId.match(/(\d{8})-(\d{6})/);
  if (!m) return null;
  const d = m[1], t = m[2];
  return `${d.slice(0, 4)}-${d.slice(4, 6)}-${d.slice(6, 8)}T${t.slice(0, 2)}:${t.slice(2, 4)}:${t.slice(4, 6)}`;
}

function parseJSONL(content) {
  return content
    .split('\n')
    .filter(l => l.trim().startsWith('{'))
    .map(l => { try { return JSON.parse(l); } catch { return null; } })
    .filter(Boolean);
}

// Stream-parse a large JSONL file line by line, applying a transform per record.
// Avoids loading the entire file into memory at once.
async function streamJSONL(filepath, onRecord) {
  try {
    const rl = createInterface({
      input: createReadStream(filepath, { encoding: 'utf8' }),
      crlfDelay: Infinity,
    });
    for await (const line of rl) {
      if (!line.trim().startsWith('{')) continue;
      try {
        onRecord(JSON.parse(line));
      } catch { /* skip malformed lines */ }
    }
  } catch (e) {
    if (e.code !== 'ENOENT') throw e;
    // file doesn't exist — silently return
  }
}

// ---------------------------------------------------------------------------
// Normalizers
// ---------------------------------------------------------------------------

const SEV_ORDER = { critical: 5, high: 4, medium: 3, low: 2, info: 1, none: 0 };

function isActionable(sev) {
  return ['critical', 'high', 'medium'].includes(sev);
}

// Normalize a raw nuclei output record (from *.raw.clean.jsonl)
function normalizeRaw(raw, runId, scanType) {
  const severity = (raw.info?.severity || 'info').toLowerCase();
  return {
    id: `${runId}::${raw['template-id']}::${raw['matched-at'] || raw.host || ''}`,
    scan_run_id: runId,
    scan_type: scanType,
    template_id: raw['template-id'] || '',
    title: raw.info?.name || raw['template-id'] || '',
    target: raw['matched-at'] || raw.url || raw.host || '',
    host: raw.host || '',
    severity,
    tags: Array.isArray(raw.info?.tags) ? raw.info.tags.join(', ') : (raw.info?.tags || ''),
    description: (raw.info?.description || '').replace(/\n$/, ''),
    evidence: (raw['extracted-results'] || []).slice(0, 5).join('\n'),
    matcher_name: raw['matcher-name'] || '',
    protocol: raw.type || '',
    port: raw.port ? parseInt(raw.port, 10) : null,
    scheme: raw.scheme || '',
    timestamp: raw.timestamp || null,
    actionable: isActionable(severity),
    cwe: raw.info?.classification?.['cwe-id'] || [],
    cvss: raw.info?.classification?.['cvss-score'] ?? null,
  };
}

// Build a scan run summary from the by_* JSONL records
function buildSummary(records, runId, type) {
  const date = runDate(runId);

  if (type === 'delta') {
    const obj = records[0] || {};
    const sev = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    (obj.findings || []).forEach(f => { if (f.severity in sev) sev[f.severity]++; });
    return {
      run_id: runId,
      scan_type: type,
      date,
      organization_id: obj.organization_id || '',
      finding_count: obj.finding_count || 0,
      actionable_count: obj.actionable_count || 0,
      severity_breakdown: sev,
      status: obj.status || 'Passed',
      templates_checked: obj.templates_checked ?? null,
      delta_days: obj.delta_days ?? null,
    };
  }

  // owasp / tcp / udp — each record is a category row
  const open = records.filter(r => r.status === 'Open');
  const sev = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  open.forEach(r => { const s = r.severity?.toLowerCase(); if (s in sev) sev[s]++; });

  return {
    run_id: runId,
    scan_type: type,
    date,
    organization_id: records[0]?.organization_id || '',
    finding_count: open.length,
    actionable_count: open.filter(r => isActionable(r.severity?.toLowerCase())).length,
    severity_breakdown: sev,
    status: open.length > 0 ? 'Open' : 'Passed',
  };
}

// ---------------------------------------------------------------------------
// File discovery
// ---------------------------------------------------------------------------

async function getScanFiles() {
  try {
    const files = await readdir(OUT_DIR);
    return files.filter(f => /\.(by_owasp|by_tcp|by_udp|by_delta)\.jsonl$/.test(f));
  } catch (e) {
    if (e.code === 'ENOENT') return [];
    throw e;
  }
}

async function readByFile(filename) {
  const filepath = path.join(OUT_DIR, filename);
  const type = scanTypeFromFilename(filename);
  const runId = runIdFromFilename(filename);
  const content = await readFile(filepath, 'utf8');

  let records;
  if (type === 'delta') {
    // Delta script writes a single JSON object (compact, one line)
    const lines = content.trim().split('\n').filter(Boolean);
    records = lines.map(l => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
  } else {
    records = parseJSONL(content);
  }

  return { runId, type, records };
}

// ---------------------------------------------------------------------------
// API Routes
// ---------------------------------------------------------------------------

// GET /api/scans — all scan run summaries, sorted newest first
app.get('/api/scans', async (_req, res) => {
  try {
    const files = await getScanFiles();
    const summaries = await Promise.all(
      files.map(async f => {
        const { runId, type, records } = await readByFile(f);
        return buildSummary(records, runId, type);
      })
    );
    summaries.sort((a, b) => (b.date || '').localeCompare(a.date || ''));
    res.json(summaries);
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// GET /api/scans/:runId — category rows + individual findings for one run
app.get('/api/scans/:runId', async (req, res) => {
  try {
    const { runId } = req.params;
    const files = await getScanFiles();
    const file = files.find(f => runIdFromFilename(f) === runId);
    if (!file) return res.status(404).json({ error: 'Scan not found' });

    const { type, records } = await readByFile(file);
    const summary = buildSummary(records, runId, type);

    // Category-level rows (for OWASP/TCP/UDP grids)
    const catField = { owasp: 'owasp_category', tcp: 'tcp_bucket', udp: 'udp_bucket' }[type];
    const categories = catField
      ? records.map(r => ({
          name: r[catField] || '',
          status: r.status || 'Passed',
          severity: r.severity || 'none',
          title: r.title || '',
          template_id: r.nuclei_template_id || '',
          target: r.target || '',
          description: r.description || '',
          evidence_ref: r.evidence_ref || '',
          tags: r.tags || '',
        }))
      : [];

    // Delta findings come embedded in the by_delta object
    const deltaFindings = type === 'delta'
      ? (records[0]?.findings || []).map((f, i) => ({
          id: `${runId}::delta::${i}`,
          scan_run_id: runId,
          scan_type: type,
          template_id: f.template_id || '',
          title: f.title || '',
          target: f.target || '',
          host: f.target || '',
          severity: f.severity || 'info',
          tags: '',
          description: f.description || '',
          evidence: f.evidence_ref || '',
          matcher_name: '',
          protocol: '',
          port: null,
          scheme: '',
          timestamp: null,
          actionable: f.actionable || false,
          cwe: [],
          cvss: null,
        }))
      : [];

    // Individual raw findings from *.raw.clean.jsonl
    const rawFindings = [];
    if (type !== 'delta') {
      await streamJSONL(
        path.join(OUT_DIR, `${runId}.raw.clean.jsonl`),
        raw => rawFindings.push(normalizeRaw(raw, runId, type))
      );
    }

    const findings = type === 'delta' ? deltaFindings : rawFindings;
    findings.sort((a, b) => (SEV_ORDER[b.severity] || 0) - (SEV_ORDER[a.severity] || 0));

    res.json({ summary, categories, findings });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// GET /api/summary — aggregate stats across all runs
app.get('/api/summary', async (_req, res) => {
  try {
    const files = await getScanFiles();
    const summaries = await Promise.all(
      files.map(async f => {
        const { runId, type, records } = await readByFile(f);
        return buildSummary(records, runId, type);
      })
    );
    summaries.sort((a, b) => (a.date || '').localeCompare(b.date || ''));

    const stats = {
      total_runs: summaries.length,
      total_open: summaries.reduce((s, r) => s + r.finding_count, 0),
      total_actionable: summaries.reduce((s, r) => s + r.actionable_count, 0),
      by_severity: {
        critical: summaries.reduce((s, r) => s + (r.severity_breakdown.critical || 0), 0),
        high: summaries.reduce((s, r) => s + (r.severity_breakdown.high || 0), 0),
        medium: summaries.reduce((s, r) => s + (r.severity_breakdown.medium || 0), 0),
        low: summaries.reduce((s, r) => s + (r.severity_breakdown.low || 0), 0),
        info: summaries.reduce((s, r) => s + (r.severity_breakdown.info || 0), 0),
      },
      by_type: {
        owasp: summaries.filter(r => r.scan_type === 'owasp').length,
        tcp: summaries.filter(r => r.scan_type === 'tcp').length,
        udp: summaries.filter(r => r.scan_type === 'udp').length,
        delta: summaries.filter(r => r.scan_type === 'delta').length,
      },
    };

    res.json({ runs: summaries, stats });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// GET /api/findings — all individual findings across all runs, with optional filters
// Query params: type, severity, q (search), page, limit
app.get('/api/findings', async (req, res) => {
  try {
    const { type, severity, q, page = '1', limit = '50' } = req.query;
    const files = await getScanFiles();

    // Filter to matching scan types early
    const targetFiles = type
      ? files.filter(f => scanTypeFromFilename(f) === type)
      : files;

    const allFindings = [];

    await Promise.all(
      targetFiles.map(async f => {
        const scanType = scanTypeFromFilename(f);
        const runId = runIdFromFilename(f);

        if (scanType === 'delta') {
          const { records } = await readByFile(f);
          const obj = records[0] || {};
          (obj.findings || []).forEach((finding, i) => {
            allFindings.push({
              id: `${runId}::delta::${i}`,
              scan_run_id: runId,
              scan_type: scanType,
              template_id: finding.template_id || '',
              title: finding.title || '',
              target: finding.target || '',
              severity: finding.severity || 'info',
              actionable: finding.actionable || false,
              description: finding.description || '',
              evidence: finding.evidence_ref || '',
              tags: '',
            });
          });
        } else {
          await streamJSONL(
            path.join(OUT_DIR, `${runId}.raw.clean.jsonl`),
            raw => allFindings.push(normalizeRaw(raw, runId, scanType))
          );
        }
      })
    );

    // Apply filters
    let results = allFindings;
    if (severity) results = results.filter(f => f.severity === severity);
    if (q) {
      const ql = q.toLowerCase();
      results = results.filter(f =>
        f.title.toLowerCase().includes(ql) ||
        f.target.toLowerCase().includes(ql) ||
        f.template_id.toLowerCase().includes(ql) ||
        (f.description || '').toLowerCase().includes(ql)
      );
    }

    results.sort((a, b) => (SEV_ORDER[b.severity] || 0) - (SEV_ORDER[a.severity] || 0));

    const pageNum = Math.max(1, parseInt(page, 10));
    const limitNum = Math.min(200, Math.max(1, parseInt(limit, 10)));
    const offset = (pageNum - 1) * limitNum;

    res.json({
      total: results.length,
      page: pageNum,
      limit: limitNum,
      items: results.slice(offset, offset + limitNum),
    });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// Serve built frontend in production
app.use(express.static(path.join(__dirname, 'dist')));
app.get('*', (req, res) => {
  if (!req.path.startsWith('/api')) {
    res.sendFile(path.join(__dirname, 'dist', 'index.html'));
  }
});

app.listen(PORT, () => {
  console.log(`\nWanAware Dashboard`);
  console.log(`  API:  http://localhost:${PORT}/api/summary`);
  console.log(`  App:  http://localhost:${PORT}  (after npm run build)`);
  console.log(`  Out:  ${OUT_DIR}\n`);
});
