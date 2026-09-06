import { spawn, ChildProcess } from 'child_process';
import { EventEmitter } from 'events';
import * as path from 'path';
import * as crypto from 'crypto';
import * as store from './store';
import { ingestScanResults } from './ingest';
import type { Response } from 'express';

// Repo root is one level above scanner-ui/
const REPO_ROOT = path.resolve(process.cwd(), '..');

const processes = new Map<string, ChildProcess>();
const emitters  = new Map<string, EventEmitter>();

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function generateId(): string {
  return crypto.randomBytes(6).toString('hex'); // 12-char hex
}

/**
 * Mask the value of SECURITY_SCAN_ID (engagement label — may contain customer names)
 * in stored lines. SCAN_RUN_ID is a technical timestamp identifier that appears in
 * output file paths and must remain visible so operators know where results were saved.
 */
function maskLine(line: string, env: Record<string, string>): string {
  const val = env['SECURITY_SCAN_ID'];
  if (!val || val.length <= 4) return line;
  return line.split(val).join(`${val.slice(0, 4)}[REDACTED]`);
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

export interface SpawnOpts {
  label: string;
  command: string;
  args: string[];
  env: Record<string, string>;
  outputFile?: string;
  target?: string;
  scanType?: string;
}

/** Spawn a new child process, register it, return the run ID. */
export function spawnRun(opts: SpawnOpts): string {
  const id = generateId();
  const emitter = new EventEmitter();
  emitter.setMaxListeners(50);

  const record: store.RunRecord = {
    id,
    label: opts.label,
    command: opts.command,
    args: opts.args,
    env: opts.env,
    status: 'running',
    startedAt: new Date().toISOString(),
    outputFile: opts.outputFile,
    target: opts.target,
    scanType: opts.scanType,
    lines: [],
  };

  store.createRun(record);
  emitters.set(id, emitter);

  // Spawn — never use shell: true; all args are array elements
  const child = spawn(opts.command, opts.args, {
    cwd: REPO_ROOT,
    env: { ...process.env, ...opts.env },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  processes.set(id, child);

  const handleData = (data: Buffer) => {
    const rawLines = data.toString().split('\n');
    for (const raw of rawLines) {
      if (!raw) continue;
      const line = maskLine(raw, opts.env);
      store.pushLine(id, line);
      emitter.emit('line', line);
    }
  };

  child.stdout?.on('data', handleData);
  child.stderr?.on('data', handleData);

  child.on('error', (err) => {
    const errLine = `[runner error] ${err.message}`;
    store.pushLine(id, errLine);
    emitter.emit('line', errLine);
  });

  child.on('close', (code) => {
    const status: store.RunStatus =
      code === 0 ? 'completed' : code === null ? 'killed' : 'failed';

    const finishedAt = new Date().toISOString();

    store.updateRun(id, {
      status,
      exitCode: code ?? undefined,
      finishedAt,
    });

    // Ingest scan results into MongoDB on successful completion
    if (code === 0 && record.outputFile) {
      const outputPath = path.resolve(REPO_ROOT, record.outputFile);
      ingestScanResults({
        runId: id,
        scanType: opts.scanType || 'unknown',
        target: opts.target || opts.env['TARGET_URL'] || 'unknown',
        outputPath,
        completedAt: new Date(finishedAt),
      }).catch(err => {
        console.warn(`[runner] ingest failed for run ${id}:`, err);
      });
    }

    emitter.emit('done', code);
    store.saveRuns();
    processes.delete(id);
    // Keep emitter briefly so late SSE subscribers can get the done event
    setTimeout(() => emitters.delete(id), 5000);
  });

  return id;
}

/** Attach an SSE response to a run — replays buffered lines then streams new ones. */
export function streamRun(id: string, res: Response): void {
  const record = store.getRun(id);
  if (!record) {
    res.status(404).end();
    return;
  }

  res.writeHead(200, {
    'Content-Type':  'text/event-stream',
    'Cache-Control': 'no-cache',
    'Connection':    'keep-alive',
    'X-Accel-Buffering': 'no', // disable nginx buffering if behind proxy
  });

  // Flush immediately so the browser gets the headers
  if (typeof (res as unknown as { flushHeaders: () => void }).flushHeaders === 'function') {
    (res as unknown as { flushHeaders: () => void }).flushHeaders();
  }

  const send = (line: string) => {
    res.write(`data: ${JSON.stringify(line)}\n\n`);
  };

  // Replay buffered lines to late subscribers
  for (const line of record.lines) {
    send(line);
  }

  if (record.status !== 'running') {
    res.write('event: done\ndata: {}\n\n');
    res.end();
    return;
  }

  const emitter = emitters.get(id);
  if (!emitter) {
    res.write('event: done\ndata: {}\n\n');
    res.end();
    return;
  }

  const onLine = (line: string) => send(line);
  const onDone = () => {
    res.write('event: done\ndata: {}\n\n');
    res.end();
  };

  emitter.on('line', onLine);
  emitter.once('done', onDone);

  res.on('close', () => {
    emitter.off('line', onLine);
    emitter.off('done', onDone);
  });
}

/** Send SIGTERM to a running process. */
export function killRun(id: string): boolean {
  const child = processes.get(id);
  if (!child) return false;
  child.kill('SIGTERM');
  store.updateRun(id, { status: 'killed' });
  return true;
}

export const listRuns = store.listRuns;
export const getRun   = store.getRun;
