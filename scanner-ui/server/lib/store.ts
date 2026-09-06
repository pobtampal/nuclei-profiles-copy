import * as fs from 'fs';
import * as path from 'path';

export type RunStatus = 'running' | 'completed' | 'failed' | 'killed';

export interface RunRecord {
  id: string;
  label: string;
  command: string;
  args: string[];
  env: Record<string, string>;
  status: RunStatus;
  startedAt: string;
  finishedAt?: string;
  exitCode?: number;
  outputFile?: string;
  target?: string;
  scanType?: string;
  lines: string[];
}

const runs = new Map<string, RunRecord>();

const RUNS_FILE = path.resolve(process.cwd(), 'runs.json');

// ---------------------------------------------------------------------------
// Persistence
// ---------------------------------------------------------------------------

export function loadRuns(): void {
  try {
    if (!fs.existsSync(RUNS_FILE)) return;
    const raw = fs.readFileSync(RUNS_FILE, 'utf8');
    const records: RunRecord[] = JSON.parse(raw);
    for (const r of records) {
      // Any run that was "running" when the server died is now failed
      if (r.status === 'running') r.status = 'failed';
      runs.set(r.id, r);
    }
  } catch (err) {
    console.warn('[store] Could not load runs.json, starting fresh:', (err as Error).message);
  }
}

export function saveRuns(): void {
  try {
    const records = Array.from(runs.values()).map(r => ({
      ...r,
      lines: r.lines.slice(-200), // persist only last 200 lines to keep file small
    }));
    fs.writeFileSync(RUNS_FILE, JSON.stringify(records, null, 2));
  } catch (err) {
    console.warn('[store] Could not save runs.json:', (err as Error).message);
  }
}

// ---------------------------------------------------------------------------
// CRUD
// ---------------------------------------------------------------------------

export function createRun(record: RunRecord): void {
  runs.set(record.id, record);
}

export function updateRun(id: string, patch: Partial<Omit<RunRecord, 'id' | 'lines'>>): void {
  const r = runs.get(id);
  if (!r) return;
  Object.assign(r, patch);
}

export function pushLine(id: string, line: string): void {
  const r = runs.get(id);
  if (!r) return;
  r.lines.push(line);
  if (r.lines.length > 2000) r.lines.shift();
}

export function getRun(id: string): RunRecord | undefined {
  return runs.get(id);
}

export function listRuns(): RunRecord[] {
  return Array.from(runs.values()).sort(
    (a, b) => new Date(b.startedAt).getTime() - new Date(a.startedAt).getTime()
  );
}
