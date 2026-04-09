import { useEffect, useState, useCallback } from 'react';
import { useParams, Link } from 'react-router-dom';
import type { RunRecord } from '../types';
import { useSSE } from '../hooks/useSSE';
import Terminal from '../components/Terminal';
import RunStatusDot from '../components/RunStatusDot';

function elapsed(startedAt: string, finishedAt?: string): string {
  const end   = finishedAt ? new Date(finishedAt) : new Date();
  const start = new Date(startedAt);
  const secs  = Math.floor((end.getTime() - start.getTime()) / 1000);
  const m = Math.floor(secs / 60);
  const s = secs % 60;
  return m > 0 ? `${m}m ${s}s` : `${s}s`;
}

function fmtDate(iso: string): string {
  return new Date(iso).toLocaleString('en-US', {
    month: 'short', day: 'numeric', year: 'numeric',
    hour: '2-digit', minute: '2-digit', second: '2-digit',
  });
}

function maskEnvValue(val: string): string {
  if (val.length <= 4) return '****';
  return val.slice(0, 4) + '*'.repeat(Math.min(val.length - 4, 8));
}

export default function RunDetail() {
  const { id } = useParams<{ id: string }>();
  const [record, setRecord] = useState<RunRecord | null>(null);
  const [error,  setError]  = useState<string | null>(null);
  const [, setTick] = useState(0);

  // Merge SSE lines with buffered lines from the initial fetch
  const { lines: sseLines, done: sseDone } = useSSE(
    id && record ? `/api/scans/runs/${id}/stream` : null
  );

  const fetchRecord = useCallback(async () => {
    if (!id) return;
    try {
      const res  = await fetch(`/api/scans/runs/${id}`);
      if (!res.ok) throw new Error('Run not found');
      const data = await res.json() as RunRecord;
      setRecord(data);
    } catch (err) {
      setError((err as Error).message);
    }
  }, [id]);

  useEffect(() => {
    void fetchRecord();
  }, [fetchRecord]);

  // Re-fetch record when SSE reports done (to get final status/exitCode)
  useEffect(() => {
    if (sseDone) void fetchRecord();
  }, [sseDone, fetchRecord]);

  // Keep elapsed time ticking while running
  useEffect(() => {
    if (record?.status !== 'running') return;
    const t = setInterval(() => setTick(n => n + 1), 1000);
    return () => clearInterval(t);
  }, [record?.status]);

  async function killRun() {
    if (!id) return;
    await fetch(`/api/scans/runs/${id}`, { method: 'DELETE' });
    await fetchRecord();
  }

  // Combine: SSE provides all lines (replays buffer + new); fall back to record.lines on first load
  const displayLines = sseLines.length > 0 ? sseLines : (record?.lines ?? []);

  if (error) {
    return (
      <div>
        <Link to="/" className="text-wa-muted hover:text-white text-sm">← Dashboard</Link>
        <div className="mt-4 p-4 bg-red-500/10 border border-red-500/30 rounded-xl text-wa-red">
          {error}
        </div>
      </div>
    );
  }

  if (!record) {
    return <div className="text-wa-muted text-sm">Loading run…</div>;
  }

  const isRunning = record.status === 'running';

  return (
    <div className="max-w-5xl">
      <Link to="/" className="text-wa-muted hover:text-white text-sm inline-flex items-center gap-1 mb-6">
        ← Dashboard
      </Link>

      {/* ── Header ── */}
      <div className="card mb-6">
        <div className="flex items-start justify-between gap-4 flex-wrap">
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-3 mb-2">
              <RunStatusDot status={record.status} label />
              {isRunning && (
                <span className="text-xs text-wa-muted font-mono">{elapsed(record.startedAt)}</span>
              )}
            </div>
            <h1 className="text-lg font-bold text-white truncate">{record.label}</h1>
            <p className="text-xs text-wa-muted mt-1 font-mono">{record.id}</p>
          </div>
          {isRunning && (
            <button onClick={() => void killRun()} className="btn-danger flex-shrink-0">
              ⏹ Kill
            </button>
          )}
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* ── Terminal ── */}
        <div className="lg:col-span-2">
          <div className="text-xs font-semibold uppercase tracking-wider text-wa-muted mb-2">
            Live Output
          </div>
          <Terminal lines={displayLines} height="h-[500px]" />
        </div>

        {/* ── Metadata sidebar ── */}
        <div className="space-y-4">
          <div className="text-xs font-semibold uppercase tracking-wider text-wa-muted mb-2">
            Run Details
          </div>

          <div className="card space-y-3 text-sm">
            <div>
              <div className="text-xs text-wa-muted mb-0.5">Started</div>
              <div className="text-white">{fmtDate(record.startedAt)}</div>
            </div>
            {record.finishedAt && (
              <div>
                <div className="text-xs text-wa-muted mb-0.5">Finished</div>
                <div className="text-white">{fmtDate(record.finishedAt)}</div>
              </div>
            )}
            {record.finishedAt && (
              <div>
                <div className="text-xs text-wa-muted mb-0.5">Duration</div>
                <div className="font-mono text-white">{elapsed(record.startedAt, record.finishedAt)}</div>
              </div>
            )}
            {record.exitCode !== undefined && (
              <div>
                <div className="text-xs text-wa-muted mb-0.5">Exit Code</div>
                <div className={`font-mono font-bold ${record.exitCode === 0 ? 'text-wa-green' : 'text-wa-red'}`}>
                  {record.exitCode}
                </div>
              </div>
            )}
            <div>
              <div className="text-xs text-wa-muted mb-0.5">Command</div>
              <div className="font-mono text-xs text-wa-accent break-all">
                {record.command} {record.args.join(' ')}
              </div>
            </div>
          </div>

          {/* Output file */}
          {record.outputFile && (
            <div className="card">
              <div className="text-xs text-wa-muted mb-1">Output File</div>
              <div className="font-mono text-xs text-wa-accent break-all">{record.outputFile}</div>
              <Link
                to={`/results?file=${encodeURIComponent(record.outputFile.split('/').pop() ?? '')}`}
                className="mt-2 inline-block text-xs text-wa-accent hover:underline"
              >
                View in Results →
              </Link>
            </div>
          )}

          {/* Env vars (masked) */}
          {Object.keys(record.env).length > 0 && (
            <div className="card">
              <div className="text-xs text-wa-muted mb-2">Environment</div>
              <div className="space-y-1.5">
                {Object.entries(record.env)
                  .filter(([, v]) => v)
                  .map(([k, v]) => (
                    <div key={k} className="flex gap-2 text-xs">
                      <span className="text-wa-accent font-mono flex-shrink-0">{k}</span>
                      <span className="text-wa-muted font-mono truncate">{maskEnvValue(v)}</span>
                    </div>
                  ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
