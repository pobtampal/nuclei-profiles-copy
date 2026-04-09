import { useEffect, useState, useCallback } from 'react';
import { useSearchParams } from 'react-router-dom';
import type { FindingRecord, ResultFile } from '../types';
import SeverityBadge from '../components/SeverityBadge';

const ALL_SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;
type Severity = typeof ALL_SEVERITIES[number];

const SEV_ORDER: Record<string, number> = {
  critical: 5, high: 4, medium: 3, low: 2, info: 1,
};

const LIMIT = 100;

// ---------------------------------------------------------------------------
// Finding row — expandable
// ---------------------------------------------------------------------------

function FindingRow({ finding }: { finding: FindingRecord }) {
  const [open, setOpen] = useState(false);

  return (
    <>
      <tr
        className="cursor-pointer hover:bg-wa-surface2/50 transition-colors"
        onClick={() => setOpen(o => !o)}
      >
        <td className="w-24"><SeverityBadge severity={finding.severity} size="sm" /></td>
        <td className="max-w-[200px]">
          <div className="truncate font-mono text-xs text-wa-accent">{finding.templateId}</div>
          <div className="truncate text-xs text-wa-muted">{finding.templateName}</div>
        </td>
        <td className="max-w-[180px]">
          <div className="truncate text-xs font-mono text-white">{finding.host || '—'}</div>
        </td>
        <td className="max-w-[220px]">
          <div className="truncate text-xs font-mono text-wa-muted">{finding.matched || '—'}</div>
        </td>
        <td className="w-20 text-xs text-wa-muted">
          {finding.extractedResults.length > 0 ? (
            <span className="text-wa-green">{finding.extractedResults.length} item{finding.extractedResults.length > 1 ? 's' : ''}</span>
          ) : '—'}
        </td>
        <td className="w-8 text-center text-wa-muted text-xs">{open ? '▲' : '▼'}</td>
      </tr>
      {open && (
        <tr>
          <td colSpan={6} className="p-0">
            <div className="bg-wa-surface2 border-y border-wa-border px-5 py-4 text-xs space-y-3">
              {finding.templateName && (
                <div>
                  <span className="text-wa-muted font-semibold uppercase tracking-wide">Template</span>
                  <div className="mt-1 text-white">{finding.templateName}</div>
                </div>
              )}
              <div>
                <span className="text-wa-muted font-semibold uppercase tracking-wide">Matched At</span>
                <div className="mt-1 font-mono break-all text-wa-accent">{finding.matched || '—'}</div>
              </div>
              {finding.extractedResults.length > 0 && (
                <div>
                  <span className="text-wa-muted font-semibold uppercase tracking-wide">Extracted Results</span>
                  <div className="mt-1 bg-black rounded-lg p-3 font-mono text-wa-green whitespace-pre-wrap break-all">
                    {finding.extractedResults.join('\n')}
                  </div>
                </div>
              )}
              <div className="flex gap-6 text-wa-muted">
                <span>Protocol: <span className="text-white">{finding.protocol || '—'}</span></span>
                <span>Actionable: <span className={finding.actionable ? 'text-wa-yellow' : 'text-wa-muted'}>{finding.actionable ? 'Yes' : 'No'}</span></span>
                {finding.timestamp && (
                  <span>Time: <span className="text-white">{new Date(finding.timestamp).toLocaleString()}</span></span>
                )}
              </div>
            </div>
          </td>
        </tr>
      )}
    </>
  );
}

// ---------------------------------------------------------------------------
// Results page
// ---------------------------------------------------------------------------

export default function Results() {
  const [searchParams, setSearchParams] = useSearchParams();

  const [files,     setFiles]     = useState<ResultFile[]>([]);
  const [selFile,   setSelFile]   = useState<string>(searchParams.get('file') ?? '');
  const [findings,  setFindings]  = useState<FindingRecord[]>([]);
  const [total,     setTotal]     = useState(0);
  const [offset,    setOffset]    = useState(0);
  const [loading,   setLoading]   = useState(false);
  const [error,     setError]     = useState<string | null>(null);

  const [search,        setSearch]        = useState('');
  const [activeOnly,    setActiveOnly]    = useState(true);
  const [severities,    setSeverities]    = useState<Set<Severity>>(
    new Set(['critical', 'high'] as Severity[])
  );

  // Load file list
  useEffect(() => {
    fetch('/api/results')
      .then(r => r.json() as Promise<{ files: ResultFile[] }>)
      .then(d => setFiles(d.files))
      .catch(() => setError('Could not load result files'));
  }, []);

  // Fetch findings when file/filters change
  const fetchFindings = useCallback(async (off: number) => {
    if (!selFile) return;
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams();
      if (severities.size > 0 && severities.size < ALL_SEVERITIES.length) {
        params.set('severity', [...severities].join(','));
      }
      if (activeOnly) params.set('actionable', 'true');
      if (search)     params.set('search', search);
      params.set('limit',  String(LIMIT));
      params.set('offset', String(off));

      const res  = await fetch(`/api/results/${encodeURIComponent(selFile)}?${params}`);
      const data = await res.json() as { findings: FindingRecord[]; total: number };
      setFindings(data.findings);
      setTotal(data.total);
      setOffset(off);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [selFile, severities, activeOnly, search]);

  useEffect(() => {
    void fetchFindings(0);
  }, [fetchFindings]);

  // Sync selected file to URL
  useEffect(() => {
    if (selFile) setSearchParams({ file: selFile }, { replace: true });
  }, [selFile, setSearchParams]);

  function toggleSeverity(sev: Severity) {
    setSeverities(prev => {
      const next = new Set(prev);
      next.has(sev) ? next.delete(sev) : next.add(sev);
      return next;
    });
  }

  function exportFiltered() {
    const jsonl = findings.map(f => JSON.stringify(f)).join('\n');
    const blob  = new Blob([jsonl], { type: 'application/x-ndjson' });
    const url   = URL.createObjectURL(blob);
    const a     = document.createElement('a');
    a.href      = url;
    a.download  = `filtered-${selFile}`;
    a.click();
    URL.revokeObjectURL(url);
  }

  const sorted = [...findings].sort(
    (a, b) => (SEV_ORDER[b.severity] ?? 0) - (SEV_ORDER[a.severity] ?? 0)
  );

  return (
    <div className="max-w-6xl">
      <div className="mb-6">
        <h1 className="text-2xl font-bold text-white mb-1">Results</h1>
        <p className="text-sm text-wa-muted">Browse and filter findings from scan output files.</p>
      </div>

      {error && (
        <div className="mb-4 p-3 bg-red-500/10 border border-red-500/30 rounded-lg text-sm text-wa-red">
          {error}
        </div>
      )}

      {/* ── File picker ── */}
      <div className="card mb-5">
        <div className="flex items-center gap-4 flex-wrap">
          <div className="flex-1 min-w-48">
            <label className="label">Result File</label>
            <select
              className="input"
              value={selFile}
              onChange={e => setSelFile(e.target.value)}
            >
              <option value="">— select a file —</option>
              {files.map(f => (
                <option key={f.name} value={f.name}>
                  {f.name}  ({(f.size / 1024).toFixed(1)} KB)
                </option>
              ))}
            </select>
          </div>
          {findings.length > 0 && (
            <button onClick={exportFiltered} className="btn-ghost mt-5">
              ↓ Export filtered
            </button>
          )}
        </div>
      </div>

      {/* ── Filter bar ── */}
      <div className="card mb-5 flex items-center gap-4 flex-wrap">
        {/* Severity chips */}
        <div className="flex gap-2 flex-wrap">
          {ALL_SEVERITIES.map(sev => (
            <button
              key={sev}
              onClick={() => toggleSeverity(sev)}
              className={`px-3 py-1 rounded-full text-xs font-semibold uppercase tracking-wide
                          border transition-colors
                          ${severities.has(sev)
                            ? 'bg-wa-accent/20 text-wa-accent border-wa-accent/50'
                            : 'bg-transparent text-wa-muted border-wa-border hover:border-wa-muted'}`}
            >
              {sev}
            </button>
          ))}
        </div>

        {/* Actionable toggle */}
        <label className="flex items-center gap-2 cursor-pointer text-sm text-wa-muted">
          <input
            type="checkbox"
            checked={activeOnly}
            onChange={e => setActiveOnly(e.target.checked)}
            className="accent-wa-accent"
          />
          Actionable only
        </label>

        {/* Search */}
        <input
          className="input flex-1 min-w-40"
          placeholder="Search host, template, matched…"
          value={search}
          onChange={e => setSearch(e.target.value)}
        />

        {selFile && (
          <span className="text-xs text-wa-muted whitespace-nowrap">
            {total} finding{total !== 1 ? 's' : ''}
          </span>
        )}
      </div>

      {/* ── Findings table ── */}
      {selFile ? (
        loading ? (
          <div className="text-center py-12 text-wa-muted text-sm">Loading findings…</div>
        ) : sorted.length === 0 ? (
          <div className="card text-center py-12 text-wa-muted text-sm">
            No findings match the current filters.
          </div>
        ) : (
          <div className="card p-0 overflow-hidden">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Template</th>
                  <th>Host</th>
                  <th>Matched</th>
                  <th>Extracted</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {sorted.map((f, i) => <FindingRow key={i} finding={f} />)}
              </tbody>
            </table>

            {/* Pagination */}
            {total > LIMIT && (
              <div className="flex items-center justify-between px-4 py-3 border-t border-wa-border">
                <span className="text-xs text-wa-muted">
                  Showing {offset + 1}–{Math.min(offset + LIMIT, total)} of {total}
                </span>
                <div className="flex gap-2">
                  <button
                    className="btn-ghost text-xs"
                    disabled={offset === 0}
                    onClick={() => void fetchFindings(Math.max(0, offset - LIMIT))}
                  >
                    ← Prev
                  </button>
                  <button
                    className="btn-ghost text-xs"
                    disabled={offset + LIMIT >= total}
                    onClick={() => void fetchFindings(offset + LIMIT)}
                  >
                    Next →
                  </button>
                </div>
              </div>
            )}
          </div>
        )
      ) : (
        <div className="card text-center py-16 text-wa-muted text-sm">
          Select a result file above to browse findings.
        </div>
      )}
    </div>
  );
}
