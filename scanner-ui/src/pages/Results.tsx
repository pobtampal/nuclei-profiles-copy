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

function Section({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div>
      <span className="text-wa-muted font-semibold uppercase tracking-wide">{label}</span>
      <div className="mt-1">{children}</div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// CWE / CVSS helpers
// ---------------------------------------------------------------------------

function cweUrl(id: string): string {
  const num = id.replace(/^CWE-/i, '');
  return `https://cwe.mitre.org/data/definitions/${num}.html`;
}

function cvssBand(score: number): { label: string; cls: string } {
  if (score >= 9.0) return { label: 'Critical', cls: 'bg-red-500/20    text-red-300    border-red-500/40' };
  if (score >= 7.0) return { label: 'High',     cls: 'bg-orange-500/20 text-orange-300 border-orange-500/40' };
  if (score >= 4.0) return { label: 'Medium',   cls: 'bg-yellow-500/20 text-yellow-300 border-yellow-500/40' };
  if (score >  0)   return { label: 'Low',      cls: 'bg-blue-500/20   text-blue-300   border-blue-500/40' };
  return                  { label: 'None',     cls: 'bg-wa-surface2   text-wa-muted   border-wa-border' };
}

const CVSS_METRIC_KEYS: Record<string, string> = {
  AV: 'Attack Vector', AC: 'Attack Complexity', PR: 'Privileges Required',
  UI: 'User Interaction', S: 'Scope',
  C: 'Confidentiality', I: 'Integrity', A: 'Availability',
};
const CVSS_METRIC_VALUES: Record<string, Record<string, string>> = {
  AV: { N: 'Network', A: 'Adjacent', L: 'Local', P: 'Physical' },
  AC: { L: 'Low', H: 'High' },
  PR: { N: 'None', L: 'Low', H: 'High' },
  UI: { N: 'None', R: 'Required' },
  S:  { U: 'Unchanged', C: 'Changed' },
  C:  { N: 'None', L: 'Low', H: 'High' },
  I:  { N: 'None', L: 'Low', H: 'High' },
  A:  { N: 'None', L: 'Low', H: 'High' },
};

function decodeCvssVector(vec: string): { metric: string; key: string; code: string; value: string }[] {
  // Vector format: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L"
  return vec.split('/').slice(1).flatMap(pair => {
    const [code, val] = pair.split(':');
    const metric = CVSS_METRIC_KEYS[code];
    if (!metric) return [];
    return [{ metric, key: code, code: val, value: CVSS_METRIC_VALUES[code]?.[val] ?? val }];
  });
}

function CweChip({ id }: { id: string }) {
  return (
    <a
      href={cweUrl(id)}
      target="_blank"
      rel="noreferrer"
      className="inline-block text-[10px] font-mono px-1.5 py-0.5 rounded bg-wa-surface2 border border-wa-border text-wa-muted hover:text-wa-accent hover:border-wa-accent/50"
      onClick={(e) => e.stopPropagation()}
    >
      {id}
    </a>
  );
}

function CvssBadge({ score }: { score: number }) {
  const { label, cls } = cvssBand(score);
  return (
    <span className={`inline-flex items-center gap-1 text-[10px] font-mono px-1.5 py-0.5 rounded border ${cls}`}>
      <span className="font-semibold">{score.toFixed(1)}</span>
      <span className="opacity-70">{label}</span>
    </span>
  );
}

function CopyButton({ text }: { text: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      className="text-[10px] uppercase tracking-wide text-wa-muted hover:text-wa-accent border border-wa-border rounded px-2 py-0.5"
      onClick={(e) => {
        e.stopPropagation();
        void navigator.clipboard.writeText(text).then(() => {
          setCopied(true);
          setTimeout(() => setCopied(false), 1200);
        });
      }}
    >
      {copied ? 'Copied' : 'Copy'}
    </button>
  );
}

function VerifiedPill() {
  return (
    <span
      title="Author confirmed real-world exploitability"
      className="inline-block text-[9px] uppercase tracking-wide font-semibold px-1.5 py-0.5 rounded bg-green-500/15 text-green-300 border border-green-500/30"
    >
      ✓ Verified
    </span>
  );
}

function TagChip({
  tag,
  active,
  onClick,
}: {
  tag: string;
  active?: boolean;
  onClick?: (tag: string) => void;
}) {
  return (
    <button
      type="button"
      onClick={(e) => { e.stopPropagation(); onClick?.(tag); }}
      className={`inline-block text-[10px] font-mono px-1.5 py-0.5 rounded border transition-colors ${
        active
          ? 'bg-wa-accent/20 text-wa-accent border-wa-accent/50'
          : 'bg-wa-surface2 text-wa-muted border-wa-border hover:text-wa-accent hover:border-wa-accent/40'
      }`}
    >
      #{tag}
    </button>
  );
}

function FindingRow({
  finding,
  activeTag,
  onTagClick,
}: {
  finding: FindingRecord;
  activeTag?: string | null;
  onTagClick?: (tag: string) => void;
}) {
  const [open, setOpen] = useState(false);

  // Evidence fallback: extractor results > matcher name > matched URL
  const hasExtracted = finding.extractedResults.length > 0;
  const hasMatcher   = !!finding.matcherName;
  const evidenceTier = hasExtracted ? 'extracted' : hasMatcher ? 'matcher' : 'minimal';

  return (
    <>
      <tr
        className="cursor-pointer hover:bg-wa-surface2/50 transition-colors"
        onClick={() => setOpen(o => !o)}
      >
        <td className="w-24"><SeverityBadge severity={finding.severity} size="sm" /></td>
        <td className="max-w-[200px]">
          <div className="flex items-center gap-1.5">
            <div className="truncate font-mono text-xs text-wa-accent">{finding.templateId}</div>
            {finding.verified && <VerifiedPill />}
          </div>
          <div className="truncate text-xs text-wa-muted">{finding.templateName}</div>
          {finding.tags && finding.tags.length > 0 && (
            <div className="mt-1 flex flex-wrap gap-1">
              {finding.tags.slice(0, 4).map(t => (
                <TagChip key={t} tag={t} active={activeTag === t} onClick={onTagClick} />
              ))}
              {finding.tags.length > 4 && (
                <span className="text-[10px] text-wa-muted">+{finding.tags.length - 4}</span>
              )}
            </div>
          )}
        </td>
        <td className="max-w-[180px]">
          <div className="truncate text-xs font-mono text-white">{finding.host || '—'}</div>
        </td>
        <td className="max-w-[220px]">
          <div className="truncate text-xs font-mono text-wa-muted">{finding.matched || '—'}</div>
        </td>
        <td className="w-20 text-xs text-wa-muted">
          {evidenceTier === 'extracted' ? (
            <span className="text-wa-green">{finding.extractedResults.length} item{finding.extractedResults.length > 1 ? 's' : ''}</span>
          ) : evidenceTier === 'matcher' ? (
            <span className="text-wa-yellow truncate inline-block max-w-full">{finding.matcherName}</span>
          ) : '—'}
        </td>
        <td className="w-28">
          <div className="flex flex-col gap-1 items-start">
            {finding.cweIds && finding.cweIds.length > 0 && (
              <div className="flex flex-wrap gap-1">
                {finding.cweIds.map(id => <CweChip key={id} id={id} />)}
              </div>
            )}
            {typeof finding.cvssScore === 'number' && <CvssBadge score={finding.cvssScore} />}
            {!finding.cweIds?.length && typeof finding.cvssScore !== 'number' && (
              <span className="text-wa-muted text-xs">—</span>
            )}
          </div>
        </td>
        <td className="w-8 text-center text-wa-muted text-xs">{open ? '▲' : '▼'}</td>
      </tr>
      {open && (
        <tr>
          <td colSpan={7} className="p-0">
            <div className="bg-wa-surface2 border-y border-wa-border px-5 py-4 text-xs space-y-4">

              {finding.description && (
                <Section label="Description">
                  <div className="text-white whitespace-pre-wrap leading-relaxed">{finding.description}</div>
                </Section>
              )}

              <Section label="Matched At">
                <div className="font-mono break-all text-wa-accent">{finding.matched || '—'}</div>
              </Section>

              <Section label="Evidence">
                {hasExtracted ? (
                  <div className="bg-black rounded-lg p-3 font-mono text-wa-green whitespace-pre-wrap break-all">
                    {finding.extractedResults.join('\n')}
                  </div>
                ) : hasMatcher ? (
                  <div>
                    <div className="bg-black rounded-lg p-3 font-mono text-wa-yellow break-all">
                      matcher: {finding.matcherName}
                    </div>
                    <div className="mt-1 text-wa-muted italic">
                      No values extracted. The named matcher above identifies which condition fired —
                      see Reproduce for the full request that triggered it.
                    </div>
                  </div>
                ) : (
                  <div className="text-wa-muted italic">
                    Template uses matchers only. The match itself is the evidence —
                    see Reproduce below to confirm.
                  </div>
                )}
              </Section>

              {finding.curlCommand && (
                <Section label="Reproduce">
                  <div className="flex items-start gap-2">
                    <pre className="flex-1 bg-black rounded-lg p-3 font-mono text-wa-accent whitespace-pre-wrap break-all">
                      {finding.curlCommand}
                    </pre>
                    <CopyButton text={finding.curlCommand} />
                  </div>
                </Section>
              )}

              {finding.remediation && (
                <Section label="Fix">
                  <div className="text-white whitespace-pre-wrap leading-relaxed">{finding.remediation}</div>
                </Section>
              )}

              {finding.falsePositiveNotes && (
                <Section label="False Positive Notes">
                  <div className="text-wa-yellow/90 whitespace-pre-wrap leading-relaxed border-l-2 border-wa-yellow/40 pl-3">
                    {finding.falsePositiveNotes}
                  </div>
                </Section>
              )}

              {finding.references && finding.references.length > 0 && (
                <Section label="References">
                  <ul className="space-y-1">
                    {finding.references.map(url => (
                      <li key={url}>
                        <a
                          href={url}
                          target="_blank"
                          rel="noreferrer"
                          className="text-wa-accent hover:underline break-all"
                          onClick={(e) => e.stopPropagation()}
                        >
                          {url}
                        </a>
                      </li>
                    ))}
                  </ul>
                </Section>
              )}

              {(finding.cweIds?.length || typeof finding.cvssScore === 'number' || finding.cvssMetrics) && (
                <Section label="Classification">
                  <div className="space-y-2">
                    <div className="flex flex-wrap items-center gap-2">
                      {finding.cweIds?.map(id => <CweChip key={id} id={id} />)}
                      {typeof finding.cvssScore === 'number' && <CvssBadge score={finding.cvssScore} />}
                    </div>
                    {finding.cvssMetrics && (
                      <div className="space-y-1">
                        <div className="font-mono text-wa-muted break-all">{finding.cvssMetrics}</div>
                        <div className="grid grid-cols-2 sm:grid-cols-4 gap-x-4 gap-y-1 text-[11px]">
                          {decodeCvssVector(finding.cvssMetrics).map(m => (
                            <div key={m.key} className="flex justify-between border-b border-wa-border/50 py-0.5">
                              <span className="text-wa-muted">{m.metric}</span>
                              <span className="text-white">{m.value}</span>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                </Section>
              )}

              <div className="flex gap-6 text-wa-muted pt-2 border-t border-wa-border">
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
  const [tagFilter,     setTagFilter]     = useState<string | null>(null);

  // File-level aggregates (whole file, regardless of view filters)
  const [severityCounts, setSeverityCounts] = useState<Record<string, number>>({});
  const [tagCounts,      setTagCounts]      = useState<{ tag: string; count: number }[]>([]);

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
      if (tagFilter)  params.set('tag', tagFilter);
      params.set('limit',  String(LIMIT));
      params.set('offset', String(off));

      const res  = await fetch(`/api/results/${encodeURIComponent(selFile)}?${params}`);
      const data = await res.json() as {
        findings: FindingRecord[];
        total: number;
        severityCounts?: Record<string, number>;
        tagCounts?: { tag: string; count: number }[];
      };
      setFindings(data.findings);
      setTotal(data.total);
      setOffset(off);
      setSeverityCounts(data.severityCounts ?? {});
      setTagCounts(data.tagCounts ?? []);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [selFile, severities, activeOnly, search, tagFilter]);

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

  function handleTagClick(tag: string) {
    setTagFilter(prev => (prev === tag ? null : tag));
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

      {/* ── Severity rollup (file-level, not view-level) ── */}
      {selFile && Object.keys(severityCounts).length > 0 && (
        <div className="card mb-3 flex items-center gap-3 flex-wrap">
          <span className="text-xs font-semibold uppercase tracking-wide text-wa-muted whitespace-nowrap">
            In this file
          </span>
          {ALL_SEVERITIES.map(sev => {
            const count = severityCounts[sev] ?? 0;
            const active = severities.has(sev);
            const dim = count === 0 ? 'opacity-40' : '';
            return (
              <button
                key={sev}
                onClick={() => toggleSeverity(sev)}
                className={`flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold uppercase tracking-wide border transition-colors ${dim} ${
                  active
                    ? 'bg-wa-accent/20 text-wa-accent border-wa-accent/50'
                    : 'bg-transparent text-wa-muted border-wa-border hover:border-wa-muted'
                }`}
                title={`${count} ${sev} ${count === 1 ? 'finding' : 'findings'} (click to ${active ? 'hide' : 'show'})`}
              >
                <span>{sev}</span>
                <span className={active ? 'text-white' : 'text-wa-muted'}>{count}</span>
              </button>
            );
          })}
        </div>
      )}

      {/* ── Tag filter chips (top tags from this file) ── */}
      {selFile && tagCounts.length > 0 && (
        <div className="card mb-5 flex items-start gap-3 flex-wrap">
          <span className="text-xs font-semibold uppercase tracking-wide text-wa-muted whitespace-nowrap mt-0.5">
            Tags
          </span>
          <div className="flex flex-wrap gap-1.5 flex-1">
            {tagCounts.slice(0, 20).map(({ tag, count }) => {
              const active = tagFilter === tag;
              return (
                <button
                  key={tag}
                  onClick={() => handleTagClick(tag)}
                  className={`inline-flex items-center gap-1 text-[11px] font-mono px-2 py-0.5 rounded border transition-colors ${
                    active
                      ? 'bg-wa-accent/20 text-wa-accent border-wa-accent/50'
                      : 'bg-wa-surface2 text-wa-muted border-wa-border hover:text-wa-accent hover:border-wa-accent/40'
                  }`}
                >
                  <span>#{tag}</span>
                  <span className={active ? 'text-white' : 'text-wa-muted/70'}>{count}</span>
                </button>
              );
            })}
            {tagFilter && (
              <button
                onClick={() => setTagFilter(null)}
                className="text-[11px] text-wa-muted hover:text-wa-accent ml-1"
                title="Clear tag filter"
              >
                clear ✕
              </button>
            )}
          </div>
        </div>
      )}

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
                  <th>Class</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {sorted.map((f, i) => (
                  <FindingRow key={i} finding={f} activeTag={tagFilter} onTagClick={handleTagClick} />
                ))}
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
