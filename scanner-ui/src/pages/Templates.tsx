import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import type { TemplateInfo } from '../types';
import SeverityBadge from '../components/SeverityBadge';
import Terminal from '../components/Terminal';
import { useSSE } from '../hooks/useSSE';

// ---------------------------------------------------------------------------
// Update modal — streams git pull output
// ---------------------------------------------------------------------------

function UpdateModal({ onClose }: { onClose: () => void }) {
  const [runId, setRunId] = useState<string | null>(null);
  const [started, setStarted] = useState(false);
  const { lines, done } = useSSE(runId ? `/api/scans/runs/${runId}/stream` : null);

  async function startUpdate() {
    setStarted(true);
    const res = await fetch('/api/templates/update', { method: 'POST' });
    const data = await res.json() as { runId: string };
    setRunId(data.runId);
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70">
      <div className="bg-wa-surface border border-wa-border rounded-2xl p-6 w-full max-w-2xl mx-4">
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-base font-bold text-white">Update Community Templates</h2>
          {(done || !started) && (
            <button onClick={onClose} className="text-wa-muted hover:text-white text-xl">×</button>
          )}
        </div>

        {!started ? (
          <div className="space-y-4">
            <p className="text-sm text-wa-muted">
              This will run <code className="text-wa-accent font-mono text-xs">git pull origin main</code> inside
              the <code className="text-wa-accent font-mono text-xs">nuclei-templates/</code> directory
              and stream the output live.
            </p>
            <div className="flex gap-3">
              <button onClick={() => void startUpdate()} className="btn-primary">
                ↓ Pull latest templates
              </button>
              <button onClick={onClose} className="btn-ghost">Cancel</button>
            </div>
          </div>
        ) : (
          <>
            <Terminal lines={lines} height="h-72" placeholder="Starting git pull…" />
            {done && (
              <div className="mt-4 flex items-center justify-between">
                <span className="text-sm text-wa-green">✓ Update complete</span>
                <button onClick={onClose} className="btn-ghost">Close</button>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Validate popover state
// ---------------------------------------------------------------------------

interface ValidateState {
  templatePath: string;
  runId: string | null;
}

function ValidateModal({ state, onClose }: { state: ValidateState; onClose: () => void }) {
  const { lines, done } = useSSE(
    state.runId ? `/api/scans/runs/${state.runId}/stream` : null
  );

  const success = done && lines.some(l => /valid|OK/i.test(l) && !/invalid|error/i.test(l));
  const failed  = done && !success;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70">
      <div className="bg-wa-surface border border-wa-border rounded-2xl p-6 w-full max-w-xl mx-4">
        <div className="flex items-center justify-between mb-3">
          <h2 className="text-sm font-bold text-white">
            Validating <span className="font-mono text-wa-accent">{state.templatePath}</span>
          </h2>
          {done && <button onClick={onClose} className="text-wa-muted hover:text-white text-xl">×</button>}
        </div>

        <Terminal lines={lines} height="h-48" placeholder="Running nuclei -validate…" />

        {done && (
          <div className={`mt-3 text-sm font-medium ${success ? 'text-wa-green' : 'text-wa-red'}`}>
            {success ? '✓ Template is valid' : '✗ Validation failed — see output above'}
          </div>
        )}

        {!done && (
          <div className="mt-3 text-xs text-wa-muted animate-pulse">Running…</div>
        )}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// New additions panel
// ---------------------------------------------------------------------------

function NewAdditions() {
  const [content, setContent] = useState<string | null>(null);
  const [open, setOpen] = useState(false);

  useEffect(() => {
    fetch('/api/templates/new-additions')
      .then(r => r.json() as Promise<{ content: string | null }>)
      .then(d => setContent(d.content));
  }, []);

  if (!content) return null;

  return (
    <div className="card">
      <button
        onClick={() => setOpen(o => !o)}
        className="flex items-center justify-between w-full text-sm font-semibold text-white"
      >
        <span>📋 New Additions (.new-additions)</span>
        <span className="text-wa-muted">{open ? '▲' : '▼'}</span>
      </button>
      {open && (
        <pre className="mt-4 bg-black rounded-lg p-4 text-xs font-mono text-wa-green
                        overflow-auto max-h-48 whitespace-pre-wrap">
          {content}
        </pre>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Templates page
// ---------------------------------------------------------------------------

export default function Templates() {
  const navigate = useNavigate();
  const [templates, setTemplates] = useState<TemplateInfo[]>([]);
  const [loading,   setLoading]   = useState(true);
  const [error,     setError]     = useState<string | null>(null);

  const [dirFilter,    setDirFilter]    = useState('');
  const [sevFilter,    setSevFilter]    = useState('');
  const [searchFilter, setSearchFilter] = useState('');

  const [showUpdate,   setShowUpdate]   = useState(false);
  const [validateState, setValidateState] = useState<ValidateState | null>(null);

  useEffect(() => {
    fetch('/api/templates')
      .then(r => r.json() as Promise<TemplateInfo[]>)
      .then(data => { setTemplates(data); setLoading(false); })
      .catch(() => { setError('Could not load templates'); setLoading(false); });
  }, []);

  async function validateTemplate(tmpl: TemplateInfo) {
    const res  = await fetch('/api/templates/validate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ path: tmpl.path }),
    });
    const data = await res.json() as { runId: string };
    setValidateState({ templatePath: tmpl.path, runId: data.runId });
  }

  const dirs = [...new Set(templates.map(t => t.directory))].sort();
  const sevs = [...new Set(templates.map(t => t.severity))].sort();

  const filtered = templates.filter(t => {
    if (dirFilter && t.directory !== dirFilter)                         return false;
    if (sevFilter && t.severity.toLowerCase() !== sevFilter.toLowerCase()) return false;
    if (searchFilter) {
      const q = searchFilter.toLowerCase();
      return t.id.toLowerCase().includes(q) || t.name.toLowerCase().includes(q);
    }
    return true;
  });

  return (
    <div className="max-w-6xl">
      <div className="flex items-start justify-between mb-6 flex-wrap gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white mb-1">Templates</h1>
          <p className="text-sm text-wa-muted">
            WanAware custom templates across API/, Web/, and Network/. {templates.length} total.
          </p>
        </div>
        <button onClick={() => setShowUpdate(true)} className="btn-ghost">
          ↓ Update community templates
        </button>
      </div>

      {error && (
        <div className="mb-4 p-3 bg-red-500/10 border border-red-500/30 rounded-lg text-sm text-wa-red">
          {error}
        </div>
      )}

      <NewAdditions />

      {/* ── Filter bar ── */}
      <div className="flex gap-3 flex-wrap my-5">
        <select className="input w-auto" value={dirFilter} onChange={e => setDirFilter(e.target.value)}>
          <option value="">All directories</option>
          {dirs.map(d => <option key={d} value={d}>{d}</option>)}
        </select>
        <select className="input w-auto" value={sevFilter} onChange={e => setSevFilter(e.target.value)}>
          <option value="">All severities</option>
          {sevs.map(s => <option key={s} value={s}>{s}</option>)}
        </select>
        <input
          className="input flex-1 min-w-48"
          placeholder="Search by ID or name…"
          value={searchFilter}
          onChange={e => setSearchFilter(e.target.value)}
        />
        <span className="text-xs text-wa-muted self-center whitespace-nowrap">
          {filtered.length} template{filtered.length !== 1 ? 's' : ''}
        </span>
      </div>

      {/* ── Table ── */}
      {loading ? (
        <div className="text-center py-12 text-wa-muted text-sm">Loading templates…</div>
      ) : (
        <div className="card p-0 overflow-hidden">
          <table className="data-table">
            <thead>
              <tr>
                <th>Dir</th>
                <th>ID</th>
                <th>Name</th>
                <th>Severity</th>
                <th>Tags</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {filtered.map(t => (
                <tr key={t.path}>
                  <td className="text-xs font-mono text-wa-accent">{t.directory}</td>
                  <td className="max-w-[180px]">
                    <div className="truncate font-mono text-xs text-white">{t.id}</div>
                  </td>
                  <td className="max-w-[200px]">
                    <div className="truncate text-sm text-wa-muted">{t.name}</div>
                  </td>
                  <td><SeverityBadge severity={t.severity} size="sm" /></td>
                  <td className="max-w-[200px]">
                    <div className="flex flex-wrap gap-1">
                      {t.tags.slice(0, 4).map(tag => (
                        <span key={tag}
                          className="px-1.5 py-0.5 bg-wa-surface2 border border-wa-border
                                     rounded text-[10px] text-wa-muted font-mono">
                          {tag}
                        </span>
                      ))}
                      {t.tags.length > 4 && (
                        <span className="text-[10px] text-wa-muted">+{t.tags.length - 4}</span>
                      )}
                    </div>
                  </td>
                  <td>
                    <button
                      onClick={() => void validateTemplate(t)}
                      className="btn-ghost text-xs px-2 py-1"
                    >
                      Validate
                    </button>
                  </td>
                </tr>
              ))}
              {filtered.length === 0 && (
                <tr>
                  <td colSpan={6} className="text-center py-8 text-wa-muted">
                    No templates match the current filter.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {/* ── Modals ── */}
      {showUpdate && <UpdateModal onClose={() => setShowUpdate(false)} />}
      {validateState && (
        <ValidateModal
          state={validateState}
          onClose={() => setValidateState(null)}
        />
      )}
    </div>
  );
}
