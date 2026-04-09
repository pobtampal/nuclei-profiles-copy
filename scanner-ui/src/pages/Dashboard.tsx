import { useEffect, useState, useCallback } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import type { RunRecord, ProfileId } from '../types';
import RunStatusDot from '../components/RunStatusDot';
import EnvVarForm from '../components/EnvVarForm';

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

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
    month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit',
  });
}

// ---------------------------------------------------------------------------
// Quick-launch modal
// ---------------------------------------------------------------------------

const QUICK_PROFILES: { id: ProfileId; label: string; icon: string }[] = [
  { id: 'owasp-top10', label: 'OWASP Top 10',  icon: '🔍' },
  { id: 'smart',       label: 'Smart Scan',     icon: '⚡' },
  { id: 'delta',       label: 'Delta Scan',     icon: '🔄' },
];

interface QuickLaunchModalProps {
  profile: ProfileId;
  onClose: () => void;
  onLaunched: (runId: string) => void;
}

function QuickLaunchModal({ profile, onClose, onLaunched }: QuickLaunchModalProps) {
  const [targetUrl, setTargetUrl] = useState('');
  const [env, setEnv] = useState({ orgId: '', securityScanId: '', scanRunId: '' });
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true);
    setError(null);
    try {
      const res = await fetch('/api/scans/launch', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          profile,
          targetUrl,
          orgId:          env.orgId,
          securityScanId: env.securityScanId,
          scanRunId:      env.scanRunId,
        }),
      });
      const data = await res.json() as { runId?: string; error?: string };
      if (!res.ok) throw new Error(data.error ?? 'Launch failed');
      onLaunched(data.runId!);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60">
      <div className="bg-wa-surface border border-wa-border rounded-2xl p-6 w-full max-w-lg mx-4">
        <div className="flex items-center justify-between mb-5">
          <h2 className="text-base font-bold">Quick Launch — {profile}</h2>
          <button onClick={onClose} className="text-wa-muted hover:text-white text-xl">×</button>
        </div>

        {error && (
          <div className="mb-4 p-3 bg-red-500/10 border border-red-500/30 rounded-lg text-sm text-wa-red">
            {error}
          </div>
        )}

        <form onSubmit={submit} className="space-y-4">
          <div>
            <label className="label">Target URL <span className="text-wa-red">*</span></label>
            <input
              className="input"
              placeholder="https://customer-site.com"
              value={targetUrl}
              onChange={e => setTargetUrl(e.target.value)}
              required
            />
          </div>
          <EnvVarForm values={env} onChange={setEnv} />
          <div className="flex gap-3 pt-2">
            <button type="submit" className="btn-primary flex-1" disabled={loading}>
              {loading ? 'Launching…' : '▶ Launch'}
            </button>
            <button type="button" className="btn-ghost" onClick={onClose}>Cancel</button>
          </div>
        </form>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Dashboard
// ---------------------------------------------------------------------------

export default function Dashboard() {
  const navigate = useNavigate();
  const [runs, setRuns] = useState<RunRecord[]>([]);
  const [quickProfile, setQuickProfile] = useState<ProfileId | null>(null);
  const [, setTick] = useState(0);

  const fetchRuns = useCallback(async () => {
    try {
      const res  = await fetch('/api/scans/runs');
      const data = await res.json() as RunRecord[];
      setRuns(data);
    } catch { /* silently ignore during polling */ }
  }, []);

  useEffect(() => {
    void fetchRuns();
    const interval = setInterval(() => {
      void fetchRuns();
      setTick(t => t + 1); // force elapsed time re-render
    }, 3000);
    return () => clearInterval(interval);
  }, [fetchRuns]);

  async function killRun(id: string) {
    await fetch(`/api/scans/runs/${id}`, { method: 'DELETE' });
    await fetchRuns();
  }

  const active   = runs.filter(r => r.status === 'running');
  const recent   = runs.filter(r => r.status !== 'running').slice(0, 20);

  return (
    <div className="max-w-5xl">
      <div className="mb-8">
        <h1 className="text-2xl font-bold text-white mb-1">Dashboard</h1>
        <p className="text-sm text-wa-muted">Monitor active scans and launch common profiles quickly.</p>
      </div>

      {/* ── Quick launch ── */}
      <div className="mb-8">
        <div className="text-xs font-semibold uppercase tracking-wider text-wa-muted mb-3">Quick Launch</div>
        <div className="flex gap-3 flex-wrap">
          {QUICK_PROFILES.map(p => (
            <button
              key={p.id}
              onClick={() => setQuickProfile(p.id)}
              className="flex items-center gap-2 px-4 py-2.5 bg-wa-surface border border-wa-border
                         rounded-xl text-sm font-medium hover:border-wa-accent hover:text-wa-accent
                         transition-colors"
            >
              <span>{p.icon}</span>
              {p.label}
            </button>
          ))}
          <Link
            to="/launch"
            className="flex items-center gap-2 px-4 py-2.5 bg-wa-accent/10 border border-wa-accent/40
                       rounded-xl text-sm font-medium text-wa-accent hover:bg-wa-accent/20 transition-colors"
          >
            + Full configuration →
          </Link>
        </div>
      </div>

      {/* ── Active runs ── */}
      <div className="mb-8">
        <div className="text-xs font-semibold uppercase tracking-wider text-wa-muted mb-3">
          Active Runs {active.length > 0 && (
            <span className="ml-2 bg-wa-green/10 text-wa-green border border-wa-green/30
                             rounded-full px-2 py-0.5 text-[10px]">
              {active.length}
            </span>
          )}
        </div>

        {active.length === 0 ? (
          <div className="card text-center py-8 text-wa-muted text-sm">No active scans running.</div>
        ) : (
          <div className="card p-0 overflow-hidden">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Scan</th>
                  <th>Status</th>
                  <th>Started</th>
                  <th>Elapsed</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {active.map(r => (
                  <tr key={r.id}>
                    <td>
                      <Link to={`/runs/${r.id}`} className="text-white hover:text-wa-accent font-medium">
                        {r.label}
                      </Link>
                    </td>
                    <td><RunStatusDot status={r.status} label /></td>
                    <td>{fmtDate(r.startedAt)}</td>
                    <td className="font-mono text-xs">{elapsed(r.startedAt)}</td>
                    <td>
                      <button
                        onClick={() => void killRun(r.id)}
                        className="btn-danger text-xs px-2 py-1"
                      >
                        Kill
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* ── Recent runs ── */}
      <div>
        <div className="text-xs font-semibold uppercase tracking-wider text-wa-muted mb-3">
          Recent Runs
        </div>

        {recent.length === 0 ? (
          <div className="card text-center py-8 text-wa-muted text-sm">No completed runs yet.</div>
        ) : (
          <div className="card p-0 overflow-hidden">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Scan</th>
                  <th>Status</th>
                  <th>Started</th>
                  <th>Duration</th>
                  <th>Exit</th>
                </tr>
              </thead>
              <tbody>
                {recent.map(r => (
                  <tr
                    key={r.id}
                    className="cursor-pointer"
                    onClick={() => navigate(`/runs/${r.id}`)}
                  >
                    <td className="text-white">{r.label}</td>
                    <td><RunStatusDot status={r.status} label /></td>
                    <td>{fmtDate(r.startedAt)}</td>
                    <td className="font-mono text-xs">
                      {r.finishedAt ? elapsed(r.startedAt, r.finishedAt) : '—'}
                    </td>
                    <td className="font-mono text-xs">
                      {r.exitCode !== undefined ? r.exitCode : '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* ── Quick launch modal ── */}
      {quickProfile && (
        <QuickLaunchModal
          profile={quickProfile}
          onClose={() => setQuickProfile(null)}
          onLaunched={(runId) => { setQuickProfile(null); navigate(`/runs/${runId}`); }}
        />
      )}
    </div>
  );
}
