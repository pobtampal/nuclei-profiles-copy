import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { PROFILES } from '../types';
import type { ProfileId, ProfileMeta } from '../types';
import EnvVarForm from '../components/EnvVarForm';

const ALLOWED_FLAGS = [
  '-silent', '-v', '-debug', '-stats', '-no-color',
  '-timeout', '-retries', '-rate-limit',
];

const RISK_STYLE: Record<ProfileMeta['risk'], string> = {
  external: 'bg-blue-500/10 text-blue-400 border-blue-500/30',
  internal: 'bg-red-500/10  text-red-400  border-red-500/30',
  stealth:  'bg-yellow-500/10 text-yellow-400 border-yellow-500/30',
  delta:    'bg-green-500/10 text-green-400 border-green-500/30',
};

const RISK_LABEL: Record<ProfileMeta['risk'], string> = {
  external: 'External',
  internal: 'Internal Only',
  stealth:  'Stealth',
  delta:    'Delta',
};

export default function LaunchScan() {
  const navigate = useNavigate();

  const [profile,      setProfile]      = useState<ProfileId>('owasp-top10');
  const [targetMode,   setTargetMode]   = useState<'url' | 'file'>('url');
  const [targetUrl,    setTargetUrl]    = useState('');
  const [targetsFile,  setTargetsFile]  = useState('');
  const [envVars,      setEnvVars]      = useState({ orgId: '', securityScanId: '', scanRunId: '' });
  const [extraFlags,   setExtraFlags]   = useState<string[]>([]);
  const [loading,      setLoading]      = useState(false);
  const [error,        setError]        = useState<string | null>(null);

  const selected = PROFILES.find(p => p.id === profile)!;

  function toggleFlag(flag: string) {
    setExtraFlags(prev =>
      prev.includes(flag) ? prev.filter(f => f !== flag) : [...prev, flag]
    );
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true);
    setError(null);

    try {
      const body = {
        profile,
        orgId:          envVars.orgId,
        securityScanId: envVars.securityScanId,
        scanRunId:      envVars.scanRunId,
        extraFlags,
        ...(targetMode === 'url'  ? { targetUrl }   : {}),
        ...(targetMode === 'file' ? { targetsFile }  : {}),
      };

      const res  = await fetch('/api/scans/launch', {
        method:  'POST',
        headers: { 'Content-Type': 'application/json' },
        body:    JSON.stringify(body),
      });
      const data = await res.json() as { runId?: string; error?: string };
      if (!res.ok) throw new Error(data.error ?? 'Launch failed');
      navigate(`/runs/${data.runId!}`);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="max-w-3xl">
      <div className="mb-8">
        <h1 className="text-2xl font-bold text-white mb-1">Launch Scan</h1>
        <p className="text-sm text-wa-muted">Configure and start a new security scan.</p>
      </div>

      <form onSubmit={handleSubmit} className="space-y-8">

        {/* ── Profile selector ── */}
        <section>
          <div className="text-xs font-semibold uppercase tracking-wider text-wa-muted mb-3">
            Scan Profile
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            {PROFILES.map(p => (
              <label
                key={p.id}
                className={`relative flex flex-col gap-1.5 p-4 rounded-xl border cursor-pointer
                            transition-colors
                            ${profile === p.id
                              ? 'border-wa-accent bg-wa-accent/5'
                              : 'border-wa-border bg-wa-surface hover:border-wa-muted'}`}
              >
                <input
                  type="radio"
                  name="profile"
                  value={p.id}
                  checked={profile === p.id}
                  onChange={() => setProfile(p.id)}
                  className="sr-only"
                />
                <div className="flex items-center justify-between">
                  <span className="text-sm font-semibold text-white">{p.label}</span>
                  <span className={`text-[10px] font-bold px-2 py-0.5 rounded-full border ${RISK_STYLE[p.risk]}`}>
                    {RISK_LABEL[p.risk]}
                  </span>
                </div>
                <p className="text-xs text-wa-muted">{p.description}</p>
                <p className="text-[10px] text-wa-muted font-mono">{p.rate}</p>
                {profile === p.id && (
                  <span className="absolute top-3 right-3 w-2 h-2 rounded-full bg-wa-accent" />
                )}
              </label>
            ))}
          </div>

          {selected.risk === 'internal' && (
            <div className="mt-3 p-3 bg-red-500/10 border border-red-500/30 rounded-lg
                            text-sm text-wa-red flex items-start gap-2">
              <span className="mt-0.5 flex-shrink-0">⚠️</span>
              <span>
                <strong>Internal use only.</strong> This profile includes brute-force and
                fuzzing checks that could disrupt external services. Only use against
                infrastructure you own.
              </span>
            </div>
          )}
        </section>

        {/* ── Target ── */}
        <section>
          <div className="text-xs font-semibold uppercase tracking-wider text-wa-muted mb-3">
            Target
          </div>
          <div className="card space-y-4">
            <div className="flex gap-4">
              {(['url', 'file'] as const).map(mode => (
                <label key={mode} className="flex items-center gap-2 cursor-pointer text-sm">
                  <input
                    type="radio"
                    name="targetMode"
                    value={mode}
                    checked={targetMode === mode}
                    onChange={() => setTargetMode(mode)}
                    className="accent-wa-accent"
                  />
                  <span className="text-wa-muted">
                    {mode === 'url' ? 'Single target URL / IP' : 'Targets file (one per line)'}
                  </span>
                </label>
              ))}
            </div>

            {targetMode === 'url' ? (
              <div>
                <label className="label">Target URL / IP <span className="text-wa-red">*</span></label>
                <input
                  className="input"
                  placeholder="https://customer-site.com"
                  value={targetUrl}
                  onChange={e => setTargetUrl(e.target.value)}
                  required={targetMode === 'url'}
                />
              </div>
            ) : (
              <div>
                <label className="label">Targets File Path <span className="text-wa-red">*</span></label>
                <input
                  className="input"
                  placeholder="profiles/targets.txt"
                  value={targetsFile}
                  onChange={e => setTargetsFile(e.target.value)}
                  required={targetMode === 'file'}
                />
                <p className="mt-1 text-xs text-wa-muted">Relative path from repo root</p>
              </div>
            )}
          </div>
        </section>

        {/* ── Env vars ── */}
        <section>
          <div className="text-xs font-semibold uppercase tracking-wider text-wa-muted mb-3">
            Scan Metadata
          </div>
          <div className="card">
            <EnvVarForm values={envVars} onChange={setEnvVars} />
          </div>
        </section>

        {/* ── Advanced flags ── */}
        <section>
          <div className="text-xs font-semibold uppercase tracking-wider text-wa-muted mb-3">
            Advanced Flags <span className="normal-case font-normal text-wa-muted/60">(optional)</span>
          </div>
          <div className="card">
            <div className="flex flex-wrap gap-2">
              {ALLOWED_FLAGS.map(flag => (
                <label
                  key={flag}
                  className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-xs
                              cursor-pointer transition-colors font-mono
                              ${extraFlags.includes(flag)
                                ? 'bg-wa-accent/10 border-wa-accent/50 text-wa-accent'
                                : 'bg-wa-surface2 border-wa-border text-wa-muted hover:border-wa-muted'}`}
                >
                  <input
                    type="checkbox"
                    checked={extraFlags.includes(flag)}
                    onChange={() => toggleFlag(flag)}
                    className="sr-only"
                  />
                  {flag}
                </label>
              ))}
            </div>
            <p className="mt-3 text-xs text-wa-muted">
              Only flags in this list may be forwarded. No free-text input is accepted.
            </p>
          </div>
        </section>

        {/* ── Submit ── */}
        {error && (
          <div className="p-3 bg-red-500/10 border border-red-500/30 rounded-lg text-sm text-wa-red">
            {error}
          </div>
        )}

        <div className="flex gap-3">
          <button type="submit" className="btn-primary" disabled={loading}>
            {loading ? 'Launching…' : '▶ Launch Scan'}
          </button>
          <button type="button" className="btn-ghost" onClick={() => window.history.back()}>
            Cancel
          </button>
        </div>

      </form>
    </div>
  );
}
