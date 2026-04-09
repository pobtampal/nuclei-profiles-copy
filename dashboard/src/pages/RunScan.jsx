import { useState, useEffect, useRef } from 'react';
import { Link } from 'react-router-dom';
import { api } from '../utils/api.js';

const SCAN_TYPES = [
  { value: 'owasp',  label: 'OWASP Top 10', desc: 'Web app vulnerability assessment' },
  { value: 'tcp',    label: 'TCP Ports',    desc: 'Top-1000 TCP port scan' },
  { value: 'udp',    label: 'UDP Ports',    desc: 'Top-1000 UDP port scan' },
  { value: 'delta',  label: 'Delta',        desc: 'New/updated templates only' },
];

export default function RunScan() {
  const [form, setForm] = useState({
    scanType: 'owasp',
    targetUrl: '',
    orgId: '',
    securityScanId: '',
    smart: false,
    deltaDays: '7',
  });
  const [submitting, setSubmitting] = useState(false);
  const [runId, setRunId]     = useState(null);
  const [scanStatus, setScanStatus] = useState(null);
  const [error, setError]     = useState(null);
  const logRef  = useRef(null);
  const pollRef = useRef(null);

  function set(key, val) {
    setForm(f => ({ ...f, [key]: val }));
  }

  async function handleSubmit(e) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    setRunId(null);
    setScanStatus(null);
    try {
      const result = await api.runScan({
        scanType:        form.scanType,
        targetUrl:       form.targetUrl,
        orgId:           form.orgId || undefined,
        securityScanId:  form.securityScanId || undefined,
        smart:           form.smart || undefined,
        deltaDays:       form.scanType === 'delta' ? form.deltaDays : undefined,
      });
      setRunId(result.runId);
    } catch (err) {
      setError(err.message);
      setSubmitting(false);
    }
  }

  // Poll status once runId is set
  useEffect(() => {
    if (!runId) return;

    async function poll() {
      try {
        const s = await api.scanStatus(runId);
        setScanStatus(s);
        if (s.status === 'running') {
          pollRef.current = setTimeout(poll, 2000);
        } else {
          setSubmitting(false);
        }
      } catch (err) {
        setError(err.message);
        setSubmitting(false);
      }
    }

    pollRef.current = setTimeout(poll, 800);
    return () => clearTimeout(pollRef.current);
  }, [runId]);

  // Auto-scroll log to bottom
  useEffect(() => {
    if (logRef.current) {
      logRef.current.scrollTop = logRef.current.scrollHeight;
    }
  }, [scanStatus?.lines?.length]);

  const isOwasp = form.scanType === 'owasp';
  const isDelta = form.scanType === 'delta';
  const isDone  = scanStatus && scanStatus.status !== 'running';

  return (
    <div>
      <div className="page-header">
        <h2>Run Scan</h2>
        <p>Launch a security scan and watch the output in real time</p>
      </div>

      <div className={`run-scan-layout${runId ? ' has-output' : ''}`}>

        {/* ── Configuration form ── */}
        <div className="panel">
          <div className="panel-header">Scan Configuration</div>
          <div className="panel-body">
            <form onSubmit={handleSubmit} className="scan-form">

              {/* Scan type */}
              <div className="form-field">
                <label className="form-label">Scan Type</label>
                <div className="type-radio-group">
                  {SCAN_TYPES.map(({ value, label, desc }) => (
                    <label
                      key={value}
                      className={`type-radio${form.scanType === value ? ' selected' : ''}`}
                    >
                      <input
                        type="radio"
                        name="scanType"
                        value={value}
                        checked={form.scanType === value}
                        onChange={() => set('scanType', value)}
                      />
                      <span className={`type-chip ${value}`}>{label}</span>
                      <span className="type-radio-desc">{desc}</span>
                    </label>
                  ))}
                </div>
              </div>

              {/* Target URL */}
              <div className="form-field">
                <label className="form-label">
                  Target URL <span className="form-required">*</span>
                </label>
                <input
                  className="form-input"
                  type="text"
                  placeholder="https://app.example.com"
                  value={form.targetUrl}
                  onChange={e => set('targetUrl', e.target.value)}
                  required
                  disabled={submitting}
                />
              </div>

              {/* Org ID */}
              <div className="form-field">
                <label className="form-label">
                  Org ID <span className="form-optional">optional</span>
                </label>
                <input
                  className="form-input"
                  type="text"
                  placeholder="acme-corp"
                  value={form.orgId}
                  onChange={e => set('orgId', e.target.value)}
                  disabled={submitting}
                />
              </div>

              {/* Scan label */}
              <div className="form-field">
                <label className="form-label">
                  Scan Label <span className="form-optional">optional</span>
                </label>
                <input
                  className="form-input"
                  type="text"
                  placeholder="q2-audit"
                  value={form.securityScanId}
                  onChange={e => set('securityScanId', e.target.value)}
                  disabled={submitting}
                />
              </div>

              {/* Smart mode (OWASP only) */}
              {isOwasp && (
                <div className="form-field">
                  <label className="form-checkbox">
                    <input
                      type="checkbox"
                      checked={form.smart}
                      onChange={e => set('smart', e.target.checked)}
                      disabled={submitting}
                    />
                    <div>
                      <span className="form-label" style={{ marginBottom: 0 }}>Smart mode</span>
                      <div className="form-hint">
                        Fingerprint first, run only relevant templates (3–5× faster)
                      </div>
                    </div>
                  </label>
                </div>
              )}

              {/* Delta lookback (Delta only) */}
              {isDelta && (
                <div className="form-field">
                  <label className="form-label">Delta lookback (days)</label>
                  <input
                    className="form-input"
                    type="number"
                    min="1"
                    max="90"
                    value={form.deltaDays}
                    onChange={e => set('deltaDays', e.target.value)}
                    disabled={submitting}
                    style={{ width: 90 }}
                  />
                </div>
              )}

              {error && (
                <div className="error-box" style={{ marginBottom: 0 }}>{error}</div>
              )}

              <button
                type="submit"
                className="btn-primary"
                disabled={submitting || !form.targetUrl.trim()}
              >
                {submitting ? (
                  <><span className="spinner" /> Running…</>
                ) : (
                  '▶ Launch Scan'
                )}
              </button>
            </form>
          </div>
        </div>

        {/* ── Output panel ── */}
        {runId && (
          <div className="panel">
            <div className="panel-header">
              Live Output
              {scanStatus && (
                <span className={`badge badge-${
                  scanStatus.status === 'complete' ? 'low' :
                  scanStatus.status === 'error'    ? 'critical' : 'info'
                }`}>
                  {scanStatus.status}
                </span>
              )}
            </div>
            <div className="panel-body" style={{ padding: 0 }}>
              <div className="scan-log-meta">
                <span className="mono" style={{ fontSize: 12, color: 'var(--text-muted)' }}>{runId}</span>
                {isDone && scanStatus.status === 'complete' && (
                  <Link to={`/scans/${runId}`} className="btn-link">
                    View results →
                  </Link>
                )}
              </div>
              <div ref={logRef} className="scan-log">
                {scanStatus?.lines?.length > 0
                  ? scanStatus.lines.map((line, i) => (
                      <div key={i} className="scan-log-line">{line}</div>
                    ))
                  : (
                      <div className="scan-log-line" style={{ color: 'var(--text-dim)' }}>
                        Waiting for output…
                      </div>
                    )
                }
              </div>
              {isDone && scanStatus.status === 'error' && (
                <div className="error-box" style={{ margin: 12 }}>
                  Scan exited with code {scanStatus.exitCode}. Check the output above for details.
                </div>
              )}
            </div>
          </div>
        )}

      </div>
    </div>
  );
}
