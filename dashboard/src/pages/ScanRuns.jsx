import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { api } from '../utils/api.js';
import StatusBadge from '../components/StatusBadge.jsx';
import SeverityBadge from '../components/SeverityBadge.jsx';

function TypeChip({ type }) {
  return <span className={`type-chip ${type}`}>{type.toUpperCase()}</span>;
}

function formatDate(iso) {
  if (!iso) return '—';
  return new Date(iso).toLocaleString('en-US', {
    month: 'short', day: 'numeric', year: 'numeric',
    hour: '2-digit', minute: '2-digit',
  });
}

function SevBar({ breakdown }) {
  const order = ['critical', 'high', 'medium', 'low', 'info'];
  const colors = {
    critical: 'var(--sev-critical)',
    high:     'var(--sev-high)',
    medium:   'var(--sev-medium)',
    low:      'var(--sev-low)',
    info:     'var(--sev-info)',
  };
  const total = order.reduce((s, k) => s + (breakdown[k] || 0), 0);
  if (total === 0) return <span style={{ color: 'var(--text-dim)', fontSize: 11 }}>none</span>;

  return (
    <div style={{ display: 'flex', gap: 4, alignItems: 'center' }}>
      {order.map(k => breakdown[k] > 0 ? (
        <span key={k} style={{ color: colors[k], fontSize: 11, fontFamily: 'var(--font-mono)' }}>
          {k[0].toUpperCase()}:{breakdown[k]}
        </span>
      ) : null)}
    </div>
  );
}

export default function ScanRuns() {
  const [runs, setRuns] = useState(null);
  const [filter, setFilter] = useState('');
  const [typeFilter, setTypeFilter] = useState('');
  const [error, setError] = useState(null);

  useEffect(() => {
    api.scans()
      .then(setRuns)
      .catch(e => setError(e.message));
  }, []);

  if (error) return <div className="error-box">Failed to load: {error}</div>;
  if (!runs) return <div className="loading">Loading…</div>;

  const filtered = runs.filter(r => {
    if (typeFilter && r.scan_type !== typeFilter) return false;
    if (filter && !r.run_id.includes(filter)) return false;
    return true;
  });

  return (
    <div>
      <div className="page-header">
        <h2>Scan Runs</h2>
        <p>{runs.length} total runs found in <code style={{ fontFamily: 'var(--font-mono)', fontSize: 12 }}>out/</code></p>
      </div>

      <div className="filter-bar">
        <input
          className="filter-input"
          placeholder="Filter by run ID…"
          value={filter}
          onChange={e => setFilter(e.target.value)}
        />
        <select className="filter-select" value={typeFilter} onChange={e => setTypeFilter(e.target.value)}>
          <option value="">All types</option>
          <option value="owasp">OWASP</option>
          <option value="tcp">TCP</option>
          <option value="udp">UDP</option>
          <option value="delta">Delta</option>
        </select>
        {(filter || typeFilter) && (
          <button
            className="filter-select"
            onClick={() => { setFilter(''); setTypeFilter(''); }}
            style={{ cursor: 'pointer' }}
          >
            Clear
          </button>
        )}
        <span style={{ marginLeft: 'auto', color: 'var(--text-muted)', fontSize: 12 }}>
          {filtered.length} run{filtered.length !== 1 ? 's' : ''}
        </span>
      </div>

      <div className="panel">
        <div className="panel-body no-pad">
          <table className="data-table">
            <thead>
              <tr>
                <th>Run ID</th>
                <th>Type</th>
                <th>Date</th>
                <th>Open</th>
                <th>Actionable</th>
                <th>Severity Breakdown</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map(r => (
                <tr key={r.run_id}>
                  <td>
                    <Link to={`/scans/${r.run_id}`} className="mono" style={{ fontSize: 12 }}>
                      {r.run_id}
                    </Link>
                  </td>
                  <td><TypeChip type={r.scan_type} /></td>
                  <td className="muted" style={{ fontSize: 12 }}>{formatDate(r.date)}</td>
                  <td className="mono">{r.finding_count}</td>
                  <td className="mono">{r.actionable_count}</td>
                  <td><SevBar breakdown={r.severity_breakdown} /></td>
                  <td><StatusBadge status={r.status} /></td>
                </tr>
              ))}
              {filtered.length === 0 && (
                <tr>
                  <td colSpan={7} style={{ textAlign: 'center', padding: '32px', color: 'var(--text-muted)' }}>
                    No runs match the current filter.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
