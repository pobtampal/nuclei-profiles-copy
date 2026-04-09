import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, Legend, CartesianGrid,
} from 'recharts';
import { api } from '../utils/api.js';
import StatusBadge from '../components/StatusBadge.jsx';

const SEV_COLORS = {
  critical: '#ff4444',
  high:     '#ff8c00',
  medium:   '#f0a500',
  low:      '#3fb950',
  info:     '#58a6ff',
};

function formatDate(iso) {
  if (!iso) return '—';
  return new Date(iso).toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
}

function formatRunLabel(runId) {
  const m = runId.match(/(\d{8})-(\d{6})$/);
  if (!m) return runId;
  const d = m[1];
  return `${d.slice(4, 6)}/${d.slice(6, 8)}`;
}

function TypeChip({ type }) {
  return <span className={`type-chip ${type}`}>{type.toUpperCase()}</span>;
}

const CustomTooltip = ({ active, payload, label }) => {
  if (!active || !payload?.length) return null;
  return (
    <div style={{
      background: 'var(--surface)',
      border: '1px solid var(--border)',
      borderRadius: 6,
      padding: '10px 14px',
      fontSize: 12,
    }}>
      <div style={{ color: 'var(--text-muted)', marginBottom: 6 }}>{label}</div>
      {payload.map(p => (
        <div key={p.name} style={{ color: p.fill, marginBottom: 2 }}>
          {p.name}: <strong>{p.value}</strong>
        </div>
      ))}
    </div>
  );
};

export default function Overview() {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    api.summary()
      .then(setData)
      .catch(e => setError(e.message));
  }, []);

  if (error) return <div className="error-box">Failed to load: {error}</div>;
  if (!data) return <div className="loading">Loading…</div>;

  const { stats, runs } = data;
  const recentRuns = [...runs].sort((a, b) => (b.date || '').localeCompare(a.date || '')).slice(0, 12);
  const chartData = recentRuns.slice().reverse().map(r => ({
    label: `${r.scan_type.toUpperCase()} ${formatRunLabel(r.run_id)}`,
    critical: r.severity_breakdown.critical || 0,
    high:     r.severity_breakdown.high     || 0,
    medium:   r.severity_breakdown.medium   || 0,
    low:      r.severity_breakdown.low      || 0,
    info:     r.severity_breakdown.info     || 0,
  }));

  return (
    <div>
      <div className="page-header">
        <h2>Overview</h2>
        <p>{stats.total_runs} scan runs across {Object.values(stats.by_type).filter(Boolean).length} scan types</p>
      </div>

      <div className="stat-grid">
        <div className="stat-card">
          <div className="stat-card-label">Total Runs</div>
          <div className="stat-card-value">{stats.total_runs}</div>
          <div className="stat-card-sub">
            {stats.by_type.owasp} OWASP · {stats.by_type.tcp} TCP · {stats.by_type.udp} UDP · {stats.by_type.delta} Delta
          </div>
        </div>
        <div className="stat-card open">
          <div className="stat-card-label">Open Categories</div>
          <div className="stat-card-value">{stats.total_open}</div>
          <div className="stat-card-sub">{stats.total_actionable} actionable</div>
        </div>
        <div className="stat-card critical">
          <div className="stat-card-label">Critical</div>
          <div className="stat-card-value">{stats.by_severity.critical}</div>
          <div className="stat-card-sub">immediate action</div>
        </div>
        <div className="stat-card high">
          <div className="stat-card-label">High</div>
          <div className="stat-card-value">{stats.by_severity.high}</div>
          <div className="stat-card-sub">high priority</div>
        </div>
        <div className="stat-card medium">
          <div className="stat-card-label">Medium</div>
          <div className="stat-card-value">{stats.by_severity.medium}</div>
          <div className="stat-card-sub">scheduled fix</div>
        </div>
        <div className="stat-card">
          <div className="stat-card-label">Info / Low</div>
          <div className="stat-card-value" style={{ color: 'var(--sev-info)' }}>
            {(stats.by_severity.info || 0) + (stats.by_severity.low || 0)}
          </div>
          <div className="stat-card-sub">informational</div>
        </div>
      </div>

      {chartData.length > 0 && (
        <div className="panel" style={{ marginBottom: 24 }}>
          <div className="panel-header">Findings by Severity — Recent Runs</div>
          <div className="panel-body">
            <div className="chart-wrapper">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={chartData} margin={{ top: 4, right: 16, left: -16, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--border-2)" vertical={false} />
                  <XAxis
                    dataKey="label"
                    tick={{ fill: 'var(--text-muted)', fontSize: 10 }}
                    axisLine={{ stroke: 'var(--border)' }}
                    tickLine={false}
                  />
                  <YAxis
                    tick={{ fill: 'var(--text-muted)', fontSize: 11 }}
                    axisLine={false}
                    tickLine={false}
                    allowDecimals={false}
                  />
                  <Tooltip content={<CustomTooltip />} cursor={{ fill: 'var(--border-2)' }} />
                  <Legend wrapperStyle={{ fontSize: 11, color: 'var(--text-muted)' }} />
                  {Object.entries(SEV_COLORS).map(([key, color]) => (
                    <Bar key={key} dataKey={key} stackId="a" fill={color} radius={key === 'info' ? [3, 3, 0, 0] : 0} />
                  ))}
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>
      )}

      <div className="panel">
        <div className="panel-header">
          Recent Scan Runs
          <Link to="/scans" style={{ fontSize: 12, fontWeight: 400 }}>View all →</Link>
        </div>
        <div className="panel-body no-pad">
          <table className="data-table">
            <thead>
              <tr>
                <th>Run ID</th>
                <th>Type</th>
                <th>Date</th>
                <th>Open</th>
                <th>Actionable</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {recentRuns.map(r => (
                <tr key={r.run_id}>
                  <td>
                    <Link to={`/scans/${r.run_id}`} className="mono" style={{ fontSize: 12 }}>
                      {r.run_id}
                    </Link>
                  </td>
                  <td><TypeChip type={r.scan_type} /></td>
                  <td className="muted">{formatDate(r.date)}</td>
                  <td className="mono">{r.finding_count}</td>
                  <td className="mono">{r.actionable_count}</td>
                  <td><StatusBadge status={r.status} /></td>
                </tr>
              ))}
              {recentRuns.length === 0 && (
                <tr>
                  <td colSpan={6} className="muted" style={{ textAlign: 'center', padding: '32px 16px' }}>
                    No scan runs found in <code>out/</code>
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
