import { useEffect, useState } from 'react';
import { useParams, Link } from 'react-router-dom';
import { api } from '../utils/api.js';
import StatusBadge from '../components/StatusBadge.jsx';
import SeverityBadge from '../components/SeverityBadge.jsx';
import FindingsTable from '../components/FindingsTable.jsx';

function formatDate(iso) {
  if (!iso) return '—';
  return new Date(iso).toLocaleString('en-US', {
    month: 'long', day: 'numeric', year: 'numeric',
    hour: '2-digit', minute: '2-digit',
  });
}

const TYPE_LABELS = {
  owasp: 'OWASP Top 10',
  tcp:   'TCP Top-1K Network',
  udp:   'UDP Top-1K Network',
  delta: 'Delta (Changed Templates)',
};

function CategoryGrid({ categories }) {
  if (!categories || categories.length === 0) return null;

  return (
    <div className="panel" style={{ marginBottom: 24 }}>
      <div className="panel-header">Category Breakdown</div>
      <div className="panel-body">
        <div className="category-grid">
          {categories.map(cat => (
            <div
              key={cat.name}
              className={`category-card ${cat.status === 'Open' ? 'is-open' : 'is-passed'}`}
              title={cat.status === 'Open' ? cat.title : cat.name}
            >
              <div className="category-card-name">{cat.name}</div>
              <div className="category-card-status" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <StatusBadge status={cat.status} />
                {cat.status === 'Open' && cat.severity && cat.severity !== 'none' && (
                  <SeverityBadge severity={cat.severity} />
                )}
              </div>
              {cat.status === 'Open' && cat.template_id && (
                <div style={{ marginTop: 6, fontSize: 11, color: 'var(--text-dim)', fontFamily: 'var(--font-mono)' }}>
                  {cat.template_id}
                </div>
              )}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

function SevSummary({ breakdown }) {
  const order = ['critical', 'high', 'medium', 'low', 'info'];
  const colors = {
    critical: 'var(--sev-critical)',
    high:     'var(--sev-high)',
    medium:   'var(--sev-medium)',
    low:      'var(--sev-low)',
    info:     'var(--sev-info)',
  };
  const nonZero = order.filter(k => (breakdown[k] || 0) > 0);
  if (nonZero.length === 0) return null;

  return (
    <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap', marginTop: 12 }}>
      {nonZero.map(k => (
        <div key={k} style={{ textAlign: 'center' }}>
          <div style={{ color: colors[k], fontSize: 20, fontWeight: 700, fontFamily: 'var(--font-mono)' }}>
            {breakdown[k]}
          </div>
          <div style={{ fontSize: 10, textTransform: 'uppercase', color: 'var(--text-muted)', letterSpacing: '0.06em' }}>
            {k}
          </div>
        </div>
      ))}
    </div>
  );
}

export default function ScanDetail() {
  const { runId } = useParams();
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [sevFilter, setSevFilter] = useState('');

  useEffect(() => {
    setData(null);
    setError(null);
    api.scan(runId)
      .then(setData)
      .catch(e => setError(e.message));
  }, [runId]);

  if (error) return (
    <div>
      <Link to="/scans" className="back-link">← Scan Runs</Link>
      <div className="error-box">Failed to load: {error}</div>
    </div>
  );
  if (!data) return <div className="loading">Loading scan data…</div>;

  const { summary, categories, findings } = data;
  const filteredFindings = sevFilter
    ? findings.filter(f => f.severity === sevFilter)
    : findings;

  return (
    <div>
      <Link to="/scans" className="back-link">← Scan Runs</Link>

      <div className="run-header">
        <div className="run-header-title">
          <h2>{summary.run_id}</h2>
          <div className="run-header-meta">
            {TYPE_LABELS[summary.scan_type] || summary.scan_type}
            {summary.date ? ` · ${formatDate(summary.date)}` : ''}
            {summary.organization_id ? ` · ${summary.organization_id}` : ''}
          </div>
          {summary.scan_type === 'delta' && (
            <div className="run-header-meta" style={{ marginTop: 4 }}>
              {summary.templates_checked != null && `${summary.templates_checked} templates checked`}
              {summary.delta_days != null && ` · last ${summary.delta_days} days`}
            </div>
          )}
          <SevSummary breakdown={summary.severity_breakdown} />
        </div>
        <div className="run-header-stats">
          <div className="run-stat">
            <div className="run-stat-value">{summary.finding_count}</div>
            <div className="run-stat-label">Open</div>
          </div>
          <div className="run-stat">
            <div className="run-stat-value" style={{ color: summary.actionable_count > 0 ? 'var(--sev-high)' : 'inherit' }}>
              {summary.actionable_count}
            </div>
            <div className="run-stat-label">Actionable</div>
          </div>
          <div className="run-stat">
            <StatusBadge status={summary.status} />
          </div>
        </div>
      </div>

      {categories.length > 0 && <CategoryGrid categories={categories} />}

      <div className="panel">
        <div className="panel-header">
          Individual Findings
          <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
            <span style={{ fontSize: 12, fontWeight: 400, color: 'var(--text-muted)' }}>
              {filteredFindings.length} finding{filteredFindings.length !== 1 ? 's' : ''}
            </span>
            <select
              className="filter-select"
              value={sevFilter}
              onChange={e => setSevFilter(e.target.value)}
              style={{ padding: '4px 8px', fontSize: 12 }}
            >
              <option value="">All severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="info">Info</option>
            </select>
          </div>
        </div>
        <div className="panel-body no-pad">
          <FindingsTable findings={filteredFindings} />
        </div>
      </div>
    </div>
  );
}
