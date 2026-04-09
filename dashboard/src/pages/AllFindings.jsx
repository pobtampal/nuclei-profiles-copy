import { useEffect, useState, useCallback, useRef } from 'react';
import { Link } from 'react-router-dom';
import { api } from '../utils/api.js';
import SeverityBadge from '../components/SeverityBadge.jsx';

function TypeChip({ type }) {
  return <span className={`type-chip ${type}`}>{type}</span>;
}

function FindingRow({ f }) {
  const [expanded, setExpanded] = useState(false);

  return (
    <>
      <tr onClick={() => setExpanded(e => !e)} style={{ cursor: 'pointer' }}>
        <td><SeverityBadge severity={f.severity} /></td>
        <td style={{ maxWidth: 240, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
          {f.title || f.template_id}
        </td>
        <td className="mono" style={{ fontSize: 11, maxWidth: 200, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
          {f.target || f.host || '—'}
        </td>
        <td><TypeChip type={f.scan_type} /></td>
        <td>
          <Link
            to={`/scans/${f.scan_run_id}`}
            onClick={e => e.stopPropagation()}
            className="mono"
            style={{ fontSize: 11 }}
          >
            {f.scan_run_id}
          </Link>
        </td>
        <td className="mono muted" style={{ fontSize: 11 }}>
          {f.template_id || '—'}
        </td>
        <td style={{ textAlign: 'right', color: 'var(--text-dim)', fontSize: 11 }}>
          {expanded ? '▲' : '▼'}
        </td>
      </tr>
      {expanded && (
        <tr>
          <td colSpan={7} style={{ padding: 0 }}>
            <div className="finding-detail">
              {f.description && <p><strong>Description</strong><br />{f.description}</p>}
              {f.tags && <p><strong>Tags</strong><br />{f.tags}</p>}
              {f.cwe?.length > 0 && <p><strong>CWE</strong><br />{f.cwe.join(', ')}</p>}
              {f.cvss != null && <p><strong>CVSS Score</strong><br />{f.cvss}</p>}
              {f.evidence && (
                <>
                  <strong>Evidence</strong>
                  <div className="finding-evidence">{f.evidence}</div>
                </>
              )}
              {!f.description && !f.evidence && <p>No additional details available.</p>}
            </div>
          </td>
        </tr>
      )}
    </>
  );
}

const LIMIT = 50;

export default function AllFindings() {
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);
  const [page, setPage] = useState(1);

  const [searchInput, setSearchInput] = useState('');
  const [typeFilter, setTypeFilter] = useState('');
  const [sevFilter, setSevFilter] = useState('');
  const [q, setQ] = useState('');

  const searchTimer = useRef(null);

  const load = useCallback(() => {
    setLoading(true);
    setError(null);
    api.findings({ type: typeFilter || undefined, severity: sevFilter || undefined, q: q || undefined, page, limit: LIMIT })
      .then(r => { setResult(r); setLoading(false); })
      .catch(e => { setError(e.message); setLoading(false); });
  }, [typeFilter, sevFilter, q, page]);

  useEffect(() => { load(); }, [load]);

  // Debounced search
  const handleSearchChange = (val) => {
    setSearchInput(val);
    clearTimeout(searchTimer.current);
    searchTimer.current = setTimeout(() => {
      setPage(1);
      setQ(val);
    }, 350);
  };

  const handleFilterChange = (setter) => (e) => {
    setter(e.target.value);
    setPage(1);
  };

  const totalPages = result ? Math.ceil(result.total / LIMIT) : 0;

  return (
    <div>
      <div className="page-header">
        <h2>All Findings</h2>
        <p>Individual findings from raw nuclei output across all scan runs</p>
      </div>

      <div className="filter-bar">
        <input
          className="filter-input"
          placeholder="Search title, target, template…"
          value={searchInput}
          onChange={e => handleSearchChange(e.target.value)}
        />
        <select className="filter-select" value={typeFilter} onChange={handleFilterChange(setTypeFilter)}>
          <option value="">All scan types</option>
          <option value="owasp">OWASP</option>
          <option value="tcp">TCP</option>
          <option value="udp">UDP</option>
          <option value="delta">Delta</option>
        </select>
        <select className="filter-select" value={sevFilter} onChange={handleFilterChange(setSevFilter)}>
          <option value="">All severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="info">Info</option>
        </select>
        {(typeFilter || sevFilter || q) && (
          <button
            className="filter-select"
            onClick={() => { setTypeFilter(''); setSevFilter(''); setSearchInput(''); setQ(''); setPage(1); }}
          >
            Clear
          </button>
        )}
        <span style={{ marginLeft: 'auto', color: 'var(--text-muted)', fontSize: 12 }}>
          {result ? `${result.total} finding${result.total !== 1 ? 's' : ''}` : '…'}
        </span>
      </div>

      {error && <div className="error-box">{error}</div>}

      <div className="panel">
        <div className="panel-body no-pad">
          {loading && !result && <div className="loading">Loading findings…</div>}
          {result && result.items.length === 0 && (
            <div className="empty-state">
              <h3>No findings match</h3>
              <p>Try adjusting your filters or run a scan first.</p>
            </div>
          )}
          {result && result.items.length > 0 && (
            <table className="data-table">
              <thead>
                <tr>
                  <th style={{ width: 90 }}>Severity</th>
                  <th>Title</th>
                  <th>Target</th>
                  <th style={{ width: 72 }}>Type</th>
                  <th>Run</th>
                  <th>Template</th>
                  <th style={{ width: 32 }}></th>
                </tr>
              </thead>
              <tbody>
                {result.items.map(f => <FindingRow key={f.id} f={f} />)}
              </tbody>
            </table>
          )}
        </div>

        {result && result.total > LIMIT && (
          <div className="pagination">
            <button disabled={page <= 1} onClick={() => setPage(p => p - 1)}>← Prev</button>
            <span className="page-info">
              Page {page} of {totalPages} · {result.total} total
            </span>
            <button disabled={page >= totalPages} onClick={() => setPage(p => p + 1)}>Next →</button>
          </div>
        )}
      </div>
    </div>
  );
}
