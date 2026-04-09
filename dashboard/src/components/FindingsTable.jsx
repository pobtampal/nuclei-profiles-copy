import { useState } from 'react';
import SeverityBadge from './SeverityBadge.jsx';

function TypeChip({ type }) {
  return <span className={`type-chip ${type}`}>{type}</span>;
}

function FindingRow({ finding }) {
  const [expanded, setExpanded] = useState(false);

  return (
    <>
      <tr onClick={() => setExpanded(e => !e)} style={{ cursor: 'pointer' }}>
        <td>
          <SeverityBadge severity={finding.severity} />
        </td>
        <td style={{ maxWidth: 260, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
          {finding.title || finding.template_id}
        </td>
        <td className="mono truncate" style={{ maxWidth: 200 }}>
          {finding.target || finding.host || '—'}
        </td>
        {finding.scan_type !== undefined && (
          <td><TypeChip type={finding.scan_type} /></td>
        )}
        <td className="mono muted" style={{ fontSize: 11, maxWidth: 160, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
          {finding.template_id || '—'}
        </td>
        <td style={{ textAlign: 'right', color: 'var(--text-dim)', fontSize: 11 }}>
          {expanded ? '▲' : '▼'}
        </td>
      </tr>
      {expanded && (
        <tr>
          <td colSpan={finding.scan_type !== undefined ? 6 : 5} style={{ padding: 0 }}>
            <div className="finding-detail">
              {finding.description && (
                <p><strong>Description</strong><br />{finding.description}</p>
              )}
              {finding.tags && (
                <p><strong>Tags</strong><br />{finding.tags}</p>
              )}
              {finding.cwe?.length > 0 && (
                <p><strong>CWE</strong><br />{finding.cwe.join(', ')}</p>
              )}
              {finding.cvss != null && (
                <p><strong>CVSS Score</strong><br />{finding.cvss}</p>
              )}
              {finding.matcher_name && (
                <p><strong>Matcher</strong><br />{finding.matcher_name}</p>
              )}
              {finding.evidence && (
                <>
                  <strong>Evidence</strong>
                  <div className="finding-evidence">{finding.evidence}</div>
                </>
              )}
              {!finding.description && !finding.evidence && (
                <p>No additional details available.</p>
              )}
            </div>
          </td>
        </tr>
      )}
    </>
  );
}

export default function FindingsTable({ findings, showScanType = false }) {
  if (!findings || findings.length === 0) {
    return (
      <div className="empty-state">
        <h3>No findings</h3>
        <p>This scan passed with no issues detected.</p>
      </div>
    );
  }

  return (
    <table className="data-table">
      <thead>
        <tr>
          <th style={{ width: 90 }}>Severity</th>
          <th>Title</th>
          <th>Target</th>
          {showScanType && <th style={{ width: 80 }}>Type</th>}
          <th>Template</th>
          <th style={{ width: 32 }}></th>
        </tr>
      </thead>
      <tbody>
        {findings.map(f => (
          <FindingRow key={f.id} finding={f} showScanType={showScanType} />
        ))}
      </tbody>
    </table>
  );
}
