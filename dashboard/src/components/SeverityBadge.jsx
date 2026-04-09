export default function SeverityBadge({ severity }) {
  const sev = (severity || 'none').toLowerCase();
  return <span className={`badge badge-${sev}`}>{sev}</span>;
}
