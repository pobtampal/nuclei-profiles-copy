export default function StatusBadge({ status }) {
  const s = (status || 'Passed').toLowerCase();
  return <span className={`badge badge-${s}`}>{status || 'Passed'}</span>;
}
