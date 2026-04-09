const BASE = '/api';

async function get(path) {
  const res = await fetch(`${BASE}${path}`);
  if (!res.ok) {
    const err = await res.json().catch(() => ({ error: res.statusText }));
    throw new Error(err.error || res.statusText);
  }
  return res.json();
}

export const api = {
  summary: () => get('/summary'),
  scans: () => get('/scans'),
  scan: (runId) => get(`/scans/${encodeURIComponent(runId)}`),
  findings: (params = {}) => {
    const qs = new URLSearchParams(
      Object.entries(params).filter(([, v]) => v !== undefined && v !== '' && v !== null)
    ).toString();
    return get(`/findings${qs ? '?' + qs : ''}`);
  },
  runScan: (params) =>
    fetch(`${BASE}/scan/run`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(params),
    }).then(async res => {
      if (!res.ok) {
        const err = await res.json().catch(() => ({ error: res.statusText }));
        throw new Error(err.error || res.statusText);
      }
      return res.json();
    }),
  scanStatus: (runId) => get(`/scan/status/${encodeURIComponent(runId)}`),
};
