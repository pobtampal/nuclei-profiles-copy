export type RunStatus = 'running' | 'completed' | 'failed' | 'killed';

export interface RunRecord {
  id: string;
  label: string;
  command: string;
  args: string[];
  env: Record<string, string>;
  status: RunStatus;
  startedAt: string;
  finishedAt?: string;
  exitCode?: number;
  outputFile?: string;
  target?: string;
  scanType?: string;
  lines?: string[]; // present on /runs/:id, omitted from list
}

export interface TemplateInfo {
  id: string;
  name: string;
  severity: string;
  tags: string[];
  description: string;
  path: string;
  directory: string;
}

export interface FindingRecord {
  templateId: string;
  templateName: string;
  severity: string;
  host: string;
  matched: string;
  extractedResults: string[];
  actionable: boolean;
  timestamp: string;
  protocol: string;
  /** info.description — what the template detects, in plain English. */
  description?: string;
  /** info.remediation OR info.metadata.remediation — how to fix the finding. */
  remediation?: string;
  /** curl-command — copyable one-liner that reproduces the request. */
  curlCommand?: string;
  /** info.metadata.false_positive_notes — author's known-FP guidance. */
  falsePositiveNotes?: string;
  /** matcher-name — falls back as evidence when extractedResults is empty. */
  matcherName?: string;
  /** info.classification.cwe-id — normalized to upper-case array. */
  cweIds?: string[];
  /** info.classification.cvss-score — numeric 0–10. */
  cvssScore?: number;
  /** info.classification.cvss-metrics — raw CVSS vector string. */
  cvssMetrics?: string;
  /** info.reference — links to write-ups, vendor advisories, CVE pages. */
  references?: string[];
  /** info.tags — normalised to lower-case string[]. */
  tags?: string[];
  /** info.metadata.verified — author confirmed real-world exploitability. */
  verified?: boolean;
}

export interface ResultFile {
  name: string;
  path: string;
  size: number;
  mtime: string;
}

export type ProfileId =
  | 'owasp-top10' | 'tcp-top1k' | 'udp-top1k'
  | 'smart' | 'delta'
  | 'aggressive-internal' | 'standard-external' | 'stealth-external'
  | 'cname-uri-host';

export interface ProfileMeta {
  id: ProfileId;
  label: string;
  description: string;
  rate: string;
  risk: 'external' | 'internal' | 'stealth' | 'delta';
}

export const PROFILES: ProfileMeta[] = [
  { id: 'owasp-top10',         label: 'OWASP Top 10',       description: 'Standard web security scan against OWASP Top 10 categories', rate: '50 req/s', risk: 'external' },
  { id: 'tcp-top1k',           label: 'TCP Port Scan',       description: 'Top 1,000 TCP ports — exposed services and databases',       rate: '50 req/s', risk: 'external' },
  { id: 'udp-top1k',           label: 'UDP Port Scan',       description: 'Common UDP services: DNS, SNMP, NTP, DHCP, mDNS',            rate: '30 req/s', risk: 'external' },
  { id: 'smart',               label: 'Smart Scan',          description: 'Fingerprint first, then run only relevant checks (3–5× faster)', rate: '50 req/s', risk: 'external' },
  { id: 'delta',               label: 'Delta Scan',          description: 'Only templates modified since last run — ideal for recurring monitoring', rate: '30 req/s', risk: 'delta' },
  { id: 'standard-external',   label: 'Standard External',   description: 'Comprehensive external scan, no brute-force or DoS checks',  rate: '50 req/s', risk: 'external' },
  { id: 'stealth-external',    label: 'Stealth External',    description: 'Low and slow — randomised delays, rotating user-agent',      rate: '12 req/s', risk: 'stealth' },
  { id: 'aggressive-internal', label: 'Aggressive Internal', description: 'All checks enabled — DO NOT use against external targets',   rate: '200 req/s', risk: 'internal' },
  { id: 'cname-uri-host',      label: 'CNAME / URI / Hostname Test', description: 'Smoke-test the wanaware custom templates across DNS (cname), HTTP (uri), and TCP (hostname) lanes', rate: '50 req/s', risk: 'external' },
];
