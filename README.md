# nuclei-profiles

WanAware's automated security scanning infrastructure, built on [ProjectDiscovery Nuclei](https://github.com/projectdiscovery/nuclei).

---

## What this repo contains

```
nuclei-profiles/
├── profiles/                        # Scan configs and shell scripts
│   ├── owasp-top10.config.yaml      # OWASP Top 10 scan profile
│   ├── hackerone-safe.config.yaml   # Conservative bug-bounty profile
│   ├── nmap-top1k-tcp.config.yaml   # TCP top-1000 port scan profile
│   ├── nmap-top1k-udp.config.yaml   # UDP top-1000 port scan profile
│   ├── aggressive-internal.config.yaml   # Internal infra — all templates, 200 RPS
│   ├── standard-external.config.yaml     # External customer scans — 50 RPS
│   ├── stealth-external.config.yaml      # Sensitive/bug-bounty — 10-15 RPS
│   ├── continuous-delta.config.yaml      # Delta scans — new templates only, 30 RPS
│   ├── common-headers.yaml          # Shared HTTP headers injected per scan
│   ├── resolvers.txt                # Trusted DNS resolvers
│   ├── denylist.txt                 # Hosts never to scan (SSO IdPs, payment processors)
│   ├── false-positives.yaml         # Template IDs suppressed from results
│   ├── run-owasp-top10.sh           # OWASP scan → RAW + BY_OWASP JSONL output
│   ├── run-tcp-top1k.sh             # TCP port scan → BY_TCP JSONL output
│   ├── run-udp-top1k.sh             # UDP port scan → BY_UDP JSONL output
│   └── run-delta-scan.sh            # Delta scan → only recently changed templates
├── API/                             # Custom WanAware API templates
├── Web/                             # Custom WanAware web templates
├── Network/                         # Custom WanAware network templates
├── fingerprint/                     # Tech-detection templates (used by smart workflow)
├── nuclei-templates/                # Community templates (~11k, ProjectDiscovery)
└── owasp-top10-smart.workflow.yaml  # Smart fingerprint-first workflow
```

---

## Environment variables

All scan scripts read these from the environment:

| Variable           | Required | Description                                              |
|--------------------|----------|----------------------------------------------------------|
| `TARGET_URL`       | Either/or | Single target URL, e.g. `https://app.example.com`       |
| `TARGETS_FILE`     | Either/or | Path to newline-delimited list of URLs                   |
| `ORG_ID`           | No       | Customer org identifier (default: `wanaware-local`)      |
| `SECURITY_SCAN_ID` | No       | Scan type label (default: profile name)                  |
| `SCAN_RUN_ID`      | No       | Unique run ID (default: auto-generated timestamp)        |

---

## How to run each scan profile

### OWASP Top 10 scan

```bash
# Single target
TARGET_URL="https://app.example.com" ./profiles/run-owasp-top10.sh

# Target list
TARGETS_FILE=profiles/targets.txt ./profiles/run-owasp-top10.sh

# With org/scan metadata
ORG_ID="acme-corp" SECURITY_SCAN_ID="owasp-q1" \
  TARGET_URL="https://app.example.com" ./profiles/run-owasp-top10.sh

# Smart mode (fingerprint first, then route to relevant templates)
SMART=true TARGET_URL="https://app.example.com" ./profiles/run-owasp-top10.sh

# Pass extra nuclei flags
TARGET_URL="https://app.example.com" ./profiles/run-owasp-top10.sh -v -debug
```

### TCP top-1000 port scan

```bash
TARGET_URL="https://app.example.com" ./profiles/run-tcp-top1k.sh
TARGETS_FILE=profiles/targets.txt ./profiles/run-tcp-top1k.sh
```

### UDP top-1000 port scan

```bash
TARGET_URL="https://app.example.com" ./profiles/run-udp-top1k.sh
```

### HackerOne safe scan (bug-bounty conservative)

```bash
nuclei -l profiles/targets.txt -config profiles/hackerone-safe.config.yaml
```

### Delta scan (only templates changed in last 7 days)

```bash
TARGET_URL="https://app.example.com" ./profiles/run-delta-scan.sh
```

### Direct nuclei with a named profile

```bash
nuclei -u https://app.example.com -config profiles/aggressive-internal.config.yaml
nuclei -u https://app.example.com -config profiles/standard-external.config.yaml
nuclei -u https://app.example.com -config profiles/stealth-external.config.yaml
nuclei -u https://app.example.com -config profiles/continuous-delta.config.yaml
```

---

## Output format

All scripts write to `out/` using this naming convention:

```
out/{SCAN_RUN_ID}.raw.jsonl          # Raw nuclei JSONL output
out/{SCAN_RUN_ID}.raw.clean.jsonl    # JSON-only lines (filtered)
out/{SCAN_RUN_ID}.by_owasp.jsonl     # 10 rows, one per OWASP category
out/{SCAN_RUN_ID}.by_tcp.jsonl       # N rows, one per TCP port/service
out/{SCAN_RUN_ID}.errors.log         # nuclei stderr
```

Each JSONL row includes:

```json
{
  "organization_id": "acme-corp",
  "security_scan_id": "owasp-top10",
  "scan_run_id": "owasp-20260101-120000",
  "target_id": "https://app.example.com",
  "target": "https://app.example.com",
  "nuclei_template_id": "wanaware-api-graphql-introspection",
  "finding_id": "wanaware-api-graphql-introspection|https://app.example.com",
  "title": "A05: Security Misconfiguration (1 finding)",
  "severity": "medium",
  "tags": "graphql,api,misconfiguration",
  "description": "...",
  "evidence_ref": "QueryType,MutationType",
  "status": "Open",
  "actionable": true,
  "service": "http",
  "port": 443,
  "protocol": "https",
  "owasp_category": "A05: Security Misconfiguration"
}
```

`actionable: true` means severity is critical, high, or medium. `status: "Passed"` rows are emitted for categories with no findings so downstream consumers always receive exactly 10 rows for OWASP scans.

---

## Updating community templates

```bash
cd nuclei-templates
git pull origin main
# Check what was added
cat .new-additions | head -30
```

If `nuclei-templates/` is not a git repo (snapshot), re-clone:

```bash
rm -rf nuclei-templates/
git clone https://github.com/projectdiscovery/nuclei-templates.git
```

Pull updates **weekly** or before any major scan run. Consider pinning to a tagged release (e.g. `v10.x.x`) for predictable behavior between runs.

---

## Smart workflow (Task 4)

`owasp-top10-smart.workflow.yaml` fingerprints the target first (CMS, framework, server, cloud) then routes only relevant templates — typically 200–400 instead of 1,500+. This gives a 3–5x speed improvement and reduces false positives.

Run with `SMART=true` via `run-owasp-top10.sh`, or directly:

```bash
nuclei -u https://app.example.com -w owasp-top10-smart.workflow.yaml -jsonl
```

---

## Custom templates

WanAware templates live in `API/`, `Web/`, and `Network/`. All IDs follow the pattern `wanaware-{category}-{name}`. See the work plan for the full quality checklist before adding new templates.

---

## Safe test targets

| Target | What it tests |
|--------|---------------|
| https://juice-shop.herokuapp.com | OWASP Top 10 (XSS, injection, auth bypass, misconfig) |
| http://testphp.vulnweb.com | SQL injection, XSS, file inclusion |
| http://testaspnet.vulnweb.com | .NET-specific vulns |
| https://google-gruyere.appspot.com | XSS, CSRF, path traversal |
| http://demo.testfire.net | Authentication, session management |
