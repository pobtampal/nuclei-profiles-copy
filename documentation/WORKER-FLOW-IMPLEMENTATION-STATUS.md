# WanAware Worker Flow — Implementation Status

Delta between [`WanAware Security Scanner Worker Flow.pdf`](./WanAware%20Security%20Scanner%20Worker%20Flow.pdf)
and the current state of this repo. Use this doc to see what landed, what got
stubbed, and what is intentionally out of scope and still owned by another
repo.

Last commit covered: `7a9827ed` — "Backfill WanAware metadata block on 19 legacy templates" (2026-05-07).

## TL;DR

The PDF describes five pieces: **portal UI → security monitor → worker task →
worker-manager → Nuclei templates → finding back to UI**. Three of those (the
templates, the local scanner-ui testing harness, and a per-target dispatcher)
have landed in this repo. Two (the worker-manager Go category resolver and the
portal-frontend `ConfigureSecurity.tsx` translation) are explicitly out of scope
for this repo and remain unimplemented in their owning repos.

| Layer | Owner | State |
| --- | --- | --- |
| Customer-facing portal UI | `portal-frontend` | ❌ Not done — still only collects profile / cadence / worker group |
| Security monitor config (payload shape) | `worker-service` | ⚠️ Validation exists for `PORT_SCAN` / `API_SCAN` base shape — friendly-profile→template-filename mapping not built |
| Worker-service dispatch | `worker-service` | ✅ Existing logic still applies |
| Worker-manager runtime | `worker-manager` | ⚠️ SDK hook exists; **category resolver for `customApiTemplates` / `customNetworkTemplates` / `customDnsTemplates` / `customCnameTemplates` not written** |
| Nuclei templates + metadata | `nuclei-profiles` (this repo) | ✅ **Done** — 30 active templates + 3 starters, all with WanAware metadata |
| Local test harness (scanner-ui) | `nuclei-profiles` (this repo) | ✅ **Done** — dispatcher + richer Results view |
| Finding-display data shape | `portal-frontend` / `nuclei-profiles` (this repo, partial) | ✅ Test harness surfaces 11 fields per finding; portal still needs the same upgrade |

---

## 1. Templates and authoring (PDF: "Template Contribution Checklist" + "What You Should Do")

Spec required: every template carries a unique ID, clear name, accurate
severity, description, specific matchers, extractors where applicable,
customer-facing remediation, tags, and a WanAware metadata block with
`asset_types`, `worker_lane`, `target_shape`, `portal_category`,
`safe_for_continuous_scan`, and `false_positive_notes`.

### What landed

- **Single consolidated tree** at [`custom-nuclei-templates/`](../custom-nuclei-templates/),
  organised by worker lane: `api/`, `network/`, `dns/`, `cname/`, plus `web/`
  (which carries `worker_lane: api` since the spec defines only four lanes).
- **30 active templates + 3 starters**, all passing `nuclei -validate`.
- **100% metadata-block conformance** — every active template carries the
  WanAware fields, so the future Go category resolver can route any template
  by lane without reading the YAML body.
- **Two safety flags** were set explicitly:
  - [`api/jwt-none-algorithm.yaml`](../custom-nuclei-templates/api/jwt-none-algorithm.yaml) — `safe_for_continuous_scan: false` (sends a crafted JWT)
  - [`web/cloud-metadata-ssrf.yaml`](../custom-nuclei-templates/web/cloud-metadata-ssrf.yaml) — `safe_for_continuous_scan: false` (probes `169.254.169.254`)
- **`README.md`** ([custom-nuclei-templates/README.md](../custom-nuclei-templates/README.md))
  documenting the lane reference and authoring rules.
- **Three starter scaffolds** ([`_starters/`](../custom-nuclei-templates/_starters/))
  for future template authors to copy.

### Lane breakdown

| Lane | Count | Notable templates |
| --- | --- | --- |
| **api** | 17 (6 in `api/`, 11 in `web/`) | graphql-introspection, openapi-schema-exposure, env-file-exposure, api-key-in-url, jwt-none-algorithm, cors-misconfiguration, debug-mode-enabled, cloud-metadata-ssrf, open-redirect |
| **network** | 9 | redis-unauthenticated, mongodb-unauthenticated, memcached-unauthenticated, elasticsearch-unauthenticated, kubernetes-api-exposed, docker-api-exposed, default-ssh-banner |
| **dns** | 3 | dangling-cname (regex provider list), dmarc-record-check, wanaware-dns-missing-dmarc-policy |
| **cname** | 2 | third-party-service-fingerprint (info), wanaware-cname-dangling-subdomain-takeover (high) |

### Filename / ID conflict resolution

The consolidation found three legacy filenames that collided with new
spec-conformant filenames. Resolution: legacy versions renamed to match their
internal IDs so both coexist with distinct names:

| Legacy filename | New filename |
| --- | --- |
| `API/graphql-introspection.yaml` | `api/wanaware-api-graphql-introspection.yaml` |
| `Network/redis-unauthenticated.yaml` | `network/wanaware-network-redis-unauthenticated.yaml` |
| `Network/mongodb-unauthenticated.yaml` | `network/wanaware-network-mongodb-unauthenticated.yaml` |

Both versions fire on a target — the legacy ones often have richer
references/classification; the new ones follow the spec's matcher-tightness
rule. Eventually pick one per finding category and deprecate the other.

---

## 2. Profile / monitor / worker-task wiring (PDF: "What A Security Monitor Really Is", "Worker Lanes", "How A Template Gets Picked")

Spec required: the security monitor translates a customer-friendly profile
(*DNS/CNAME Checks*, *API Exposure Checks*, *Network Service Checks*, *CVE
Checks*) into:

- A `PORT_SCAN` or `API_SCAN` task type
- Lists of templates per lane: `customDnsTemplates`, `customCnameTemplates`,
  `customApiTemplates`, `customNetworkTemplates`

### What landed in this repo

- **Worker registration manifest** at [`custom-templates.config.yaml`](../custom-templates.config.yaml)
  (repo root) — documents the four-lane payload structure with relative paths
  to every template. Stub today; future Go resolver should read it.
- **Local stand-in dispatcher** in [`scanner-ui/server/routes/scans.ts`](../scanner-ui/server/routes/scans.ts):
  the `cname-uri-host` profile uses `selectLanes(target)` to pick DNS / HTTP /
  TCP `-t` flags based on target shape (URL → http+dns, FQDN → dns,
  host:port → tcp, etc.). This is the local-test mirror of what the Go
  category resolver should eventually do off the asset record's `type` column.
- **`profiles/cname-uri-host.config.yaml`** — runtime parameters only;
  template paths are injected per-target by the dispatcher.

### What's still needed (other repos)

| Component | Repo | Description |
| --- | --- | --- |
| Friendly-profile → template-filename mapping | `portal-frontend` | UI selects "DNS/CNAME Checks" and emits `customDnsTemplates: ["dangling-cname.yaml", "dmarc-record-check.yaml"]` in the monitor payload |
| `PORT_SCAN` vs `API_SCAN` decision | `portal-frontend` | Drives from the chosen profile and asset target shape |
| Worker-task validation for new payload arrays | `worker-service` | Existing validation covers base fields; add validation for `custom*Templates` arrays |
| Category resolver | `worker-manager` | Reads `customDnsTemplates` / `customCnameTemplates` / `customApiTemplates` / `customNetworkTemplates` from monitor payload and resolves filenames against `custom-nuclei-templates/<lane>/` at runtime |

---

## 3. Results display (PDF: "How Results Get Back To The UI")

Spec required: findings shown to the customer should include template ID,
finding name, severity, matched target, evidence, description, remediation,
and timestamp — not raw YAML.

### What landed (in the scanner-ui test harness)

The Results page in [`scanner-ui/src/pages/Results.tsx`](../scanner-ui/src/pages/Results.tsx)
now surfaces **all of these** plus several more, sourced from the nuclei JSONL
via the file-streaming parser in [`scanner-ui/server/routes/results.ts`](../scanner-ui/server/routes/results.ts):

| Field | Where | Source |
| --- | --- | --- |
| `description` | Top of expanded panel | `info.description` |
| `remediation` | "Fix" section | `info.metadata.remediation` → `info.remediation` fallback |
| `curlCommand` | "Reproduce" section with copy button | `curl-command` |
| `falsePositiveNotes` | Yellow-bordered callout | `info.metadata.false_positive_notes` |
| `matcherName` | Evidence fallback when extractor is empty | `matcher-name` |
| `cweIds` | Class column + Classification section, MITRE-linked | `info.classification.cwe-id` (normalised to upper-case string[]) |
| `cvssScore` | Band-coloured badge | `info.classification.cvss-score` (coerced from string if needed) |
| `cvssMetrics` | Decoded 8-row table in Classification section | `info.classification.cvss-metrics` |
| `references` | Clickable list in expanded panel | `info.reference` |
| `tags` | Inline chips on the row + tag-filter chips at top | `info.tags` (CSV-or-array → lowercase string[]) |
| `verified` | Green ✓ pill next to template id | `info.metadata.verified` |

Plus file-level aggregates computed over the whole file regardless of view
filters:

- **Severity rollup card** (critical / high / medium / low / info counts) at top
- **Top-20 tag-filter chips** with counts
- Server-side tag filter (`?tag=`) for paginated narrowing

### Important: this is the test harness, not the portal

The real customer-facing display lives in `portal-frontend`. The same
field-surfacing pattern needs to be applied there — the JSONL fields are
already in the worker output stream, the portal just needs the equivalent
of [`server/routes/results.ts`](../scanner-ui/server/routes/results.ts)'s
`normalise()` and the [`Results.tsx`](../scanner-ui/src/pages/Results.tsx)
expanded-panel renderer.

---

## 4. Severity overrides (commit `fc9d47da`)

Out-of-scope for the recent PDF but worth noting: the `profiles/owasp-top10.config.yaml`
profile already has a `severity-override:` block that reclassifies certain
community findings (e.g. `prometheus-metrics: high`, `tech-detect: info`).
The Results page doesn't currently surface the fact that an override was
applied — that's a known gap on the "what to add" list.

---

## 5. What's intentionally out of scope (the three audited gaps)

The PDF flags three things that the recent work explicitly does **not**
fulfil. Each one belongs in a different repo:

### A. Worker-manager category resolver — **missing**

Required: Go code in `worker-manager` that reads `customApiTemplates`,
`customNetworkTemplates`, `customDnsTemplates`, `customCnameTemplates` from
the monitor payload and loads files from `custom-nuclei-templates/<lane>/`
at runtime, passing them to Nuclei via `WithTemplatesOrWorkflows`.

- Spec source: PDF page 8 ("Current Implementation Boundary").
- Why not done here: the prompts that drove this work listed
  `worker-manager/monitoragent/security-worker.go` and
  `worker-manager/workerproxy/security-worker-route.go` as out of scope.
- What unblocks it now: every template carries the WanAware metadata block
  the resolver needs to make routing decisions; the registration manifest
  (`custom-templates.config.yaml`) documents the four-lane payload structure.

### B. `ConfigureSecurity.tsx` translation — **missing**

Required: UI in `portal-frontend/src/features/functions/observability/add-monitor/steps/Configure/ConfigureSecurity.tsx`
that:

1. Lets the customer pick a friendly profile (*DNS/CNAME Checks*, *API
   Exposure Checks*, *Network Service Checks*, *CVE Checks*).
2. Decides `PORT_SCAN` vs `API_SCAN` from the chosen profile + target shape.
3. Maps the friendly profile to specific template filenames and emits them
   in `customDnsTemplates` / etc. in the monitor payload.

- Spec source: PDF pages 13–14 ("Current UI Starting Point").
- Why not done here: out of scope per the authoring prompt; lives in
  `portal-frontend`.
- What unblocks it now: the `selectLanes()` shape in
  [`scanner-ui/server/routes/scans.ts`](../scanner-ui/server/routes/scans.ts)
  is a working reference for the same translation logic.

### C. Worker-service payload validation for the new arrays — **partial**

Required: extend `worker-service/resolver/worker-task-utils.go` to validate
the new `customApiTemplates` / `customNetworkTemplates` / `customDnsTemplates` /
`customCnameTemplates` payload arrays (allowed filenames, lane-correctness,
no path traversal).

- Spec source: PDF page 4 ("Worker Lanes").
- Why not done here: validation lives in `worker-service`, out of scope.
- What unblocks it now: the registration manifest enumerates every legal
  filename; the validator can read it directly to build an allowlist.

---

## 6. Quick file map for reviewers

| Path | Purpose |
| --- | --- |
| [`custom-nuclei-templates/`](../custom-nuclei-templates/) | All 30 active templates + 3 starters, organised by worker lane |
| [`custom-nuclei-templates/README.md`](../custom-nuclei-templates/README.md) | Lane reference, authoring rules, validation commands |
| [`custom-templates.config.yaml`](../custom-templates.config.yaml) | Worker registration manifest (stub for Go resolver) |
| [`profiles/cname-uri-host.config.yaml`](../profiles/cname-uri-host.config.yaml) | Nuclei runtime params for the smoke-test profile |
| [`scanner-ui/server/routes/scans.ts`](../scanner-ui/server/routes/scans.ts) | Asset-aware dispatcher (local stand-in for the Go resolver) |
| [`scanner-ui/server/routes/results.ts`](../scanner-ui/server/routes/results.ts) | JSONL-streaming parser, surfaces 11 finding fields + file aggregates |
| [`scanner-ui/src/pages/Results.tsx`](../scanner-ui/src/pages/Results.tsx) | Results page with severity rollup, tag chips, expanded triage panel |
| [`scanner-ui/src/types.ts`](../scanner-ui/src/types.ts) | `FindingRecord` type (mirrors the server normalise output) |

## 7. Commits driving this work

| SHA | Title |
| --- | --- |
| `381251d2` | Add cname-uri-host scan profile and richer Results page |
| `ead25ba3` | Consolidate all custom Nuclei templates under custom-nuclei-templates/ |
| `7a9827ed` | Backfill WanAware metadata block on 19 legacy templates |

---

## Maintenance note

When the worker-manager category resolver lands, this doc should be updated to
mark item 5A as done and remove the "local stand-in" framing on the scanner-ui
dispatcher. Same for the portal-frontend translation (5B). The template
authoring section (1) shouldn't need further updates unless the WanAware
metadata schema changes.
