# WanAware Custom Nuclei Templates

This directory is the home for WanAware-authored Nuclei templates that the
security worker loads at runtime. Templates are organised by **worker lane** —
the protocol family the worker dispatches them through — not by vulnerability
class.

> One template = one worker-runnable security check that produces one useful
> customer finding. Not a YAML file in the abstract.

## Initial set

| Path | Detection goal | Protocol | Target shape | Worker lane | Severity |
| --- | --- | --- | --- | --- | --- |
| [`api/graphql-introspection.yaml`](api/graphql-introspection.yaml) | GraphQL endpoint answers an unauthenticated introspection query and returns its schema. | `http` | url | api | medium |
| [`api/openapi-schema-exposure.yaml`](api/openapi-schema-exposure.yaml) | Swagger / OpenAPI schema JSON or interactive Swagger UI is reachable at a common path. | `http` | url | api | low |
| [`network/redis-unauthenticated.yaml`](network/redis-unauthenticated.yaml) | Redis on TCP/6379 answers `INFO` without authentication. | `tcp` | host:port | network | critical |
| [`network/mongodb-unauthenticated.yaml`](network/mongodb-unauthenticated.yaml) | MongoDB on TCP/27017 accepts an unauthenticated `isMaster` wire-protocol command. | `tcp` | host:port | network | critical |
| [`dns/dangling-cname.yaml`](dns/dangling-cname.yaml) | Hostname's CNAME points to a takeover-prone provider whose backing resource may be unclaimed. | `dns` | fqdn | dns | high |
| [`dns/dmarc-record-check.yaml`](dns/dmarc-record-check.yaml) | Domain has no DMARC TXT record at `_dmarc.<domain>`, or has one without an enforcing policy. | `dns` | fqdn | dns | medium |
| [`cname/third-party-service-fingerprint.yaml`](cname/third-party-service-fingerprint.yaml) | Hostname's CNAME points to a recognised third party (CDN, SaaS, PaaS, mail). Informational fingerprint, not a vulnerability. | `dns` | fqdn | cname | info |

## How a worker picks a template

The security monitor maps a customer-friendly profile (e.g. *DNS/CNAME Checks*,
*API Exposure Checks*) to lists of template filenames, which the worker
resolves out of this directory by lane:

```jsonc
{
  "customDnsTemplates":     ["dangling-cname.yaml", "dmarc-record-check.yaml"],
  "customCnameTemplates":   ["third-party-service-fingerprint.yaml"],
  "customApiTemplates":     ["graphql-introspection.yaml", "openapi-schema-exposure.yaml"],
  "customNetworkTemplates": ["redis-unauthenticated.yaml", "mongodb-unauthenticated.yaml"]
}
```

The lane → directory mapping is intentional 1:1: `customApiTemplates` → `api/`,
`customNetworkTemplates` → `network/`, etc.

> The category resolver in `worker-manager` (which reads those four payload
> fields and loads files from this directory) is **not** part of this commit.
> Authoring is in scope; runtime wiring is tracked separately.

## WanAware metadata block

Every template carries a metadata block describing how it fits the worker
system. The block is documentation today — the worker does not read it yet —
but it must be present and accurate on every template so it is ready when the
resolver lands:

```yaml
info:
  metadata:
    asset_types: [hostname]            # or: ip, url, cname, host_port
    worker_lane: dns                   # one of: api, network, dns, cname
    target_shape: fqdn                 # one of: url, fqdn, ip, host_port
    portal_category: dns-misconfiguration
    safe_for_continuous_scan: true
    false_positive_notes: >-
      Conditions under which this template can fire incorrectly.
    remediation: >-
      Short fix summary (info.remediation carries the full customer-facing text).
```

## Validation

Every template must pass `nuclei -validate` before merging:

```sh
nuclei -validate -t custom-nuclei-templates/<lane>/<file>.yaml
```

Where feasible, also smoke-test against the safe targets enumerated in the
WanAware scanner worker-flow guide (`testphp.vulnweb.com`, `scanme.nmap.org`,
`*.badssl.com`, passive CNAME fingerprinting against `www.python.org` etc.).

**Do not** test the dangling-CNAME template against arbitrary public domains —
use a domain the customer or WanAware controls.

## Authoring rules (summary)

- One question per template. Two unrelated matchers → two files.
- Severity must reflect *real-world* risk. Fingerprints stay at `info`.
- Always include `info.description`, `info.remediation`, matchers tuned past
  status-200-only, and at least one extractor when there is evidence worth
  capturing.
- No destructive payloads, no brute force, no authenticated probes.
- `safe_for_continuous_scan: true` means the template is safe to run on
  every scan cadence. If a template is heavy or noisy, mark it `false` and
  document why.
