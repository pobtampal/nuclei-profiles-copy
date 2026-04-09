#!/bin/bash
# OWASP Top‑10 scan -> RAW, BY_OWASP(10 rows), ERRORS only
# Requires: nuclei, jq
# Run examples (from repo root):
#   TARGET_URL="https://juice-shop.herokuapp.com" ./profiles/run-owasp-top10.sh
#   TARGETS_FILE=targets.txt ./profiles/run-owasp-top10.sh -v -debug

set -eo pipefail

# ---------- Inputs ----------
TARGET_URL="${TARGET_URL:-}"            # e.g., https://juice-shop.herokuapp.com
TARGETS_FILE="${TARGETS_FILE:-}"        # or path to list file
ORG_ID="${ORG_ID:-wanaware-local}"
SECURITY_SCAN_ID="${SECURITY_SCAN_ID:-owasp-top10}"
SCAN_RUN_ID="${SCAN_RUN_ID:-owasp-$(date +%Y%m%d-%H%M%S)}"
SMART="${SMART:-false}"                 # set SMART=true to use smart workflow

# ---------- Paths ----------
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
CONFIG_FILE="$REPO_ROOT/profiles/owasp-top10.config.yaml"  # uses ../nuclei-templates/... paths
WORKFLOW_FILE="$REPO_ROOT/owasp-top10-smart.workflow.yaml"
OUT_DIR="$REPO_ROOT/out"
RAW_FILE="$OUT_DIR/${SCAN_RUN_ID}.raw.jsonl"               # nuclei output (-jsonl)
RAW_CLEAN="$OUT_DIR/${SCAN_RUN_ID}.raw.clean.jsonl"        # JSON-only lines
OWASP_FILE="$OUT_DIR/${SCAN_RUN_ID}.by_owasp.jsonl"        # 10 rows
ERROR_FILE="$OUT_DIR/${SCAN_RUN_ID}.errors.log"

mkdir -p "$OUT_DIR"

# ---------- Sanity ----------
command -v nuclei >/dev/null || { echo "[ERROR] nuclei not found"; exit 1; }
command -v jq >/dev/null     || { echo "[ERROR] jq not found (brew install jq)"; exit 1; }

# ---------- Build nuclei args ----------
if [[ "$SMART" == "true" ]]; then
  # Smart mode: fingerprint first, then route to relevant templates (~200-400 instead of 1500+)
  echo ">> Smart mode enabled — using workflow: $WORKFLOW_FILE"
  NUCLEI_ARGS=(-w "$WORKFLOW_FILE" -jsonl -o "$RAW_FILE" -silent -no-color)
else
  NUCLEI_ARGS=(-config "$CONFIG_FILE" -jsonl -o "$RAW_FILE" -silent -no-color)
fi

if [ -n "$TARGET_URL" ]; then
  NUCLEI_ARGS=(-u "$TARGET_URL" "${NUCLEI_ARGS[@]}")
elif [ -n "$TARGETS_FILE" ]; then
  NUCLEI_ARGS=(-l "$TARGETS_FILE" "${NUCLEI_ARGS[@]}")
else
  echo "[ERROR] Provide TARGET_URL or TARGETS_FILE." >&2
  exit 1
fi

# Pass-through any extra flags (e.g., -v -debug)
[ $# -gt 0 ] && NUCLEI_ARGS+=( "$@" )

# ---------- Run nuclei from repo root so workflow relative paths resolve ----------
pushd "$REPO_ROOT" >/dev/null
echo ">> Running nuclei…"
# Write RAW to file; all stderr to errors.log (don’t pollute stdout)
if ! nuclei "${NUCLEI_ARGS[@]}" 1>/dev/null 2>"$ERROR_FILE"; then
  echo "[!] nuclei exited with a non-zero status" >>"$ERROR_FILE"
fi
popd >/dev/null

# ---------- Clean RAW to JSON-only (defensive) ----------
if [ -s "$RAW_FILE" ]; then
  # Nuclei emits one JSON object per line; keep those lines only
  grep -a '^{.*}$' "$RAW_FILE" > "$RAW_CLEAN" || true
else
  : > "$RAW_CLEAN"
fi

# ---------- Build BY_OWASP (exactly 10 rows) ----------
echo ">> Building OWASP rollup -> $OWASP_FILE"
if [ ! -s "$RAW_CLEAN" ]; then
  # No data -> emit explicit PASS rows for the 10 categories
  jq -n --arg org "$ORG_ID" --arg scan "$SECURITY_SCAN_ID" --arg run "$SCAN_RUN_ID" '
    ["A01: Broken Access Control","A02: Cryptographic Failures","A03: Injection","A04: Insecure Design","A05: Security Misconfiguration","A06: Vulnerable & Outdated Components","A07: Identification & Authentication Failures","A08: Software & Data Integrity Failures","A09: Security Logging & Monitoring Failures","A10: Server-Side Request Forgery"]
    | .[]
    | {organization_id:$org, security_scan_id:$scan, scan_run_id:$run,
       target_id:"", target:"", nuclei_template_id:null, finding_id:(.+"|"),
       title:(.+" (no findings)"), severity:"none", tags:"", description:"",
       evidence_ref:"", status:"Passed", actionable:false, service:"", port:null, protocol:"",
       owasp_category:.}
  ' > "$OWASP_FILE"
else
  jq -cs --arg org "$ORG_ID" --arg scan "$SECURITY_SCAN_ID" --arg run "$SCAN_RUN_ID" '
    # Compose a rich fingerprint for mapping (id + path + tags + name)
    def fp($r):
      [
        ($r["template-id"] // ""),
        ($r.template // ""),
        (( $r.info.tags // [] ) | join(",")),
        ($r.info.name // "")
      ] | join(" ") | ascii_downcase;

    # Map composite fingerprint to OWASP 2021 buckets
   def owasp($r):
  (fp($r)) as $x |
    if   ($x|test("authorization|access[-_ ]?control|exposed[-_ ]?panels|exposures?/tokens?")) then "A01: Broken Access Control"
    elif ($x|test("cookie|httponly|secure|hsts|ssl|tls|crypt")) then "A02: Cryptographic Failures"
    # SRI / supply-chain => A08 (before injection!)
    elif ($x|test("\\bsri\\b|subresource integrity|integrity=\"sha")) then "A08: Software & Data Integrity Failures"
    elif ($x|test("sqli|sql[-_ ]?injection|xss|cross[-_ ]?site[-_ ]?scripting|ssti|command[-_ ]?injection|rce|lfi|path[-_ ]?traversal|open[-_ ]?redirect|xxe|xpath")) then "A03: Injection"
    elif ($x|test("business[-_ ]?logic|race|workflow[-_ ]?bypass|insecure[-_ ]?design")) then "A04: Insecure Design"
    elif ($x|test("misconfig|http[-_ ]?missing[-_ ]?security[-_ ]?headers|exposures?")) then "A05: Security Misconfiguration"
    elif ($x|test("\\bcve\\b|/cves/|outdated|vulnerable component|version disclosure")) then "A06: Vulnerable & Outdated Components"
    elif ($x|test("auth[-_ ]?bypass|default[-_ ]?login|weak[-_ ]?cred|session|jwt|authentication")) then "A07: Identification & Authentication Failures"
    elif ($x|test("ci[-_ ]?cd|supply[-_ ]?chain|integrity|signed artifact|config leak")) then "A08: Software & Data Integrity Failures"
    elif ($x|test("logging|monitoring|audit|rate[-_ ]?limit|alerting")) then "A09: Security Logging & Monitoring Failures"
    elif ($x|test("\\bssrf\\b|server[-_ ]?side request forgery")) then "A10: Server-Side Request Forgery"
    else "Uncategorized" end;

    def sev_rank(s): if s=="critical" then 5 elif s=="high" then 4 elif s=="medium" then 3 elif s=="low" then 2 elif s=="info" then 1 else 0 end;
    def cats: ["A01: Broken Access Control","A02: Cryptographic Failures","A03: Injection","A04: Insecure Design","A05: Security Misconfiguration","A06: Vulnerable & Outdated Components","A07: Identification & Authentication Failures","A08: Software & Data Integrity Failures","A09: Security Logging & Monitoring Failures","A10: Server-Side Request Forgery"];

    map(select(type=="object")) as $rows
    | (
        $rows
        | map(. + {
            _owasp: owasp(.),
            _target: (.url // .["matched-at"] // .host // ""),
            _tid: (.["template-id"] // .template // "")
          })
      ) as $norm
    | [ cats[] as $c |
        ($norm | map(select(._owasp==$c))) as $g
        | if ($g|length)>0 then
            ( $g | sort_by(sev_rank(.info.severity // "info"))[-1] ) as $best
            | {
                organization_id: $org,
                security_scan_id: $scan,
                scan_run_id: $run,
                target_id: ($best.host // $best["matched-at"] // ""),
                target: $best._target,
                nuclei_template_id: $best._tid,
                finding_id: ($best._tid + "|" + $best._target),
                title: ($c + " (" + ($g|length|tostring) + " finding" + (if ($g|length)>1 then "s" else "" end) + ")"),
                severity: ($best.info.severity // "info"),
                tags: (( $best.info.tags // [] ) | join(",")),
                description: ($best.info.description // ""),
                evidence_ref: (( $best["extracted-results"] // [] ) | join(",")),
                status: "Open",
                actionable: (["critical","high","medium"] | contains([$best.info.severity // "info"])),
                service: ($best.type // ""),
                port: (try ($best.port|tonumber) catch null),
                protocol: (if ($best.url // "" | startswith("https")) then "https"
                           elif ($best.url // "" | startswith("http")) then "http"
                           else ($best.type // "") end),
                owasp_category: $c
              }
          else
            {organization_id:$org,security_scan_id:$scan,scan_run_id:$run,
             target_id:"",target:"",nuclei_template_id:null,finding_id:($c+"|"),
             title:($c+" (no findings)"),severity:"none",tags:"",description:"",
             evidence_ref:"",status:"Passed",actionable:false,service:"",port:null,protocol:"",
             owasp_category:$c}
          end
      ]
    | .[]
  ' "$RAW_CLEAN" > "$OWASP_FILE"
fi

# ---------- Final pointers ----------
echo "Raw:      $RAW_FILE"
echo "By-OWASP: $OWASP_FILE"
echo "Errors:   $ERROR_FILE"
