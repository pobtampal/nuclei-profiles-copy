#!/bin/bash
# UDP Top-1000 scan -> RAW, BY_UDP (fixed buckets), ERRORS only
# Requires: nuclei, jq
# Run examples (from repo root):
#   TARGETS_FILE=targets.txt ./profiles/run-udp-top1k.sh -v -debug
#   TARGET_URL=192.168.1.50 ./profiles/run-udp-top1k.sh

set -eo pipefail

# ---------- Inputs ----------
TARGET_URL="${TARGET_URL:-}"            # e.g., 192.168.1.50
TARGETS_FILE="${TARGETS_FILE:-}"        # or path to list file
ORG_ID="${ORG_ID:-wanaware-local}"
SECURITY_SCAN_ID="${SECURITY_SCAN_ID:-udp-top1k}"
SCAN_RUN_ID="${SCAN_RUN_ID:-udp-$(date +%Y%m%d-%H%M%S)}"

# ---------- Paths ----------
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
# Use the UDP profile you created (adjust the filename if yours differs)
CONFIG_FILE="$REPO_ROOT/profiles/nmap-top1k-udp.config.yaml"
OUT_DIR="$REPO_ROOT/out"
RAW_FILE="$OUT_DIR/${SCAN_RUN_ID}.raw.jsonl"               # nuclei output (-jsonl)
RAW_CLEAN="$OUT_DIR/${SCAN_RUN_ID}.raw.clean.jsonl"        # JSON-only lines
UDP_FILE="$OUT_DIR/${SCAN_RUN_ID}.by_udp.jsonl"            # bucket rollup
ERROR_FILE="$OUT_DIR/${SCAN_RUN_ID}.errors.log"

mkdir -p "$OUT_DIR"

# ---------- Sanity ----------
command -v nuclei >/dev/null || { echo "[ERROR] nuclei not found"; exit 1; }
command -v jq >/dev/null     || { echo "[ERROR] jq not found (brew install jq)"; exit 1; }

# ---------- Build nuclei args ----------
NUCLEI_ARGS=(-config "$CONFIG_FILE" -jsonl -o "$RAW_FILE" -silent -no-color)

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

# ---------- Run nuclei from profiles/ so ../nuclei-templates paths resolve ----------
pushd "$REPO_ROOT/profiles" >/dev/null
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

# ---------- Build BY_UDP (fixed buckets) ----------
echo ">> Building UDP rollup -> $UDP_FILE"
if [ ! -s "$RAW_CLEAN" ]; then
  # No data -> emit explicit PASS rows for the buckets
  jq -n --arg org "$ORG_ID" --arg scan "$SECURITY_SCAN_ID" --arg run "$SCAN_RUN_ID" '
    ["DNS (UDP)","SNMP","NTP","TFTP","DHCP/BOOTP","RADIUS","NetBIOS/SMB (UDP)","mDNS","SSDP/UPnP","Syslog","Other UDP"]
    | .[]
    | {organization_id:$org, security_scan_id:$scan, scan_run_id:$run,
       target_id:"", target:"", nuclei_template_id:null, finding_id:(.+"|"),
       title:(.+" (no findings)"), severity:"none", tags:"", description:"",
       evidence_ref:"", status:"Passed", actionable:false, service:"", port:null, protocol:"udp",
       udp_bucket:.}
  ' > "$UDP_FILE"
else
  jq -cs --arg org "$ORG_ID" --arg scan "$SECURITY_SCAN_ID" --arg run "$SCAN_RUN_ID" '
    # Compose a fingerprint (id + path + tags + name)
    def fp($r):
      [
        ($r["template-id"] // ""),
        ($r.template // ""),
        (( $r.info.tags // [] ) | join(",")),
        ($r.info.name // "")
      ] | join(" ") | ascii_downcase;

    # Map to UDP service buckets
    def bucket($r):
      (fp($r)) as $x |
      if   ($x|test("\\bdns\\b|bind|named|zone[-_ ]?transfer|\\baxfr\\b")) then "DNS (UDP)"
      elif ($x|test("\\bsnmp\\b|community")) then "SNMP"
      elif ($x|test("\\bntp\\b")) then "NTP"
      elif ($x|test("\\btftp\\b")) then "TFTP"
      elif ($x|test("\\bdhcp\\b|bootp")) then "DHCP/BOOTP"
      elif ($x|test("\\bradius\\b")) then "RADIUS"
      elif ($x|test("netbios|nbns|\\bsmb\\b")) then "NetBIOS/SMB (UDP)"
      elif ($x|test("\\bmdns\\b|multicast[-_ ]?dns|\\b5353\\b")) then "mDNS"
      elif ($x|test("\\bssdp\\b|upnp|igd|simple service discovery")) then "SSDP/UPnP"
      elif ($x|test("\\bsyslog\\b|rfc3164|\\b514\\b")) then "Syslog"
      else "Other UDP" end;

    def sev_rank(s): if s=="critical" then 5 elif s=="high" then 4 elif s=="medium" then 3 elif s=="low" then 2 elif s=="info" then 1 else 0 end;
    def sev_norm(s): (s // "info") | ascii_downcase;

    def cats: ["DNS (UDP)","SNMP","NTP","TFTP","DHCP/BOOTP","RADIUS","NetBIOS/SMB (UDP)","mDNS","SSDP/UPnP","Syslog","Other UDP"];

    map(select(type=="object")) as $rows
    | (
        $rows
        | map(. + {
            _bucket: bucket(.),
            _target: (.url // .["matched-at"] // .host // ""),
            _tid: (.["template-id"] // .template // ""),
            _sev: sev_norm(.info.severity)
          })
      ) as $norm
    | [ cats[] as $c |
        ($norm | map(select(._bucket==$c))) as $g
        | if ($g|length)>0 then
            ( $g | sort_by(sev_rank(._sev))[-1] ) as $best
            | {
                organization_id: $org,
                security_scan_id: $scan,
                scan_run_id: $run,
                target_id: ($best.host // $best["matched-at"] // ""),
                target: $best._target,
                nuclei_template_id: $best._tid,
                finding_id: ($best._tid + "|" + $best._target),
                title: ($c + " (" + ($g|length|tostring) + " finding" + (if ($g|length)>1 then "s" else "" end) + ")"),
                severity: $best._sev,
                tags: (( $best.info.tags // [] ) | join(",")),
                description: ($best.info.description // ""),
                evidence_ref: (( $best["extracted-results"] // [] ) | join(",")),
                status: "Open",
                actionable: (["critical","high","medium"] | contains([$best._sev])),
                service: ($best.type // ""),
                port: (try ($best.port|tonumber) catch null),
                protocol: "udp",
                udp_bucket: $c
              }
          else
            {organization_id:$org,security_scan_id:$scan,scan_run_id:$run,
             target_id:"",target:"",nuclei_template_id:null,finding_id:($c+"|"),
             title:($c+" (no findings)"),severity:"none",tags:"",description:"",
             evidence_ref:"",status:"Passed",actionable:false,service:"",port:null,protocol:"udp",
             udp_bucket:$c}
          end
      ]
    | .[]
  ' "$RAW_CLEAN" > "$UDP_FILE"
fi

# ---------- Final pointers ----------
echo "Raw:     $RAW_FILE"
echo "By-UDP:  $UDP_FILE"
echo "Errors:  $ERROR_FILE"
