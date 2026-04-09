#!/bin/bash
# TCP Top-1000 scan -> RAW, BY_TCP (fixed buckets), ERRORS only
# Requires: nuclei, jq
# Run examples (from repo root):
#   TARGETS_FILE=targets.txt ./profiles/run-tcp-top1k.sh -v -debug
#   TARGET_URL=203.0.113.10 ./profiles/run-tcp-top1k.sh

set -eo pipefail

# ---------- Inputs ----------
TARGET_URL="${TARGET_URL:-}"            # e.g., 203.0.113.10 or https://host (either works)
TARGETS_FILE="${TARGETS_FILE:-}"        # or path to list file
ORG_ID="${ORG_ID:-wanaware-local}"
SECURITY_SCAN_ID="${SECURITY_SCAN_ID:-tcp-top1k}"
SCAN_RUN_ID="${SCAN_RUN_ID:-tcp-$(date +%Y%m%d-%H%M%S)}"

# ---------- Paths ----------
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
CONFIG_FILE="$REPO_ROOT/profiles/nmap-top1k-tcp.config.yaml" # uses ../nuclei-templates/... paths
OUT_DIR="$REPO_ROOT/out"
RAW_FILE="$OUT_DIR/${SCAN_RUN_ID}.raw.jsonl"               # nuclei output (-jsonl)
RAW_CLEAN="$OUT_DIR/${SCAN_RUN_ID}.raw.clean.jsonl"        # JSON-only lines
TCP_FILE="$OUT_DIR/${SCAN_RUN_ID}.by_tcp.jsonl"            # bucket rollup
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

# ---------- Build BY_TCP (fixed buckets) ----------
echo ">> Building TCP rollup -> $TCP_FILE"
if [ ! -s "$RAW_CLEAN" ]; then
  # No data -> emit explicit PASS rows for the buckets
  jq -n --arg org "$ORG_ID" --arg scan "$SECURITY_SCAN_ID" --arg run "$SCAN_RUN_ID" '
    ["HTTP","SSL/TLS","SSH","FTP/SFTP/TFTP","SMB","RDP/VNC/WinRM",
     "Mail (SMTP/IMAP/POP3)","Databases (SQL/NoSQL)","Directory/Auth (LDAP/Kerberos)",
     "DNS (TCP)","SNMP (TCP)","NTP (TCP)","Message Brokers","Infra/Mgmt","Other TCP"]
    | .[]
    | {organization_id:$org, security_scan_id:$scan, scan_run_id:$run,
       target_id:"", target:"", nuclei_template_id:null, finding_id:(.+"|"),
       title:(.+" (no findings)"), severity:"none", tags:"", description:"",
       evidence_ref:"", status:"Passed", actionable:false, service:"", port:null, protocol:"tcp",
       tcp_bucket:.}
  ' > "$TCP_FILE"
else
  jq -cs --arg org "$ORG_ID" --arg scan "$SECURITY_SCAN_ID" --arg run "$SCAN_RUN_ID" '
    # Fingerprint for matching (id + path + tags + name)
    def fp($r):
      [
        ($r["template-id"] // ""),
        ($r.template // ""),
        (( $r.info.tags // [] ) | join(",")),
        ($r.info.name // "")
      ] | join(" ") | ascii_downcase;

    # Map to fixed TCP buckets
    def bucket($r):
      (fp($r)) as $x |
      if   ($x|test("\\bhttp\\b|^http/|/http/|web|webapp")) then "HTTP"
      elif ($x|test("\\bssl\\b|\\btls\\b|certificate|cipher")) then "SSL/TLS"
      elif ($x|test("\\bssh\\b")) then "SSH"
      elif ($x|test("\\bftp\\b|\\btftp\\b|\\bsftp\\b")) then "FTP/SFTP/TFTP"
      elif ($x|test("\\bsmb\\b|\\bcifs\\b")) then "SMB"
      elif ($x|test("\\brdp\\b|\\bvnc\\b|\\bwinrm\\b")) then "RDP/VNC/WinRM"
      elif ($x|test("\\bsmtp\\b|\\bimap\\b|\\bpop3\\b|submission")) then "Mail (SMTP/IMAP/POP3)"
      elif ($x|test("\\bmysql\\b|mariadb|\\bmssql\\b|postgres|oracle|\\bredis\\b|mongodb|elastic(search)?|memcached|couchdb|cassandra|db2|influx|neo4j")) then "Databases (SQL/NoSQL)"
      elif ($x|test("\\bldap\\b|kerberos|\\bkrb\\b|active[-_ ]?directory")) then "Directory/Auth (LDAP/Kerberos)"
      elif ($x|test("\\bdns\\b|bind|named")) then "DNS (TCP)"
      elif ($x|test("\\bsnmp\\b")) then "SNMP (TCP)"
      elif ($x|test("\\bntp\\b")) then "NTP (TCP)"
      elif ($x|test("rabbitmq|kafka|activemq|\\bmqtt\\b|\\bnats\\b")) then "Message Brokers"
      elif ($x|test("\\bipmi\\b|\\bbgp\\b|docker|kubernetes|\\bk8s\\b|\\brpc\\b|\\brmi\\b|\\brsync\\b|\\btelnet\\b")) then "Infra/Mgmt"
      else "Other TCP" end;

    def sev_rank(s): if s=="critical" then 5 elif s=="high" then 4 elif s=="medium" then 3 elif s=="low" then 2 elif s=="info" then 1 else 0 end;
    def sev_norm(s): (s // "info") | ascii_downcase;

    def cats: ["HTTP","SSL/TLS","SSH","FTP/SFTP/TFTP","SMB","RDP/VNC/WinRM",
               "Mail (SMTP/IMAP/POP3)","Databases (SQL/NoSQL)","Directory/Auth (LDAP/Kerberos)",
               "DNS (TCP)","SNMP (TCP)","NTP (TCP)","Message Brokers","Infra/Mgmt","Other TCP"];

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
                protocol: (
                  if ($best.url // "" | startswith("https")) then "https"
                  elif ($best.url // "" | startswith("http")) then "http"
                  elif ($best.type // "") != "" then ($best.type // "")
                  else "tcp" end
                ),
                tcp_bucket: $c
              }
          else
            {organization_id:$org,security_scan_id:$scan,scan_run_id:$run,
             target_id:"",target:"",nuclei_template_id:null,finding_id:($c+"|"),
             title:($c+" (no findings)"),severity:"none",tags:"",description:"",
             evidence_ref:"",status:"Passed",actionable:false,service:"",port:null,protocol:"tcp",
             tcp_bucket:$c}
          end
      ]
    | .[]
  ' "$RAW_CLEAN" > "$TCP_FILE"
fi

# ---------- Final pointers ----------
echo "Raw:     $RAW_FILE"
echo "By-TCP:  $TCP_FILE"
echo "Errors:  $ERROR_FILE"
