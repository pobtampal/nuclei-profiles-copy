#!/bin/bash
# Lean OWASP Top-10 runner that emits your "Security Results" schema
set -eo pipefail

# ---- inputs ----
TARGET_URL="${TARGET_URL:-}"              # e.g. http://hackazon.webscantest.com
TARGETS_FILE="${TARGETS_FILE:-}"          # optional: file of targets (one per line)
ORG_ID="${ORG_ID:-wanaware-local}"
SECURITY_SCAN_ID="${SECURITY_SCAN_ID:-owasp-top10}"
SCAN_RUN_ID="${SCAN_RUN_ID:-owasp-$(date +%Y%m%d-%H%M%S)}"

# ---- paths ----
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
CONFIG_FILE="$REPO_ROOT/profiles/owasp-top10.config.yaml"
OUT_DIR="$REPO_ROOT/out"
RAW="$OUT_DIR/$SCAN_RUN_ID.raw.jsonl"
RESULTS="$OUT_DIR/$SCAN_RUN_ID.security_results.jsonl"
ERRORS="$OUT_DIR/$SCAN_RUN_ID.errors.log"
mkdir -p "$OUT_DIR"

# ---- sanity ----
command -v nuclei >/dev/null || { echo "[ERROR] nuclei not found"; exit 1; }
command -v jq >/dev/null || { echo "[ERROR] jq not found (brew install jq)"; exit 1; }
[ -n "$TARGET_URL" ] || [ -n "$TARGETS_FILE" ] || { echo "[ERROR] Provide TARGET_URL or TARGETS_FILE"; exit 1; }

# ---- nuclei args ----
NUCLEI_ARGS=(-config "$CONFIG_FILE" -jsonl -o "$RAW" -silent -stats -stats-interval 5)
if [ -n "$TARGET_URL" ]; then
  NUCLEI_ARGS=(-u "$TARGET_URL" "${NUCLEI_ARGS[@]}")
else
  NUCLEI_ARGS=(-l "$TARGETS_FILE" "${NUCLEI_ARGS[@]}")
fi

# ---- run nuclei ----
echo ">> Running nuclei… (raw -> $RAW, errors -> $ERRORS)"
nuclei "${NUCLEI_ARGS[@]}" 2> "$ERRORS"

# ---- reshape to Security Results schema ----
# Fields we can fill from nuclei; others left null/default
echo ">> Shaping results -> $RESULTS"
jq -cr --arg org "$ORG_ID" --arg scan "$SECURITY_SCAN_ID" --arg run "$SCAN_RUN_ID" '
  . as $r
  | {
      organization_id: $org,
      security_scan_id: $scan,
      scan_run_id: $run,

      target_id: ($r["host"] // $r["matched-at"] // ""),
      target: ($r["url"] // $r["matched-at"] // ""),

      nuclei_template_id: ($r["template-id"] // $r["template"] // ""),
      finding_id: (
        (($r["template-id"] // "") + "|" + ($r["matched-at"] // $r["host"] // ""))
      ),

      title: ($r.info.name // ""),
      severity: ($r.info.severity // ""),
      cvss: (try ($r.info.classification["cvss-score"]) catch null),

      tags: ( ($r.info.tags // []) | join(",") ),
      description: ($r.info.description // ""),
      evidence_ref: ( ($r["extracted-results"] // []) | join(",") ),

      first_seen: ($r.timestamp // now),
      last_seen:  ($r.timestamp // now),
      times_seen: 1,
      status: "Open",

      asset_risk_score: null,
      service: ($r.type // ""),
      port: (try ($r.port|tonumber) catch null),
      protocol: (
        if ($r.url // "" | startswith("https")) then "https"
        elif ($r.url // "" | startswith("http")) then "http"
        else ($r.type // "")
        end
      ),

      request_id: ($r["request-id"] // ""),
      error_message: null,
      created_at: (now | strflocaltime("%Y-%m-%dT%H:%M:%S%z"))
    }
' "$RAW" > "$RESULTS"

echo ">> Done"
echo "Findings (raw):     $RAW"
echo "Security Results:   $RESULTS"
echo "Errors/Warn (stderr): $ERRORS"