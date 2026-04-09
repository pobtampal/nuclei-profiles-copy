#!/bin/bash
# Delta scan — runs only nuclei templates added or modified in the last N days.
# Designed for scheduled monitoring. Typically finishes in seconds instead of
# minutes per target because it fires 50-200 templates vs the full 11k+ library.
#
# Requires: nuclei, jq, find
# Run examples (from repo root):
#   TARGET_URL="https://app.example.com" ./profiles/run-delta-scan.sh
#   TARGETS_FILE=targets.txt DELTA_DAYS=3 ./profiles/run-delta-scan.sh
#   TARGET_URL="https://app.example.com" DELTA_DAYS=14 ./profiles/run-delta-scan.sh -v

set -eo pipefail

# ---------- Inputs ----------
TARGET_URL="${TARGET_URL:-}"
TARGETS_FILE="${TARGETS_FILE:-}"
ORG_ID="${ORG_ID:-wanaware-local}"
SECURITY_SCAN_ID="${SECURITY_SCAN_ID:-delta-scan}"
SCAN_RUN_ID="${SCAN_RUN_ID:-delta-$(date +%Y%m%d-%H%M%S)}"
DELTA_DAYS="${DELTA_DAYS:-7}"           # templates modified in the last N days

# ---------- Paths ----------
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
CONFIG_FILE="$REPO_ROOT/profiles/continuous-delta.config.yaml"
TEMPLATES_DIR="$REPO_ROOT/nuclei-templates"
CUSTOM_API="$REPO_ROOT/API"
CUSTOM_WEB="$REPO_ROOT/Web"
CUSTOM_NETWORK="$REPO_ROOT/Network"
DELTA_LIST="/tmp/wanaware-delta-templates-${SCAN_RUN_ID}.txt"
OUT_DIR="$REPO_ROOT/out"
RAW_FILE="$OUT_DIR/${SCAN_RUN_ID}.raw.jsonl"
RAW_CLEAN="$OUT_DIR/${SCAN_RUN_ID}.raw.clean.jsonl"
DELTA_FILE="$OUT_DIR/${SCAN_RUN_ID}.by_delta.jsonl"
ERROR_FILE="$OUT_DIR/${SCAN_RUN_ID}.errors.log"

mkdir -p "$OUT_DIR"

# ---------- Sanity ----------
command -v nuclei >/dev/null || { echo "[ERROR] nuclei not found"; exit 1; }
command -v jq >/dev/null     || { echo "[ERROR] jq not found (brew install jq)"; exit 1; }

if [ ! -d "$TEMPLATES_DIR" ]; then
  echo "[ERROR] nuclei-templates/ not found at $TEMPLATES_DIR" >&2
  echo "        Run: git clone https://github.com/projectdiscovery/nuclei-templates.git" >&2
  exit 1
fi

# ---------- Build delta template list ----------
echo ">> Finding templates modified in the last ${DELTA_DAYS} days…"
{
  # Community templates modified recently
  find "$TEMPLATES_DIR" -name "*.yaml" -mtime "-${DELTA_DAYS}" 2>/dev/null || true
  # Always include all WanAware custom templates (they're maintained in this repo)
  find "$CUSTOM_API" "$CUSTOM_WEB" "$CUSTOM_NETWORK" -name "*.yaml" 2>/dev/null || true
} | sort -u > "$DELTA_LIST"

TEMPLATE_COUNT=$(wc -l < "$DELTA_LIST" | tr -d ' ')
echo ">> Found ${TEMPLATE_COUNT} templates to run."

if [ "$TEMPLATE_COUNT" -eq 0 ]; then
  echo "[!] No templates modified in the last ${DELTA_DAYS} days. Exiting."
  exit 0
fi

# ---------- Build nuclei args ----------
NUCLEI_ARGS=(-list "$DELTA_LIST" -config "$CONFIG_FILE" -jsonl -o "$RAW_FILE" -silent -no-color)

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

# ---------- Run nuclei ----------
pushd "$REPO_ROOT" >/dev/null
echo ">> Running nuclei delta scan…"
if ! nuclei "${NUCLEI_ARGS[@]}" 1>/dev/null 2>"$ERROR_FILE"; then
  echo "[!] nuclei exited with a non-zero status" >>"$ERROR_FILE"
fi
popd >/dev/null

# ---------- Clean RAW to JSON-only ----------
if [ -s "$RAW_FILE" ]; then
  grep -a '^{.*}$' "$RAW_FILE" > "$RAW_CLEAN" || true
else
  : > "$RAW_CLEAN"
fi

# ---------- Build delta rollup ----------
echo ">> Building delta rollup -> $DELTA_FILE"
if [ ! -s "$RAW_CLEAN" ]; then
  jq -n --arg org "$ORG_ID" --arg scan "$SECURITY_SCAN_ID" --arg run "$SCAN_RUN_ID" \
     --arg days "$DELTA_DAYS" --arg count "$TEMPLATE_COUNT" '
    {
      organization_id: $org,
      security_scan_id: $scan,
      scan_run_id: $run,
      templates_checked: ($count|tonumber),
      delta_days: ($days|tonumber),
      finding_count: 0,
      actionable_count: 0,
      status: "Passed",
      findings: []
    }
  ' > "$DELTA_FILE"
else
  jq -cs --arg org "$ORG_ID" --arg scan "$SECURITY_SCAN_ID" --arg run "$SCAN_RUN_ID" \
     --arg days "$DELTA_DAYS" --arg count "$TEMPLATE_COUNT" '
    def sev_rank(s): if s=="critical" then 5 elif s=="high" then 4 elif s=="medium" then 3 elif s=="low" then 2 elif s=="info" then 1 else 0 end;
    def sev_norm(s): (s // "info") | ascii_downcase;
    def actionable(s): (["critical","high","medium"] | contains([s]));

    map(select(type=="object")) as $rows
    | ($rows | map(. + {
        _sev: sev_norm(.info.severity),
        _target: (.url // .["matched-at"] // .host // ""),
        _tid: (.["template-id"] // .template // "")
      })) as $norm
    | {
        organization_id: $org,
        security_scan_id: $scan,
        scan_run_id: $run,
        templates_checked: ($count|tonumber),
        delta_days: ($days|tonumber),
        finding_count: ($norm|length),
        actionable_count: ($norm | map(select(actionable(._sev))) | length),
        status: (if ($norm|length) > 0 then "Open" else "Passed" end),
        findings: ($norm | sort_by(sev_rank(._sev)) | reverse | map({
          template_id: ._tid,
          target: ._target,
          severity: ._sev,
          actionable: actionable(._sev),
          title: (.info.name // ""),
          description: (.info.description // ""),
          evidence_ref: ((.["extracted-results"] // []) | join(","))
        }))
      }
  ' "$RAW_CLEAN" > "$DELTA_FILE"
fi

# ---------- Cleanup temp file ----------
rm -f "$DELTA_LIST"

# ---------- Final pointers ----------
echo "Raw:     $RAW_FILE"
echo "Delta:   $DELTA_FILE"
echo "Errors:  $ERROR_FILE"
