#!/usr/bin/env bash
# Usage:
#   TARGET_URL=https://example.com JOB_ID=job-123 OUTPUT_DIR=/tmp ./profiles/run-owasp-top10.sh
#   TARGET_LIST=/path/to/targets.txt JOB_ID=job-456 OUTPUT_DIR=/tmp ./profiles/run-owasp-top10.sh
#   EXTRA_ARGS='-rl 50 -s high,critical' TARGET_URL=https://example.com ./profiles/run-owasp-top10.sh

set -euo pipefail

# Resolve paths relative to this script, no matter where it's called from
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
CONFIG="$REPO_ROOT/profiles/owasp-top10.config.yaml"

JOB_ID="${JOB_ID:-owasp-$(date +%s)}"
OUTPUT_DIR="${OUTPUT_DIR:-$REPO_ROOT/out}"
mkdir -p "$OUTPUT_DIR"

OUT_FILE="$OUTPUT_DIR/${JOB_ID}.nuclei.jsonl"
STATS_FILE="$OUTPUT_DIR/${JOB_ID}.stats.json"

ARGS=(
  -config "$CONFIG"          # use our OWASP Top 10 profile
  -jsonl                     # line-delimited JSON for easy ingestion
  -o "$OUT_FILE"             # write results here (JSONL because -jsonl is set)
  -stats                     # print stats periodically to stderr
  -sj                        # same as -stats-json: stats in JSONL to stdout
  -project                   # resumable on-disk state
  -project-path "$OUTPUT_DIR/.nuclei-state-$JOB_ID"
  -ni                        # disable interactsh/OAST by default (safer)
  -silent                    # optional: quieter console output (remove if you want verbose)
  -nc                        # optional: no ANSI colors
)

# Prefer TARGET_LIST if provided; else fall back to TARGET_URL
if [[ -n "${TARGET_LIST:-}" ]]; then
  ARGS+=(-l "$TARGET_LIST")
elif [[ -n "${TARGET_URL:-}" ]]; then
  ARGS+=(-u "$TARGET_URL")
else
  echo "Provide TARGET_URL or TARGET_LIST" >&2
  exit 2
fi

# Optional extra args passthrough, e.g. EXTRA_ARGS='-H "Authorization: Bearer X" -rl 50 -s high,critical'
if [[ -n "${EXTRA_ARGS:-}" ]]; then
  # shellcheck disable=SC2206
  ARGS+=(${EXTRA_ARGS})
fi

# Run scan
nuclei "${ARGS[@]}"

# Minimal stats drop (since -sj prints to stdout, we just record pointers)
if command -v jq >/dev/null 2>&1; then
  printf '{"job_id":"%s","results":"%s"}\n' "$JOB_ID" "$OUT_FILE" > "$STATS_FILE"
else
  echo "{\"job_id\":\"$JOB_ID\",\"results\":\"$OUT_FILE\"}" > "$STATS_FILE"
fi

echo "Results: $OUT_FILE"
echo "Stats:   $STATS_FILE"