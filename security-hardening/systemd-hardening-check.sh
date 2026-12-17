#!/usr/bin/env bash
# ==============================================================================
# Systemd Service Hardening & Exposure Auditor
# Author: Rafael Soje (https://github.com/rafaelsoje)
#
# Audits active systemd services using `systemd-analyze security` to identify
# over-privileged units, summarize exposure scores, and highlight missing
# sandboxing directives.
# ==============================================================================

set -euo pipefail

THRESHOLD="6.0"
TARGET_SERVICE=""
JSON_OUTPUT=false

usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Options:
  --service <unit>      Audit a specific systemd service (e.g., ssh.service)
  --threshold <score>   Exposure score threshold to flag (default: 6.0)
  --json                Output summary in JSON format
  -h, --help            Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --service)
            TARGET_SERVICE="${2:-}"
            shift 2
            ;;
        --threshold)
            THRESHOLD="${2:-6.0}"
            shift 2
            ;;
        --json)
            JSON_OUTPUT=true
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

if ! command -v systemd-analyze >/dev/null 2>&1; then
    echo "Error: systemd-analyze is not installed or not in PATH." >&2
    exit 1
fi

if [[ -n "$TARGET_SERVICE" ]]; then
    if $JSON_OUTPUT; then
        systemd-analyze security "$TARGET_SERVICE" --no-pager --json=short
    else
        echo "======================================================================"
        echo " Systemd Hardening Audit: $TARGET_SERVICE"
        echo "======================================================================"
        systemd-analyze security "$TARGET_SERVICE" --no-pager | grep -E "Overall exposure|ProtectSystem|ProtectHome|PrivateTmp|NoNewPrivileges|CapabilityBoundingSet|RestrictAddressFamilies|PrivateDevices" || true
    fi
    exit 0
fi

RAW_OUTPUT=$(systemd-analyze security --no-pager 2>/dev/null || true)
if [[ -z "$RAW_OUTPUT" ]]; then
    echo "Error: unable to collect systemd-analyze security output." >&2
    exit 1
fi

if $JSON_OUTPUT; then
    echo "$RAW_OUTPUT" | awk -v thresh="$THRESHOLD" '
    BEGIN {
        print "["
        first = 1
    }
    NR > 1 && NF >= 3 && $2 ~ /^[0-9]+(\.[0-9]+)?$/ {
        unit = $1
        score = $2 + 0
        pred = $3
        flagged = (score >= thresh + 0) ? "true" : "false"
        if (!first) printf ",\n"
        first = 0
        printf "  {\"unit\": \"%s\", \"exposure\": %.1f, \"predicate\": \"%s\", \"above_threshold\": %s}", unit, score, pred, flagged
    }
    END {
        print "\n]"
    }'
    exit 0
fi

echo "======================================================================"
echo " Systemd Service Exposure Audit (Threshold >= $THRESHOLD)"
echo "======================================================================"
printf "%-42s %-10s %-12s\n" "UNIT" "EXPOSURE" "STATUS"
printf "%-42s %-10s %-12s\n" "------------------------------------------" "----------" "------------"

FLAGGED_COUNT=0
TOTAL_COUNT=0

while read -r unit score pred _; do
    [[ -z "${unit:-}" || "$unit" == "UNIT" ]] && continue
    [[ ! "${score:-}" =~ ^[0-9]+(\.[0-9]+)?$ ]] && continue
    TOTAL_COUNT=$((TOTAL_COUNT + 1))
    if awk -v s="$score" -v t="$THRESHOLD" 'BEGIN { exit !(s >= t) }'; then
        printf "%-42s %-10s %-12s\n" "$unit" "$score" "$pred"
        FLAGGED_COUNT=$((FLAGGED_COUNT + 1))
    fi
done <<< "$RAW_OUTPUT"

echo "----------------------------------------------------------------------"
echo "Total services checked: $TOTAL_COUNT | Services >= $THRESHOLD: $FLAGGED_COUNT"
