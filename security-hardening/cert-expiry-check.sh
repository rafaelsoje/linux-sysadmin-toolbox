#!/usr/bin/env bash
# ==============================================================================
# TLS Certificate Expiry Checker
# Author: Rafael Soje (https://github.com/rafaelsoje)
#
# Checks TLS certificate expiration for remote host:port targets or local
# PEM certificate files (e.g., Let's Encrypt fullchain.pem) and alerts when
# remaining days fall below a configurable threshold.
# ==============================================================================

set -euo pipefail

WARN_DAYS="${WARN_DAYS:-15}"
ALERT_SCRIPT="${ALERT_SCRIPT:-}"
TARGETS=("$@")

if [[ ${#TARGETS[@]} -eq 0 ]]; then
    echo "Usage: $(basename "$0") <host[:port]|/path/to/cert.pem> [...]" >&2
    exit 1
fi

if ! command -v openssl >/dev/null 2>&1; then
    echo "Error: openssl is required." >&2
    exit 1
fi

notify_alert() {
    local msg="$1"
    echo "$msg" >&2
    if [[ -n "$ALERT_SCRIPT" && -x "$ALERT_SCRIPT" ]]; then
        "$ALERT_SCRIPT" "$msg" || true
    fi
}

EXIT_CODE=0
NOW_EPOCH=$(date +%s)

for target in "${TARGETS[@]}"; do
    if [[ -f "$target" ]]; then
        END_DATE=$(openssl x509 -in "$target" -noout -enddate 2>/dev/null | cut -d= -f2-)
    else
        HOST="${target%%:*}"
        PORT="${target##*:}"
        [[ "$HOST" == "$PORT" ]] && PORT="443"
        END_DATE=$(echo | openssl s_client -servername "$HOST" -connect "${HOST}:${PORT}" 2>/dev/null | openssl x509 -noout -enddate 2>/dev/null | cut -d= -f2- || true)
    fi

    if [[ -z "$END_DATE" ]]; then
        notify_alert "[Cert Check] ERROR: Could not read certificate for ${target}."
        EXIT_CODE=1
        continue
    fi

    END_EPOCH=$(date -d "$END_DATE" +%s 2>/dev/null || echo 0)
    DAYS_LEFT=$(( (END_EPOCH - NOW_EPOCH) / 86400 ))

    if [[ "$DAYS_LEFT" -lt "$WARN_DAYS" ]]; then
        notify_alert "[Cert Check] ALERT: ${target} expires in ${DAYS_LEFT} days (${END_DATE})."
        EXIT_CODE=1
    else
        echo "OK: ${target} valid for ${DAYS_LEFT} days (${END_DATE})."
    fi
done

exit "$EXIT_CODE"
