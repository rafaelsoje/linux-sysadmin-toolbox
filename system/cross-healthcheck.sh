#!/usr/bin/env bash
# ==============================================================================
# Cross-Service HTTP & Systemd Healthcheck
# Author: Rafael Soje (https://github.com/rafaelsoje)
#
# Checks an HTTP endpoint and a systemd service unit, using a state file to
# send a single alert on failure and a recovery notice when healthy again.
# ==============================================================================

set -euo pipefail

HEALTHCHECK_URL="${HEALTHCHECK_URL:-https://example.com/}"
SYSTEMD_SERVICE="${SYSTEMD_SERVICE:-nginx.service}"
STATE_FILE="${STATE_FILE:-/run/cross-healthcheck.fail}"
TIMEOUT_SECONDS="${TIMEOUT_SECONDS:-10}"
ALERT_SCRIPT="${ALERT_SCRIPT:-}"
HOST_NAME="$(hostname -s 2>/dev/null || echo localhost)"

notify_alert() {
    local msg="$1"
    echo "$msg"
    if [[ -n "$ALERT_SCRIPT" && -x "$ALERT_SCRIPT" ]]; then
        "$ALERT_SCRIPT" "$msg" || true
    fi
}

ERR=""
CODE=$(curl -s -o /dev/null -w '%{http_code}' --max-time "$TIMEOUT_SECONDS" -A 'Healthcheck/1.0' "$HEALTHCHECK_URL" || echo '000')
if [[ ! "$CODE" =~ ^(200|301|302)$ ]]; then
    ERR="${HEALTHCHECK_URL} returned HTTP ${CODE}"
fi

if ! systemctl is-active --quiet "$SYSTEMD_SERVICE"; then
    ERR="${ERR:+${ERR}; }${SYSTEMD_SERVICE} is inactive"
fi

if [[ -n "$ERR" ]]; then
    if [[ ! -f "$STATE_FILE" ]]; then
        touch "$STATE_FILE"
        notify_alert "[Healthcheck - ${HOST_NAME}] ALERT: ${ERR}"
    fi
    exit 1
else
    if [[ -f "$STATE_FILE" ]]; then
        rm -f "$STATE_FILE"
        notify_alert "[Healthcheck - ${HOST_NAME}] RECOVERED: ${SYSTEMD_SERVICE} and ${HEALTHCHECK_URL} are operational."
    fi
fi
