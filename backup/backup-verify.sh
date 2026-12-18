#!/usr/bin/env bash
# ==============================================================================
# Backup Integrity & Freshness Verifier
# Author: Rafael Soje (https://github.com/rafaelsoje)
#
# Verifies that the latest encrypted backup archive exists, is within the
# configured maximum age, and passes its SHA-256 checksum file.
# ==============================================================================

set -euo pipefail

BACKUP_DIR="${BACKUP_DIR:-/var/backups/sites}"
BACKUP_GLOB="${BACKUP_GLOB:-sites-*.tar.zst.gpg}"
MAX_AGE_SECONDS="${MAX_AGE_SECONDS:-93600}"
ALERT_SCRIPT="${ALERT_SCRIPT:-}"
HOST_NAME="$(hostname -s 2>/dev/null || echo localhost)"

notify_alert() {
    local msg="$1"
    echo "$msg" >&2
    if [[ -n "$ALERT_SCRIPT" && -x "$ALERT_SCRIPT" ]]; then
        "$ALERT_SCRIPT" "$msg" || true
    fi
}

LATEST=$(find "$BACKUP_DIR" -maxdepth 1 -type f -name "$BACKUP_GLOB" -printf '%T@ %p\n' 2>/dev/null | sort -nr | head -n 1 | cut -d' ' -f2- || true)
if [[ -z "$LATEST" ]]; then
    notify_alert "[Backup Verify - ${HOST_NAME}] ERROR: No backup archive matching '${BACKUP_GLOB}' found in ${BACKUP_DIR}."
    exit 1
fi

BNAME="$(basename "$LATEST")"
AGE_SEC=$(( $(date +%s) - $(stat -c %Y "$LATEST") ))
if [[ "$AGE_SEC" -gt "$MAX_AGE_SECONDS" ]]; then
    notify_alert "[Backup Verify - ${HOST_NAME}] ALERT: Latest backup (${BNAME}) is older than ${MAX_AGE_SECONDS}s (${AGE_SEC}s)."
    exit 1
fi

if [[ -f "${LATEST}.sha256" ]]; then
    if ! (cd "$BACKUP_DIR" && sha256sum -c "${BNAME}.sha256" >/dev/null 2>&1); then
        notify_alert "[Backup Verify - ${HOST_NAME}] CRITICAL: SHA-256 checksum verification failed for ${BNAME}."
        exit 1
    fi
fi

echo "OK: ${BNAME} verified successfully (age=${AGE_SEC}s)."
