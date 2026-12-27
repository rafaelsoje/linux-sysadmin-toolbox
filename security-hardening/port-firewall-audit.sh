#!/usr/bin/env bash
# ==============================================================================
# Listening Ports & Firewall Posture Auditor
# Author: Rafael Soje (https://github.com/rafaelsoje)
#
# Lists listening TCP/UDP sockets via `ss` and checks active host firewall
# status (ufw / nftables / iptables) for quick exposure triage.
# ==============================================================================

set -euo pipefail

JSON_OUTPUT=false
if [[ "${1:-}" == "--json" ]]; then
    JSON_OUTPUT=true
fi

if ! command -v ss >/dev/null 2>&1; then
    echo "Error: ss (iproute2) is required." >&2
    exit 1
fi

SOCKETS=$(ss -tulnH 2>/dev/null || true)

FW_STATUS="unknown"
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
    FW_STATUS="ufw:active"
elif command -v nft >/dev/null 2>&1 && nft list ruleset 2>/dev/null | grep -q "chain "; then
    FW_STATUS="nftables:active"
elif command -v iptables >/dev/null 2>&1 && iptables -L -n 2>/dev/null | grep -q "Chain "; then
    FW_STATUS="iptables:present"
else
    FW_STATUS="inactive_or_unprivileged"
fi

if $JSON_OUTPUT; then
    printf '{"firewall": "%s", "listening_sockets": [' "$FW_STATUS"
    first=true
    while read -r proto state recvq sendq local_addr peer_addr _; do
        [[ -z "${proto:-}" ]] && continue
        $first || printf ','
        first=false
        printf '{"proto": "%s", "state": "%s", "local": "%s"}' "$proto" "$state" "$local_addr"
    done <<< "$SOCKETS"
    printf ']}\n'
    exit 0
fi

echo "======================================================================"
echo " Listening Ports & Firewall Audit (Firewall: ${FW_STATUS})"
echo "======================================================================"
printf "%-8s %-12s %-30s\n" "PROTO" "STATE" "LOCAL_ADDRESS"
printf "%-8s %-12s %-30s\n" "--------" "------------" "------------------------------"
while read -r proto state recvq sendq local_addr peer_addr _; do
    [[ -z "${proto:-}" ]] && continue
    printf "%-8s %-12s %-30s\n" "$proto" "$state" "$local_addr"
done <<< "$SOCKETS"
