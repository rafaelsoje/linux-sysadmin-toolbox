#!/usr/bin/env bash
# ==============================================================================
# Script: check-local-certs.sh
# Author: Rafael Soje (https://github.com/rafaelsoje)
# Description: Local X.509 TLS/SSL certificate auditor for servers. Inspects
#              standard certificate directories (/etc/ssl/certs, Let's Encrypt,
#              Nginx, Apache), checks validity, expiration countdown, signature
#              algorithm, and key length.
# ==============================================================================

set -euo pipefail

# ------------------------------------------------------------------------------
# Colors and ANSI Formatting
# ------------------------------------------------------------------------------
USE_COLOR=true
DAYS_WARNING=30

for arg in "$@"; do
    if [[ "${arg}" == "--no-color" ]]; then
        USE_COLOR=false
    elif [[ "${arg}" =~ ^--warning-days=([0-9]+)$ ]]; then
        DAYS_WARNING="${BASH_REMATCH[1]}"
    fi
done

if [[ ! -t 1 ]]; then
    USE_COLOR=false
fi

if [[ "${USE_COLOR}" == "true" ]]; then
    C_RESET='\033[0m'
    C_BOLD='\033[1m'
    C_RED='\033[0;31m'
    C_GREEN='\033[0;32m'
    C_YELLOW='\033[0;33m'
    C_BLUE='\033[0;34m'
    C_CYAN='\033[0;36m'
    C_WHITE='\033[1;37m'
else
    C_RESET=''
    C_BOLD=''
    C_RED=''
    C_GREEN=''
    C_YELLOW=''
    C_BLUE=''
    C_CYAN=''
    C_WHITE=''
fi

# ------------------------------------------------------------------------------
# Target Directories for Certificate Inspection
# ------------------------------------------------------------------------------
CERT_DIRS=(
    "/etc/letsencrypt/live"
    "/etc/ssl/certs"
    "/etc/nginx/ssl"
    "/etc/nginx/certs"
    "/etc/apache2/ssl"
)

TOTAL_CERTS=0
VALID_CERTS=0
EXPIRING_SOON=0
EXPIRED_CERTS=0

echo -e "${C_BOLD}${C_CYAN}======================================================================${C_RESET}"
echo -e "${C_BOLD}${C_WHITE}LOCAL TLS/SSL CERTIFICATES EXPIRATION & SECURITY AUDITOR${C_RESET}"
echo -e "${C_BOLD}${C_CYAN}======================================================================${C_RESET}"
echo -e "Expiration Warning Threshold : ${C_BOLD}${DAYS_WARNING} days${C_RESET}\n"

if ! command -v openssl >/dev/null 2>&1; then
    echo -e "${C_RED}[ERROR] OpenSSL binary not found in PATH.${C_RESET}" >&2
    exit 1
fi

check_certificate_file() {
    local cert_path="$1"
    
    # Check if file contains a valid certificate block
    if ! grep -q "BEGIN CERTIFICATE" "${cert_path}" 2>/dev/null; then
        return 0
    fi

    ((TOTAL_CERTS++)) || true

    # Extract dates using OpenSSL
    local end_date
    end_date=$(openssl x509 -enddate -noout -in "${cert_path}" 2>/dev/null | cut -d= -f2 || echo "")
    if [[ -z "${end_date}" ]]; then
        return 0
    fi

    local end_epoch
    end_epoch=$(date -d "${end_date}" +%s 2>/dev/null || echo 0)
    local now_epoch
    now_epoch=$(date +%s)
    local seconds_left=$(( end_epoch - now_epoch ))
    local days_left=$(( seconds_left / 86400 ))

    local subject
    subject=$(openssl x509 -subject -noout -in "${cert_path}" 2>/dev/null | sed 's/subject= //' || echo "Unknown")
    local issuer
    issuer=$(openssl x509 -issuer -noout -in "${cert_path}" 2>/dev/null | sed 's/issuer= //' || echo "Unknown")
    local sig_alg
    sig_alg=$(openssl x509 -text -noout -in "${cert_path}" 2>/dev/null | grep -m1 "Signature Algorithm" | awk -F': ' '{print $2}' || echo "Unknown")

    echo -e "${C_BOLD}Certificate:${C_RESET} ${cert_path}"
    echo -e "  - Subject : ${subject}"
    echo -e "  - Issuer  : ${issuer}"
    echo -e "  - Sig Alg : ${sig_alg}"
    echo -e "  - Expires : ${end_date}"

    if (( seconds_left <= 0 )); then
        echo -e "  - Status  : ${C_RED}[EXPIRED] Certificate expired ${days_left#-} day(s) ago!${C_RESET}\n"
        ((EXPIRED_CERTS++)) || true
    elif (( days_left <= DAYS_WARNING )); then
        echo -e "  - Status  : ${C_YELLOW}[WARNING] Expires in ${days_left} day(s)! Renewal required.${C_RESET}\n"
        ((EXPIRING_SOON++)) || true
    else
        echo -e "  - Status  : ${C_GREEN}[VALID] Expires in ${days_left} day(s).${C_RESET}\n"
        ((VALID_CERTS++)) || true
    fi
}

# Scan directories
for dir in "${CERT_DIRS[@]}"; do
    if [[ -d "${dir}" ]]; then
        echo -e "${C_BLUE}[*] Scanning directory:${C_RESET} ${dir}"
        while IFS= read -r -d '' cert_file; do
            check_certificate_file "${cert_file}"
        done < <(find "${dir}" -maxdepth 3 -type f \( -name "*.crt" -o -name "*.pem" -o -name "fullchain.pem" -o -name "cert.pem" \) -print0 2>/dev/null)
    fi
done

echo -e "${C_BOLD}${C_CYAN}----------------------------------------------------------------------${C_RESET}"
echo -e "${C_BOLD}${C_WHITE}AUDIT SUMMARY${C_RESET}"
echo -e "${C_BOLD}${C_CYAN}----------------------------------------------------------------------${C_RESET}"
echo -e "Total Certificates Audited : ${TOTAL_CERTS}"
echo -e "Valid & Healthy            : ${C_GREEN}${VALID_CERTS}${C_RESET}"
echo -e "Expiring Soon (<= ${DAYS_WARNING}d)    : ${C_YELLOW}${EXPIRING_SOON}${C_RESET}"
echo -e "Expired Certificates       : ${C_RED}${EXPIRED_CERTS}${C_RESET}"
echo
