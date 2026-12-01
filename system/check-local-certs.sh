#!/usr/bin/env bash
# ==============================================================================
# Script: check-local-certs.sh
# Author: Rafael Soje (https://github.com/rafaelsoje)
# Description: Local X.509 TLS/SSL certificate auditor for Linux servers.
#              Inspects service certificate directories (Let's Encrypt with
#              symlink support, Nginx, Apache, HAProxy, or custom paths),
#              validating expiration, key length, and signature algorithms.
# ==============================================================================

set -euo pipefail

# ------------------------------------------------------------------------------
# Colors and Configuration
# ------------------------------------------------------------------------------
USE_COLOR=true
DAYS_WARNING=30
CUSTOM_DIRS=()

usage() {
    cat <<EOF
Usage: $0 [OPTIONS]

Options:
  -d, --dir <path>         Add custom directory to scan (can be used multiple times)
  --warning-days=<N>       Days threshold for expiration warnings (default: 30)
  --no-color               Disable ANSI color output
  -h, --help               Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --no-color)
            USE_COLOR=false
            shift
            ;;
        --warning-days=*)
            DAYS_WARNING="${1#*=}"
            if [[ ! "${DAYS_WARNING}" =~ ^[0-9]+$ ]]; then
                echo "[ERROR] --warning-days must be a positive integer." >&2
                exit 2
            fi
            shift
            ;;
        -d|--dir)
            if [[ -z "${2:-}" ]]; then
                echo "[ERROR] Option $1 requires a directory path." >&2
                exit 2
            fi
            CUSTOM_DIRS+=("$2")
            shift 2
            ;;
        --dir=*)
            CUSTOM_DIRS+=("${1#*=}")
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "[ERROR] Unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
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
if [[ ${#CUSTOM_DIRS[@]} -gt 0 ]]; then
    CERT_DIRS=("${CUSTOM_DIRS[@]}")
else
    CERT_DIRS=(
        "/etc/letsencrypt/live"
        "/etc/nginx/ssl"
        "/etc/nginx/certs"
        "/etc/apache2/ssl"
        "/etc/haproxy/certs"
    )
fi

TOTAL_CERTS=0
VALID_CERTS=0
EXPIRING_SOON=0
EXPIRED_CERTS=0
WEAK_CRYPTO=0

declare -A SEEN_REALPATHS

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
    local base_name
    base_name=$(basename "${cert_path}")

    # In Let's Encrypt live directories, avoid duplicating cert.pem/chain.pem/privkey.pem
    if [[ "${cert_path}" == *"/letsencrypt/live/"* ]] && [[ "${base_name}" != "fullchain.pem" ]]; then
        return 0
    fi

    # Skip private keys or broken symlinks
    if [[ ! -r "${cert_path}" ]]; then
        return 0
    fi

    # Deduplicate by resolved real path
    local real_path
    real_path=$(realpath "${cert_path}" 2>/dev/null || echo "${cert_path}")
    if [[ -n "${SEEN_REALPATHS[${real_path}]:-}" ]]; then
        return 0
    fi
    SEEN_REALPATHS["${real_path}"]=1

    # Check if file contains a valid PEM certificate block
    if ! grep -q "BEGIN CERTIFICATE" "${cert_path}" 2>/dev/null; then
        return 0
    fi

    local end_date
    end_date=$(openssl x509 -enddate -noout -in "${cert_path}" 2>/dev/null | cut -d= -f2 || echo "")
    if [[ -z "${end_date}" ]]; then
        return 0
    fi

    ((TOTAL_CERTS++)) || true

    local end_epoch
    end_epoch=$(date -d "${end_date}" +%s 2>/dev/null || echo 0)
    local now_epoch
    now_epoch=$(date +%s)
    local seconds_left=$(( end_epoch - now_epoch ))
    local days_left=$(( seconds_left / 86400 ))

    local subject
    subject=$(openssl x509 -subject -noout -in "${cert_path}" 2>/dev/null | sed 's/^subject=[ ]*//' || echo "Unknown")
    local issuer
    issuer=$(openssl x509 -issuer -noout -in "${cert_path}" 2>/dev/null | sed 's/^issuer=[ ]*//' || echo "Unknown")

    local cert_text
    cert_text=$(openssl x509 -text -noout -in "${cert_path}" 2>/dev/null || echo "")
    local sig_alg
    sig_alg=$(echo "${cert_text}" | awk -F': ' '/Signature Algorithm:/ {print $2; exit}')
    sig_alg="${sig_alg:-Unknown}"
    local pubkey_info
    pubkey_info=$(echo "${cert_text}" | awk -F': ' '/Public-Key:/ {print $2; exit}')
    pubkey_info="${pubkey_info:-Unknown}"

    echo -e "${C_BOLD}Certificate:${C_RESET} ${cert_path}"
    echo -e "  - Subject : ${subject}"
    echo -e "  - Issuer  : ${issuer}"
    echo -e "  - Sig Alg : ${sig_alg}"
    echo -e "  - Key Size: ${pubkey_info}"
    echo -e "  - Expires : ${end_date}"

    # Check weak signature algorithm (MD5 / SHA-1)
    local crypto_warn=false
    if echo "${sig_alg}" | grep -iqE "md5|sha1"; then
        echo -e "  - Crypto  : ${C_RED}[WEAK] Deprecated signature algorithm detected (${sig_alg}).${C_RESET}"
        crypto_warn=true
    fi

    # Check weak RSA key length (< 2048 bits)
    if echo "${cert_text}" | grep -iq "Public Key Algorithm: rsaEncryption"; then
        local key_bits
        key_bits=$(echo "${pubkey_info}" | grep -oE '[0-9]+' | head -n1 || echo 0)
        if [[ -n "${key_bits}" ]] && (( key_bits > 0 && key_bits < 2048 )); then
            echo -e "  - Crypto  : ${C_RED}[WEAK] RSA key length (${key_bits} bit) is below 2048-bit minimum.${C_RESET}"
            crypto_warn=true
        fi
    fi

    if [[ "${crypto_warn}" == "true" ]]; then
        ((WEAK_CRYPTO++)) || true
    fi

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

# Scan directories (follow symlinks safely for Let's Encrypt live directories)
for dir in "${CERT_DIRS[@]}"; do
    if [[ -d "${dir}" ]]; then
        echo -e "${C_BLUE}[*] Scanning directory:${C_RESET} ${dir}"
        while IFS= read -r -d '' cert_file; do
            check_certificate_file "${cert_file}"
        done < <(find -L "${dir}" -maxdepth 3 -type f \( -name "*.crt" -o -name "*.pem" -o -name "fullchain.pem" -o -name "cert.pem" \) -print0 2>/dev/null)
    fi
done

echo -e "${C_BOLD}${C_CYAN}----------------------------------------------------------------------${C_RESET}"
echo -e "${C_BOLD}${C_WHITE}AUDIT SUMMARY${C_RESET}"
echo -e "${C_BOLD}${C_CYAN}----------------------------------------------------------------------${C_RESET}"
echo -e "Total Certificates Audited : ${TOTAL_CERTS}"
echo -e "Valid & Healthy            : ${C_GREEN}${VALID_CERTS}${C_RESET}"
echo -e "Expiring Soon (<= ${DAYS_WARNING}d)    : ${C_YELLOW}${EXPIRING_SOON}${C_RESET}"
echo -e "Expired Certificates       : ${C_RED}${EXPIRED_CERTS}${C_RESET}"
echo -e "Weak Crypto Findings       : ${C_RED}${WEAK_CRYPTO}${C_RESET}"
echo

if (( EXPIRED_CERTS > 0 || WEAK_CRYPTO > 0 )); then
    exit 1
fi
