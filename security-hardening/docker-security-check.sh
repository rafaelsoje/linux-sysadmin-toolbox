#!/usr/bin/env bash
# ==============================================================================
# Script: docker-security-check.sh
# Author: Rafael Soje (https://github.com/rafaelsoje)
# Description: Defensive security compliance and hardening auditor for Docker
#              daemon, socket permissions, and host container environment,
#              aligned with CIS Docker Benchmark recommendations.
# ==============================================================================

set -euo pipefail

# ------------------------------------------------------------------------------
# Colors and ANSI Formatting
# ------------------------------------------------------------------------------
USE_COLOR=true
for arg in "$@"; do
    if [[ "${arg}" == "--no-color" ]]; then
        USE_COLOR=false
        break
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
# Counters & Scoring
# ------------------------------------------------------------------------------
TOTAL_CHECKS=0
PASSED_CHECKS=0
WARNING_CHECKS=0
FAILED_CHECKS=0

DAEMON_JSON="/etc/docker/daemon.json"
DOCKER_SOCKET="/var/run/docker.sock"

# ------------------------------------------------------------------------------
# Helper Functions
# ------------------------------------------------------------------------------
log_info() {
    echo -e "${C_BLUE}[INFO]${C_RESET} $*"
}

log_pass() {
    echo -e "  ${C_GREEN}[PASS]${C_RESET} $*"
    ((PASSED_CHECKS++)) || true
    ((TOTAL_CHECKS++)) || true
}

log_warn() {
    echo -e "  ${C_YELLOW}[WARN]${C_RESET} $*"
    ((WARNING_CHECKS++)) || true
    ((TOTAL_CHECKS++)) || true
}

log_fail() {
    echo -e "  ${C_RED}[FAIL]${C_RESET} $*"
    ((FAILED_CHECKS++)) || true
    ((TOTAL_CHECKS++)) || true
}

section_header() {
    echo
    echo -e "${C_BOLD}${C_CYAN}=== $1 ===${C_RESET}"
}

# ------------------------------------------------------------------------------
# Check Docker Installation
# ------------------------------------------------------------------------------
section_header "1. Docker Service & Installation"

if ! command -v docker >/dev/null 2>&1; then
    log_warn "Docker CLI is not installed or not in PATH."
    echo -e "\n${C_BOLD}Auditing host files only...${C_RESET}"
else
    DOCKER_VER=$(docker --version 2>/dev/null || echo "Unknown")
    log_pass "Docker binary located: ${DOCKER_VER}"

    if command -v systemctl >/dev/null 2>&1; then
        if systemctl is-active --quiet docker; then
            log_pass "Docker systemd service is active (running)."
        else
            log_warn "Docker systemd service is inactive or stopped."
        fi
    fi
fi

# ------------------------------------------------------------------------------
# Check Socket & File Permissions (CIS Docker 3.1 - 3.4)
# ------------------------------------------------------------------------------
section_header "2. Docker Socket & Configuration Permissions"

# Check /var/run/docker.sock
if [[ -S "${DOCKER_SOCKET}" ]]; then
    SOCK_PERMS=$(stat -c "%a" "${DOCKER_SOCKET}" 2>/dev/null || echo "000")
    SOCK_OWNER=$(stat -c "%U:%G" "${DOCKER_SOCKET}" 2>/dev/null || echo "unknown")

    if [[ "${SOCK_PERMS}" =~ ^[6][6][0]$ ]] || [[ "${SOCK_PERMS}" =~ ^[6][0][0]$ ]]; then
        log_pass "Docker UNIX socket permissions: ${SOCK_PERMS} (${SOCK_OWNER})"
    else
        log_warn "Docker socket permissions are permissive: ${SOCK_PERMS} (${SOCK_OWNER}) - Recommended: 660"
    fi
else
    log_info "Docker socket '${DOCKER_SOCKET}' not found (daemon may not be running locally)."
fi

# Check /etc/docker directory
if [[ -d "/etc/docker" ]]; then
    DIR_PERMS=$(stat -c "%a" "/etc/docker" 2>/dev/null || echo "000")
    DIR_OWNER=$(stat -c "%U:%G" "/etc/docker" 2>/dev/null || echo "unknown")
    if [[ "${DIR_PERMS}" =~ ^[7][0-5][0-5]$ ]] && [[ "${DIR_OWNER}" == "root:root"* ]]; then
        log_pass "/etc/docker permissions are secure: ${DIR_PERMS} (${DIR_OWNER})"
    else
        log_warn "/etc/docker directory ownership/permissions: ${DIR_PERMS} (${DIR_OWNER}) - Recommended: 755 root:root"
    fi
else
    log_warn "/etc/docker directory does not exist."
fi

# Check /etc/docker/daemon.json
if [[ -f "${DAEMON_JSON}" ]]; then
    FILE_PERMS=$(stat -c "%a" "${DAEMON_JSON}" 2>/dev/null || echo "000")
    FILE_OWNER=$(stat -c "%U:%G" "${DAEMON_JSON}" 2>/dev/null || echo "unknown")
    if [[ "${FILE_PERMS}" =~ ^[6][0-4][0-4]$ ]] && [[ "${FILE_OWNER}" == "root:root"* ]]; then
        log_pass "daemon.json permissions are secure: ${FILE_PERMS} (${FILE_OWNER})"
    else
        log_warn "daemon.json permissions/ownership: ${FILE_PERMS} (${FILE_OWNER}) - Recommended: 644 root:root"
    fi
else
    log_warn "daemon.json does not exist. Docker is running with implicit defaults."
fi

# ------------------------------------------------------------------------------
# Check Daemon Configuration (CIS Docker 2.1 - 2.18)
# ------------------------------------------------------------------------------
section_header "3. Daemon Hardening Configuration"

if [[ -f "${DAEMON_JSON}" ]]; then
    # Verify live-restore
    if grep -q '"live-restore":\s*true' "${DAEMON_JSON}" 2>/dev/null; then
        log_pass "'live-restore' enabled (containers remain running during daemon updates)."
    else
        log_warn "'live-restore' not enabled in daemon.json."
    fi

    # Verify icc (inter-container communication)
    if grep -q '"icc":\s*false' "${DAEMON_JSON}" 2>/dev/null; then
        log_pass "'icc' is explicitly disabled (inter-container unrestricted traffic blocked)."
    else
        log_info "'icc' is not set to false (default allows unrestricted inter-container communication on bridge)."
    fi

    # Verify no-new-privileges
    if grep -q '"no-new-privileges":\s*true' "${DAEMON_JSON}" 2>/dev/null; then
        log_pass "'no-new-privileges' enabled globally for all containers."
    else
        log_warn "'no-new-privileges' not enabled globally in daemon.json."
    fi

    # Verify userns-remap
    if grep -q '"userns-remap"' "${DAEMON_JSON}" 2>/dev/null; then
        log_pass "'userns-remap' configured (User Namespaces enabled for container isolation)."
    else
        log_info "'userns-remap' not configured (root in container maps to root on host)."
    fi

    # Verify log-driver
    if grep -q '"log-driver"' "${DAEMON_JSON}" 2>/dev/null; then
        log_pass "Centralized or customized 'log-driver' configured."
    else
        log_info "Default json-file logging driver in use. Consider setting 'max-size' and 'max-file'."
    fi
else
    log_info "Skipping daemon.json policy checks because '${DAEMON_JSON}' does not exist."
fi

# Verify unencrypted Docker TCP port 2375 is not exposed (CIS Docker 2.6)
if command -v ss >/dev/null 2>&1; then
    if ss -tln 2>/dev/null | grep -qE '(:2375\s)'; then
        log_fail "Unencrypted Docker TCP socket detected on port 2375 (critical exposure - enable TLS on port 2376)."
    else
        log_pass "No unencrypted Docker TCP API exposed on port 2375."
    fi
fi

# ------------------------------------------------------------------------------
# Running Containers Audit (If docker daemon accessible)
# ------------------------------------------------------------------------------
section_header "4. Running Containers Security Posture"

if command -v docker >/dev/null 2>&1 && docker ps >/dev/null 2>&1; then
    RUNNING_COUNT=$(docker ps -q | wc -l)
    log_info "Inspecting ${RUNNING_COUNT} active container(s)..."

    if [[ "${RUNNING_COUNT}" -eq 0 ]]; then
        log_pass "No active containers running currently."
    else
        # Inspect privileged containers (CIS Docker 5.4)
        PRIVILEGED_IDS=$(docker ps --quiet --filter "status=running" | while read -r cid; do
            if [[ "$(docker inspect --format '{{ .HostConfig.Privileged }}' "${cid}")" == "true" ]]; then
                echo "${cid}"
            fi
        done)

        if [[ -z "${PRIVILEGED_IDS}" ]]; then
            log_pass "No containers are running with '--privileged' flag."
        else
            log_fail "Privileged container(s) detected: ${PRIVILEGED_IDS}"
        fi

        # Inspect host network sharing (CIS Docker 5.9)
        HOSTNET_IDS=$(docker ps --quiet --filter "status=running" | while read -r cid; do
            if [[ "$(docker inspect --format '{{ .HostConfig.NetworkMode }}' "${cid}")" == "host" ]]; then
                echo "${cid}"
            fi
        done)

        if [[ -z "${HOSTNET_IDS}" ]]; then
            log_pass "No containers are running with '--net=host' (host network sharing)."
        else
            log_warn "Container(s) attached directly to host network: ${HOSTNET_IDS}"
        fi

        # Inspect host PID sharing (CIS Docker 5.15)
        HOSTPID_IDS=$(docker ps --quiet --filter "status=running" | while read -r cid; do
            if [[ "$(docker inspect --format '{{ .HostConfig.PidMode }}' "${cid}")" == "host" ]]; then
                echo "${cid}"
            fi
        done)

        if [[ -z "${HOSTPID_IDS}" ]]; then
            log_pass "No containers are sharing host PID namespace ('--pid=host')."
        else
            log_fail "Container(s) sharing host PID namespace: ${HOSTPID_IDS}"
        fi
    fi
else
    log_info "Docker daemon is not accessible without root or not running. Skipping live container checks."
fi

# ------------------------------------------------------------------------------
# Summary and Score
# ------------------------------------------------------------------------------
echo
echo -e "${C_BOLD}${C_WHITE}----------------------------------------------------------------------${C_RESET}"
echo -e "${C_BOLD}${C_CYAN}AUDIT SUMMARY & CIS DOCKER HARDENING RESULTS${C_RESET}"
echo -e "${C_BOLD}${C_WHITE}----------------------------------------------------------------------${C_RESET}"
echo -e "Total Checks Executed : ${TOTAL_CHECKS}"
echo -e "Passed Checks         : ${C_GREEN}${PASSED_CHECKS}${C_RESET}"
echo -e "Warnings              : ${C_YELLOW}${WARNING_CHECKS}${C_RESET}"
echo -e "Failed Checks         : ${C_RED}${FAILED_CHECKS}${C_RESET}"

if [[ "${TOTAL_CHECKS}" -gt 0 ]]; then
    SCORE=$(( (PASSED_CHECKS * 100) / TOTAL_CHECKS ))
    echo -e "Compliance Score      : ${C_BOLD}${SCORE}%${C_RESET}"
fi
echo
