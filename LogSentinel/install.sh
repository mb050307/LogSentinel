#!/usr/bin/env bash
# ==============================================================================
# LOGSENTINEL: Environment Verification & Installation Script
# Course: Linux & Shell Programming (CSET-213)
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ANSI Colors
GREEN="\033[1;32m"
YELLOW="\033[1;33m"
RED="\033[1;31m"
CYAN="\033[1;36m"
BOLD="\033[1m"
RESET="\033[0m"

printf "${CYAN}${BOLD}"
cat << 'EOF'
  _                     ____             _   _            _ 
 | |    ___   __ _     / ___|  ___ _ __ | |_(_)_ __   ___| |
 | |   / _ \ / _` |____\___ \ / _ \ '_ \| __| | '_ \ / _ \ |
 | |__| (_) | (_| |_____|__) |  __/ | | | |_| | | | |  __/ |
 |_____\___/ \__, |    |____/ \___|_| |_|\__|_|_| |_|\___|_|
             |___/                                          
EOF
printf "${RESET}"
printf "${BOLD}LogSentinel Installation & Environment Verification${RESET}\n\n"

printf "Checking Linux environment dependencies...\n"

REQUIRED_COMMANDS=(bash awk sed grep cut sort uniq head tail tr date stat find ps)
OPTIONAL_COMMANDS=(ss netstat pgrep who last)

MISSING_REQUIRED=0

for cmd in "${REQUIRED_COMMANDS[@]}"; do
    if command -v "$cmd" >/dev/null 2>&1; then
        printf "  [${GREEN}OK${RESET}] Required command available: %-12s (%s)\n" "$cmd" "$(command -v "$cmd")"
    else
        printf "  [${RED}MISSING${RESET}] Required command: %s\n" "$cmd"
        MISSING_REQUIRED=$((MISSING_REQUIRED + 1))
    fi
done

for cmd in "${OPTIONAL_COMMANDS[@]}"; do
    if command -v "$cmd" >/dev/null 2>&1; then
        printf "  [${GREEN}OK${RESET}] Optional utility available: %-12s (%s)\n" "$cmd" "$(command -v "$cmd")"
    else
        printf "  [${YELLOW}WARN${RESET}] Optional utility missing: %-12s (Replay mode unaffected)\n" "$cmd"
    fi
done

if [[ $MISSING_REQUIRED -gt 0 ]]; then
    printf "\n${RED}[ERROR] ${MISSING_REQUIRED} required command(s) missing. Please install coreutils/gawk.${RESET}\n"
    exit 1
fi

printf "\nConfiguring executable permissions...\n"
chmod +x "${SCRIPT_DIR}/bin/logsentinel" 2>/dev/null || true
chmod +x "${SCRIPT_DIR}/tests/run_all_tests.sh" 2>/dev/null || true
chmod +x "${SCRIPT_DIR}"/tests/scenarios/*.sh 2>/dev/null || true
chmod +x "${SCRIPT_DIR}"/lib/*.sh 2>/dev/null || true

# Create required directories
mkdir -p "${SCRIPT_DIR}/reports" "${SCRIPT_DIR}/samples"

printf "${GREEN}${BOLD}[SUCCESS] LogSentinel installation and verification complete!${RESET}\n\n"
printf "Quick Start:\n"
printf "  1. Run automated test suite : ${CYAN}./bin/logsentinel test${RESET} or ${CYAN}make test${RESET}\n"
printf "  2. Replay brute-force attack: ${CYAN}./bin/logsentinel replay ssh_brute_force${RESET}\n"
printf "  3. Inspect active rules     : ${CYAN}./bin/logsentinel status${RESET}\n"
printf "  4. Analyze live log files   : ${CYAN}./bin/logsentinel analyze --auth /var/log/auth.log${RESET}\n\n"
