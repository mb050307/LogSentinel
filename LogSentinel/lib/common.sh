#!/usr/bin/env bash
# ==============================================================================
# LOGSENTINEL: Common Utilities & Shared Functions
# Course: Linux & Shell Programming (CSET-213)
# ==============================================================================

# Ensure Bash version is 4+
if [[ "${BASH_VERSINFO[0]:-0}" -lt 4 ]]; then
    # Fallback gracefully if possible, but warn
    :
fi

# --- Terminal ANSI Color Definitions ---
if [[ "${ENABLE_COLOR:-1}" -eq 1 ]] && [[ -t 1 || "${FORCE_COLOR:-0}" -eq 1 ]]; then
    COLOR_RESET="\033[0m"
    COLOR_BOLD="\033[1m"
    COLOR_DIM="\033[2m"
    COLOR_RED="\033[1;31m"
    COLOR_GREEN="\033[1;32m"
    COLOR_YELLOW="\033[1;33m"
    COLOR_BLUE="\033[1;34m"
    COLOR_MAGENTA="\033[1;35m"
    COLOR_CYAN="\033[1;36m"
    COLOR_WHITE="\033[1;37m"
    BG_RED="\033[41;37;1m"
    BG_YELLOW="\033[43;30;1m"
    BG_GREEN="\033[42;30;1m"
    BG_BLUE="\033[44;37;1m"
else
    COLOR_RESET=""
    COLOR_BOLD=""
    COLOR_DIM=""
    COLOR_RED=""
    COLOR_GREEN=""
    COLOR_YELLOW=""
    COLOR_BLUE=""
    COLOR_MAGENTA=""
    COLOR_CYAN=""
    COLOR_WHITE=""
    BG_RED=""
    BG_YELLOW=""
    BG_GREEN=""
    BG_BLUE=""
fi

# --- Standardized Output Loggers ---
log_info() {
    printf "${COLOR_BLUE}[INFO]${COLOR_RESET} %s\n" "$*" >&2
}

log_success() {
    printf "${COLOR_GREEN}[SUCCESS]${COLOR_RESET} %s\n" "$*" >&2
}

log_warn() {
    printf "${COLOR_YELLOW}[WARN]${COLOR_RESET} %s\n" "$*" >&2
}

log_error() {
    printf "${COLOR_RED}[ERROR]${COLOR_RESET} %s\n" "$*" >&2
}

log_incident() {
    printf "${BG_RED} [INCIDENT DETECTED] ${COLOR_RESET} ${COLOR_BOLD}%s${COLOR_RESET}\n" "$*" >&2
}

log_debug() {
    if [[ "${VERBOSE_OUTPUT:-0}" -eq 1 ]]; then
        printf "${COLOR_DIM}[DEBUG] %s${COLOR_RESET}\n" "$*" >&2
    fi
}

# --- Banner Display ---
print_banner() {
    printf "${COLOR_CYAN}${COLOR_BOLD}"
    cat << 'EOF'
  _                     ____             _   _            _ 
 | |    ___   __ _     / ___|  ___ _ __ | |_(_)_ __   ___| |
 | |   / _ \ / _` |____\___ \ / _ \ '_ \| __| | '_ \ / _ \ |
 | |__| (_) | (_| |_____|__) |  __/ | | | |_| | | | |  __/ |
 |_____\___/ \__, |    |____/ \___|_| |_|\__|_|_| |_|\___|_|
             |___/                                          
EOF
    printf "${COLOR_RESET}"
    printf "${COLOR_WHITE} Automated Security Event Correlation & Incident Detection Framework${COLOR_RESET}\n"
    printf "${COLOR_DIM} Course: Linux & Shell Programming (CSET-213) | Academic Year: 2025-26${COLOR_RESET}\n"
    printf "${COLOR_CYAN}========================================================================${COLOR_RESET}\n\n"
}

# --- Portable Date / Epoch Parser ---
# Converts traditional syslog dates (e.g., "Sep 20 14:22:01") or ISO timestamps into epoch seconds
parse_date_to_epoch() {
    local date_str="$1"
    local current_year
    current_year="$(date +%Y 2>/dev/null || echo "2026")"

    # If already an integer (epoch), return directly
    if [[ "$date_str" =~ ^[0-9]{9,11}$ ]]; then
        echo "$date_str"
        return 0
    fi

    # Check for ISO-8601 (e.g. 2026-09-20T14:22:01)
    if [[ "$date_str" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2} ]]; then
        local epoch
        epoch=$(date -d "$date_str" +%s 2>/dev/null)
        if [[ -n "$epoch" ]]; then
            echo "$epoch"
            return 0
        fi
    fi

    # Traditional syslog format (e.g. "Sep 20 14:22:01" or "Sep  4 09:12:00")
    # GNU date handles "Sep 20 14:22:01 2026"
    local combined="${date_str} ${current_year}"
    local epoch
    epoch=$(date -d "$combined" +%s 2>/dev/null)
    if [[ -n "$epoch" ]]; then
        echo "$epoch"
        return 0
    fi

    # AWK-based fallback for systems without GNU date -d (BSD/busybox/embedded)
    local awk_epoch
    awk_epoch="$(awk -v dt="$date_str" -v yr="$current_year" '
    BEGIN {
        months["Jan"]=1; months["Feb"]=2; months["Mar"]=3; months["Apr"]=4;
        months["May"]=5; months["Jun"]=6; months["Jul"]=7; months["Aug"]=8;
        months["Sep"]=9; months["Oct"]=10; months["Nov"]=11; months["Dec"]=12;

        split(dt, parts, /[ \t]+/);
        mon = months[parts[1]];
        day = parts[2] + 0;
        split(parts[3], tparts, ":");
        hr = tparts[1] + 0; min = tparts[2] + 0; sec = tparts[3] + 0;

        if (mon < 1 || mon > 12 || day < 1 || day > 31 || hr < 0 || hr > 23 || min < 0 || min > 59 || sec < 0 || sec > 59) {
            exit 1;
        }
        tstr = sprintf("%04d %02d %02d %02d %02d %02d", yr, mon, day, hr, min, sec);
        val = mktime(tstr);
        if (val >= 0 && strftime("%m %d", val) == sprintf("%02d %02d", mon, day)) {
            print val;
            exit 0;
        }
        exit 1;
    }')" || return 1

    if [[ -n "$awk_epoch" ]]; then
        echo "$awk_epoch"
        return 0
    fi
    return 1
}

# --- Human-Readable Timestamp from Epoch ---
format_epoch_human() {
    local epoch="$1"
    if [[ -n "$epoch" ]] && [[ "$epoch" =~ ^[0-9]+$ ]]; then
        date -d "@${epoch}" "+%Y-%m-%d %H:%M:%S" 2>/dev/null || echo "Epoch:${epoch}"
    else
        echo "Unknown"
    fi
}

# --- Temporary Directory Management ---
setup_temp_dir() {
    local tmp_base="${TEMP_DIR:-/tmp/logsentinel_${USER:-default}}"
    mkdir -p "$tmp_base" 2>/dev/null || tmp_base="./.tmp_logsentinel"
    mkdir -p "$tmp_base"
    echo "$tmp_base"
}

clean_temp_dir() {
    local tmp_base="$1"
    if [[ -n "$tmp_base" && "$tmp_base" != "/" && -d "$tmp_base" && "$tmp_base" =~ logsentinel ]]; then
        rm -rf "$tmp_base"
    fi
}

# --- Math & Metric Helpers ---
calculate_rate() {
    local count="$1"
    local time_span="$2"
    if [[ "$time_span" -le 0 ]]; then
        echo "0"
        return 0
    fi
    awk -v c="$count" -v t="$time_span" 'BEGIN { printf "%.2f", (c / t) * 60 }'
}
