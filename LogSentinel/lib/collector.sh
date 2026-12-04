#!/usr/bin/env bash
# ==============================================================================
# LOGSENTINEL: Event Collector Module
# Ingests security-relevant events from Linux sources:
# 1. Authentication logs (auth.log / secure / PAM)
# 2. System logs (syslog / messages / ufw firewall)
# 3. Live system state (processes, sockets, file integrity, user sessions)
# Course: Linux & Shell Programming (CSET-213)
# ==============================================================================

# Source common utilities if not already loaded
if [[ -z "${COLOR_RESET+x}" ]]; then
    # shellcheck source=lib/common.sh
    source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
fi

# --- Collect Authentication Events ---
# Extracts lines matching SSH logins, sudo executions, su attempts, user additions
collect_auth_events() {
    local src_file="$1"
    local out_file="$2"

    if [[ ! -f "$src_file" || ! -r "$src_file" ]]; then
        log_debug "Auth source file not found or unreadable: $src_file"
        return 1
    fi

    log_debug "Collecting authentication events from: $src_file"

    # Targeted grep pattern for high-signal authentication and session events
    grep -E '(sshd(-session)?\[|sudo(\[[0-9]+\])?:|su(\[[0-9]+\])?:|useradd|usermod|groupadd|passwd(\[[0-9]+\])?:|pam_unix|systemd-logind\[)' "$src_file" >> "$out_file" 2>/dev/null || true
}

# --- Collect System & Firewall Events ---
# Extracts lines matching firewall drops, cron executions, kernel errors, service & web anomalies
collect_syslog_events() {
    local src_file="$1"
    local out_file="$2"

    if [[ ! -f "$src_file" || ! -r "$src_file" ]]; then
        log_debug "Syslog source file not found or unreadable: $src_file"
        return 1
    fi

    log_debug "Collecting system events from: $src_file"

    # Grep for firewall drops, cron jobs, PAM auth failures, kernel/systemd errors, and high-signal web-service events
    grep -E '(\[UFW BLOCK\]|\[UFW AUDIT\]|iptables.*(DROP|REJECT)|nftables.*(DROP|REJECT)|CRON\[|pam_unix.*authentication failure|kernel:.*(segfault|Out of memory|Killed process)|systemd\[1\]: Failed|apparmor="DENIED"|(nginx|apache2|httpd|php-fpm)(\[[0-9]+\])?:.*(POST |PUT |DELETE |\.(php|jsp|asp|sh|py|pl|cgi)|upload|shell|cmd=|exec|40[134]|50[0-3]|error|crit|alert|emerg|client[: ]|python-requests|curl/|wget|nikto|sqlmap))' "$src_file" >> "$out_file" 2>/dev/null || true
}

# --- Collect Live Process & Network State ---
# Inspects running processes for reverse shells and unauthorized listeners
collect_live_process_and_network() {
    local out_file="$1"
    local timestamp
    timestamp="$(date +%s)"
    local human_time
    human_time="$(date '+%Y-%m-%d %H:%M:%S')"
    local svc_accounts="${SERVICE_ACCOUNTS:-www-data nobody daemon apache nginx php-fpm}"

    log_debug "Inspecting live processes and network sockets..."

    # 1. Check for suspicious interactive shells spawned by service accounts (e.g. www-data, nobody)
    if command -v ps >/dev/null 2>&1; then
        ps -eo user,pid,ppid,args 2>/dev/null | awk -v ts="$timestamp" -v ht="$human_time" -v svc_list="$svc_accounts" '
        BEGIN {
            n = split(svc_list, sa, /[ \t]+/);
            for (i = 1; i <= n; i++) {
                if (sa[i] != "") svc[sa[i]] = 1;
            }
        }
        NR > 1 {
            user = $1; pid = $2; ppid = $3;
            $1 = ""; $2 = ""; $3 = ""; sub(/^[ \t]+/, ""); cmd = $0;
            gsub(/\|/, ";", cmd);

            # Check for service accounts spawning interactive shells or netcat/python reverse shells
            if ((user in svc) && (cmd ~ /(^|[ \t\/])(bash|sh|dash|zsh|python[0-9.]*|perl|nc|ncat|netcat|php)([ \t]|$)/)) {
                printf "%s|%s|process|REVERSE_SHELL|CRITICAL|%s|local|%s|Suspicious interactive shell spawned by service account: %s (PID %s, PPID %s)\n",
                    ts, ht, user, pid, cmd, pid, ppid;
            }
            # Check for explicit reverse shell arguments in command line
            else if (cmd ~ /(-i >& \/dev\/tcp|nc -e |socket\.socket|pty\.spawn|\/bin\/sh -i|\/bin\/bash -i)/) {
                printf "%s|%s|process|REVERSE_SHELL|CRITICAL|%s|local|%s|Explicit reverse shell command line pattern detected: %s\n",
                    ts, ht, user, pid, cmd;
            }
            # Execution from /tmp, /dev/shm, or /var/tmp
            else if (cmd ~ /(\/tmp\/|\/dev\/shm\/|\/var\/tmp\/)/ && !(cmd ~ /(awk|sed|grep|logsentinel)/)) {
                printf "%s|%s|process|SUSPICIOUS_EXEC|HIGH|%s|local|%s|Process executing binary or script located in temporary directory: %s\n",
                    ts, ht, user, pid, cmd;
            }
        }' >> "$out_file" || true
    fi

    # 2. Check for active network listening sockets or unusual outbound connections
    if command -v ss >/dev/null 2>&1; then
        ss -tunap 2>/dev/null | awk -v ts="$timestamp" -v ht="$human_time" '
        NR > 1 {
            state = $2; local_addr = $5; peer_addr = $6; proc_info = $7;
            if (state == "ESTAB" && peer_addr ~ /:(4444|1337|8888|9001|6667)$/) {
                peer_ip = peer_addr;
                sub(/:[0-9]+$/, "", peer_ip);
                gsub(/^\[|\]$/, "", peer_ip);
                pid = "0";
                if (match(proc_info, /pid=([0-9]+)/, pm)) pid = pm[1];
                gsub(/\|/, ";", proc_info);
                printf "%s|%s|network|SUSPICIOUS_OUTBOUND|CRITICAL|system|%s|%s|Outbound connection established to suspicious port: %s -> %s (Proc: %s)\n",
                    ts, ht, peer_ip, pid, local_addr, peer_addr, proc_info;
            }
        }' >> "$out_file" || true
    fi

    # 3. Check for recently modified sensitive system files (last 60 minutes)
    local check_dirs="${SENSITIVE_DIRS:-/etc /var/spool/cron}"
    for dir in $check_dirs; do
        # Only scan system persistence directories here (skip /tmp /dev/shm /var/tmp for file mtime)
        [[ "$dir" == "/tmp" || "$dir" == "/dev/shm" || "$dir" == "/var/tmp" ]] && continue
        if [[ -d "$dir" ]] && command -v find >/dev/null 2>&1; then
            while IFS= read -r modified_file; do
                [[ -z "$modified_file" ]] && continue
                local mtime
                mtime="$(stat -c %Y "$modified_file" 2>/dev/null || date +%s)"
                local mtime_human
                mtime_human="$(date -d "@${mtime}" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo "$human_time")"
                printf "%s|%s|audit|FILE_MODIFIED|HIGH|root|local|0|Sensitive configuration file modified within last hour: %s\n" \
                    "$mtime" "$mtime_human" "$modified_file" >> "$out_file"
            done < <(find "$dir" -maxdepth 2 -type f \( -name "passwd" -o -name "shadow" -o -name "sudoers" -o -name "crontab" -o -name "authorized_keys" \) -mmin -60 2>/dev/null || true)
        fi
    done
}

# --- Ingest Offline Snapshot / Dump ---
# Ingests pre-recorded live state dump (for headless testing and offline grading)
collect_dump_state() {
    local state_file="$1"
    local out_file="$2"

    if [[ ! -f "$state_file" || ! -r "$state_file" ]]; then
        return 1
    fi

    log_debug "Ingesting simulated live state dump: $state_file"
    cat "$state_file" >> "$out_file"
}

# --- Unified Multi-Source Collector ---
# Ingests from all configured sources and consolidates into a single raw event buffer
collect_all_sources() {
    local auth_src="$1"
    local syslog_src="$2"
    local state_src="$3"
    local raw_output="$4"

    log_info "Initiating multi-source event collection..."

    # Clear previous buffer
    : > "$raw_output"

    local sources_active=0

    # Source 1: Auth
    if [[ -n "$auth_src" ]]; then
        if [[ -f "$auth_src" && -r "$auth_src" ]]; then
            collect_auth_events "$auth_src" "$raw_output"
            sources_active=$((sources_active + 1))
            log_info "-> Ingested Authentication log source: ${auth_src}"
        else
            log_warn "Authentication log source not found or unreadable: ${auth_src}"
        fi
    fi

    # Source 2: Syslog
    if [[ -n "$syslog_src" ]]; then
        if [[ -f "$syslog_src" && -r "$syslog_src" ]]; then
            collect_syslog_events "$syslog_src" "$raw_output"
            sources_active=$((sources_active + 1))
            log_info "-> Ingested System/Firewall log source: ${syslog_src}"
        else
            log_warn "System/Firewall log source not found or unreadable: ${syslog_src}"
        fi
    fi

    # Source 3: Live state or Dump
    if [[ -n "$state_src" ]]; then
        if [[ -f "$state_src" && -r "$state_src" ]]; then
            collect_dump_state "$state_src" "$raw_output"
            sources_active=$((sources_active + 1))
            log_info "-> Ingested Live State Dump source: ${state_src}"
        else
            log_warn "State dump source not found or unreadable: ${state_src}"
        fi
    elif [[ "${SKIP_LIVE_INSPECTION:-0}" -eq 0 ]]; then
        # If no offline state file specified and live inspection enabled, inspect live host
        collect_live_process_and_network "$raw_output"
        sources_active=$((sources_active + 1))
        log_info "-> Ingested Live Process/Network Host inspection"
    fi

    local total_lines
    total_lines="$(wc -l < "$raw_output" 2>/dev/null || echo "0")"
    log_success "Collection complete. Ingested ${total_lines} raw records across ${sources_active} event sources."
}
