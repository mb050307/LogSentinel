#!/usr/bin/env bash
# ==============================================================================
# LOGSENTINEL: Normalization Engine
# Converts heterogeneous Linux log formats (syslog, auth.log, audit, live state)
# into a uniform, pipe-delimited schema:
# EPOCH_TIMESTAMP|TIMESTAMP_HUMAN|SOURCE|EVENT_TYPE|SEVERITY|USER|SRC_IP|PID|DETAILS
# Course: Linux & Shell Programming (CSET-213)
# ==============================================================================

# Source common utilities if not already loaded
if [[ -z "${COLOR_RESET+x}" ]]; then
    # shellcheck source=lib/common.sh
    source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
fi

# --- AWK Normalizer Script ---
# Stream parses log lines and outputs uniform 9-field schema:
# EPOCH_TIMESTAMP|TIMESTAMP_HUMAN|SOURCE|EVENT_TYPE|SEVERITY|USER|SRC_IP|PID|DETAILS
normalize_raw_stream() {
    local raw_input="$1"
    local normalized_output="$2"
    local current_year
    current_year="$(date +%Y 2>/dev/null || echo "2026")"

    log_info "Normalizing heterogeneous event streams..."

    if [[ ! -f "$raw_input" || ! -s "$raw_input" ]]; then
        : > "$normalized_output"
        log_success "Normalization complete. Formatted 0 events into standardized schema."
        return 0
    fi

    awk -v ref_year="$current_year" '
    BEGIN {
        months["Jan"]=1; months["Feb"]=2; months["Mar"]=3; months["Apr"]=4;
        months["May"]=5; months["Jun"]=6; months["Jul"]=7; months["Aug"]=8;
        months["Sep"]=9; months["Oct"]=10; months["Nov"]=11; months["Dec"]=12;
        if (ref_year !~ /^[0-9]{4}$/) ref_year = 2026;
    }

    function syslog_to_epoch(mon_str, day_str, time_str,   m, d, h, mn, s, tparts, tstr, val) {
        if (!(mon_str in months)) return -1;
        m = months[mon_str];
        if (day_str !~ /^[0-9]+$/ || split(time_str, tparts, ":") != 3) return -1;
        d = day_str + 0;
        if (tparts[1] !~ /^[0-9]+$/ || tparts[2] !~ /^[0-9]+$/ || tparts[3] !~ /^[0-9]+$/) return -1;
        h = tparts[1] + 0;
        mn = tparts[2] + 0;
        s = tparts[3] + 0;

        if (d < 1 || d > 31 || h < 0 || h > 23 || mn < 0 || mn > 59 || s < 0 || s > 59) {
            return -1;
        }

        tstr = sprintf("%04d %02d %02d %02d %02d %02d", ref_year, m, d, h, mn, s);
        val = mktime(tstr);
        if (val >= 0 && strftime("%m %d", val) == sprintf("%02d %02d", m, d)) {
            return val;
        }
        return -1;
    }

    function iso_to_epoch(yr, mo, dy, hr, mn, sc, is_utc,   y, m, d, h, n, s, tstr, val, chk) {
        y = yr + 0; m = mo + 0; d = dy + 0; h = hr + 0; n = mn + 0; s = sc + 0;
        if (m < 1 || m > 12 || d < 1 || d > 31 || h < 0 || h > 23 || n < 0 || n > 59 || s < 0 || s > 59) {
            return -1;
        }
        tstr = sprintf("%04d %02d %02d %02d %02d %02d", y, m, d, h, n, s);
        val = is_utc ? mktime(tstr, 1) : mktime(tstr);
        if (val >= 0) {
            chk = is_utc ? strftime("%Y-%m-%d", val, 1) : strftime("%Y-%m-%d", val);
            if (chk == sprintf("%04d-%02d-%02d", y, m, d)) {
                return val;
            }
        }
        return -1;
    }

    function clean(str) {
        gsub(/[\r\n]/, "", str);
        gsub(/\|/, ";", str);
        gsub(/^[ \t]+|[ \t]+$/, "", str);
        return str;
    }

    function emit(ep, ht, src, ev_type, sev, usr, ip, pid, det) {
        if (usr == "") usr = "unknown";
        if (ip == "") ip = "local";
        if (pid == "") pid = "0";
        if (src == "") src = "generic";
        if (ev_type == "") ev_type = "GENERIC_EVENT";
        if (sev == "") sev = "INFO";
        printf "%s|%s|%s|%s|%s|%s|%s|%s|%s\n",
            clean(ep), clean(ht), clean(src), clean(ev_type), clean(sev), clean(usr), clean(ip), clean(pid), clean(det);
    }

    function classify_syslog_body(epoch, human_time, line,   arr, pid, user, ip, method, cmd, target, actor, dpt, proto, sev) {
        # --- SSH Failed Password / Invalid User ---
        if (line ~ /sshd(-session)?\[[0-9]+\]: Failed (password|keyboard-interactive(\/pam)?|publickey)/) {
            pid = "0";
            if (match(line, /sshd(-session)?\[([0-9]+)\]/, arr)) pid = arr[2];
            user = "unknown";
            if (match(line, /for (invalid user )?([^ ]+)/, arr)) user = arr[2];
            ip = "unknown";
            if (match(line, /from ([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+|[0-9a-fA-F:]+)/, arr)) ip = arr[1];
            emit(epoch, human_time, "auth", "SSH_FAILED", "WARNING", user, ip, pid, "Failed SSH password attempt for user " user " from " ip);
            return 1;
        }

        if (line ~ /sshd(-session)?\[[0-9]+\]: Invalid user /) {
            pid = "0";
            if (match(line, /sshd(-session)?\[([0-9]+)\]/, arr)) pid = arr[2];
            user = "unknown";
            if (match(line, /Invalid user ([^ ]+)/, arr)) user = arr[1];
            ip = "unknown";
            if (match(line, /from ([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+|[0-9a-fA-F:]+)/, arr)) ip = arr[1];
            emit(epoch, human_time, "auth", "SSH_FAILED", "WARNING", user, ip, pid, "Invalid SSH user attempt for user " user " from " ip);
            return 1;
        }

        # --- SSH Accepted Password / Public Key ---
        if (line ~ /sshd(-session)?\[[0-9]+\]: Accepted (password|publickey|keyboard-interactive(\/pam)?)/) {
            pid = "0";
            if (match(line, /sshd(-session)?\[([0-9]+)\]/, arr)) pid = arr[2];
            user = "unknown";
            if (match(line, /for ([^ ]+)/, arr)) user = arr[1];
            ip = "unknown";
            if (match(line, /from ([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+|[0-9a-fA-F:]+)/, arr)) ip = arr[1];
            method = (line ~ /publickey/) ? "publickey" : ((line ~ /keyboard-interactive/) ? "keyboard-interactive" : "password");
            emit(epoch, human_time, "auth", "SSH_SUCCESS", "INFO", user, ip, pid, "Successful SSH login via " method " for user " user " from " ip);
            return 1;
        }

        # --- Sudo User Not in Sudoers / Violation ---
        if (line ~ /sudo(\[[0-9]+\])?:.*user NOT in sudoers/) {
            pid = "sudo";
            if (match(line, /sudo\[([0-9]+)\]/, arr)) pid = arr[1];
            user = "unknown";
            if (match(line, /sudo(\[[0-9]+\])?:[ ]*([^ :;]+)/, arr)) user = arr[2];
            cmd = "unknown";
            if (match(line, /COMMAND=(.*)$/, arr)) cmd = arr[1];
            emit(epoch, human_time, "auth", "SUDO_VIOLATION", "HIGH", user, "local", pid, "Unauthorized privilege escalation attempt: user " user " NOT in sudoers (COMMAND=" cmd ")");
            return 1;
        }

        # --- Sudo Incorrect Password / Failure ---
        if (line ~ /sudo(\[[0-9]+\])?:.*incorrect password attempt/) {
            pid = "sudo";
            if (match(line, /sudo\[([0-9]+)\]/, arr)) pid = arr[1];
            user = "unknown";
            if (match(line, /sudo(\[[0-9]+\])?:[ ]*([^ :;]+)/, arr)) user = arr[2];
            cmd = "unknown";
            if (match(line, /COMMAND=(.*)$/, arr)) cmd = arr[1];
            emit(epoch, human_time, "auth", "SUDO_FAILED", "WARNING", user, "local", pid, "Failed sudo authentication attempt by " user ": COMMAND=" cmd);
            return 1;
        }

        # --- PAM Sudo Authentication Failure ---
        if (line ~ /sudo(\[[0-9]+\])?:.*pam_unix\(sudo:auth\): authentication failure/) {
            pid = "sudo";
            if (match(line, /sudo\[([0-9]+)\]/, arr)) pid = arr[1];
            user = "unknown";
            if (match(line, /ruser=([^ ]+)/, arr)) user = arr[1];
            else if (match(line, /user=([^ ]+)/, arr)) user = arr[1];
            emit(epoch, human_time, "syslog", "SUDO_AUTH_FAIL", "WARNING", user, "local", pid, "PAM sudo authentication failure for user " user);
            return 1;
        }

        # --- Sudo Command Execution ---
        if (line ~ /sudo(\[[0-9]+\])?:.*COMMAND=/) {
            pid = "sudo";
            if (match(line, /sudo\[([0-9]+)\]/, arr)) pid = arr[1];
            user = "unknown";
            if (match(line, /sudo(\[[0-9]+\])?:[ ]*([^ :;]+)/, arr)) user = arr[2];
            cmd = "unknown";
            if (match(line, /COMMAND=(.*)$/, arr)) cmd = arr[1];
            emit(epoch, human_time, "auth", "SUDO_COMMAND", "NOTICE", user, "local", pid, "Privileged sudo command executed by " user ": COMMAND=" cmd);
            return 1;
        }

        # --- SU Failure ---
        if (line ~ /su(\[[0-9]+\])?:.*FAILED SU/) {
            pid = "su";
            if (match(line, /su\[([0-9]+)\]/, arr)) pid = arr[1];
            target = "root";
            actor = "unknown";
            if (match(line, /FAILED SU \(to ([^)]+)\)[ ]+([^ ]+)/, arr)) {
                target = arr[1];
                actor = arr[2];
            }
            emit(epoch, human_time, "auth", "SU_FAILED", "HIGH", actor, "local", pid, "Failed su attempt by user " actor " attempting to become " target);
            return 1;
        }

        # --- PAM SU Authentication Failure ---
        if (line ~ /su(\[[0-9]+\])?:.*pam_unix\(su:auth\): authentication failure/) {
            pid = "su";
            if (match(line, /su\[([0-9]+)\]/, arr)) pid = arr[1];
            actor = "unknown";
            if (match(line, /ruser=([^ ]+)/, arr)) actor = arr[1];
            else if (match(line, /user=([^ ]+)/, arr)) actor = arr[1];
            target = "root";
            if (match(line, /user=([^ ]+)/, arr)) target = arr[1];
            emit(epoch, human_time, "syslog", "SU_AUTH_FAIL", "WARNING", actor, "local", pid, "PAM su authentication failure for user " actor " targeting " target);
            return 1;
        }

        # --- User/Account Management ---
        if (line ~ /(useradd|usermod|groupadd|passwd)(\[[0-9]+\])?:/) {
            pid = "0";
            if (match(line, /\[([0-9]+)\]:/, arr)) pid = arr[1];
            user = "root";
            if (match(line, /name=([^ ,]+)/, arr)) user = arr[1];
            else if (match(line, /for ([^ ,]+)/, arr)) user = arr[1];
            emit(epoch, human_time, "auth", "ACCOUNT_MOD", "NOTICE", user, "local", pid, line);
            return 1;
        }

        # --- Systemd-logind Session Events ---
        if (line ~ /systemd-logind\[[0-9]+\]:/) {
            pid = "0";
            if (match(line, /systemd-logind\[([0-9]+)\]/, arr)) pid = arr[1];
            user = "system";
            if (match(line, /of user ([^ .]+)/, arr)) user = arr[1];
            emit(epoch, human_time, "auth", "SESSION_EVENT", "INFO", user, "local", pid, line);
            return 1;
        }

        # --- Firewall (UFW / iptables / nftables) Block / Drop ---
        if (line ~ /\[UFW (BLOCK|AUDIT)\]/ || line ~ /(iptables|nftables).*(DROP|REJECT)/) {
            ip = "unknown";
            if (match(line, /SRC=([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+|[0-9a-fA-F:]+)/, arr)) ip = arr[1];
            dpt = "0";
            if (match(line, /DPT=([0-9]+)/, arr)) dpt = arr[1];
            proto = "TCP";
            if (match(line, /PROTO=([A-Za-z]+)/, arr)) proto = arr[1];
            emit(epoch, human_time, "syslog", "FIREWALL_BLOCK", "INFO", "system", ip, "0", "Firewall dropped inbound packet from " ip " targeting port " dpt " (" proto ")");
            return 1;
        }

        # --- Cron Execution ---
        if (line ~ /CRON\[[0-9]+\]: \(/) {
            pid = "cron";
            if (match(line, /CRON\[([0-9]+)\]/, arr)) pid = arr[1];
            user = "unknown";
            if (match(line, /CRON\[[0-9]+\]: \(([^)]+)\)/, arr)) user = arr[1];
            cmd = "unknown";
            if (match(line, /CMD \((.*)\)$/, arr)) cmd = arr[1];
            emit(epoch, human_time, "syslog", "CRON_EXEC", "INFO", user, "local", pid, "Scheduled cron task executed for user " user ": CMD=" cmd);
            return 1;
        }

        # --- Web Server Events (Nginx / Apache / httpd) ---
        if (line ~ /^(nginx|apache2|httpd|php-fpm)(\[[0-9]+\])?:/) {
            pid = "0";
            if (match(line, /\[([0-9]+)\]:/, arr)) pid = arr[1];
            ip = "local";
            if (match(line, /client:? ([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)/, arr)) ip = arr[1];
            else if (match(line, /: ([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)/, arr)) ip = arr[1];
            sev = (line ~ /(POST |\.php|upload|shell|cmd=|40[134]|50[0-3]|\[error\])/) ? "WARNING" : "INFO";
            emit(epoch, human_time, "syslog", "WEB_ACCESS", sev, "www-data", ip, pid, line);
            return 1;
        }

        # --- General Syslog Catch-all ---
        emit(epoch, human_time, "syslog", "SYSTEM_EVENT", "INFO", "system", "local", "0", line);
        return 1;
    }

    {
        raw_line = $0;
        gsub(/[\r\n]/, "", raw_line);

        # Skip empty lines and comments
        if (raw_line ~ /^[ \t]*$/ || raw_line ~ /^[ \t]*#/) {
            next;
        }

        # -------------------------------------------------------------
        # 1. Check if line is ALREADY normalized (>= 9 pipe-delimited fields)
        # -------------------------------------------------------------
        npipe = split(raw_line, pf, "|");
        if (npipe >= 9 && pf[1] ~ /^[ \t]*[0-9]{9,12}[ \t]*$/) {
            details = clean(pf[9]);
            for (pi = 10; pi <= npipe; pi++) {
                details = details "; " clean(pf[pi]);
            }
            emit(pf[1], pf[2], pf[3], pf[4], pf[5], pf[6], pf[7], pf[8], details);
            next;
        }

        # -------------------------------------------------------------
        # 2. Parse Standard Linux BSD Syslog / Auth.log lines
        # Example: Sep 20 14:15:22 hostname sshd[1234]: Failed password...
        # -------------------------------------------------------------
        if (raw_line ~ /^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[ ]+[0-9]{1,2}[ ]+[0-9]{2}:[0-9]{2}:[0-9]{2}[ ]+/) {
            mon = $1;
            day = $2;
            tm = $3;
            epoch = syslog_to_epoch(mon, day, tm);
            if (epoch < 0) {
                emit(0, "INVALID_TIMESTAMP", "syslog", "MALFORMED_EVENT", "INFO", "unknown", "local", "0", raw_line);
                next;
            }
            human_time = sprintf("%04d-%02d-%02d %s", ref_year, months[mon], day + 0, tm);

            body = raw_line;
            sub(/^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[ ]+[0-9]{1,2}[ ]+[0-9]{2}:[0-9]{2}:[0-9]{2}[ ]+/, "", body);
            # Strip hostname token if followed by service message
            if (body ~ /^[a-zA-Z0-9_.-]+[ ]+/) {
                sub(/^[a-zA-Z0-9_.-]+[ ]+/, "", body);
            }

            classify_syslog_body(epoch, human_time, body);
            next;
        }

        # -------------------------------------------------------------
        # 3. Parse ISO-8601 / RFC 5424 timestamp lines
        # Example: 2026-09-20T14:15:22Z hostname sshd[1234]: ...
        # -------------------------------------------------------------
        if (match(raw_line, /^([0-9]{4})-([0-9]{2})-([0-9]{2})[T ]([0-9]{2}):([0-9]{2}):([0-9]{2})(\.[0-9]+)?(Z|[+-][0-9]{2}:?[0-9]{2})?[ ]+(.*)$/, iso)) {
            is_utc = (iso[8] == "Z") ? 1 : 0;
            epoch = iso_to_epoch(iso[1], iso[2], iso[3], iso[4], iso[5], iso[6], is_utc);
            if (epoch < 0) {
                emit(0, "INVALID_TIMESTAMP", "syslog", "MALFORMED_EVENT", "INFO", "unknown", "local", "0", raw_line);
                next;
            }
            human_time = sprintf("%s-%s-%s %s:%s:%s", iso[1], iso[2], iso[3], iso[4], iso[5], iso[6]);
            body = iso[9];
            if (body ~ /^[a-zA-Z0-9_.-]+[ ]+/) {
                sub(/^[a-zA-Z0-9_.-]+[ ]+/, "", body);
            }
            classify_syslog_body(epoch, human_time, body);
            next;
        }

        # -------------------------------------------------------------
        # 4. Safe fallback for unparseable / missing-timestamp lines
        # Do NOT fabricate current wall-clock time for timeless/malformed lines.
        # -------------------------------------------------------------
        emit(0, "INVALID_TIMESTAMP", "generic", "MALFORMED_EVENT", "INFO", "unknown", "local", "0", raw_line);
    }' "$raw_input" | sort -t'|' -k1,1n > "$normalized_output"

    local norm_count
    norm_count="$(wc -l < "$normalized_output" 2>/dev/null || echo "0")"
    log_success "Normalization complete. Formatted ${norm_count} events into standardized schema."
}
