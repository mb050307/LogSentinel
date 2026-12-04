#!/usr/bin/env bash
# ==============================================================================
# LOGSENTINEL: Temporal Event Correlation Engine
# Correlates normalized security events across time, actor, source, and sequence:
# - Sliding temporal window (configurable, default 300s)
# - State-machine sequence tracking (Failures -> Success -> Privilege -> Persistence)
# - Entity aggregation (IP address, user account, process hierarchy)
# Course: Linux & Shell Programming (CSET-213)
# ==============================================================================

# Source common utilities if not already loaded
if [[ -z "${COLOR_RESET+x}" ]]; then
    # shellcheck source=lib/common.sh
    source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
fi

# --- Sliding-Window Temporal Correlator (AWK Engine) ---
correlate_events() {
    local normalized_file="$1"
    local incident_records_dir="$2"
    local window_seconds="${CORRELATION_WINDOW_SECONDS:-300}"
    local max_gap="${MAX_INCIDENT_GAP_SECONDS:-120}"
    local brute_threshold="${BRUTE_FORCE_THRESHOLD:-3}"
    local brute_window="${BRUTE_FORCE_WINDOW_SECONDS:-60}"
    local sudo_threshold="${SUDO_FAILURE_THRESHOLD:-2}"
    local fw_threshold="${FIREWALL_SPIKE_THRESHOLD:-5}"
    local fw_window="${FIREWALL_SPIKE_WINDOW_SECONDS:-60}"

    mkdir -p "$incident_records_dir"

    log_info "Executing temporal correlation engine (Window: ${window_seconds}s, Max Gap: ${max_gap}s)..."

    if [[ ! -f "$normalized_file" || ! -s "$normalized_file" ]]; then
        log_success "Correlation complete. Identified 0 candidate security incident(s)."
        return 0
    fi

    awk -F'|' -v outdir="$incident_records_dir" \
              -v window="$window_seconds" \
              -v max_gap="$max_gap" \
              -v bf_thresh="$brute_threshold" \
              -v bf_win="$brute_window" \
              -v sudo_thresh="$sudo_threshold" \
              -v fw_thresh="$fw_threshold" \
              -v fw_win="$fw_window" '
    BEGIN {
        incident_count = 0;
    }

    function write_candidate(inc_id, pattern, rule_id, actor, target, start_ep, end_ep, fail_cnt, ev_indices, ev_cnt,   inc_file, k) {
        inc_file = outdir "/" inc_id ".cand";
        print "INCIDENT_ID=" inc_id > inc_file;
        print "PATTERN=" pattern >> inc_file;
        print "RULE_ID=" rule_id >> inc_file;
        print "PRIMARY_ACTOR=" actor >> inc_file;
        print "TARGET_USER=" target >> inc_file;
        print "START_EPOCH=" start_ep >> inc_file;
        print "END_EPOCH=" end_ep >> inc_file;
        print "FAIL_COUNT=" fail_cnt >> inc_file;
        print "---EVENTS---" >> inc_file;
        for (k = 1; k <= ev_cnt; k++) {
            print ev_raw[ev_indices[k]] >> inc_file;
        }
        close(inc_file);
    }

    # Store all chronologically sorted events in memory array
    {
        n++;
        ev_epoch[n]    = $1 + 0;
        ev_human[n]    = $2;
        ev_source[n]   = $3;
        ev_type[n]     = $4;
        ev_sev[n]      = $5;
        ev_user[n]     = $6;
        ev_ip[n]       = $7;
        ev_pid[n]      = $8;
        ev_details[n]  = $9;
        ev_raw[n]      = $0;
        ev_valid[n]    = (ev_epoch[n] > 0 && ev_type[n] != "MALFORMED_EVENT") ? 1 : 0;
    }

    END {
        if (n == 0) {
            exit 0;
        }

        # -------------------------------------------------------------
        # PASS 1: SSH Brute-Force to Compromise (RULE_001)
        # Sequence: >= bf_thresh SSH_FAILED from IP followed by SSH_SUCCESS
        # -------------------------------------------------------------
        for (i = 1; i <= n; i++) {
            if (!ev_valid[i]) continue;
            if (!used_ssh[i] && ev_type[i] == "SSH_FAILED" && ev_ip[i] != "local" && ev_ip[i] != "unknown") {
                src_ip = ev_ip[i];
                fail_count = 1;
                delete chain;
                chain[1] = i;

                for (j = i + 1; j <= n; j++) {
                    if (!ev_valid[j]) continue;
                    if (ev_epoch[j] - ev_epoch[chain[fail_count]] > max_gap) break;
                    if (ev_epoch[j] - ev_epoch[i] > window) break;

                    if (!used_ssh[j] && ev_type[j] == "SSH_FAILED" && ev_ip[j] == src_ip) {
                        fail_count++;
                        chain[fail_count] = j;
                    }
                    else if (!used_ssh[j] && ev_type[j] == "SSH_SUCCESS" && ev_ip[j] == src_ip && fail_count >= bf_thresh) {
                        chain_len = fail_count + 1;
                        chain[chain_len] = j;
                        for (k = 1; k <= chain_len; k++) {
                            used_ssh[chain[k]] = 1;
                        }

                        incident_count++;
                        inc_id = sprintf("INC-%s-%03d", ev_epoch[i], incident_count);
                        write_candidate(inc_id, "SSH_BRUTE_FORCE_SUCCESS", "RULE_001",
                                        src_ip, ev_user[j], ev_epoch[i], ev_epoch[j], fail_count,
                                        chain, chain_len);
                        break;
                    }
                }
            }
        }

        # -------------------------------------------------------------
        # PASS 2: Privilege Escalation & Sudo Abuse (RULE_002)
        # Triggers on SUDO_VIOLATION or >= sudo_thresh SUDO_FAILED/SU_FAILED/PAM auth failures
        # -------------------------------------------------------------
        for (i = 1; i <= n; i++) {
            if (!ev_valid[i]) continue;
            if (!used_privesc[i] && (ev_type[i] == "SUDO_VIOLATION" || ev_type[i] == "SUDO_FAILED" ||
                                     ev_type[i] == "SU_FAILED" || ev_type[i] == "SUDO_AUTH_FAIL" ||
                                     ev_type[i] == "SU_AUTH_FAIL")) {
                usr = ev_user[i];
                if (usr == "" || usr == "unknown" || usr == "system") continue;

                # Gather forward cluster for this user within window/max_gap
                delete fwd_idx;
                fwd_cnt = 0;
                has_violation = 0;
                fail_cnt = 0;
                last_trig_ep = ev_epoch[i];

                for (j = i; j <= n; j++) {
                    if (!ev_valid[j]) continue;
                    if (ev_epoch[j] - ev_epoch[i] > window) break;
                    if (ev_epoch[j] - last_trig_ep > max_gap) break;

                    if (!used_privesc[j] && (ev_user[j] == usr) &&
                        (ev_type[j] == "SUDO_VIOLATION" || ev_type[j] == "SUDO_FAILED" ||
                         ev_type[j] == "SU_FAILED" || ev_type[j] == "SUDO_AUTH_FAIL" ||
                         ev_type[j] == "SU_AUTH_FAIL" || ev_type[j] == "SUDO_COMMAND")) {
                        fwd_cnt++;
                        fwd_idx[fwd_cnt] = j;
                        if (ev_type[j] == "SUDO_VIOLATION") {
                            has_violation = 1;
                            fail_cnt++;
                            last_trig_ep = ev_epoch[j];
                        } else if (ev_type[j] == "SUDO_FAILED" || ev_type[j] == "SU_FAILED" ||
                                   ev_type[j] == "SUDO_AUTH_FAIL" || ev_type[j] == "SU_AUTH_FAIL") {
                            fail_cnt++;
                            last_trig_ep = ev_epoch[j];
                        }
                    }
                }

                # Require either explicit sudoers violation or >= sudo_thresh failures
                if (!has_violation && fail_cnt < sudo_thresh) {
                    continue;
                }

                # Gather prior session/sudo context in chronological order
                delete back_idx;
                back_cnt = 0;
                for (b = 1; b < i; b++) {
                    if (!ev_valid[b] || used_privesc[b]) continue;
                    if (ev_epoch[i] - ev_epoch[b] <= max_gap && ev_user[b] == usr &&
                        (ev_type[b] == "SSH_SUCCESS" || ev_type[b] == "SESSION_EVENT" || ev_type[b] == "SUDO_COMMAND")) {
                        back_cnt++;
                        back_idx[back_cnt] = b;
                    }
                }

                delete chain;
                chain_len = 0;
                for (k = 1; k <= back_cnt; k++) {
                    chain_len++;
                    chain[chain_len] = back_idx[k];
                    used_privesc[back_idx[k]] = 1;
                }
                for (k = 1; k <= fwd_cnt; k++) {
                    chain_len++;
                    chain[chain_len] = fwd_idx[k];
                    used_privesc[fwd_idx[k]] = 1;
                }

                incident_count++;
                inc_id = sprintf("INC-%s-%03d", ev_epoch[i], incident_count);
                write_candidate(inc_id, "PRIVILEGE_ESCALATION_SUDO_ABUSE", "RULE_002",
                                usr, "root", ev_epoch[chain[1]], ev_epoch[chain[chain_len]], fail_cnt,
                                chain, chain_len);
            }
        }

        # -------------------------------------------------------------
        # PASS 3: Persistence & Sensitive File Tampering (RULE_003)
        # Groups FILE_MODIFIED events with matching actor session/sudo context
        # -------------------------------------------------------------
        for (i = 1; i <= n; i++) {
            if (!ev_valid[i]) continue;
            if (!used_filemod[i] && ev_type[i] == "FILE_MODIFIED") {
                # Find span of related FILE_MODIFIED events within window and max_gap
                last_mod_idx = i;
                last_mod_ep = ev_epoch[i];
                delete mod_paths;
                mod_path_cnt = 0;
                if (match(ev_details[i], /(\/[^ ;]+)/, mp)) {
                    mod_path_cnt++; mod_paths[mod_path_cnt] = mp[1];
                }

                for (j = i + 1; j <= n; j++) {
                    if (!ev_valid[j]) continue;
                    if (ev_epoch[j] - ev_epoch[i] > window) break;
                    if (ev_epoch[j] - last_mod_ep > max_gap) break;
                    if (!used_filemod[j] && ev_type[j] == "FILE_MODIFIED") {
                        last_mod_idx = j;
                        last_mod_ep = ev_epoch[j];
                        if (match(ev_details[j], /(\/[^ ;]+)/, mp)) {
                            mod_path_cnt++; mod_paths[mod_path_cnt] = mp[1];
                        }
                    }
                }

                # Determine primary actor:
                # 1) Prefer non-root/non-system user of a SUDO_COMMAND touching any modified path
                # 2) Fallback to most recent non-root/non-system SSH_SUCCESS/SESSION_EVENT/SUDO_COMMAND before FILE_MODIFIED
                actor = ev_user[i];
                found_actor = 0;
                for (k = last_mod_idx; k >= 1; k--) {
                    if (!ev_valid[k] || ev_epoch[k] < (ev_epoch[i] - window)) continue;
                    if (ev_type[k] == "SUDO_COMMAND" && ev_user[k] != "" && ev_user[k] != "root" && ev_user[k] != "system" && ev_user[k] != "unknown") {
                        for (p = 1; p <= mod_path_cnt; p++) {
                            if (index(ev_details[k], mod_paths[p]) > 0) {
                                actor = ev_user[k];
                                found_actor = 1;
                                break;
                            }
                        }
                        if (found_actor) break;
                    }
                }
                if (!found_actor) {
                    for (k = i - 1; k >= 1; k--) {
                        if (!ev_valid[k] || ev_epoch[i] - ev_epoch[k] > window) continue;
                        if ((ev_type[k] == "SUDO_COMMAND" || ev_type[k] == "SSH_SUCCESS" || ev_type[k] == "SESSION_EVENT") &&
                            ev_user[k] != "" && ev_user[k] != "root" && ev_user[k] != "system" && ev_user[k] != "unknown") {
                            actor = ev_user[k];
                            found_actor = 1;
                            break;
                        }
                    }
                }

                # Collect chronological context only for attributed actor + FILE_MODIFIED events
                delete chain;
                chain_len = 0;
                for (k = 1; k <= last_mod_idx; k++) {
                    if (!ev_valid[k]) continue;
                    if (ev_epoch[k] < (ev_epoch[i] - window)) continue;
                    if (ev_type[k] == "FILE_MODIFIED" && !used_filemod[k] && k >= i) {
                        chain_len++;
                        chain[chain_len] = k;
                        used_filemod[k] = 1;
                    } else if ((ev_type[k] == "SSH_SUCCESS" || ev_type[k] == "SESSION_EVENT" || ev_type[k] == "SUDO_COMMAND") &&
                               ev_user[k] == actor) {
                        chain_len++;
                        chain[chain_len] = k;
                    }
                }

                if (chain_len == 0) {
                    chain_len = 1;
                    chain[1] = i;
                    used_filemod[i] = 1;
                }

                incident_count++;
                inc_id = sprintf("INC-%s-%03d", ev_epoch[i], incident_count);
                write_candidate(inc_id, "PERSISTENCE_FILE_TAMPERING", "RULE_003",
                                actor, "root", ev_epoch[chain[1]], ev_epoch[chain[chain_len]], 0,
                                chain, chain_len);
            }
        }

        # -------------------------------------------------------------
        # PASS 4: Reverse Shell & Rogue Outbound Network (RULE_004)
        # Groups REVERSE_SHELL and SUSPICIOUS_OUTBOUND with matching C2/suspicious web/fw context
        # -------------------------------------------------------------
        for (i = 1; i <= n; i++) {
            if (!ev_valid[i]) continue;
            if (!used_revshell[i] && (ev_type[i] == "REVERSE_SHELL" || ev_type[i] == "SUSPICIOUS_OUTBOUND")) {
                actor = ev_user[i];
                last_rev_idx = i;

                # Scan forward within max_gap to group related REVERSE_SHELL / SUSPICIOUS_OUTBOUND
                for (j = i + 1; j <= n; j++) {
                    if (!ev_valid[j]) continue;
                    if (ev_epoch[j] - ev_epoch[i] > max_gap) break;
                    if (!used_revshell[j] && (ev_type[j] == "REVERSE_SHELL" || ev_type[j] == "SUSPICIOUS_OUTBOUND")) {
                        if (ev_user[j] == actor || (ev_pid[i] != "0" && ev_pid[j] == ev_pid[i]) || ev_user[j] == "system" || actor == "system") {
                            last_rev_idx = j;
                            if ((actor == "system" || actor == "unknown") && ev_user[j] != "system" && ev_user[j] != "unknown") {
                                actor = ev_user[j];
                            }
                        }
                    }
                }

                # Collect context IP if present in SUSPICIOUS_OUTBOUND
                c2_ip = "";
                for (k = i; k <= last_rev_idx; k++) {
                    if (ev_type[k] == "SUSPICIOUS_OUTBOUND" && ev_ip[k] != "local" && ev_ip[k] != "unknown") {
                        c2_ip = ev_ip[k];
                        break;
                    }
                }

                delete chain;
                chain_len = 0;
                for (k = 1; k <= last_rev_idx; k++) {
                    if (!ev_valid[k]) continue;
                    if (ev_epoch[i] - ev_epoch[k] > max_gap) continue;
                    if (!used_revshell[k] && (ev_type[k] == "REVERSE_SHELL" || ev_type[k] == "SUSPICIOUS_OUTBOUND")) {
                        if (k >= i && (ev_user[k] == actor || (ev_pid[i] != "0" && ev_pid[k] == ev_pid[i]) || ev_user[k] == "system" || (c2_ip != "" && ev_ip[k] == c2_ip))) {
                            chain_len++;
                            chain[chain_len] = k;
                            used_revshell[k] = 1;
                        }
                    } else if (ev_type[k] == "WEB_ACCESS" || ev_type[k] == "FIREWALL_BLOCK") {
                        if ((c2_ip != "" && ev_ip[k] == c2_ip) || (c2_ip == "" && ev_type[k] == "WEB_ACCESS" && ev_sev[k] != "INFO")) {
                            chain_len++;
                            chain[chain_len] = k;
                        }
                    }
                }

                if (chain_len == 0) {
                    chain_len = 1;
                    chain[1] = i;
                    used_revshell[i] = 1;
                }

                incident_count++;
                inc_id = sprintf("INC-%s-%03d", ev_epoch[i], incident_count);
                write_candidate(inc_id, "REVERSE_SHELL_ROGUE_BEACON", "RULE_004",
                                actor, actor, ev_epoch[chain[1]], ev_epoch[chain[chain_len]], 0,
                                chain, chain_len);
            }
        }

        # -------------------------------------------------------------
        # PASS 5: Repeated Auth Burst without Success (RULE_005)
        # -------------------------------------------------------------
        for (i = 1; i <= n; i++) {
            if (!ev_valid[i]) continue;
            if (!used_ssh[i] && !used_burst[i] && ev_type[i] == "SSH_FAILED" && ev_ip[i] != "local" && ev_ip[i] != "unknown") {
                src_ip = ev_ip[i];
                burst_count = 1;
                delete burst_chain;
                burst_chain[1] = i;

                for (j = i + 1; j <= n; j++) {
                    if (!ev_valid[j]) continue;
                    if (ev_epoch[j] - ev_epoch[i] > bf_win) break;
                    if (!used_ssh[j] && !used_burst[j] && ev_type[j] == "SSH_FAILED" && ev_ip[j] == src_ip) {
                        burst_count++;
                        burst_chain[burst_count] = j;
                    }
                }

                if (burst_count >= 5) {
                    for (k = 1; k <= burst_count; k++) {
                        used_burst[burst_chain[k]] = 1;
                    }
                    incident_count++;
                    inc_id = sprintf("INC-%s-%03d", ev_epoch[i], incident_count);
                    write_candidate(inc_id, "REPEATED_AUTH_BURST", "RULE_005",
                                    src_ip, "multiple", ev_epoch[i], ev_epoch[burst_chain[burst_count]], burst_count,
                                    burst_chain, burst_count);
                }
            }
        }

        # -------------------------------------------------------------
        # PASS 6: Suspicious Execution in Temporary Directories (RULE_006)
        # Triggers on SUSPICIOUS_EXEC or CRON_EXEC/SUDO_COMMAND running from /tmp, /dev/shm, /var/tmp
        # -------------------------------------------------------------
        for (i = 1; i <= n; i++) {
            if (!ev_valid[i]) continue;
            is_tmp_exec = 0;
            if (ev_type[i] == "SUSPICIOUS_EXEC") {
                is_tmp_exec = 1;
            } else if ((ev_type[i] == "CRON_EXEC" || ev_type[i] == "SUDO_COMMAND") &&
                       (ev_details[i] ~ /COMMAND=(\/tmp\/|\/dev\/shm\/|\/var\/tmp\/)/ ||
                        ev_details[i] ~ /CMD=(\/tmp\/|\/dev\/shm\/|\/var\/tmp\/)/ ||
                        ev_details[i] ~ /(COMMAND=|CMD=)([^ ]*\/)?(bash|sh|dash|zsh|python[0-9.]*|perl)[ ]+(\/tmp\/|\/dev\/shm\/|\/var\/tmp\/)/)) {
                is_tmp_exec = 1;
            }

            if (!used_tmp_exec[i] && is_tmp_exec) {
                usr = ev_user[i];
                delete chain;
                chain_len = 0;

                # Gather preceding session context for this user
                for (b = 1; b < i; b++) {
                    if (!ev_valid[b]) continue;
                    if (ev_epoch[i] - ev_epoch[b] <= max_gap && ev_user[b] == usr &&
                        (ev_type[b] == "SSH_SUCCESS" || ev_type[b] == "SESSION_EVENT")) {
                        chain_len++;
                        chain[chain_len] = b;
                    }
                }

                # Gather this and subsequent tmp executions by same user within window
                for (j = i; j <= n; j++) {
                    if (!ev_valid[j]) continue;
                    if (ev_epoch[j] - ev_epoch[i] > window) break;
                    j_tmp = 0;
                    if (ev_type[j] == "SUSPICIOUS_EXEC") j_tmp = 1;
                    else if ((ev_type[j] == "CRON_EXEC" || ev_type[j] == "SUDO_COMMAND") &&
                             (ev_details[j] ~ /COMMAND=(\/tmp\/|\/dev\/shm\/|\/var\/tmp\/)/ ||
                              ev_details[j] ~ /CMD=(\/tmp\/|\/dev\/shm\/|\/var\/tmp\/)/ ||
                              ev_details[j] ~ /(COMMAND=|CMD=)([^ ]*\/)?(bash|sh|dash|zsh|python[0-9.]*|perl)[ ]+(\/tmp\/|\/dev\/shm\/|\/var\/tmp\/)/)) j_tmp = 1;

                    if (!used_tmp_exec[j] && j_tmp && ev_user[j] == usr) {
                        chain_len++;
                        chain[chain_len] = j;
                        used_tmp_exec[j] = 1;
                    }
                }

                incident_count++;
                inc_id = sprintf("INC-%s-%03d", ev_epoch[i], incident_count);
                write_candidate(inc_id, "SUSPICIOUS_EXEC_IN_TMP", "RULE_006",
                                usr, usr, ev_epoch[chain[1]], ev_epoch[chain[chain_len]], 0,
                                chain, chain_len);
            }
        }

        # -------------------------------------------------------------
        # PASS 7: Firewall Drop Spike / Port Scan (RULE_007)
        # Triggers when >= fw_thresh FIREWALL_BLOCK events occur from one IP within fw_win
        # -------------------------------------------------------------
        for (i = 1; i <= n; i++) {
            if (!ev_valid[i]) continue;
            if (!used_fw[i] && ev_type[i] == "FIREWALL_BLOCK" && ev_ip[i] != "local" && ev_ip[i] != "unknown") {
                src_ip = ev_ip[i];
                drop_count = 1;
                delete fw_chain;
                fw_chain[1] = i;

                for (j = i + 1; j <= n; j++) {
                    if (!ev_valid[j]) continue;
                    if (ev_epoch[j] - ev_epoch[i] > fw_win) break;
                    if (!used_fw[j] && ev_type[j] == "FIREWALL_BLOCK" && ev_ip[j] == src_ip) {
                        drop_count++;
                        fw_chain[drop_count] = j;
                    }
                }

                if (drop_count >= fw_thresh) {
                    for (k = 1; k <= drop_count; k++) {
                        used_fw[fw_chain[k]] = 1;
                    }
                    incident_count++;
                    inc_id = sprintf("INC-%s-%03d", ev_epoch[i], incident_count);
                    write_candidate(inc_id, "FIREWALL_DROP_SPIKE", "RULE_007",
                                    src_ip, "system", ev_epoch[i], ev_epoch[fw_chain[drop_count]], drop_count,
                                    fw_chain, drop_count);
                }
            }
        }
    }' "$normalized_file"

    local total_cands
    total_cands=$(find "$incident_records_dir" -name "*.cand" 2>/dev/null | wc -l || echo "0")
    log_success "Correlation complete. Identified ${total_cands} candidate security incident(s)."
}
