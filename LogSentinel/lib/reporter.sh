#!/usr/bin/env bash
# ==============================================================================
# LOGSENTINEL: Incident Timeline Reconstruction & Reporting Engine
# Generates comprehensive incident artifacts:
# 1. High-impact colorized Terminal Dashboard
# 2. Structured Markdown Incident Report (.md)
# 3. Machine-readable JSON Export (.json)
# 4. Standard Plain-Text Alert Summary (.txt)
# Course: Linux & Shell Programming (CSET-213)
# ==============================================================================

# Source common utilities if not already loaded
if [[ -z "${COLOR_RESET+x}" ]]; then
    # shellcheck source=lib/common.sh
    source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
fi

# --- Helper: JSON String Escaper (handles quotes, backslashes, tabs, newlines, control chars) ---
json_escape() {
    awk 'BEGIN {
        RS = "^$";
        ORS = "";
        for (i = 0; i < 32; i++) {
            ctrl[sprintf("%c", i)] = sprintf("\\u%04x", i);
        }
        ctrl["\b"] = "\\b";
        ctrl["\f"] = "\\f";
        ctrl["\n"] = "\\n";
        ctrl["\r"] = "\\r";
        ctrl["\t"] = "\\t";
    }
    {
        line = $0;
        gsub(/\\/, "\\\\", line);
        gsub(/"/, "\\\"", line);
        n = length(line);
        for (i = 1; i <= n; i++) {
            ch = substr(line, i, 1);
            if (ch in ctrl) printf "%s", ctrl[ch];
            else printf "%s", ch;
        }
    }'
}

# --- Helper: Read .scored Metadata Safely ---
read_scored_metadata() {
    local scored_file="$1"
    inc_id="" ; pattern="" ; rule_id="" ; rule_name="" ; mitre_id=""
    primary_actor="" ; target_user="" ; time_span="0" ; event_sources=""
    base_weight="0" ; velocity_multiplier="1.00" ; root_multiplier="1.00"
    multi_source_multiplier="1.00" ; frequency_bonus="0"
    final_score="0" ; final_severity="LOW" ; description="" ; remediation=""

    local key val
    while IFS='=' read -r key val; do
        [[ "$key" == "---EVENTS---" ]] && break
        case "$key" in
            INCIDENT_ID)             inc_id="$val" ;;
            PATTERN)                 pattern="$val" ;;
            RULE_ID)                 rule_id="$val" ;;
            RULE_NAME)               rule_name="$val" ;;
            MITRE_ID)                mitre_id="$val" ;;
            PRIMARY_ACTOR)           primary_actor="$val" ;;
            TARGET_USER)             target_user="$val" ;;
            TIME_SPAN_SECONDS)       time_span="$val" ;;
            EVENT_SOURCES)           event_sources="$val" ;;
            BASE_WEIGHT)             base_weight="$val" ;;
            VELOCITY_MULTIPLIER)     velocity_multiplier="$val" ;;
            ROOT_MULTIPLIER)         root_multiplier="$val" ;;
            MULTI_SOURCE_MULTIPLIER) multi_source_multiplier="$val" ;;
            FREQUENCY_BONUS)         frequency_bonus="$val" ;;
            FINAL_SCORE)             final_score="$val" ;;
            FINAL_SEVERITY)          final_severity="$val" ;;
            DESCRIPTION)             description="$val" ;;
            REMEDIATION)             remediation="$val" ;;
        esac
    done < "$scored_file"
}

# --- Helper: Print Severity Badge ---
format_severity_badge() {
    local sev="$1"
    case "$sev" in
        CRITICAL) printf "${BG_RED} CRITICAL ${COLOR_RESET}" ;;
        HIGH)     printf "${COLOR_RED}${COLOR_BOLD}[HIGH]${COLOR_RESET}" ;;
        MEDIUM)   printf "${COLOR_YELLOW}${COLOR_BOLD}[MEDIUM]${COLOR_RESET}" ;;
        LOW)      printf "${COLOR_GREEN}${COLOR_BOLD}[LOW]${COLOR_RESET}" ;;
        *)        printf "[%s]" "$sev" ;;
    esac
}

# --- Helper: Plain Severity Text (for exact width calculation) ---
plain_severity_badge() {
    local sev="$1"
    case "$sev" in
        CRITICAL) printf " CRITICAL " ;;
        HIGH)     printf "[HIGH]" ;;
        MEDIUM)   printf "[MEDIUM]" ;;
        LOW)      printf "[LOW]" ;;
        *)        printf "[%s]" "$sev" ;;
    esac
}

# --- Helper: Print Fixed-Width Box Line (98 columns total, 94 inner chars) ---
print_box_line() {
    local text="$1"
    local max_w=94
    if [[ ${#text} -gt $max_w ]]; then
        text="${text:0:$((max_w - 3))}..."
    fi
    printf "║ %-94s ║\n" "$text"
}

# --- Generate Terminal Incident Summary Dashboard ---
render_terminal_dashboard() {
    local scored_file="$1"

    if [[ ! -f "$scored_file" ]]; then
        return 1
    fi

    local inc_id pattern rule_id rule_name mitre_id primary_actor target_user
    local time_span event_sources base_weight velocity_multiplier root_multiplier
    local multi_source_multiplier frequency_bonus final_score final_severity
    local description remediation
    read_scored_metadata "$scored_file"

    local sev_plain sev_colored sev_rest pad_len
    sev_plain="$(plain_severity_badge "$final_severity")"
    sev_colored="$(format_severity_badge "$final_severity")"
    sev_rest=" (${final_score}/100 Risk Score)"
    # Inner width is 94: "Severity             : " is 23 chars, leaving 71 chars for value
    pad_len=$(( 71 - ${#sev_plain} - ${#sev_rest} ))
    if [[ $pad_len -lt 0 ]]; then pad_len=0; fi
    local pad_str=""
    if [[ $pad_len -gt 0 ]]; then
        pad_str="$(printf "%*s" "$pad_len" "")"
    fi

    printf "\n"
    printf "${COLOR_BOLD}╔════════════════════════════════════════════════════════════════════════════════════════════════╗${COLOR_RESET}\n"
    printf "${COLOR_BOLD}║ LOGSENTINEL SECURITY INCIDENT REPORT: %-56s ║${COLOR_RESET}\n" "${inc_id:0:56}"
    printf "${COLOR_BOLD}╠════════════════════════════════════════════════════════════════════════════════════════════════╣${COLOR_RESET}\n"
    printf "║ %-20s : %s%s%s ║\n" "Severity" "$sev_colored" "$sev_rest" "$pad_str"
    print_box_line "$(printf "%-20s : %s" "Attack Pattern" "$pattern")"
    print_box_line "$(printf "%-20s : %s" "MITRE ATT&CK" "$mitre_id ($rule_name)")"
    print_box_line "$(printf "%-20s : %s" "Primary Actor" "$primary_actor")"
    print_box_line "$(printf "%-20s : %s" "Target Account" "$target_user")"
    print_box_line "$(printf "%-20s : %s" "Incident Duration" "${time_span} seconds")"
    printf "${COLOR_BOLD}╠────────────────────────────────────────────────────────────────────────────────────────────────╢${COLOR_RESET}\n"
    printf "║ ${COLOR_BOLD}%-94s${COLOR_RESET} ║\n" "RISK SCORE CALCULATION BREAKDOWN:"
    print_box_line "$(printf "  * %-30s : %s" "Base Rule Weight" "+${base_weight} pts (${rule_id})")"
    print_box_line "$(printf "  * %-30s : %s" "Temporal Velocity Multiplier" "${velocity_multiplier}x (Duration: ${time_span}s)")"
    print_box_line "$(printf "  * %-30s : %s" "Target Account Multiplier" "${root_multiplier}x (Target: ${target_user})")"
    print_box_line "$(printf "  * %-30s : %s" "Multi-Source Multiplier" "${multi_source_multiplier}x (Sources: ${event_sources})")"
    print_box_line "$(printf "  * %-30s : %s" "Frequency Bonus Points" "+${frequency_bonus} pts")"
    print_box_line "$(printf "  * %-30s : %s" "Final Computed Score" "${final_score} / 100 [${final_severity}]")"
    printf "${COLOR_BOLD}╠────────────────────────────────────────────────────────────────────────────────────────────────╢${COLOR_RESET}\n"
    printf "║ ${COLOR_BOLD}%-94s${COLOR_RESET} ║\n" "RECONSTRUCTED INCIDENT TIMELINE:"
    printf "${COLOR_BOLD}╠════════════╤═════════════════════╤═══════════════════╤════════════════╤════════════════════════╣${COLOR_RESET}\n"
    printf "${COLOR_BOLD}║ Step       │ Timestamp           │ Source / Type     │ Actor          │ Summary                ║${COLOR_RESET}\n"
    printf "${COLOR_BOLD}╟────────────┼─────────────────────┼───────────────────┼────────────────┼────────────────────────╢${COLOR_RESET}\n"

    local step=1 ep ht src ev_type sev usr ip pid det
    while IFS='|' read -r ep ht src ev_type sev usr ip pid det; do
        if [[ -n "$ep" && "$ep" != "---EVENTS---" ]]; then
            local short_src="${src:0:6}"
            local short_type="${ev_type:0:10}"
            local src_type="${short_src}/${short_type}"
            local short_usr="${usr:0:14}"
            local short_det="${det:0:22}"
            printf "║ #%-9d │ %-19s │ %-17s │ %-14s │ %-22s ║\n" \
                "$step" "${ht:0:19}" "$src_type" "$short_usr" "$short_det"
            step=$((step + 1))
        fi
    done < <(awk '/^---EVENTS---$/ { in_ev = 1; next } in_ev { print }' "$scored_file")

    printf "${COLOR_BOLD}╚════════════╧═════════════════════╧═══════════════════╧════════════════╧════════════════════════╝${COLOR_RESET}\n"
    printf "${COLOR_YELLOW}Recommended Remediation:${COLOR_RESET}\n"
    printf "  -> %s\n\n" "$remediation"
}

# --- Generate Markdown Incident Report ---
generate_markdown_report() {
    local scored_file="$1"
    local output_dir="${2:-${REPORTS_DIR:-./reports}}"

    mkdir -p "$output_dir"

    local inc_id pattern rule_id rule_name mitre_id primary_actor target_user
    local time_span event_sources base_weight velocity_multiplier root_multiplier
    local multi_source_multiplier frequency_bonus final_score final_severity
    local description remediation
    read_scored_metadata "$scored_file"

    local md_file="${output_dir}/${inc_id}.md"
    local mitre_url_path="${mitre_id//./\/}"

    {
        cat << EOF
# LogSentinel Security Incident Report
**Incident Identifier:** \`${inc_id}\`  
**Generated On:** $(date -u '+%Y-%m-%d %H:%M:%S UTC')  
**Framework Version:** 1.0 (Linux & Shell Programming CSET-213)  

---

## 1. Executive Summary

| Attribute | Assessment |
| :--- | :--- |
| **Incident Classification** | **${final_severity}** |
| **Calculated Risk Score** | **${final_score} / 100** |
| **Detected Attack Pattern** | \`${pattern}\` |
| **MITRE ATT&CK Technique** | [${mitre_id}](https://attack.mitre.org/techniques/${mitre_url_path}/) - ${rule_name} |
| **Primary Actor (Attacker)**| \`${primary_actor}\` |
| **Target User / Identity** | \`${target_user}\` |
| **Event Sources** | \`${event_sources}\` |
| **Total Attack Duration** | **${time_span} seconds** |

> **Pattern Description:**  
> ${description}

---

## 2. Explainable Risk Score Breakdown

LogSentinel uses an explainable weighted scoring formula:
\\[
\\text{Risk Score} = \\min\\left(100, \\text{Base Weight} \\times M_{\\text{velocity}} \\times M_{\\text{root}} \\times M_{\\text{multisource}} + \\text{Frequency Bonus}\\right)
\\]

| Factor | Value | Weight / Multiplier | Contribution |
| :--- | :--- | :--- | :--- |
| **Base Rule Weight** | Rule \`${rule_id}\` | \`${base_weight}\` points | Initial baseline score |
| **Temporal Velocity** | ${time_span} seconds elapsed | \`${velocity_multiplier}x\` | Rapid attack chain acceleration |
| **Target Account Criticality** | \`${target_user}\` | \`${root_multiplier}x\` | Critical privilege asset elevation |
| **Cross-Source Validation** | \`${event_sources}\` | \`${multi_source_multiplier}x\` | Higher correlation confidence |
| **Frequency Bonus** | Burst occurrences | \`+${frequency_bonus}\` points | Repeated attempt penalty |
| **Final Calibrated Score** | **${final_severity}** | **${final_score} / 100** | **Confirmed Incident** |

---

## 3. Reconstructed Incident Timeline

The chronological sequence of correlated Linux events contributing to this incident:

| Step | Timestamp | Source | Event Type | Actor / User | Source IP | Details |
| :---: | :--- | :---: | :--- | :---: | :---: | :--- |
EOF

        local step=1 ep ht src ev_type sev usr ip pid det
        while IFS='|' read -r ep ht src ev_type sev usr ip pid det; do
            if [[ -n "$ep" && "$ep" != "---EVENTS---" ]]; then
                local safe_det_md="${det//|/\\|}"
                printf "| %d | %s | \`%s\` | **%s** | \`%s\` | \`%s\` | %s |\n" \
                    "$step" "$ht" "$src" "$ev_type" "$usr" "$ip" "$safe_det_md"
                step=$((step + 1))
            fi
        done < <(awk '/^---EVENTS---$/ { in_ev = 1; next } in_ev { print }' "$scored_file")

        cat << EOF

---

## 4. Recommended Incident Response Runbook

1. **Immediate Containment:**
   - ${remediation}
2. **Access Revocation & Network Blocking:**
   - Review active sessions for \`${target_user}\` before terminating: \`who -u\`, \`ps -u ${target_user}\`.
   - If \`${primary_actor}\` is a remote IP, consider blocking via UFW: \`sudo ufw insert 1 deny from ${primary_actor} to any\`.
3. **Forensic Preservation:**
   - Preserve current \`/var/log/auth.log\`, \`/var/log/syslog\`, process memory, and temporary directory artifacts.
   - Run package integrity verification: \`debsums -c\` (Debian/Ubuntu) or \`rpm -Va\` (RHEL/Fedora).

---
*Report generated automatically by LogSentinel Framework (Bennett University CSET-213).*
EOF
    } > "$md_file"

    log_success "Generated Markdown incident report: ${md_file}"
}

# --- Generate Plain-Text Summary Report (.txt) ---
generate_text_report() {
    local scored_file="$1"
    local output_dir="${2:-${REPORTS_DIR:-./reports}}"

    mkdir -p "$output_dir"

    local inc_id pattern rule_id rule_name mitre_id primary_actor target_user
    local time_span event_sources base_weight velocity_multiplier root_multiplier
    local multi_source_multiplier frequency_bonus final_score final_severity
    local description remediation
    read_scored_metadata "$scored_file"

    local txt_file="${output_dir}/${inc_id}.txt"

    {
        printf "LOGSENTINEL INCIDENT SUMMARY: %s\n" "$inc_id"
        printf "========================================================================\n"
        printf "Generated At     : %s\n" "$(date -u '+%Y-%m-%d %H:%M:%S UTC')"
        printf "Severity / Score : %s (%s / 100)\n" "$final_severity" "$final_score"
        printf "Attack Pattern   : %s (%s)\n" "$pattern" "$rule_id"
        printf "MITRE ATT&CK     : %s (%s)\n" "$mitre_id" "$rule_name"
        printf "Primary Actor    : %s\n" "$primary_actor"
        printf "Target Account   : %s\n" "$target_user"
        printf "Event Sources    : %s\n" "$event_sources"
        printf "Duration         : %s seconds\n" "$time_span"
        printf "\nScoring Breakdown:\n"
        printf "  Base=%s | Velocity=%sx | Root=%sx | MultiSource=%sx | FreqBonus=+%s -> %s/100\n" \
            "$base_weight" "$velocity_multiplier" "$root_multiplier" "$multi_source_multiplier" "$frequency_bonus" "$final_score"
        printf "\nDescription:\n  %s\n" "$description"
        printf "\nTimeline:\n"
        local step=1 ep ht src ev_type sev usr ip pid det
        while IFS='|' read -r ep ht src ev_type sev usr ip pid det; do
            if [[ -n "$ep" && "$ep" != "---EVENTS---" ]]; then
                printf "  #%d [%s] %s/%s user=%s ip=%s pid=%s | %s\n" \
                    "$step" "$ht" "$src" "$ev_type" "$usr" "$ip" "$pid" "$det"
                step=$((step + 1))
            fi
        done < <(awk '/^---EVENTS---$/ { in_ev = 1; next } in_ev { print }' "$scored_file")
        printf "\nRemediation:\n  %s\n" "$remediation"
    } > "$txt_file"

    log_success "Generated plain-text incident report: ${txt_file}"
}

# --- Generate JSON Incident Export ---
generate_json_report() {
    local scored_file="$1"
    local output_dir="${2:-${REPORTS_DIR:-./reports}}"

    mkdir -p "$output_dir"

    local inc_id pattern rule_id rule_name mitre_id primary_actor target_user
    local time_span event_sources base_weight velocity_multiplier root_multiplier
    local multi_source_multiplier frequency_bonus final_score final_severity
    local description remediation
    read_scored_metadata "$scored_file"

    local json_file="${output_dir}/${inc_id}.json"

    local j_inc_id j_gen j_pattern j_rule_id j_rule_name j_mitre j_actor j_target j_desc j_rem
    j_inc_id="$(printf '%s' "$inc_id" | json_escape)"
    j_gen="$(date -u '+%Y-%m-%dT%H:%M:%SZ' | json_escape)"
    j_pattern="$(printf '%s' "$pattern" | json_escape)"
    j_rule_id="$(printf '%s' "$rule_id" | json_escape)"
    j_rule_name="$(printf '%s' "$rule_name" | json_escape)"
    j_mitre="$(printf '%s' "$mitre_id" | json_escape)"
    j_actor="$(printf '%s' "$primary_actor" | json_escape)"
    j_target="$(printf '%s' "$target_user" | json_escape)"
    j_desc="$(printf '%s' "$description" | json_escape)"
    j_rem="$(printf '%s' "$remediation" | json_escape)"
    local j_sev
    j_sev="$(printf '%s' "$final_severity" | json_escape)"

    # Build JSON array of event sources
    local sources_json="" src_tok first_src=1
    for src_tok in $event_sources; do
        local j_st
        j_st="$(printf '%s' "$src_tok" | json_escape)"
        if [[ $first_src -eq 0 ]]; then sources_json="${sources_json}, "; fi
        sources_json="${sources_json}\"${j_st}\""
        first_src=0
    done

    {
        printf '{\n'
        printf '  "schema_version": "1.0",\n'
        printf '  "incident_id": "%s",\n' "$j_inc_id"
        printf '  "generated_at": "%s",\n' "$j_gen"
        printf '  "pattern": "%s",\n' "$j_pattern"
        printf '  "rule_id": "%s",\n' "$j_rule_id"
        printf '  "rule_name": "%s",\n' "$j_rule_name"
        printf '  "mitre_attack_id": "%s",\n' "$j_mitre"
        printf '  "primary_actor": "%s",\n' "$j_actor"
        printf '  "target_user": "%s",\n' "$j_target"
        printf '  "duration_seconds": %s,\n' "${time_span:-0}"
        printf '  "risk_score": %s,\n' "${final_score:-0}"
        printf '  "severity": "%s",\n' "$j_sev"
        printf '  "event_sources": [%s],\n' "$sources_json"
        printf '  "score_breakdown": {\n'
        printf '    "base_weight": %s,\n' "${base_weight:-0}"
        printf '    "velocity_multiplier": %s,\n' "${velocity_multiplier:-1.00}"
        printf '    "root_multiplier": %s,\n' "${root_multiplier:-1.00}"
        printf '    "multi_source_multiplier": %s,\n' "${multi_source_multiplier:-1.00}"
        printf '    "frequency_bonus": %s\n' "${frequency_bonus:-0}"
        printf '  },\n'
        printf '  "description": "%s",\n' "$j_desc"
        printf '  "remediation": "%s",\n' "$j_rem"
        printf '  "timeline": [\n'

        local first=1 ep ht src ev_type sev usr ip pid det
        while IFS='|' read -r ep ht src ev_type sev usr ip pid det; do
            if [[ -n "$ep" && "$ep" != "---EVENTS---" ]]; then
                [[ "$ep" =~ ^[0-9]+$ ]] || ep=0
                local j_ht j_src j_type j_esev j_usr j_ip j_pid j_det
                j_ht="$(printf '%s' "$ht" | json_escape)"
                j_src="$(printf '%s' "$src" | json_escape)"
                j_type="$(printf '%s' "$ev_type" | json_escape)"
                j_esev="$(printf '%s' "$sev" | json_escape)"
                j_usr="$(printf '%s' "$usr" | json_escape)"
                j_ip="$(printf '%s' "$ip" | json_escape)"
                j_pid="$(printf '%s' "$pid" | json_escape)"
                j_det="$(printf '%s' "$det" | json_escape)"

                if [[ $first -eq 0 ]]; then printf ',\n'; fi
                printf '    {\n'
                printf '      "epoch": %s,\n' "$ep"
                printf '      "timestamp": "%s",\n' "$j_ht"
                printf '      "source": "%s",\n' "$j_src"
                printf '      "event_type": "%s",\n' "$j_type"
                printf '      "severity": "%s",\n' "$j_esev"
                printf '      "user": "%s",\n' "$j_usr"
                printf '      "src_ip": "%s",\n' "$j_ip"
                printf '      "pid": "%s",\n' "$j_pid"
                printf '      "details": "%s"\n' "$j_det"
                printf '    }'
                first=0
            fi
        done < <(awk '/^---EVENTS---$/ { in_ev = 1; next } in_ev { print }' "$scored_file")

        printf '\n  ]\n'
        printf '}\n'
    } > "$json_file"

    log_success "Generated JSON incident export: ${json_file}"
}

# --- Sync JSON Manifest & Dashboard Feed ---
sync_reports_manifest() {
    local output_dir="$1"
    local manifest_file="${output_dir}/reports_manifest.json"
    local json_files=()
    local jf

    while IFS= read -r jf; do
        [[ -n "$jf" ]] && json_files+=("$jf")
    done < <(find "$output_dir" -maxdepth 1 -type f -name "INC-*.json" 2>/dev/null | sort)

    {
        printf '{\n'
        printf '  "generated_at": "%s",\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
        printf '  "reports": [\n'
        local first=1 base
        for jf in "${json_files[@]+"${json_files[@]}"}"; do
            base="$(basename "$jf")"
            if [[ $first -eq 0 ]]; then printf ',\n'; fi
            printf '    "%s"' "$(printf '%s' "$base" | json_escape)"
            first=0
        done
        printf '\n  ]\n'
        printf '}\n'
    } > "$manifest_file"

    # Update web/generated_reports.js only when writing to the project's default reports directory
    local default_rep="${REPORTS_DIR:-${LOGSENTINEL_ROOT:-}/reports}"
    if [[ -n "${LOGSENTINEL_ROOT:-}" && -d "${LOGSENTINEL_ROOT}/web" ]]; then
        local abs_out abs_def
        abs_out="$(cd "$output_dir" 2>/dev/null && pwd || echo "$output_dir")"
        abs_def="$(cd "$default_rep" 2>/dev/null && pwd || echo "$default_rep")"
        if [[ "$abs_out" == "$abs_def" ]]; then
            local js_feed="${LOGSENTINEL_ROOT}/web/generated_reports.js"
            {
                printf '// Auto-generated by LogSentinel Bash reporting engine (lib/reporter.sh)\n'
                printf 'window.LOGSENTINEL_BASH_REPORTS = [\n'
                local first=1
                for jf in "${json_files[@]+"${json_files[@]}"}"; do
                    if [[ $first -eq 0 ]]; then printf ',\n'; fi
                    cat "$jf"
                    first=0
                done
                printf '\n];\n'
            } > "$js_feed"
        fi
    fi
}

# --- Helper: Resolve Report ID Collision in Output Directory ---
resolve_unique_incident_id() {
    local output_dir="$1"
    local base_inc_id="$2"
    local rule_id="$3"
    local actor="$4"
    local pattern="$5"

    local candidate_id="$base_inc_id"
    local prefix="${base_inc_id%-*}"
    local suffix=1
    if [[ "$base_inc_id" =~ -([0-9]+)$ ]]; then
        suffix=$((10#${BASH_REMATCH[1]}))
    fi

    while [[ -f "${output_dir}/${candidate_id}.scored" ]]; do
        local ex_rule="" ex_actor="" ex_pattern="" k v
        while IFS='=' read -r k v; do
            [[ "$k" == "---EVENTS---" ]] && break
            case "$k" in
                RULE_ID)       ex_rule="$v" ;;
                PRIMARY_ACTOR) ex_actor="$v" ;;
                PATTERN)       ex_pattern="$v" ;;
            esac
        done < "${output_dir}/${candidate_id}.scored"

        # If exact same incident signature (e.g. re-replaying same dataset), reuse ID cleanly
        if [[ "$ex_rule" == "$rule_id" && "$ex_actor" == "$actor" && "$ex_pattern" == "$pattern" && ! " ${BATCH_USED_IDS:-} " =~ " ${candidate_id} " ]]; then
            break
        fi

        suffix=$((suffix + 1))
        candidate_id="$(printf "%s-%03d" "$prefix" "$suffix")"
    done

    echo "$candidate_id"
}

# --- Batch Report Generator ---
generate_all_reports() {
    local candidate_dir="$1"
    local output_dir="${2:-${REPORTS_DIR:-./reports}}"
    local alert_thresh="${ALERT_THRESHOLD:-35}"

    mkdir -p "$output_dir"
    local reported=0
    local BATCH_USED_IDS=""

    while IFS= read -r scored_file; do
        if [[ -f "$scored_file" ]]; then
            local inc_id="" final_score="0" r_id="" p_actor="" pat=""
            local k v
            while IFS='=' read -r k v; do
                [[ "$k" == "---EVENTS---" ]] && break
                case "$k" in
                    INCIDENT_ID)   inc_id="$v" ;;
                    FINAL_SCORE)   final_score="$v" ;;
                    RULE_ID)       r_id="$v" ;;
                    PRIMARY_ACTOR) p_actor="$v" ;;
                    PATTERN)       pat="$v" ;;
                esac
            done < "$scored_file"

            [[ "$final_score" =~ ^[0-9]+$ ]] || final_score=0
            if [[ "$final_score" -ge "$alert_thresh" ]]; then
                local final_inc_id
                final_inc_id="$(resolve_unique_incident_id "$output_dir" "$inc_id" "$r_id" "$p_actor" "$pat")"
                BATCH_USED_IDS="${BATCH_USED_IDS} ${final_inc_id}"

                local dest_scored="${output_dir}/${final_inc_id}.scored"
                if [[ "$final_inc_id" != "$inc_id" ]]; then
                    awk -v new_id="$final_inc_id" '
                        BEGIN { in_ev = 0 }
                        /^---EVENTS---$/ { in_ev = 1; print; next }
                        !in_ev && /^INCIDENT_ID=/ { print "INCIDENT_ID=" new_id; next }
                        { print }
                    ' "$scored_file" > "$dest_scored"
                else
                    cp "$scored_file" "$dest_scored"
                fi

                render_terminal_dashboard "$dest_scored"
                if [[ "${GENERATE_MARKDOWN:-1}" -eq 1 ]]; then
                    generate_markdown_report "$dest_scored" "$output_dir"
                fi
                if [[ "${GENERATE_JSON:-1}" -eq 1 ]]; then
                    generate_json_report "$dest_scored" "$output_dir"
                fi
                if [[ "${GENERATE_TEXT:-1}" -eq 1 ]]; then
                    generate_text_report "$dest_scored" "$output_dir"
                fi
                reported=$((reported + 1))
            fi
        fi
    done < <(find "$candidate_dir" -name "*.scored" 2>/dev/null | sort)

    if [[ "${GENERATE_JSON:-1}" -eq 1 ]]; then
        sync_reports_manifest "$output_dir"
    fi

    if [[ $reported -eq 0 ]]; then
        printf "\n${COLOR_GREEN}${COLOR_BOLD}[OK] No security incidents exceeded alert threshold (Threshold: %s/100). System state normal.${COLOR_RESET}\n\n" "$alert_thresh"
    fi
}
