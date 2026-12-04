#!/usr/bin/env bash
# ==============================================================================
# LOGSENTINEL: Explainable Weighted Risk Scoring Engine
# Evaluates candidate incidents, applies contextual multipliers,
# and generates a fully transparent, itemized risk score calculation.
# Course: Linux & Shell Programming (CSET-213)
# ==============================================================================

# Source common utilities if not already loaded
if [[ -z "${COLOR_RESET+x}" ]]; then
    # shellcheck source=lib/common.sh
    source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
fi

# --- Lookup Rule Definition from rules.conf ---
lookup_rule() {
    local rule_id="$1"
    local rules_file="${CONFIG_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/config}/rules.conf"

    if [[ ! -f "$rules_file" ]]; then
        echo "UNKNOWN|Unknown Rule|50|MEDIUM|T1000|No description available|Investigate logs"
        return 0
    fi

    local match
    match="$(grep "^${rule_id}|" "$rules_file" | head -n 1 || true)"
    if [[ -n "$match" ]]; then
        echo "$match"
    else
        echo "${rule_id}|Custom Detection|50|MEDIUM|T1000|Custom pattern detected|Investigate logs"
    fi
}

# --- Calculate Weighted Risk Score for a Candidate Incident ---
# Writes evaluated score and breakdown to .scored file
score_incident() {
    local cand_file="$1"
    local scored_file="${cand_file%.cand}.scored"

    if [[ ! -f "$cand_file" ]]; then
        log_error "Candidate incident file not found: $cand_file"
        return 1
    fi

    # Read incident metadata safely (stop at ---EVENTS---)
    local inc_id="" pattern="" rule_id="" primary_actor="" target_user=""
    local start_epoch="0" end_epoch="0" fail_count="0"
    local key val
    while IFS='=' read -r key val; do
        [[ "$key" == "---EVENTS---" ]] && break
        case "$key" in
            INCIDENT_ID)   inc_id="$val" ;;
            PATTERN)       pattern="$val" ;;
            RULE_ID)       rule_id="$val" ;;
            PRIMARY_ACTOR) primary_actor="$val" ;;
            TARGET_USER)   target_user="$val" ;;
            START_EPOCH)   start_epoch="$val" ;;
            END_EPOCH)     end_epoch="$val" ;;
            FAIL_COUNT)    fail_count="$val" ;;
        esac
    done < "$cand_file"

    # Default fallbacks & numeric sanitization
    [[ "$start_epoch" =~ ^[0-9]+$ ]] || start_epoch=0
    [[ "$end_epoch" =~ ^[0-9]+$ ]] || end_epoch="$start_epoch"
    [[ "$fail_count" =~ ^[0-9]+$ ]] || fail_count=0
    local time_span=$((end_epoch - start_epoch))
    if [[ $time_span -lt 0 ]]; then time_span=0; fi

    # Fetch rule info: RULE_ID|RULE_NAME|BASE_WEIGHT|SEVERITY|MITRE_ID|DESCRIPTION|REMEDIATION
    local rule_info
    rule_info="$(lookup_rule "$rule_id")"
    local rule_name base_weight rule_sev mitre_id description remediation
    IFS='|' read -r _ rule_name base_weight rule_sev mitre_id description remediation <<< "$rule_info"

    [[ "$base_weight" =~ ^[0-9]+$ ]] || base_weight=50

    # Extract distinct event sources & event count safely via awk
    local distinct_sources source_count event_count
    distinct_sources="$(awk -F'|' '
        /^---EVENTS---$/ { in_ev = 1; next }
        in_ev && NF >= 3 && $3 != "" { seen[$3] = 1 }
        END {
            out = "";
            for (s in seen) out = (out == "" ? s : out " " s);
            print out;
        }' "$cand_file")"
    source_count="$(awk -F'|' '
        /^---EVENTS---$/ { in_ev = 1; next }
        in_ev && NF >= 3 && $3 != "" { seen[$3] = 1 }
        END { c = 0; for (s in seen) c++; print c }' "$cand_file")"
    event_count="$(awk '
        /^---EVENTS---$/ { in_ev = 1; next }
        in_ev && $0 != "" { c++ }
        END { print c + 0 }' "$cand_file")"

    # --- Compute Explainable Multipliers & Additions ---
    local velocity_window="${VELOCITY_WINDOW_SECONDS:-30}"
    local freq_base="${BRUTE_FORCE_THRESHOLD:-3}"
    local velocity_multiplier="1.00"
    local root_multiplier="1.00"
    local multi_source_multiplier="1.00"
    local frequency_bonus=0

    # 1. Temporal Velocity Factor (multi-event chain within <= VELOCITY_WINDOW_SECONDS, incl. sub-second bursts)
    if [[ $event_count -ge 2 && $time_span -ge 0 && $time_span -le $velocity_window ]]; then
        velocity_multiplier="${VELOCITY_MULTIPLIER:-1.25}"
    fi

    # 2. Targeted Account Factor
    if [[ "$target_user" == "root" ]]; then
        root_multiplier="${ROOT_TARGET_MULTIPLIER:-1.30}"
    fi

    # 3. Multi-Source Correlation Factor
    if [[ $source_count -gt 1 ]]; then
        multi_source_multiplier="${MULTI_SOURCE_MULTIPLIER:-1.20}"
    fi

    # 4. Frequency Bonus (extra failed/probing attempts beyond configured threshold)
    if [[ $fail_count -gt $freq_base ]]; then
        frequency_bonus=$(( (fail_count - freq_base) * 3 ))
        if [[ $frequency_bonus -gt 15 ]]; then frequency_bonus=15; fi
    fi

    # Calculate final score via AWK for floating point precision
    local final_score
    final_score=$(awk -v base="$base_weight" \
                      -v vm="$velocity_multiplier" \
                      -v rm="$root_multiplier" \
                      -v msm="$multi_source_multiplier" \
                      -v fb="$frequency_bonus" '
    BEGIN {
        raw = (base * vm * rm * msm) + fb;
        if (raw > 100) raw = 100;
        if (raw < 0) raw = 0;
        printf "%d", int(raw + 0.5);
    }')

    # Determine final severity tier
    local final_severity="LOW"
    if [[ $final_score -ge "${CRITICAL_THRESHOLD:-85}" ]]; then
        final_severity="CRITICAL"
    elif [[ $final_score -ge "${HIGH_THRESHOLD:-60}" ]]; then
        final_severity="HIGH"
    elif [[ $final_score -ge "${MEDIUM_THRESHOLD:-35}" ]]; then
        final_severity="MEDIUM"
    fi

    # Write output to .scored file
    {
        echo "INCIDENT_ID=${inc_id}"
        echo "PATTERN=${pattern}"
        echo "RULE_ID=${rule_id}"
        echo "RULE_NAME=${rule_name}"
        echo "MITRE_ID=${mitre_id}"
        echo "PRIMARY_ACTOR=${primary_actor}"
        echo "TARGET_USER=${target_user}"
        echo "TIME_SPAN_SECONDS=${time_span}"
        echo "EVENT_SOURCES=${distinct_sources}"
        echo "BASE_WEIGHT=${base_weight}"
        echo "VELOCITY_MULTIPLIER=${velocity_multiplier}"
        echo "ROOT_MULTIPLIER=${root_multiplier}"
        echo "MULTI_SOURCE_MULTIPLIER=${multi_source_multiplier}"
        echo "FREQUENCY_BONUS=${frequency_bonus}"
        echo "FINAL_SCORE=${final_score}"
        echo "FINAL_SEVERITY=${final_severity}"
        echo "DESCRIPTION=${description}"
        echo "REMEDIATION=${remediation}"
        echo "---EVENTS---"
        awk '/^---EVENTS---$/ { in_ev = 1; next } in_ev { print }' "$cand_file"
    } > "$scored_file"

    log_debug "Scored ${inc_id}: ${final_score}/100 (${final_severity}) [Base: ${base_weight}, Span: ${time_span}s]"
}

# --- Batch Scorer ---
score_all_candidates() {
    local candidate_dir="$1"
    local scored_count=0

    log_info "Evaluating risk scores and explainable weight matrices..."

    while IFS= read -r cand_file; do
        if [[ -f "$cand_file" ]]; then
            score_incident "$cand_file"
            scored_count=$((scored_count + 1))
        fi
    done < <(find "$candidate_dir" -name "*.cand" 2>/dev/null)

    log_success "Risk evaluation complete. Scored ${scored_count} incident candidate(s)."
}
