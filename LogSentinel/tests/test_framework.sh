#!/usr/bin/env bash
# ==============================================================================
# LOGSENTINEL: Test Automation & Assertion Framework
# Course: Linux & Shell Programming (CSET-213)
# ==============================================================================

# Colors
GREEN="\033[1;32m"
RED="\033[1;31m"
YELLOW="\033[1;33m"
CYAN="\033[1;36m"
BOLD="\033[1m"
RESET="\033[0m"

TESTS_RUN=0
TESTS_PASSED=0
TESTS_FAILED=0

test_start() {
    local name="$1"
    printf "${CYAN}[TEST CASE]${RESET} %-50s " "$name"
    TESTS_RUN=$((TESTS_RUN + 1))
}

test_pass() {
    local msg="${1:-PASS}"
    printf "${GREEN}[PASS]${RESET} %s\n" "$msg"
    TESTS_PASSED=$((TESTS_PASSED + 1))
}

test_fail() {
    local reason="$1"
    printf "${RED}[FAIL]${RESET} %s\n" "$reason"
    TESTS_FAILED=$((TESTS_FAILED + 1))
}

assert_equals() {
    local expected="$1"
    local actual="$2"
    local desc="$3"
    if [[ "$expected" == "$actual" ]]; then
        return 0
    else
        test_fail "Assertion failed for '${desc}': expected '${expected}', got '${actual}'"
        return 1
    fi
}

assert_gte() {
    local val="$1"
    local min="$2"
    local desc="$3"
    if [[ "$val" -ge "$min" ]]; then
        return 0
    else
        test_fail "Assertion failed for '${desc}': value ${val} < minimum required ${min}"
        return 1
    fi
}

assert_lt() {
    local val="$1"
    local max="$2"
    local desc="$3"
    if [[ "$val" -lt "$max" ]]; then
        return 0
    else
        test_fail "Assertion failed for '${desc}': value ${val} >= threshold ${max}"
        return 1
    fi
}

validate_json_file() {
    local json_file="$1"
    if [[ ! -f "$json_file" ]]; then
        test_fail "Missing JSON report file: ${json_file}"
        return 1
    fi
    if command -v python3 >/dev/null 2>&1; then
        if ! python3 -m json.tool "$json_file" >/dev/null 2>&1; then
            test_fail "Invalid JSON syntax in ${json_file}"
            return 1
        fi
    elif command -v jq >/dev/null 2>&1; then
        if ! jq empty "$json_file" >/dev/null 2>&1; then
            test_fail "Invalid JSON syntax in ${json_file}"
            return 1
        fi
    fi
    return 0
}

read_scored_field() {
    local scored_file="$1"
    local target_key="$2"
    awk -F'=' -v k="$target_key" '
        /^---EVENTS---$/ { exit }
        $1 == k { sub(/^[^=]*=/, ""); print; exit }
    ' "$scored_file"
}

finish_test_scenario() {
    if [[ "$TESTS_FAILED" -gt 0 ]]; then
        exit 1
    fi
    exit 0
}

record_test_metric() {
    local kind="$1"    # "baseline" or "attack"
    local rule_id="$2" # e.g. "RULE_001" or "NONE"
    local status="$3"  # "PASS" or "FAIL"
    if [[ -n "${LOGSENTINEL_TEST_METRICS_FILE:-}" ]]; then
        printf "%s|%s|%s\n" "$kind" "$rule_id" "$status" >> "$LOGSENTINEL_TEST_METRICS_FILE"
    fi
}

# Verify that all three report formats (.json, .md, .txt) + .scored exist for an incident,
# are valid, match the expected rule/severity/score/actor/target/evidence, and share one ID.
verify_incident_reports() {
    local rep_dir="$1"
    local inc_id="$2"
    local exp_rule="$3"
    local exp_pattern="$4"
    local exp_mitre="$5"
    local exp_severity="$6"
    local min_score="$7"
    local exp_actor="$8"
    local exp_target="$9"
    local min_events="${10}"
    local evidence_substr="${11}"

    local json_file="${rep_dir}/${inc_id}.json"
    local md_file="${rep_dir}/${inc_id}.md"
    local txt_file="${rep_dir}/${inc_id}.txt"
    local scored_file="${rep_dir}/${inc_id}.scored"

    local f
    for f in "$json_file" "$md_file" "$txt_file" "$scored_file"; do
        if [[ ! -f "$f" ]]; then
            test_fail "Missing expected report artifact: ${f}"
            return 1
        fi
    done

    # Validate JSON structure and exact fields via python3
    if command -v python3 >/dev/null 2>&1; then
        local py_err
        if ! py_err=$(python3 - "$json_file" "$inc_id" "$exp_rule" "$exp_pattern" "$exp_mitre" "$exp_severity" "$min_score" "$exp_actor" "$exp_target" "$min_events" "$evidence_substr" 2>&1 << 'PYEOF'
import json, sys

(
    json_path, inc_id, exp_rule, exp_pattern, exp_mitre,
    exp_sev, min_score, exp_actor, exp_target, min_events, evidence
) = sys.argv[1:]

with open(json_path, "r", encoding="utf-8") as fh:
    data = json.load(fh)

assert data.get("incident_id") == inc_id, f"incident_id={data.get('incident_id')} != {inc_id}"
assert data.get("rule_id") == exp_rule, f"rule_id={data.get('rule_id')} != {exp_rule}"
assert data.get("pattern") == exp_pattern, f"pattern={data.get('pattern')} != {exp_pattern}"
assert data.get("mitre_attack_id") == exp_mitre, f"mitre={data.get('mitre_attack_id')} != {exp_mitre}"
assert data.get("severity") == exp_sev, f"severity={data.get('severity')} != {exp_sev}"
score = int(data.get("risk_score", -1))
assert int(min_score) <= score <= 100, f"risk_score={score} not in [{min_score}, 100]"
if exp_actor:
    assert data.get("primary_actor") == exp_actor, f"primary_actor={data.get('primary_actor')} != {exp_actor}"
if exp_target:
    assert data.get("target_user") == exp_target, f"target_user={data.get('target_user')} != {exp_target}"

timeline = data.get("timeline", [])
assert isinstance(timeline, list) and len(timeline) >= int(min_events), f"timeline_len={len(timeline)} < {min_events}"
if evidence:
    joined = " ".join(json.dumps(ev) for ev in timeline)
    assert evidence in joined, f"evidence '{evidence}' not found in JSON timeline"
PYEOF
        ); then
            test_fail "JSON report validation failed for ${inc_id}: ${py_err}"
            return 1
        fi
    else
        validate_json_file "$json_file" || return 1
    fi

    # Verify Markdown report contents & consistency
    local tok
    for tok in "$inc_id" "$exp_rule" "$exp_pattern" "$exp_mitre" "$exp_severity"; do
        if ! grep -Fq "$tok" "$md_file"; then
            test_fail "Markdown report ${md_file} missing '${tok}'"
            return 1
        fi
        if ! grep -Fq "$tok" "$txt_file"; then
            test_fail "TXT report ${txt_file} missing '${tok}'"
            return 1
        fi
    done

    if [[ -n "$exp_actor" ]]; then
        grep -Fq "$exp_actor" "$md_file" || { test_fail "Markdown missing actor '${exp_actor}'"; return 1; }
        grep -Fq "$exp_actor" "$txt_file" || { test_fail "TXT missing actor '${exp_actor}'"; return 1; }
    fi

    if [[ -n "$evidence_substr" ]]; then
        grep -Fq "$evidence_substr" "$md_file" || { test_fail "Markdown missing evidence '${evidence_substr}'"; return 1; }
        grep -Fq "$evidence_substr" "$txt_file" || { test_fail "TXT missing evidence '${evidence_substr}'"; return 1; }
    fi

    return 0
}

verify_no_incident_reports() {
    local cand_dir="$1"
    local rep_dir="$2"
    local scored_cnt json_cnt md_cnt txt_cnt rep_scored_cnt
    scored_cnt=$(find "$cand_dir" -maxdepth 1 -name "*.scored" | wc -l)
    json_cnt=$(find "$rep_dir" -maxdepth 1 -name "INC-*.json" | wc -l)
    md_cnt=$(find "$rep_dir" -maxdepth 1 -name "INC-*.md" | wc -l)
    txt_cnt=$(find "$rep_dir" -maxdepth 1 -name "INC-*.txt" | wc -l)
    rep_scored_cnt=$(find "$rep_dir" -maxdepth 1 -name "INC-*.scored" | wc -l)

    if [[ "$scored_cnt" -ne 0 || "$json_cnt" -ne 0 || "$md_cnt" -ne 0 || "$txt_cnt" -ne 0 || "$rep_scored_cnt" -ne 0 ]]; then
        test_fail "Unexpected incident artifacts: cands=${scored_cnt}, json=${json_cnt}, md=${md_cnt}, txt=${txt_cnt}, scored=${rep_scored_cnt}"
        return 1
    fi
    return 0
}
