#!/usr/bin/env bash
# ==============================================================================
# LOGSENTINEL TEST: Scenario 2 - SSH Brute-Force to Compromised Account
# Validates detection of dictionary attack followed by successful authentication.
# Expected Outcome: Incident detected, Score >= 80, MITRE T1110.001.
# ==============================================================================
set -euo pipefail

SCENARIO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TESTS_ROOT="$(cd "${SCENARIO_DIR}/.." && pwd)"
PROJECT_ROOT="$(cd "${TESTS_ROOT}/.." && pwd)"

source "${TESTS_ROOT}/test_framework.sh"
source "${PROJECT_ROOT}/config/logsentinel.conf"
source "${PROJECT_ROOT}/lib/common.sh"
source "${PROJECT_ROOT}/lib/collector.sh"
source "${PROJECT_ROOT}/lib/normalizer.sh"
source "${PROJECT_ROOT}/lib/correlator.sh"
source "${PROJECT_ROOT}/lib/scorer.sh"
source "${PROJECT_ROOT}/lib/reporter.sh"

export TZ=UTC
export SKIP_LIVE_INSPECTION=1

test_start "Scenario 2: SSH Brute-Force to Compromised Login"

TMP_ROOT="$(setup_temp_dir)"
TMP_DIR="$(mktemp -d "${TMP_ROOT}/scen2_XXXXXX")"
cleanup_scen() { clean_temp_dir "${TMP_DIR:-}"; }
trap cleanup_scen EXIT

SAMPLE_PATH="${PROJECT_ROOT}/samples/ssh_brute_force"
RAW_FILE="${TMP_DIR}/raw.log"
NORM_FILE="${TMP_DIR}/norm.log"
CAND_DIR="${TMP_DIR}/cands"
REP_DIR="${TMP_DIR}/reports"
mkdir -p "$CAND_DIR" "$REP_DIR"

collect_all_sources "${SAMPLE_PATH}/auth.log" "${SAMPLE_PATH}/syslog" "" "$RAW_FILE" >/dev/null 2>&1
normalize_raw_stream "$RAW_FILE" "$NORM_FILE" >/dev/null 2>&1
correlate_events "$NORM_FILE" "$CAND_DIR" >/dev/null 2>&1
score_all_candidates "$CAND_DIR" >/dev/null 2>&1
generate_all_reports "$CAND_DIR" "$REP_DIR" >/dev/null 2>&1

REPORT_JSON_COUNT=$(find "$REP_DIR" -maxdepth 1 -name "INC-*.json" | wc -l)
SCORED_COUNT=$(find "$CAND_DIR" -maxdepth 1 -name "*.scored" | wc -l)
if [[ "$SCORED_COUNT" -ne 1 || "$REPORT_JSON_COUNT" -ne 1 ]]; then
    record_test_metric "attack" "RULE_001" "FAIL"
    test_fail "Expected 1 incident report, got candidates=${SCORED_COUNT}, json_reports=${REPORT_JSON_COUNT}"
    finish_test_scenario
fi

JSON_FILE="$(find "$REP_DIR" -maxdepth 1 -name "INC-*.json" | head -n 1)"
INC_ID="$(basename "$JSON_FILE" .json)"
SCORED_FILE="${REP_DIR}/${INC_ID}.scored"
SPAN="$(read_scored_field "$SCORED_FILE" "TIME_SPAN_SECONDS")"
SCORE="$(read_scored_field "$SCORED_FILE" "FINAL_SCORE")"

if verify_incident_reports "$REP_DIR" "$INC_ID" "RULE_001" "SSH_BRUTE_FORCE_SUCCESS" "T1110.001" "CRITICAL" 85 "198.51.100.42" "sysadmin" 6 "SSH_SUCCESS" && [[ "$SPAN" -eq 22 ]]; then
    record_test_metric "attack" "RULE_001" "PASS"
    test_pass "(Detected SSH_BRUTE_FORCE_SUCCESS [RULE_001], Score: ${SCORE}/100 [CRITICAL], Span: ${SPAN}s, Attacker: 198.51.100.42)"
else
    record_test_metric "attack" "RULE_001" "FAIL"
    if [[ "$TESTS_FAILED" -eq 0 ]]; then
        test_fail "Unexpected duration span=${SPAN}s (expected 22s)"
    fi
fi

finish_test_scenario
