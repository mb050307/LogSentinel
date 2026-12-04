#!/usr/bin/env bash
# ==============================================================================
# LOGSENTINEL TEST: Scenario 1 - Normal Baseline Activity
# Validates false-positive resistance: standard SSH logins, benign sudo, cron.
# Expected Outcome: ZERO alerts, Max Risk Score < 35 (LOW).
# ==============================================================================
set -euo pipefail

SCENARIO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TESTS_ROOT="$(cd "${SCENARIO_DIR}/.." && pwd)"
PROJECT_ROOT="$(cd "${TESTS_ROOT}/.." && pwd)"

# Source framework and common tools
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

test_start "Scenario 1: Normal Baseline Activity (Zero False Positives)"

TMP_ROOT="$(setup_temp_dir)"
TMP_DIR="$(mktemp -d "${TMP_ROOT}/scen1_XXXXXX")"
cleanup_scen() { clean_temp_dir "${TMP_DIR:-}"; }
trap cleanup_scen EXIT

SAMPLE_PATH="${PROJECT_ROOT}/samples/normal_baseline"
RAW_FILE="${TMP_DIR}/raw.log"
NORM_FILE="${TMP_DIR}/norm.log"
CAND_DIR="${TMP_DIR}/cands"
REP_DIR="${TMP_DIR}/reports"
mkdir -p "$CAND_DIR" "$REP_DIR"

# Execute Pipeline
collect_all_sources "${SAMPLE_PATH}/auth.log" "${SAMPLE_PATH}/syslog" "${SAMPLE_PATH}/live_state.dump" "$RAW_FILE" >/dev/null 2>&1
normalize_raw_stream "$RAW_FILE" "$NORM_FILE" >/dev/null 2>&1
correlate_events "$NORM_FILE" "$CAND_DIR" >/dev/null 2>&1
score_all_candidates "$CAND_DIR" >/dev/null 2>&1
generate_all_reports "$CAND_DIR" "$REP_DIR" >/dev/null 2>&1

if verify_no_incident_reports "$CAND_DIR" "$REP_DIR"; then
    record_test_metric "baseline" "NONE" "PASS"
    test_pass "(0 candidates, 0 JSON/MD/TXT reports, Zero False Positives)"
else
    record_test_metric "baseline" "NONE" "FAIL"
fi

finish_test_scenario
