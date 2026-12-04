#!/usr/bin/env bash
# ==============================================================================
# LOGSENTINEL: Automated Test Suite Runner (Controlled Scenario & Rule Suites)
# Course: Linux & Shell Programming (CSET-213)
# ==============================================================================
set -euo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${TESTS_DIR}/.." && pwd)"

# Source test framework
source "${TESTS_DIR}/test_framework.sh"
source "${PROJECT_ROOT}/lib/common.sh"

SCENARIO_SCRIPTS=(
    "${TESTS_DIR}/scenarios/scenario1_normal_baseline.sh"
    "${TESTS_DIR}/scenarios/scenario2_ssh_brute_force.sh"
    "${TESTS_DIR}/scenarios/scenario3_privilege_escalation.sh"
    "${TESTS_DIR}/scenarios/scenario4_persistence_tampering.sh"
    "${TESTS_DIR}/scenarios/scenario5_reverse_shell.sh"
    "${TESTS_DIR}/scenarios/scenario6_rules_and_edge_cases.sh"
)

print_banner

printf "${COLOR_BOLD}========================================================================${COLOR_RESET}\n"
printf "${COLOR_BOLD} RUNNING AUTOMATED EVALUATION TEST SUITE (%d SCENARIO SUITES)${COLOR_RESET}\n" "${#SCENARIO_SCRIPTS[@]}"
printf "${COLOR_BOLD}========================================================================${COLOR_RESET}\n\n"

TMP_RUNNER_ROOT="$(setup_temp_dir)"
RUNNER_TMP_DIR="$(mktemp -d "${TMP_RUNNER_ROOT}/test_runner_XXXXXX")"
cleanup_runner() { clean_temp_dir "${RUNNER_TMP_DIR:-}"; }
trap cleanup_runner EXIT

export LOGSENTINEL_TEST_METRICS_FILE="${RUNNER_TMP_DIR}/metrics.log"
: > "$LOGSENTINEL_TEST_METRICS_FILE"

# Snapshot user's existing reports directory to verify test report isolation
snapshot_reports_dir() {
    if [[ -d "${PROJECT_ROOT}/reports" ]]; then
        find "${PROJECT_ROOT}/reports" -maxdepth 1 -type f -printf "%f:%s:%T@\n" 2>/dev/null | sort
    fi
}
REPORTS_BEFORE="$(snapshot_reports_dir)"

START_TIME=$(date +%s)

SUITES_PASSED=0
SUITES_FAILED=0

for script_path in "${SCENARIO_SCRIPTS[@]}"; do
    if bash "$script_path"; then
        SUITES_PASSED=$((SUITES_PASSED + 1))
    else
        SUITES_FAILED=$((SUITES_FAILED + 1))
    fi
done

REPORTS_AFTER="$(snapshot_reports_dir)"
ISOLATION_OK=1
if [[ "$REPORTS_BEFORE" != "$REPORTS_AFTER" ]]; then
    ISOLATION_OK=0
fi

TOTAL_SUITES=$((SUITES_PASSED + SUITES_FAILED))
END_TIME=$(date +%s)
ELAPSED=$((END_TIME - START_TIME))

# Compute real case-level statistics from actual test outcomes
ATTACK_TOTAL=0
ATTACK_DETECTED=0
BASELINE_TOTAL=0
BASELINE_FALSE_POS=0
CASES_PASSED=0
CASES_FAILED=0
RULES_VERIFIED=""

while IFS='|' read -r kind rule_id status; do
    [[ -z "$kind" ]] && continue
    if [[ "$status" == "PASS" ]]; then
        CASES_PASSED=$((CASES_PASSED + 1))
    else
        CASES_FAILED=$((CASES_FAILED + 1))
    fi

    if [[ "$kind" == "baseline" ]]; then
        BASELINE_TOTAL=$((BASELINE_TOTAL + 1))
        if [[ "$status" != "PASS" ]]; then
            BASELINE_FALSE_POS=$((BASELINE_FALSE_POS + 1))
        fi
    elif [[ "$kind" == "attack" ]]; then
        ATTACK_TOTAL=$((ATTACK_TOTAL + 1))
        if [[ "$status" == "PASS" ]]; then
            ATTACK_DETECTED=$((ATTACK_DETECTED + 1))
            if [[ "$rule_id" =~ ^RULE_ ]] && [[ ! " $RULES_VERIFIED " =~ " $rule_id " ]]; then
                RULES_VERIFIED="${RULES_VERIFIED:+$RULES_VERIFIED }$rule_id"
            fi
        fi
    fi
done < "$LOGSENTINEL_TEST_METRICS_FILE"

TOTAL_CASES=$((CASES_PASSED + CASES_FAILED))
FPR=$(awk -v fp="$BASELINE_FALSE_POS" -v tot="$BASELINE_TOTAL" 'BEGIN { if (tot==0) printf "0.00"; else printf "%.2f", (fp/tot)*100 }')
TPR=$(awk -v tp="$ATTACK_DETECTED" -v tot="$ATTACK_TOTAL" 'BEGIN { if (tot==0) printf "0.00"; else printf "%.2f", (tp/tot)*100 }')

printf "\n${COLOR_BOLD}========================================================================${COLOR_RESET}\n"
printf "${COLOR_BOLD} TEST EXECUTION SUMMARY MATRIX${COLOR_RESET}\n"
printf "${COLOR_BOLD}========================================================================${COLOR_RESET}\n"
printf "  • Scenario Suites Evaluated : %d (Passed: %d, Failed: %d)\n" "$TOTAL_SUITES" "$SUITES_PASSED" "$SUITES_FAILED"
printf "  • Individual Test Cases     : %d (Passed: %d, Failed: %d)\n" "$TOTAL_CASES" "$CASES_PASSED" "$CASES_FAILED"
printf "  • False-Positive Rate       : %s%% (%d/%d baseline checks triggered alert)\n" "$FPR" "$BASELINE_FALSE_POS" "$BASELINE_TOTAL"
printf "  • True-Positive Rate        : %s%% (%d/%d attack detections verified)\n" "$TPR" "$ATTACK_DETECTED" "$ATTACK_TOTAL"
printf "  • Detection Rules Verified  : %s\n" "${RULES_VERIFIED:-None}"
printf "  • Report Isolation Check    : %s\n" "$([[ $ISOLATION_OK -eq 1 ]] && echo "PASS (user reports untouched)" || echo "FAIL (reports/ modified)")"
printf "  • Elapsed Execution Time    : %d seconds\n" "$ELAPSED"
printf "${COLOR_BOLD}========================================================================${COLOR_RESET}\n\n"

if [[ "$SUITES_FAILED" -gt 0 || "$CASES_FAILED" -gt 0 || "$ISOLATION_OK" -ne 1 ]]; then
    log_error "Test suite FAILED (suites_failed=${SUITES_FAILED}, cases_failed=${CASES_FAILED}, isolation_ok=${ISOLATION_OK})."
    exit 1
fi

log_success "All ${TOTAL_SUITES} scenario suites (${TOTAL_CASES} test cases) passed with ${TPR}% TPR and ${FPR}% FPR."
exit 0
