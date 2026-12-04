#!/usr/bin/env bash
# ==============================================================================
# LOGSENTINEL TEST: Scenario 6 - Extended Rules (005-007) & Edge-Case Regression
# Validates RULE_005, RULE_006, RULE_007, benign-noise filtering, malformed input
# resilience, and JSON escaping of quotes/backslashes/tabs.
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

TMP_ROOT="$(setup_temp_dir)"
TMP_DIR="$(mktemp -d "${TMP_ROOT}/scen6_XXXXXX")"
cleanup_scen() { clean_temp_dir "${TMP_DIR:-}"; }
trap cleanup_scen EXIT

# --- Subtest A: RULE_005 (REPEATED_AUTH_BURST) ---
test_start "Scenario 6a: Repeated Auth Burst (RULE_005)"
SUB_A="${TMP_DIR}/sub_a"
mkdir -p "${SUB_A}/cands" "${SUB_A}/reports"
collect_all_sources "${PROJECT_ROOT}/samples/repeated_auth_burst/auth.log" "" "" "${SUB_A}/raw.log" >/dev/null 2>&1
normalize_raw_stream "${SUB_A}/raw.log" "${SUB_A}/norm.log" >/dev/null 2>&1
correlate_events "${SUB_A}/norm.log" "${SUB_A}/cands" >/dev/null 2>&1
score_all_candidates "${SUB_A}/cands" >/dev/null 2>&1
generate_all_reports "${SUB_A}/cands" "${SUB_A}/reports" >/dev/null 2>&1

CNT_A=$(find "${SUB_A}/cands" -maxdepth 1 -name "*.scored" | wc -l)
JCNT_A=$(find "${SUB_A}/reports" -maxdepth 1 -name "INC-*.json" | wc -l)
if [[ "$CNT_A" -ne 1 || "$JCNT_A" -ne 1 ]]; then
    record_test_metric "attack" "RULE_005" "FAIL"
    test_fail "Expected 1 RULE_005 report, got candidates=${CNT_A}, json=${JCNT_A}"
else
    IID_A="$(basename "$(find "${SUB_A}/reports" -maxdepth 1 -name "INC-*.json" | head -n 1)" .json)"
    SC_A="$(read_scored_field "${SUB_A}/reports/${IID_A}.scored" "FINAL_SCORE")"
    if verify_incident_reports "${SUB_A}/reports" "$IID_A" "RULE_005" "REPEATED_AUTH_BURST" "T1110.003" "HIGH" 60 "203.0.113.77" "multiple" 6 "203.0.113.77"; then
        record_test_metric "attack" "RULE_005" "PASS"
        test_pass "(Detected RULE_005, Score: ${SC_A}/100 [HIGH], JSON/MD/TXT verified)"
    else
        record_test_metric "attack" "RULE_005" "FAIL"
    fi
fi

# --- Subtest B: RULE_006 (SUSPICIOUS_EXEC_IN_TMP) ---
test_start "Scenario 6b: Suspicious Execution in /tmp (RULE_006)"
SUB_B="${TMP_DIR}/sub_b"
mkdir -p "${SUB_B}/cands" "${SUB_B}/reports"
cat > "${SUB_B}/state.dump" << 'EOF'
1789930000|2026-09-20 18:46:40|process|SUSPICIOUS_EXEC|HIGH|ubuntu|local|22010|Process executing binary or script located in temporary directory: /tmp/.evil_payload --c2 "198.51.100.9\test"
EOF
collect_all_sources "" "" "${SUB_B}/state.dump" "${SUB_B}/raw.log" >/dev/null 2>&1
normalize_raw_stream "${SUB_B}/raw.log" "${SUB_B}/norm.log" >/dev/null 2>&1
correlate_events "${SUB_B}/norm.log" "${SUB_B}/cands" >/dev/null 2>&1
score_all_candidates "${SUB_B}/cands" >/dev/null 2>&1
generate_all_reports "${SUB_B}/cands" "${SUB_B}/reports" >/dev/null 2>&1

CNT_B=$(find "${SUB_B}/cands" -maxdepth 1 -name "*.scored" | wc -l)
JCNT_B=$(find "${SUB_B}/reports" -maxdepth 1 -name "INC-*.json" | wc -l)
if [[ "$CNT_B" -ne 1 || "$JCNT_B" -ne 1 ]]; then
    record_test_metric "attack" "RULE_006" "FAIL"
    test_fail "Expected 1 RULE_006 report, got candidates=${CNT_B}, json=${JCNT_B}"
else
    IID_B="$(basename "$(find "${SUB_B}/reports" -maxdepth 1 -name "INC-*.json" | head -n 1)" .json)"
    SC_B="$(read_scored_field "${SUB_B}/reports/${IID_B}.scored" "FINAL_SCORE")"
    if verify_incident_reports "${SUB_B}/reports" "$IID_B" "RULE_006" "SUSPICIOUS_EXEC_IN_TMP" "T1059" "HIGH" 60 "ubuntu" "ubuntu" 1 "/tmp/.evil_payload"; then
        record_test_metric "attack" "RULE_006" "PASS"
        test_pass "(Detected RULE_006, Score: ${SC_B}/100 [HIGH], JSON escaping & MD/TXT verified)"
    else
        record_test_metric "attack" "RULE_006" "FAIL"
    fi
fi

# --- Subtest C: RULE_007 (FIREWALL_DROP_SPIKE) ---
test_start "Scenario 6c: Firewall Drop Spike / Port Scan (RULE_007)"
SUB_C="${TMP_DIR}/sub_c"
mkdir -p "${SUB_C}/cands" "${SUB_C}/reports"
cat > "${SUB_C}/syslog" << 'EOF'
Sep 20 19:00:01 server kernel: [UFW BLOCK] IN=eth0 OUT= MAC=00:11:22:33:44:55 SRC=198.51.100.99 DST=192.168.1.10 PROTO=TCP SPT=40001 DPT=21
Sep 20 19:00:02 server kernel: [UFW BLOCK] IN=eth0 OUT= MAC=00:11:22:33:44:55 SRC=198.51.100.99 DST=192.168.1.10 PROTO=TCP SPT=40002 DPT=22
Sep 20 19:00:03 server kernel: [UFW BLOCK] IN=eth0 OUT= MAC=00:11:22:33:44:55 SRC=198.51.100.99 DST=192.168.1.10 PROTO=TCP SPT=40003 DPT=23
Sep 20 19:00:04 server kernel: [UFW BLOCK] IN=eth0 OUT= MAC=00:11:22:33:44:55 SRC=198.51.100.99 DST=192.168.1.10 PROTO=TCP SPT=40004 DPT=80
Sep 20 19:00:05 server kernel: [UFW BLOCK] IN=eth0 OUT= MAC=00:11:22:33:44:55 SRC=198.51.100.99 DST=192.168.1.10 PROTO=TCP SPT=40005 DPT=443
Sep 20 19:00:06 server kernel: [UFW BLOCK] IN=eth0 OUT= MAC=00:11:22:33:44:55 SRC=198.51.100.99 DST=192.168.1.10 PROTO=TCP SPT=40006 DPT=3389
EOF
collect_all_sources "" "${SUB_C}/syslog" "" "${SUB_C}/raw.log" >/dev/null 2>&1
normalize_raw_stream "${SUB_C}/raw.log" "${SUB_C}/norm.log" >/dev/null 2>&1
correlate_events "${SUB_C}/norm.log" "${SUB_C}/cands" >/dev/null 2>&1
score_all_candidates "${SUB_C}/cands" >/dev/null 2>&1
generate_all_reports "${SUB_C}/cands" "${SUB_C}/reports" >/dev/null 2>&1

CNT_C=$(find "${SUB_C}/cands" -maxdepth 1 -name "*.scored" | wc -l)
JCNT_C=$(find "${SUB_C}/reports" -maxdepth 1 -name "INC-*.json" | wc -l)
if [[ "$CNT_C" -ne 1 || "$JCNT_C" -ne 1 ]]; then
    record_test_metric "attack" "RULE_007" "FAIL"
    test_fail "Expected 1 RULE_007 report, got candidates=${CNT_C}, json=${JCNT_C}"
else
    IID_C="$(basename "$(find "${SUB_C}/reports" -maxdepth 1 -name "INC-*.json" | head -n 1)" .json)"
    SC_C="$(read_scored_field "${SUB_C}/reports/${IID_C}.scored" "FINAL_SCORE")"
    if verify_incident_reports "${SUB_C}/reports" "$IID_C" "RULE_007" "FIREWALL_DROP_SPIKE" "T1046" "MEDIUM" 35 "198.51.100.99" "system" 6 "port 3389"; then
        record_test_metric "attack" "RULE_007" "PASS"
        test_pass "(Detected RULE_007, Score: ${SC_C}/100 [MEDIUM], JSON/MD/TXT verified)"
    else
        record_test_metric "attack" "RULE_007" "FAIL"
    fi
fi

# --- Subtest D: Benign Noise & Malformed Input Resistance ---
test_start "Scenario 6d: Benign Single Typo & Malformed Input Safety"
SUB_D="${TMP_DIR}/sub_d"
mkdir -p "${SUB_D}/cands" "${SUB_D}/reports"
cat > "${SUB_D}/auth.log" << 'EOF'
Sep 20 19:10:00 server sshd[3001]: Accepted publickey for admin from 10.0.0.10 port 50122 ssh2
Sep 20 19:10:05 server sudo:   admin : 1 incorrect password attempt ; TTY=pts/0 ; PWD=/home/admin ; USER=root ; COMMAND=/bin/ls
Sep 20 19:10:12 server sudo:   admin : TTY=pts/0 ; PWD=/home/admin ; USER=root ; COMMAND=/bin/ls
this is a malformed line without timestamp | pipes | and "quotes" \ backslashes
EOF
cat > "${SUB_D}/syslog" << 'EOF'
Sep 20 19:10:20 server kernel: [UFW BLOCK] IN=eth0 SRC=10.0.0.25 DST=192.168.1.10 PROTO=TCP DPT=22
Sep 20 19:10:25 server nginx[1200]: 10.0.0.5 - - [20/Sep/2026:19:10:25 +0000] "GET /index.html HTTP/1.1" 200 1024
EOF
collect_all_sources "${SUB_D}/auth.log" "${SUB_D}/syslog" "" "${SUB_D}/raw.log" >/dev/null 2>&1
normalize_raw_stream "${SUB_D}/raw.log" "${SUB_D}/norm.log" >/dev/null 2>&1
correlate_events "${SUB_D}/norm.log" "${SUB_D}/cands" >/dev/null 2>&1
score_all_candidates "${SUB_D}/cands" >/dev/null 2>&1
generate_all_reports "${SUB_D}/cands" "${SUB_D}/reports" >/dev/null 2>&1

if verify_no_incident_reports "${SUB_D}/cands" "${SUB_D}/reports"; then
    record_test_metric "baseline" "NONE" "PASS"
    test_pass "(0 candidates, 0 JSON/MD/TXT reports on benign typo + malformed log + stray UFW drop)"
else
    record_test_metric "baseline" "NONE" "FAIL"
fi

# --- Subtest E: Multi-Incident Handling & Report ID Uniqueness ---
test_start "Scenario 6e: Multi-Incident Handling & Unique Report IDs"
SUB_E="${TMP_DIR}/sub_e"
mkdir -p "${SUB_E}/cands" "${SUB_E}/reports"
cp "${PROJECT_ROOT}/samples/ssh_brute_force/auth.log" "${SUB_E}/auth.log"
cat > "${SUB_E}/syslog" << 'EOF'
Sep 20 14:16:01 server kernel: [UFW BLOCK] IN=eth0 SRC=203.0.113.55 DST=192.168.1.10 PROTO=TCP SPT=51001 DPT=21
Sep 20 14:16:02 server kernel: [UFW BLOCK] IN=eth0 SRC=203.0.113.55 DST=192.168.1.10 PROTO=TCP SPT=51002 DPT=22
Sep 20 14:16:03 server kernel: [UFW BLOCK] IN=eth0 SRC=203.0.113.55 DST=192.168.1.10 PROTO=TCP SPT=51003 DPT=80
Sep 20 14:16:04 server kernel: [UFW BLOCK] IN=eth0 SRC=203.0.113.55 DST=192.168.1.10 PROTO=TCP SPT=51004 DPT=443
Sep 20 14:16:05 server kernel: [UFW BLOCK] IN=eth0 SRC=203.0.113.55 DST=192.168.1.10 PROTO=TCP SPT=51005 DPT=3306
EOF
collect_all_sources "${SUB_E}/auth.log" "${SUB_E}/syslog" "" "${SUB_E}/raw.log" >/dev/null 2>&1
normalize_raw_stream "${SUB_E}/raw.log" "${SUB_E}/norm.log" >/dev/null 2>&1
correlate_events "${SUB_E}/norm.log" "${SUB_E}/cands" >/dev/null 2>&1
score_all_candidates "${SUB_E}/cands" >/dev/null 2>&1
generate_all_reports "${SUB_E}/cands" "${SUB_E}/reports" >/dev/null 2>&1

JCNT_E=$(find "${SUB_E}/reports" -maxdepth 1 -name "INC-*.json" | wc -l)
MCNT_E=$(find "${SUB_E}/reports" -maxdepth 1 -name "INC-*.md" | wc -l)
TCNT_E=$(find "${SUB_E}/reports" -maxdepth 1 -name "INC-*.txt" | wc -l)
if [[ "$JCNT_E" -ne 2 || "$MCNT_E" -ne 2 || "$TCNT_E" -ne 2 ]]; then
    record_test_metric "attack" "MULTI_INCIDENT" "FAIL"
    test_fail "Expected 2 reports across JSON/MD/TXT, got json=${JCNT_E}, md=${MCNT_E}, txt=${TCNT_E}"
else
    mapfile -t MULTI_JSONS < <(find "${SUB_E}/reports" -maxdepth 1 -name "INC-*.json" | sort)
    ID_1="$(basename "${MULTI_JSONS[0]}" .json)"
    ID_2="$(basename "${MULTI_JSONS[1]}" .json)"
    if [[ "$ID_1" == "$ID_2" ]]; then
        record_test_metric "attack" "MULTI_INCIDENT" "FAIL"
        test_fail "Duplicate report ID generated: ${ID_1}"
    elif verify_incident_reports "${SUB_E}/reports" "$ID_1" "RULE_001" "SSH_BRUTE_FORCE_SUCCESS" "T1110.001" "CRITICAL" 85 "198.51.100.42" "sysadmin" 6 "SSH_SUCCESS" && \
         verify_incident_reports "${SUB_E}/reports" "$ID_2" "RULE_007" "FIREWALL_DROP_SPIKE" "T1046" "MEDIUM" 35 "203.0.113.55" "system" 5 "port 3306"; then
        record_test_metric "attack" "MULTI_INCIDENT" "PASS"
        test_pass "(2 distinct incidents handled cleanly with unique IDs: ${ID_1}, ${ID_2})"
    else
        record_test_metric "attack" "MULTI_INCIDENT" "FAIL"
    fi
fi

finish_test_scenario
