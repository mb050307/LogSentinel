# LogSentinel

> **A Linux-Based Automated Security Event Correlation and Incident Detection Framework**  
> Developed for **Linux & Shell Programming (CSET-213)** — Academic Year 2025-26 (Odd Semester)  
> **School of Computer Science Engineering & Technology, Bennett University (The Times Group)**  
> **Supervisor:** Nitin Shukla, Assistant Professor  

[![Linux](https://img.shields.io/badge/Platform-Linux%20%7C%20WSL-orange.svg)](https://ubuntu.com/)
[![Bash](https://img.shields.io/badge/Language-GNU%20Bash%204%2B-green.svg)](https://www.gnu.org/software/bash/)
[![Tools](https://img.shields.io/badge/Tools-awk%20%7C%20sed%20%7C%20grep%20%7C%20coreutils-blue.svg)](https://www.gnu.org/software/coreutils/)
[![Tests](https://img.shields.io/badge/Evaluation-5%2F5%20Scenarios%20Passing-brightgreen.svg)](docs/TEST_SCENARIOS.md)
[![License](https://img.shields.io/badge/License-MIT-lightgrey.svg)](LICENSE)

---

```
  _                     ____             _   _            _ 
 | |    ___   __ _     / ___|  ___ _ __ | |_(_)_ __   ___| |
 | |   / _ \ / _` |____\___ \ / _ \ '_ \| __| | '_ \ / _ \ |
 | |__| (_) | (_| |_____|__) |  __/ | | | |_| | | | |  __/ |
 |_____\___/ \__, |    |____/ \___|_| |_|\__|_|_| |_|\___|_|
             |___/                                          
 Automated Security Event Correlation & Incident Detection Framework
```


---

##  Executive Overview

Linux systems generate high-volume event streams across authentication logs (`auth.log`/`secure`), system logs (`syslog`), process execution tables, and network sockets. While conventional text searches (e.g. `grep`) find isolated error messages, they cannot automatically correlate related sequences over time or identify coordinated multi-stage intrusions.

**LogSentinel** solves this challenge by implementing an automated, lightweight, explainable security correlation engine using native GNU Bash and standard Linux text-processing utilities (`awk`, `sed`, `grep`, `cut`, `sort`, `uniq`).

### Key Capabilities:
- **Multi-Source Ingestion:** Collects from authentication logs, system/firewall streams, and live process/socket inspection.
- **Unified Normalization:** Parses heterogeneous formats into a standardized 9-column chronological schema (`EPOCH|HUMAN_TIME|SOURCE|TYPE|SEVERITY|USER|IP|PID|DETAILS`).
- **Sliding-Window Temporal Correlation:** Tracks attack state transitions across a configurable time window (default: 300 seconds).
- **Explainable Weighted Risk Scoring:** Mathematically calculates risk ($0 - 100$) with transparent multipliers (attack velocity, target account criticality, cross-source corroboration).
- **Automated Incident Reconstruction:** Generates rich terminal dashboards, Markdown incident reports (`.md`), and machine-readable JSON exports (`.json`).

---

##  Quick Start Guide

### 1. Installation & Environment Verification
LogSentinel requires standard Linux command-line utilities. Run the self-check script:

```bash
chmod +x install.sh
./install.sh
# Or using make:
make install
```

### 2. Run the Automated 5-Scenario Test Suite
Validate the complete pipeline against all five controlled test scenarios:

```bash
./bin/logsentinel test
# Or using make:
make test
```

### 3. Replay Sample Attack Demonstrations
Replay pre-recorded multi-stage attacks offline without needing root privileges:

```bash
# Scenario 2: SSH Brute-Force to Compromised Login
./bin/logsentinel replay ssh_brute_force

# Scenario 5: Web Exploit & Rogue Reverse Shell
./bin/logsentinel replay reverse_shell
```

### 4. Launch Interactive Web SOC Dashboard & Forensic Visualizer
Open the interactive Security Operations Center (SOC) web application:

```bash
# On Linux / WSL / macOS:
./open_dashboard.sh
# Or using make:
make web

# On Windows:
double-click open_dashboard.bat or open web/index.html in any browser
```

### 5. Inspect Active Detection Rules & Configuration
```bash
./bin/logsentinel status
```

---

##  System Architecture

```mermaid
flowchart LR
    A["Event Sources<br/>(Auth, Syslog, Live State)"] --> B["Collector Module<br/>(collector.sh)"]
    B --> C["Stream Normalizer<br/>(normalizer.sh)"]
    C --> D["Temporal Correlator<br/>(correlator.sh)"]
    D --> E["Scoring Engine<br/>(scorer.sh)"]
    E --> F["Incident Artifacts<br/>(Terminal, MD, JSON)"]
```

---

##  Evaluation Scenarios & Results

LogSentinel has been rigorously evaluated against five controlled test scenarios:

| # | Scenario Name | Attack Vector / Focus | Target / Actor | Risk Score | Result |
| :-: | :--- | :--- | :--- | :-: | :-: |
| **1** | `normal_baseline` | Routine SSH keys, benign sudo, cron | `ubuntu` / `10.0.0.5` | `0 / 100` [LOW] | **PASS (0 False Positives)** |
| **2** | `ssh_brute_force` | 5 failed logins -> accepted login in 22s | `sysadmin` / `198.51.100.42` | `100 / 100` [CRITICAL] | **PASS (Detected T1110)** |
| **3** | `privilege_escalation`| Sudoers violation & password brute-force | `guest` / `root` | `100 / 100` [CRITICAL] | **PASS (Detected T1548)** |
| **4** | `persistence_tampering`| `/etc/crontab` tamper & `/tmp` backdoor drop | `sysadmin` / `root` | `100 / 100` [CRITICAL] | **PASS (Detected T1053)** |
| **5** | `reverse_shell` | Web RCE spawning `/bin/bash` to C2 port | `www-data` / `203.0.113.88` | `100 / 100` [CRITICAL] | **PASS (Detected T1059)** |
| **6** | `repeated_auth_burst` | 6 failed SSH logins without compromise | `203.0.113.77` / `multiple` | `65 / 100` [HIGH] | **PASS (Detected T1110.003)** |

---

## Project Directory Structure

```
LogSentinel/
├── web/                       # Interactive SOC Web Dashboard & Forensic Visualizer
│   ├── index.html             # Single-Page Application interface
│   ├── styles.css             # Cyber SOC dark theme & print-to-PDF styles
│   ├── engine.js              # Bash JSON report consumer, XSS-safe helpers & math sandbox
│   ├── app.js                 # SOC dashboard, stream player & CLI report inspector
│   ├── data.js                # Pre-loaded rule metadata, scenarios & course info
│   ├── generated_reports.js   # Auto-synced feed of Bash-generated JSON reports
│   └── serve.ps1              # Portable PowerShell static HTTP server (serves web + /reports)
├── bin/
│   └── logsentinel            # Unified CLI executable
├── config/
│   ├── logsentinel.conf       # Global configuration & thresholds
│   └── rules.conf             # Detection rules, weights & MITRE ATT&CK mapping
├── lib/
│   ├── common.sh              # ANSI colors, date/epoch parsing, logging helpers
│   ├── collector.sh           # Multi-source log ingestion (Auth, Syslog, State)
│   ├── normalizer.sh          # AWK-based stream normalizer to uniform 9-field schema
│   ├── correlator.sh          # Sliding-window temporal correlation engine (RULE_001-007)
│   ├── scorer.sh              # Explainable weighted risk calculation matrix
│   └── reporter.sh            # Terminal dashboard, Markdown, JSON, and TXT exporters
├── samples/                   # Curated offline test datasets
│   ├── normal_baseline/       # Legitimate traffic logs
│   ├── ssh_brute_force/       # SSH dictionary attack logs
│   ├── privilege_escalation/  # Unauthorized sudo escalation logs
│   ├── persistence_tampering/ # Crontab modification and dropped script logs
│   ├── reverse_shell/         # Web exploit and outbound shell dumps
│   └── repeated_auth_burst/   # Repeated SSH failed login burst logs (RULE_005)
├── tests/
│   ├── run_all_tests.sh       # Test suite runner with dynamic pass/fail/FPR/TPR metrics
│   ├── test_framework.sh      # Shell assertion & JSON validation library
│   └── scenarios/             # Individual scenario test scripts (1 through 6)
├── reports/                   # Destination folder for generated incident reports (.md/.json/.txt/.scored)
├── docs/
│   ├── ARCHITECTURE.md        # Technical architecture, schema, state machine
│   ├── USER_MANUAL.md         # Complete user and operator manual
│   ├── TEST_SCENARIOS.md      # Detailed scenario documentation and metrics
│   └── ACADEMIC_REPORT.md     # Formal academic project report for CSET-213
├── open_dashboard.bat         # 1-Click Windows dashboard launcher
├── open_dashboard.sh          # 1-Click Linux / macOS / WSL dashboard launcher
├── install.sh                 # Environment dependency check and setup script
├── Makefile                   # Build automation (make test, make demo, make web, make install)
├── LICENSE                    # MIT License
└── README.md                  # Project overview and quick start
```

---

##  Sample Reconstructed Incident Output

```
╔════════════════════════════════════════════════════════════════════════════════════════╗
║ LOGSENTINEL SECURITY INCIDENT REPORT: INC-1774000102-001                               ║
╠════════════════════════════════════════════════════════════════════════════════════════╣
║ Severity             :  CRITICAL  (100/100 Risk Score)                                 ║
║ Attack Pattern       : SSH_BRUTE_FORCE_SUCCESS                                         ║
║ MITRE ATT&CK         : T1110.001 (SSH_BRUTE_FORCE_SUCCESS)                             ║
║ Primary Actor        : 198.51.100.42                                                   ║
║ Target Account       : sysadmin                                                        ║
║ Incident Duration    : 22 seconds                                                      ║
╠────────────────────────────────────────────────────────────────────────────────────────╢
║ RISK SCORE CALCULATION BREAKDOWN:                                                      ║
║   • Base Rule Weight             : +80 pts (RULE_001)                                  ║
║   • Temporal Velocity Multiplier : 1.25x (Duration: 22s)                               ║
║   • Target Account Multiplier    : 1.00x (Target: sysadmin)                            ║
║   • Multi-Source Multiplier      : 1.00x                                               ║
║   • Frequency Bonus Points       : +6 pts                                              ║
║   • Final Computed Score         : 100 / 100 [CRITICAL]                                ║
╠────────────────────────────────────────────────────────────────────────────────────────╢
║ RECONSTRUCTED INCIDENT TIMELINE:                                                       ║
╠════════════╤═════════════════════╤═══════════════════╤════════════════╤════════════════╣
║ Step       │ Timestamp           │ Source / Type     │ Actor          │ Summary        ║
╟────────────┼─────────────────────┼───────────────────┼────────────────┼────────────────╢
║ #1         │ 2026-09-20 14:15:02 │ auth  /SSH_FAILED │ admin          │ Failed SSH ... ║
║ #2         │ 2026-09-20 14:15:06 │ auth  /SSH_FAILED │ test           │ Failed SSH ... ║
║ #3         │ 2026-09-20 14:15:10 │ auth  /SSH_FAILED │ root           │ Failed SSH ... ║
║ #4         │ 2026-09-20 14:15:14 │ auth  /SSH_FAILED │ sysadmin       │ Failed SSH ... ║
║ #5         │ 2026-09-20 14:15:18 │ auth  /SSH_FAILED │ sysadmin       │ Failed SSH ... ║
║ #6         │ 2026-09-20 14:15:24 │ auth  /SSH_SUCCESS│ sysadmin       │ Successful ... ║
╚════════════╧═════════════════════╧═══════════════════╧════════════════╧════════════════╝
Recommended Remediation:
  -> Block attacking IP via iptables/UFW, rotate user password, audit SSH keys
```

---


## Screenshots

<img width="2560" height="1600" alt="image" src="https://github.com/user-attachments/assets/fb731173-f198-412f-8094-b0af7eba2284" />

<img width="2560" height="1600" alt="image" src="https://github.com/user-attachments/assets/4d0a8e6b-abfc-4868-a201-c5926a6228a8" />



##  Course & Academic Attribution

- **Course:** Linux & Shell Programming (CSET-213)
- **Academic Year:** 2025-26 (Odd Semester)
- **Institution:** School of Computer Science Engineering & Technology, Bennett University (The Times Group), Greater Noida, UP-201310, India
- **Supervisor:** Nitin Shukla, Assistant Professor
- **Submitted by:** Team Members 1, 2, and 3
