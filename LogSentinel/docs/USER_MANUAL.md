# LogSentinel: User Manual & Operator Guide

## 1. System Requirements & Prerequisites

LogSentinel is engineered to execute natively on any modern Linux distribution using standard core utilities without requiring third-party package dependencies (e.g., Python, Node.js, or Java).

### Required Standard Utilities:
- **Shell:** GNU Bash (version 4.0 or higher)
- **Text Processing:** `gawk` / `awk`, `sed`, `grep`, `cut`, `sort`, `uniq`, `head`, `tail`, `tr`
- **Core System Utilities:** `date`, `stat`, `find`, `ps`
- **Optional Network & Session Tools:** `ss` or `netstat`, `who`, `last`, `pgrep`

---

## 2. Installation & Quick Start

### Step 1: Clone or Extract the Project
```bash
git clone https://github.com/your-org/LogSentinel.git
cd LogSentinel
```

### Step 2: Run Verification and Permission Setup
Run the included verification script to confirm all Linux utilities are present:
```bash
chmod +x install.sh
./install.sh
```
Or simply run:
```bash
make install
```

### Step 3: Run the Automated Validation Suite
Execute the five controlled test scenarios to confirm correct pipeline operation:
```bash
./bin/logsentinel test
# or: make test
```

---

## 3. Command-Line Interface Reference

The `logsentinel` executable provides a unified command dispatcher:

```bash
./bin/logsentinel <command> [options]
```

### Commands:

| Command | Description | Example |
| :--- | :--- | :--- |
| `test` | Run all 5 automated evaluation test scenarios | `./bin/logsentinel test` |
| `replay <scenario>` | Replay a pre-configured sample attack dataset | `./bin/logsentinel replay ssh_brute_force` |
| `analyze [options]` | Ingest and analyze specified live or offline log files | `./bin/logsentinel analyze --auth /var/log/auth.log` |
| `monitor` | Launch continuous background polling of host sources | `./bin/logsentinel monitor` |
| `status` | Display engine configuration and active detection rules | `./bin/logsentinel status` |
| `report` | List and inspect generated incident reports | `./bin/logsentinel report` |

### Command Options for `analyze`:
- `--auth <path>`: Specify path to authentication log file (e.g. `/var/log/auth.log` or `/var/log/secure`).
- `--syslog <path>`: Specify path to system log file (e.g. `/var/log/syslog`).
- `--state <path>`: Specify path to offline state snapshot or audit dump.
- `--no-live`: Disable live host process/socket/file inspection when analyzing offline logs.
- `--window <seconds>`: Override sliding correlation window (default: 300 seconds).
- `--threshold <score>`: Override minimum alert risk score threshold (default: 35).
- `--out <dir>`: Directory where Markdown, JSON, and TXT reports will be saved (default: `./reports`).
- `-v, --verbose`: Enable debug trace logs showing regex normalization and scoring.

---

## 4. Replaying Sample Attack Scenarios

LogSentinel comes packaged with 5 curated scenarios under `samples/`:

```bash
# Replay Scenario 1: Normal baseline (zero alerts)
./bin/logsentinel replay normal_baseline

# Replay Scenario 2: SSH Brute-Force to Compromised Account (High/Critical alert)
./bin/logsentinel replay ssh_brute_force

# Replay Scenario 3: Privilege Escalation via Sudo Abuse (High alert)
./bin/logsentinel replay privilege_escalation

# Replay Scenario 4: Persistence Creation & Sensitive File Tampering (High alert)
./bin/logsentinel replay persistence_tampering

# Replay Scenario 5: Web Exploit and Rogue Reverse Shell (Critical alert)
./bin/logsentinel replay reverse_shell

# Replay Scenario 6: Repeated SSH Auth Burst (High alert, RULE_005)
./bin/logsentinel replay repeated_auth_burst
```

---

## 5. Configuration Tuning (`config/logsentinel.conf`)

Administrators can fine-tune detection thresholds by modifying `config/logsentinel.conf`:

```bash
# Sliding window in seconds for temporal correlation
CORRELATION_WINDOW_SECONDS=300

# Maximum gap between consecutive attack steps
MAX_INCIDENT_GAP_SECONDS=120

# Number of failed logins before triggering brute-force flag
BRUTE_FORCE_THRESHOLD=3

# Scoring Thresholds
ALERT_THRESHOLD=35       # Minimum score to generate an alert
HIGH_THRESHOLD=60        # Minimum score for HIGH tier
CRITICAL_THRESHOLD=85    # Minimum score for CRITICAL tier

# Contextual Multipliers
VELOCITY_MULTIPLIER="1.25"    # Multiplier for rapid execution (<30s)
ROOT_TARGET_MULTIPLIER="1.30" # Multiplier when targeting root account
MULTI_SOURCE_MULTIPLIER="1.20" # Multiplier when corroborated across >1 source
```

---

## 6. Defining Custom Detection Rules (`config/rules.conf`)

To add a new detection pattern, append a single record to `config/rules.conf`:

```
RULE_ID | RULE_NAME | BASE_WEIGHT | SEVERITY | MITRE_ID | DESCRIPTION | REMEDIATION
```

**Example:**
```
RULE_008|APACHE_LOG4J_PROBE|85|CRITICAL|T1190|JNDI lookup attempt in HTTP User-Agent header|Block remote IP and update web server dependencies
```

---

## 7. Understanding Output Incident Reports

When an incident triggers, LogSentinel produces three distinct artifacts:

1. **Terminal Dashboard:**
   Displays an interactive ASCII box with severity badge, primary actor, risk score calculation breakdown, and reconstructed timeline.

2. **Markdown Report (`reports/INC-XXXXXXXX.md`):**
   A structured incident response document containing executive summary, mathematical score breakdown, MITRE ATT&CK mapping, timeline table, and actionable containment runbook.

3. **Machine-Readable JSON (`reports/INC-XXXXXXXX.json`):**
   A standardized JSON object suitable for SIEM forwarding, Splunk ingestion, or webhook notification.

---

## 8. Troubleshooting & FAQ

**Q1: Why does `parse_date_to_epoch` return an estimated timestamp?**  
*A:* On minimal Linux containers or BSD systems without GNU `date -d`, LogSentinel falls back to an internal AWK calendar calculation to ensure seamless execution without crashing.

**Q2: Can LogSentinel run without root / sudo privileges?**  
*A:* Yes! LogSentinel can run completely unprivileged in offline/replay mode (`./bin/logsentinel replay <scenario>` or `test`). For live monitoring on Linux, read permissions on `/var/log/auth.log` and `/var/log/syslog` are required (typically via membership in group `adm`).
