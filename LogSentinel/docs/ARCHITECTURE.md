# LogSentinel: Technical Architecture Specification

## 1. High-Level System Architecture

LogSentinel is an automated, lightweight, host-based security event correlation and incident detection framework designed natively in GNU Bash and POSIX/GNU text-processing utilities (`awk`, `sed`, `grep`, `cut`, `sort`).

```mermaid
flowchart TD
    subgraph EventSources ["1. Linux Event Sources"]
        S1["Authentication Logs<br/>(/var/log/auth.log, /var/log/secure)"]
        S2["System & Firewall Logs<br/>(/var/log/syslog, UFW, Cron)"]
        S3["Live Host State & Audit<br/>(ps, ss, stat, find, auditd)"]
    end

    subgraph Pipeline ["2. LogSentinel Processing Engine"]
        COL["Collector Module<br/>(collector.sh)"]
        NORM["Stream Normalizer<br/>(normalizer.sh)"]
        CORR["Temporal Correlator<br/>(correlator.sh - Sliding Window)"]
        SCOR["Explainable Scorer<br/>(scorer.sh - Weighted Matrix)"]
    end

    subgraph Storage ["3. Normalized Data & Candidate Store"]
        NSTREAM["Unified Event Stream<br/>(9-field pipe delimited)"]
        CANDS["Candidate Incidents<br/>(*.cand)"]
        SCORED["Scored Incidents<br/>(*.scored)"]
    end

    subgraph Outputs ["4. Incident Artifacts & Dashboards"]
        DASH["ANSI Colorized CLI Dashboard<br/>(Terminal)"]
        MD["Structured Markdown Report<br/>(reports/*.md)"]
        JSON["Machine-Readable JSON<br/>(reports/*.json + web/generated_reports.js)"]
        TXT["Plain-Text Summary Alert<br/>(reports/*.txt)"]
        WEB["SOC Web Dashboard<br/>(web/index.html)"]
    end

    S1 --> COL
    S2 --> COL
    S3 --> COL
    COL --> NORM
    NORM --> NSTREAM
    NSTREAM --> CORR
    CORR --> CANDS
    CANDS --> SCOR
    SCOR --> SCORED
    SCORED --> DASH
    SCORED --> MD
    SCORED --> JSON
    SCORED --> TXT
    JSON --> WEB
```

---

## 2. Normalized Event Data Model

LogSentinel ingests disparate log syntaxes (RFC 3164 BSD syslog, RFC 5424 IETF syslog, OpenSSH, PAM, UFW, cron, and process dumps) and standardizes them into a single 9-field pipe-delimited schema:

```
EPOCH_TIMESTAMP|TIMESTAMP_HUMAN|SOURCE|EVENT_TYPE|SEVERITY|USER|SRC_IP|PID|DETAILS
```

### Schema Field Definitions:

| Index | Field Name | Data Type | Description | Example |
| :---: | :--- | :--- | :--- | :--- |
| **1** | `EPOCH_TIMESTAMP` | Integer | Unix epoch seconds for chronological ordering | `1774000100` |
| **2** | `TIMESTAMP_HUMAN` | String | Formatted local timestamp (`YYYY-MM-DD HH:MM:SS`) | `2026-09-20 14:15:22` |
| **3** | `SOURCE` | String | Ingestion subsystem: `auth`, `syslog`, `process`, `network`, `audit` | `auth` |
| **4** | `EVENT_TYPE` | String | Normalized semantic security event identifier | `SSH_FAILED` |
| **5** | `SEVERITY` | Enum | Raw event severity: `CRITICAL`, `HIGH`, `WARNING`, `NOTICE`, `INFO` | `WARNING` |
| **6** | `USER` | String | Target or invoking user identity | `sysadmin` |
| **7** | `SRC_IP` | String | Remote IPv4 address or `local` | `198.51.100.42` |
| **8** | `PID` | String | Process identifier or subsystem identifier | `12401` |
| **9** | `DETAILS` | String | Cleaned textual description and raw command arguments | `Failed password attempt` |

---

## 3. Temporal Event Correlation Engine

The correlation engine implements a sliding-window temporal state machine:

```mermaid
stateDiagram-v2
    [*] --> Monitoring: Ingest Normalized Stream
    
    state "State A: Auth Probing" as AuthProbing
    Monitoring --> AuthProbing: Multiple SSH_FAILED from IP X >= threshold
    
    state "State B: Host Infiltration" as Infiltrated
    AuthProbing --> Infiltrated: SSH_SUCCESS from same IP within window
    
    state "State C: Privilege Escalation" as PrivEsc
    Infiltrated --> PrivEsc: SUDO_FAILED / SUDO_VIOLATION by User
    
    state "State D: Persistence & File Tamper" as Persistence
    Infiltrated --> Persistence: Sensitive File Modified (/etc/crontab, /etc/passwd)
    
    state "State E: C2 / Reverse Shell" as C2
    Infiltrated --> C2: Service account spawns shell / outbound socket
    
    AuthProbing --> [*]: Window expires without success (Score: Medium Burst)
    Infiltrated --> CandidateIncident: Trigger Incident Evaluation
    PrivEsc --> CandidateIncident: Trigger Incident Evaluation
    Persistence --> CandidateIncident: Trigger Incident Evaluation
    C2 --> CandidateIncident: Trigger Incident Evaluation
```

### Correlation Parameters:
- **`CORRELATION_WINDOW_SECONDS` (Default: 300s):** The maximum sliding window within which related events are tied to the same candidate incident.
- **`MAX_INCIDENT_GAP_SECONDS` (Default: 120s):** The maximum allowable time between consecutive malicious actions in an attack chain before the chain expires.
- **`BRUTE_FORCE_THRESHOLD` (Default: 3 attempts):** Number of failed authentications required to flag a dictionary attack.

---

## 4. Explainable Weighted Risk Scoring Model

Rather than using opaque heuristics or unexplainable black-box machine learning models, LogSentinel implements a transparent mathematical risk-scoring formula:

\\[
\\text{Risk Score} = \\min\\left(100, \\text{Round}\\left(W_{\\text{base}} \\times M_{\\text{velocity}} \\times M_{\\text{root}} \\times M_{\\text{multisource}} + B_{\\text{frequency}}\\right)\\right)
\\]

Where:
- \\(W_{\\text{base}}\\) is the predefined base weight assigned to the matched detection rule:
  - `SSH_BRUTE_FORCE_SUCCESS`: 80
  - `REVERSE_SHELL_ROGUE_BEACON`: 90
  - `PERSISTENCE_FILE_TAMPERING`: 75
  - `PRIVILEGE_ESCALATION_SUDO_ABUSE`: 70
  - `REPEATED_AUTH_BURST`: 45
- \\(M_{\\text{velocity}}\\) is the temporal acceleration factor:
  \\[
  M_{\\text{velocity}} = \\begin{cases} 1.25 & \\text{if } \\Delta T \\le 30\\text{ seconds} \\\\ 1.00 & \\text{otherwise} \\end{cases}
  \\]
- \\(M_{\\text{root}}\\) is the asset criticality factor:
  \\[
  M_{\\text{root}} = \\begin{cases} 1.30 & \\text{if target or escalated user is } \\texttt{root} \\\\ 1.00 & \\text{otherwise} \\end{cases}
  \\]
- \\(M_{\\text{multisource}}\\) is the multi-source corroboration factor:
  \\[
  M_{\\text{multisource}} = \\begin{cases} 1.20 & \\text{if distinct sources } \\ge 2 \\\\ 1.00 & \\text{otherwise} \\end{cases}
  \\]
- \\(B_{\\text{frequency}}\\) is the burst repetition penalty:
  \\[
  B_{\\text{frequency}} = \\min(15, (N_{\\text{failures}} - 3) \\times 3)
  \\]

### Severity Classification Tiers:
- **85 - 100:** **CRITICAL** (Active system compromise / interactive backdoor)
- **60 - 84:** **HIGH** (Privilege violation / persistent tampering)
- **35 - 59:** **MEDIUM** (Automated probing / repeated failures)
- **0 - 34:** **LOW** (Normal administrative operation)

---

## 5. MITRE ATT&CK Framework Mapping

| Rule ID | Rule Identifier | MITRE ATT&CK ID | MITRE ATT&CK Technique |
| :---: | :--- | :---: | :--- |
| `RULE_001` | `SSH_BRUTE_FORCE_SUCCESS` | **T1110.001** / **T1078** | Password Guessing / Valid Accounts |
| `RULE_002` | `PRIVILEGE_ESCALATION_SUDO_ABUSE` | **T1548.003** | Abuse Elevation Control Mechanism: Sudo and Sudo Caching |
| `RULE_003` | `PERSISTENCE_FILE_TAMPERING` | **T1053.003** | Scheduled Task/Job: Cron |
| `RULE_004` | `REVERSE_SHELL_ROGUE_BEACON` | **T1059.004** / **T1071** | Command and Scripting Interpreter: Unix Shell |
| `RULE_005` | `REPEATED_AUTH_BURST` | **T1110.003** | Password Spraying / Brute Force |
| `RULE_006` | `SUSPICIOUS_EXEC_IN_TMP` | **T1059** | Command and Scripting Interpreter |
| `RULE_007` | `FIREWALL_DROP_SPIKE` | **T1046** | Network Service Discovery |
