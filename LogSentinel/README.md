# LogSentinel

### Automated Linux Security Event Correlation & Incident Detection Framework

A lightweight, explainable security event correlation and incident detection framework built using GNU Bash and native Linux utilities.

**Academic Project:** Linux & Shell Programming (CSET-213)  
**Academic Year:** 2025–26  
**Institution:** Bennett University  
**Supervisor:** Nitin Shukla, Assistant Professor

![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Kali%20Linux-orange)
![Language](https://img.shields.io/badge/Language-GNU%20Bash-green)
![Tools](https://img.shields.io/badge/Utilities-awk%20%7C%20sed%20%7C%20grep-blue)
![Tests](https://img.shields.io/badge/Test%20Suites-6%2F6%20Passing-brightgreen)
![License](https://img.shields.io/badge/License-MIT-lightgrey)

---

## 1. Overview

Linux systems generate security events across authentication logs, system logs, process activity and network connections. Identifying suspicious activity through isolated log entries can make it difficult to recognize coordinated attacks and understand their progression.

**LogSentinel** addresses this challenge through an automated security event correlation pipeline that collects, normalizes, analyzes and correlates heterogeneous Linux security events.

The framework uses GNU Bash and standard Linux command-line utilities to identify suspicious activity, calculate explainable risk scores and generate structured incident reports.

It also includes an interactive web-based Security Operations Center (SOC) dashboard for reviewing security events and correlated incidents.

## 2. Key Features

- **Multi-Source Event Collection:** Processes authentication logs, system logs and system activity information.
- **Log Normalization:** Converts heterogeneous security events into a standardized nine-column event schema.
- **Temporal Event Correlation:** Correlates related events using a configurable sliding time window.
- **Rule-Based Detection:** Identifies suspicious authentication patterns, privilege escalation, persistence activity and other security events.
- **Risk Scoring:** Assigns risk scores from 0–100 using explainable scoring factors.
- **Incident Generation:** Creates structured incident reports in JSON, Markdown and TXT formats.
- **SOC Dashboard:** Provides an interactive interface for reviewing events, incidents and security findings.
- **Automated Evaluation:** Includes controlled test scenarios for validating detection behaviour and false-positive handling.

## 3. Technology Stack

| Component | Technology |
|---|---|
| Operating Environment | Kali Linux / Linux |
| Programming Language | GNU Bash 4+ |
| Log Processing | awk, sed, grep |
| Data Processing | Standard Linux utilities |
| Dashboard | HTML, CSS, JavaScript |
| Reporting | JSON, Markdown, TXT |
| Version Control | Git and GitHub |

## 4. System Architecture

LogSentinel follows a modular security event processing pipeline.

```mermaid
flowchart TD
    A[Linux Security Event Sources] --> B[Event Collector]
    B --> C[Log Normalizer]
    C --> D[Temporal Correlation Engine]
    D --> E[Detection Rules]
    E --> F[Risk Scoring Engine]
    F --> G[Incident Generation]
    G --> H[JSON / Markdown / TXT Reports]
    G --> I[Web-based SOC Dashboard]
```

### Processing Modules

| Module | Responsibility |
|---|---|
| collector.sh | Collects security event data |
| normalizer.sh | Standardizes heterogeneous event formats |
| correlator.sh | Correlates related events over time |
| scorer.sh | Calculates incident risk scores |
| reporter.sh | Generates structured incident reports |
| common.sh | Provides shared framework functionality |

## 5. Detection Capabilities

The framework includes seven detection rules covering different security scenarios.

| Detection Category | Description |
|---|---|
| SSH Brute Force | Identifies repeated failed authentication attempts followed by successful access |
| Privilege Escalation | Detects suspicious privilege escalation activity |
| Persistence | Identifies suspicious persistence mechanisms and file modifications |
| Reverse Shell | Detects suspicious shell and outbound network activity |
| Authentication Burst | Identifies repeated authentication failures |
| Suspicious Execution | Detects suspicious process execution activity |
| Firewall / Port Scanning | Identifies suspicious firewall activity and network patterns |

## 6. Project Structure

```text
LogSentinel/
│
├── bin/
│   └── logsentinel
│
├── config/
│   ├── logsentinel.conf
│   └── rules.conf
│
├── docs/
│   ├── ARCHITECTURE.md
│   ├── ACADEMIC_REPORT.md
│   ├── TEST_SCENARIOS.md
│   └── USER_MANUAL.md
│
├── lib/
│   ├── collector.sh
│   ├── common.sh
│   ├── correlator.sh
│   ├── normalizer.sh
│   ├── reporter.sh
│   └── scorer.sh
│
├── reports/
│   └── Generated incident reports
│
├── samples/
│   └── Controlled security event datasets
│
├── tests/
│   ├── run_all_tests.sh
│   ├── test_framework.sh
│   └── scenarios/
│
├── web/
│   ├── index.html
│   ├── app.js
│   ├── data.js
│   ├── engine.js
│   ├── generated_reports.js
│   └── styles.css
│
├── install.sh
├── Makefile
├── open_dashboard.sh
├── open_dashboard.bat
└── README.md
```

## 7. Installation and Usage

### Prerequisites

- Linux-based operating system or Kali Linux.
- GNU Bash 4 or later.
- Standard Linux utilities including awk, sed and grep.
- Git (for cloning the repository).

### Clone the Repository

```bash
git clone https://github.com/mb050307/LogSentinel.git
cd LogSentinel/LogSentinel
```

### Install and Verify Dependencies

```bash
chmod +x install.sh
./install.sh
```

Alternatively:

```bash
make install
```

### Run the Automated Test Suite

```bash
./bin/logsentinel test
```

Or:

```bash
make test
```

### Replay Sample Security Scenarios

```bash
./bin/logsentinel replay ssh_brute_force
```

```bash
./bin/logsentinel replay reverse_shell
```

### Check Framework Status

```bash
./bin/logsentinel status
```

### Launch the SOC Dashboard

On Linux:

```bash
chmod +x open_dashboard.sh
./open_dashboard.sh
```

Alternatively:

```bash
make web
```

On Windows, use:

```text
open_dashboard.bat
```

The dashboard can also be opened using the local web interface as described in the user manual.

## 8. Testing and Evaluation

LogSentinel was evaluated using controlled security event datasets and automated detection scenarios.

### Latest Evaluation Results

| Metric | Result |
|---|---:|
| Scenario Suites | 6 |
| Scenario Suites Passed | 6/6 |
| Individual Test Cases | 10 |
| Test Cases Passed | 10/10 |
| Verified Attack Detections | 8/8 |
| Baseline Checks | 2/2 |
| True Positive Rate | 100% |
| False Positive Rate | 0% |
| Execution Time | 3 seconds |

**Evaluation outcome:** All six scenario suites passed in the recorded evaluation run.

These results represent controlled project testing and should not be interpreted as guaranteed detection performance in production environments.

For detailed test information, see [TEST_SCENARIOS.md](docs/TEST_SCENARIOS.md).

## 9. Incident Reporting

Detected incidents are exported into structured formats to support investigation and review.

Supported report formats include:

- JSON – Machine-readable incident information.
- Markdown – Human-readable incident summaries.
- TXT – Plain-text incident output.

Generated reports are stored in the `reports/` directory.

## 10. Documentation

Additional technical documentation is available in the `docs/` directory.

- [System Architecture](docs/ARCHITECTURE.md)
- [User Manual](docs/USER_MANUAL.md)
- [Test Scenarios](docs/TEST_SCENARIOS.md)
- [Academic Project Report](docs/ACADEMIC_REPORT.md)

## 11. Limitations and Future Improvements

Potential areas for further development include:

- Integration with centralized log management platforms.
- Expanded detection rules and correlation techniques.
- Improved real-time event ingestion.
- Enhanced incident visualization and investigation workflows.
- Deployment and monitoring across multiple Linux systems.

## Screenshots 
<img width="2560" height="1600" alt="image" src="https://github.com/user-attachments/assets/f0492021-b665-444b-9c84-b0206d55041c" />
<img width="2560" height="1600" alt="image" src="https://github.com/user-attachments/assets/b80f68ca-d5eb-48f4-9cb3-d76c49090903" />



## 12. License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.


---

**LogSentinel — Turning Linux security events into actionable incident intelligence.**
