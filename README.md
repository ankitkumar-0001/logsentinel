# LogSentinel — Detection Engineering & Log Analyzer

A modular Python log analysis and detection engine that parses Linux SSH (`auth.log`) and Nginx/Apache (`access.log`) logs, evaluates YAML-based detection rules mapped to **MITRE ATT&CK**, and generates structured incident reports for Tier 1 SOC triage.

## Architecture

```text
Raw Logs (auth.log / access.log)
        │
        ▼
  Regex Parsers (src/parsers.py)  ──►  Structured Events
        │
        ▼
 Detection Engine (src/detector.py) ◄── YAML Rules (rules/detections.yaml)
        │
        ▼
  Reporter (src/reporter.py) ──► CLI Triage Summary + incident_report.md + alerts.json
```

## Detection Coverage

| Rule ID | Detection Name | Log Source | Severity | MITRE ATT&CK | Detection Logic |
| :--- | :--- | :--- | :---: | :--- | :--- |
| `SSH-001` | SSH Brute Force Attack | `auth.log` | **HIGH** | `T1110.001` | ≥ 5 failed SSH logins from a single IP |
| `SSH-002` | SSH Password Spraying | `auth.log` | **HIGH** | `T1110.003` | Failed logins targeting ≥ 3 distinct usernames from one IP |
| `SSH-003` | Potential Compromised Account | `auth.log` | **CRITICAL** | `T1078` | Successful SSH login following ≥ 3 failed attempts from the same IP |
| `WEB-001` | SQL Injection Attempt | `access.log` | **HIGH** | `T1190` | SQLi patterns (`UNION SELECT`, `' OR '1'='1`, `SLEEP`, etc.) in URI |
| `WEB-002` | Path Traversal Attempt | `access.log` | **HIGH** | `T1083` | Directory traversal sequences (`../`, `%2e%2e/`, `/etc/passwd`) |
| `WEB-003` | Directory Brute-Force / Scanning | `access.log` | **MEDIUM** | `T1595.003` | ≥ 5 HTTP `404` responses from a single IP |

## Screenshots

### CLI Triage Summary
![LogSentinel CLI Output](screenshots/cli_output.png)

### Generated Incident Report (`reports/incident_report.md`)
![LogSentinel Incident Report](screenshots/incident_report.png)

## Quick Start

```bash
git clone https://github.com/ankitkumar-0001/logsentinel.git
cd logsentinel

python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

python3 main.py --auth sample_logs/auth.log --web sample_logs/access.log
```

## CLI Options

| Flag | Description | Default |
| :--- | :--- | :--- |
| `--auth` | Path to Linux `auth.log` file | `None` |
| `--web` | Path to Nginx/Apache `access.log` file | `None` |
| `--rules` | Path to YAML detection rules file | `rules/detections.yaml` |
| `--out-md` | Output path for Markdown incident report | `reports/incident_report.md` |
| `--out-json` | Output path for JSON alert feed | `reports/alerts.json` |

## Project Structure

```text
logsentinel/
├── rules/
│   └── detections.yaml       # MITRE-mapped detection rules
├── sample_logs/
│   ├── auth.log              # Sample SSH attack traffic
│   └── access.log            # Sample Nginx web attack traffic
├── src/
│   ├── parsers.py            # Regex log normalization parsers
│   ├── detector.py           # Stateful correlation & signature engine
│   └── reporter.py           # CLI, JSON, and Markdown reporting
├── reports/                  # Generated incident reports (Markdown & JSON)
├── screenshots/              # Demo screenshots
├── main.py                   # CLI entry point
└── requirements.txt
```

## Planned Enhancements
- AbuseIPDB / VirusTotal IP reputation enrichment for flagged source IPs
- Time-windowed sliding correlation (e.g., 5 failures within 60 seconds)
- Unit test suite using `pytest`