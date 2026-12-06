# SSH Log Analyzer

SSH Log Analyzer is a lightweight SSH authentication log analysis and security alert management tool developed as a personal cybersecurity learning project.

It analyzes historical authentication logs, identifies suspicious activity using rule-based detection, correlates security indicators, and provides a web dashboard for investigating and managing alerts.

## Project Purpose

I developed SSH Log Analyzer to improve my understanding of cybersecurity, software architecture, and security monitoring through a practical project.

My main learning objectives were:

- Understanding the importance of security logs and how they can support incident investigations.
- Parsing and extracting relevant information from SSH authentication logs.
- Developing rule-based detection mechanisms for suspicious authentication activity.
- Implementing a sliding window algorithm to detect repeated authentication failures within a specific time interval.
- Correlating multiple security indicators and assigning alert severity levels.
- Understanding alert investigation, prioritization, and response workflows.
- Designing a simple software architecture with separated responsibilities.
- Understanding communication between a Python detection engine, a Flask application, and a web interface.
- Exploring the difference between in-memory state and persistent storage.

The main objective was not to build an enterprise-grade security product, but to develop my problem-solving skills and understand how fundamental security monitoring mechanisms can be implemented.

## Features

- Upload SSH authentication logs in `.log` or `.txt` format.
- Extract timestamps, source IPv4 addresses, usernames, and authentication outcomes.
- Detect repeated failed authentication attempts and suspicious account activity.
- Correlate detection rules and assign alert priorities.
- Display active security alerts in a web dashboard.
- Investigate individual alerts and view available additional information, including targeted usernames.
- Ignore individual alerts.
- Add source IP addresses to a persistent blacklist.
- Filter alerts associated with blacklisted IP addresses from the dashboard.

## Detection Rules

| Detection rule | Severity |
| --- | --- |
| 8 or more failed authentication attempts from the same IP | Medium |
| 15 or more failed authentication attempts within a 60-second window | High |
| Failed authentication attempts targeting 3 or more distinct usernames | Medium |
| Authentication activity involving the root account | High |
| 8 or more failed attempts targeting 3 or more distinct usernames | High |
| Combined detection above with root authentication activity from the same IP | High |

Multiple alerts may be generated for the same IP when different detection rules are triggered. Some overlapping rules are consolidated by the correlation logic.

These thresholds are experimental rules chosen for this project. They are not universal indicators of malicious activity, and alerts require further investigation.

## Architecture

SSH Log Analyzer separates log analysis, application logic, alert management, and presentation.

```mermaid
flowchart TD
    A[SSH authentication log file] --> B[Flask upload endpoint]
    B --> C[Log parsing]
    C --> D[Rule-based detection]
    D --> E[Alert correlation and prioritization]
    E --> F[Alerts stored in memory]
    F --> G[Security dashboard]
    G --> H[Alert investigation]
    H --> I[Ignore alert]
    H --> J[Add IP to blacklist]
    J --> K[Persistent blacklist file]
```

| Component | Responsibility |
| --- | --- |
| `log_analyzer.py` | Log parsing, detection rules, correlation, and alert generation |
| `main.py` | Flask routes, file uploads, alert state, and communication with templates |
| `alert_manager.py` | Reading, checking, and updating the IP blacklist |
| `templates/` | Dashboard and alert investigation pages |
| `static/` | Interface styling |
| `examples/` | Synthetic SSH logs for testing detection rules |

## Technologies

- Python 3
- Flask
- Jinja2
- HTML5 and CSS3
- Regular expressions
- Python standard library (including `datetime`, `collections`, `pathlib`, and `tempfile`)
- Plain-text persistent storage

## Installation

The project was developed using Python 3.10 in an Ubuntu/WSL environment.

Clone or download the repository, then open a terminal in the project root.

```bash
cd ssh-log-analyzer
python3 -m venv .venv
source .venv/bin/activate
pip install Flask
python src/main.py
```

On Windows PowerShell, activate the virtual environment with `.venv\Scripts\Activate.ps1` instead.

Open the dashboard in your browser:

```text
http://127.0.0.1:5000
```

Run the application from the project root. The current Flask development server is intended for local use only.

## How to Use

1. Open the SSH Log Analyzer dashboard.
2. Select a `.log` or `.txt` file using the upload form.
3. Click **Analyze Logs**.
4. Review the generated security alerts.
5. Click **Investigate** to view an alert's source IP, severity, detection reason, and available additional information.
6. Select **Block IP** to add the source IP to the blacklist and hide its associated alerts, or **Ignore Alert** to hide only the selected alert.

Uploading a new file replaces the current analysis. The blacklist is retained between uploads and application restarts.

The configured upload request limit is 5 MB.

## Supported Log Format

SSH Log Analyzer is designed for SSH password authentication logs following this example structure, including an explicit year in the timestamp:

```text
2026 Nov 21 18:44:50 server sshd[1234]: Failed password for root from 203.0.113.46 port 54321 ssh2
2026 Nov 21 18:45:10 server sshd[1235]: Accepted password for admin from 192.0.2.10 port 54322 ssh2
```

| Field | Example |
| --- | --- |
| Timestamp | `2026 Nov 21 18:44:50` |
| Hostname | `server` |
| Service and process ID | `sshd[1234]` |
| Authentication outcome | `Failed password` or `Accepted password` |
| Username | `root` |
| Source IP | `203.0.113.46` |
| Source port | `54321` |
| Protocol | `ssh2` |

The current parser extracts the timestamp, authentication outcome, username, and IPv4 address. It does not fully validate every field in the example structure.

Users can create synthetic test logs by modifying timestamps, usernames, IP addresses, and ports while preserving the expected structure. SSH Log Analyzer is not a universal log analyzer and does not support every SSH log format.

## Example Logs

The `examples/` directory contains synthetic datasets intended to demonstrate different detection scenarios.

| File | Scenario |
| --- | --- |
| `normal_activity.log` | Normal authentication activity without suspicious patterns |
| `brute_force.log` | Repeated failed authentication attempts within a short period |
| `root_attempts.log` | Authentication activity involving the root account |
| `multiple_accounts.log` | Failed attempts targeting multiple usernames |
| `mixed_activity.log` | A combination of normal and suspicious authentication events |

For repeatable testing, use an empty blacklist or ensure that the example IP addresses have not already been blacklisted.

## Blacklist and Alert Management

Blacklisted IP addresses are stored in `blacklist/blocked_ips.txt`, with one IP address per line. The file is created automatically when the first IP is added.

**Important:** The Block IP action does not actually block network traffic. It records an analyst's decision and filters associated alerts from the dashboard. Actual traffic enforcement would require integration with a firewall or another network security control.

Ignored alerts and individual alert states are currently stored in memory and are not retained after restarting the application or uploading a new log file.

## Current Limitations

- Historical log analysis rather than continuous, real-time monitoring.
- Limited support for SSH password authentication log formats and IPv4 addresses.
- Unsupported lines may be silently skipped; zero alerts does not necessarily mean a file was successfully interpreted or that no threats exist.
- No database or persistent incident history.
- Alert IDs are local to each analysis and can be reused after a new upload.
- No firewall integration or actual network-level blocking.
- No authentication, CSRF protection, or multi-user isolation; intended for local demonstration only.
- Detection thresholds are experimental and may produce false positives or miss suspicious activity.

## Potential Future Improvements

- Real-time log ingestion.
- Improved log validation and parsing statistics.
- Support for additional log formats and authentication methods.
- Persistent alert storage and investigation history.
- Integration with firewalls such as iptables or nftables.
- More advanced detection and event correlation mechanisms.

These are possible extensions rather than requirements for the current learning project.

## Use of Artificial Intelligence

AI was used as a development assistance tool throughout this project.

My main focus was defining the problem, designing the detection logic, developing the core Python analysis mechanisms, making architectural decisions, and understanding how the different components communicate.

AI assistance was primarily used for:

- HTML and CSS development.
- Flask routes and web application integration.
- Auxiliary functions for blacklist management and file handling.
- Generating synthetic log datasets.
- Debugging, reviewing implementation decisions, and preparing documentation.

The purpose of using AI was to reduce time spent on supporting implementation tasks while allowing me to focus on cybersecurity concepts, software architecture, and problem-solving.

## Disclaimer

SSH Log Analyzer is an educational proof of concept intended for local testing and demonstration. It is not designed to replace a production SIEM, IDS, IPS, firewall, or professional security monitoring solution.
