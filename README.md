# 🛡️ SentryLite

**A lightweight, open-source SIEM for small teams — real detection, no
enterprise complexity.**

Enterprise SIEM tools (Splunk, QRadar, even open-source Wazuh) are powerful
but heavy — they assume you have a dedicated infrastructure team, a budget,
and days to configure. Most small teams, startups, and solo sysadmins don't
have that, so they run **nothing** — no monitoring, no detection, no alerts.

SentryLite is built for that gap: a single Python tool you can run in
minutes, with human-readable YAML detection rules, that gives you real
threat detection with zero infrastructure overhead.

## What it actually does
- Reads log files (one-shot scan, or live-tail like `tail -f`)
- Evaluates every line against YAML detection rules (Sigma-inspired, but
  simple enough to write your own rule in under a minute)
- Detects threshold-based attack patterns (e.g. "5+ failed logins from the
  same IP in 5 minutes") using a sliding time window
- Stores events and alerts in SQLite — no external database needed
- Ships with a clean web dashboard to view alerts
- Maps every detection to a MITRE ATT&CK technique ID

## Quick Start

```bash
pip install -r requirements.txt --break-system-packages   # Termux/Android
# or: pip install -r requirements.txt                     # standard Linux/Mac

# Scan an existing log file once
python3 cli.py scan --log sample-logs/auth.log --rules rules/

# Continuously watch a live log file
python3 cli.py watch --log /var/log/auth.log --rules rules/

# View results in the dashboard
python3 cli.py dashboard
# then open http://127.0.0.1:5000
```

## Example: detecting SSH brute force in under a minute
```bash
$ python3 cli.py scan --log sample-logs/auth.log --rules rules/

============================================================
  SENTRYLITE — Scanning sample-logs/auth.log
============================================================

  [ALERT] SSH Brute Force Login Attempt | Source: 203.0.113.45 | Severity: HIGH | MITRE: T1110
  [ALERT] Repeated Sudo Authentication Failures | Severity: HIGH | MITRE: T1548
  [ALERT] New User Account Created | Severity: MEDIUM | MITRE: T1136

============================================================
  Scan complete — 3 alert(s) triggered
============================================================
```
*(Real output from running against `sample-logs/auth.log` in this repo — try it yourself.)*

## Writing your own detection rule
Rules are plain YAML — no coding required:

```yaml
id: my-custom-rule
title: Suspicious Activity Pattern
severity: high
mitre_id: T1110
match:
  pattern: 'some text to match with regex'
  extract_ip: true          # pull source IP out of matching lines
threshold:
  count: 5                  # how many matches trigger an alert
  window_seconds: 300       # within this time window
```
Drop the file in `rules/` and it's automatically loaded on the next run.

## Included detection rules
| Rule | Detects | MITRE ATT&CK |
|---|---|---|
| `ssh-bruteforce.yml` | Repeated failed SSH logins from one IP | T1110 |
| `sudo-auth-failure.yml` | Repeated failed sudo/privilege escalation attempts | T1548 |
| `new-user-created.yml` | New user account creation (visibility, not necessarily malicious) | T1136 |

## Project structure
```
sentrylite/
├── cli.py                  # command-line entry point
├── sentrylite/
│   ├── ingest.py            # log reading (one-shot + live tail)
│   ├── rules_engine.py      # YAML rule loading + sliding-window matching
│   ├── storage.py           # SQLite persistence
│   ├── dashboard.py         # Flask web UI
│   └── templates/
│       └── dashboard.html
├── rules/                   # detection rules (YAML)
├── sample-logs/             # sample log for testing
└── requirements.txt
```

## Why this exists
This started as a personal learning project after building a SOC detection
lab and running into the same wall a lot of small teams hit: the good tools
are either too complex to set up quickly, or cost more than a small team
can justify. SentryLite is an attempt to close that gap with something
genuinely simple to run and easy to extend — and to keep improving it as a
real open-source project, not a one-off assignment.

## Roadmap
- [ ] Email/Slack alert notifications
- [ ] Multi-log-source support (watch several files at once)
- [ ] Rule packs for web server logs (Nginx/Apache) and Windows Event Logs
- [ ] Alert acknowledgment workflow in the dashboard UI
- [ ] Dockerized deployment for one-command setup

## Contributing
This is an early-stage open-source project — issues, rule contributions,
and pull requests are welcome.

## License
MIT
