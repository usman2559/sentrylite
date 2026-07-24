"""
ingest.py — reads log lines (from a file, either as a one-shot pass over an
existing file, or continuously tailing new lines as they're appended) and
runs each line through the rules engine, saving events and any fired alerts.
"""

import time
from . import storage
from . import rules_engine


def process_line(line, source, rules, db_path=None, quiet=False):
    storage.save_event(source, line, db_path=db_path)
    alerts = rules_engine.evaluate_line(line, rules)
    for alert in alerts:
        storage.save_alert(
            rule_id=alert["rule_id"],
            rule_title=alert["rule_title"],
            severity=alert["severity"],
            source_ip=alert["source_ip"],
            match_count=alert["match_count"],
            mitre_id=alert["mitre_id"],
            details=alert["details"],
            db_path=db_path,
        )
        if not quiet:
            ip_info = f" | Source: {alert['source_ip']}" if alert["source_ip"] else ""
            print(f"  [ALERT] {alert['rule_title']}{ip_info} "
                  f"| Severity: {alert['severity'].upper()} | MITRE: {alert['mitre_id']}")
    return alerts


def ingest_file_once(filepath, rules_dir, db_path=None, quiet=False):
    """Read an existing log file top-to-bottom once. Used for demos/testing
    against sample log files, and for batch-processing archived logs."""
    rules = rules_engine.load_rules(rules_dir)
    total_alerts = 0
    with open(filepath, "r") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line:
                continue
            fired = process_line(line, source=filepath, rules=rules, db_path=db_path, quiet=quiet)
            total_alerts += len(fired)
    return total_alerts


def tail_file(filepath, rules_dir, db_path=None, quiet=False, poll_interval=1.0):
    """Continuously watch a log file for new lines (like `tail -f`) and
    evaluate each new line as it arrives. Used for live monitoring."""
    rules = rules_engine.load_rules(rules_dir)
    with open(filepath, "r") as f:
        f.seek(0, 2)  # seek to end — only process new lines from now on
        print(f"  Watching {filepath} for new events... (Ctrl+C to stop)\n")
        while True:
            line = f.readline()
            if not line:
                time.sleep(poll_interval)
                continue
            line = line.rstrip("\n")
            if line:
                process_line(line, source=filepath, rules=rules, db_path=db_path, quiet=quiet)
