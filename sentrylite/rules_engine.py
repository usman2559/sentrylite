"""
rules_engine.py — loads simplified, Sigma-inspired YAML detection rules and
evaluates incoming log lines against them.

Rule format (see rules/*.yml for real examples):

    id: ssh-bruteforce
    title: SSH Brute Force Login Attempt
    severity: high
    mitre_id: T1110
    match:
      pattern: 'Failed password'
      extract_ip: true
    threshold:
      count: 5
      window_seconds: 300

This is deliberately simpler than full Sigma — no complex boolean logic —
because the goal is something a small team can read and write rules for
in five minutes, not a full detection-engineering DSL.
"""

import re
import yaml
from pathlib import Path
from collections import defaultdict, deque
from datetime import datetime, timezone

IP_PATTERN = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')


class Rule:
    def __init__(self, data):
        self.id = data["id"]
        self.title = data["title"]
        self.severity = data.get("severity", "medium")
        self.mitre_id = data.get("mitre_id", "")
        self.pattern = re.compile(data["match"]["pattern"])
        self.extract_ip = data["match"].get("extract_ip", False)
        self.threshold_count = data.get("threshold", {}).get("count", 1)
        self.window_seconds = data.get("threshold", {}).get("window_seconds", 60)

        # Sliding window of match timestamps, keyed by source IP (or "_global_")
        self._matches = defaultdict(deque)

    def evaluate(self, line):
        """Return an alert dict if this line pushes a key over threshold, else None."""
        if not self.pattern.search(line):
            return None

        key = "_global_"
        if self.extract_ip:
            ip_match = IP_PATTERN.search(line)
            key = ip_match.group(0) if ip_match else "_unknown_"

        now = datetime.now(timezone.utc)
        window = self._matches[key]
        window.append(now)

        # Drop timestamps outside the sliding window
        while window and (now - window[0]).total_seconds() > self.window_seconds:
            window.popleft()

        if len(window) >= self.threshold_count:
            alert = {
                "rule_id": self.id,
                "rule_title": self.title,
                "severity": self.severity,
                "mitre_id": self.mitre_id,
                "source_ip": key if key not in ("_global_", "_unknown_") else None,
                "match_count": len(window),
                "details": {"sample_line": line.strip()},
            }
            # Reset window after firing so we don't re-alert on every single
            # subsequent line once threshold is crossed.
            window.clear()
            return alert

        return None


def load_rules(rules_dir):
    """Load all .yml/.yaml rule files from a directory into Rule objects."""
    rules = []
    rules_path = Path(rules_dir)
    for file in sorted(rules_path.glob("*.yml")) + sorted(rules_path.glob("*.yaml")):
        with open(file, "r") as f:
            data = yaml.safe_load(f)
            rules.append(Rule(data))
    return rules


def evaluate_line(line, rules):
    """Run a single log line against all loaded rules, return list of fired alerts."""
    fired = []
    for rule in rules:
        result = rule.evaluate(line)
        if result:
            fired.append(result)
    return fired
