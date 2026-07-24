"""
storage.py — SQLite-backed storage for raw events and generated alerts.

Kept intentionally simple (SQLite, no external DB server) so SentryLite can
run on a single small VM or even a Raspberry Pi — no infrastructure needed.
"""

import sqlite3
import json
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path(__file__).parent.parent / "sentrylite.db"


def get_connection(db_path=None):
    conn = sqlite3.connect(db_path or DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path=None):
    conn = get_connection(db_path)
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source TEXT NOT NULL,
            raw_line TEXT NOT NULL,
            ingested_at TEXT NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            rule_id TEXT NOT NULL,
            rule_title TEXT NOT NULL,
            severity TEXT NOT NULL,
            source_ip TEXT,
            match_count INTEGER,
            mitre_id TEXT,
            details TEXT,
            detected_at TEXT NOT NULL,
            acknowledged INTEGER DEFAULT 0
        )
    """)
    conn.commit()
    conn.close()


def save_event(source, raw_line, db_path=None):
    conn = get_connection(db_path)
    conn.execute(
        "INSERT INTO events (source, raw_line, ingested_at) VALUES (?, ?, ?)",
        (source, raw_line, datetime.now(timezone.utc).isoformat())
    )
    conn.commit()
    conn.close()


def save_alert(rule_id, rule_title, severity, source_ip, match_count, mitre_id, details, db_path=None):
    conn = get_connection(db_path)
    conn.execute(
        """INSERT INTO alerts
           (rule_id, rule_title, severity, source_ip, match_count, mitre_id, details, detected_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (rule_id, rule_title, severity, source_ip, match_count, mitre_id,
         json.dumps(details), datetime.now(timezone.utc).isoformat())
    )
    conn.commit()
    conn.close()


def get_alerts(db_path=None, limit=200):
    conn = get_connection(db_path)
    rows = conn.execute(
        "SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return [dict(row) for row in rows]


def get_alert_stats(db_path=None):
    conn = get_connection(db_path)
    total = conn.execute("SELECT COUNT(*) as c FROM alerts").fetchone()["c"]
    by_severity = conn.execute(
        "SELECT severity, COUNT(*) as c FROM alerts GROUP BY severity"
    ).fetchall()
    total_events = conn.execute("SELECT COUNT(*) as c FROM events").fetchone()["c"]
    conn.close()
    return {
        "total_alerts": total,
        "total_events": total_events,
        "by_severity": {row["severity"]: row["c"] for row in by_severity},
    }


def acknowledge_alert(alert_id, db_path=None):
    conn = get_connection(db_path)
    conn.execute("UPDATE alerts SET acknowledged = 1 WHERE id = ?", (alert_id,))
    conn.commit()
    conn.close()
