#!/usr/bin/env python3
"""
SentryLite CLI — a lightweight SIEM for small teams.

Usage:
    python3 cli.py scan --log sample-logs/auth.log --rules rules/
    python3 cli.py watch --log /var/log/auth.log --rules rules/
    python3 cli.py dashboard
"""

import argparse
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sentrylite import storage, ingest


def cmd_scan(args):
    storage.init_db()
    print(f"\n{'='*60}")
    print(f"  SENTRYLITE — Scanning {args.log}")
    print(f"{'='*60}\n")
    total = ingest.ingest_file_once(args.log, args.rules)
    print(f"\n{'='*60}")
    print(f"  Scan complete — {total} alert(s) triggered")
    print(f"  Run 'python3 cli.py dashboard' to view them in the web UI")
    print(f"{'='*60}\n")


def cmd_watch(args):
    storage.init_db()
    print(f"\n{'='*60}")
    print(f"  SENTRYLITE — Live monitoring {args.log}")
    print(f"{'='*60}\n")
    try:
        ingest.tail_file(args.log, args.rules)
    except KeyboardInterrupt:
        print("\n  Stopped watching.")


def cmd_dashboard(args):
    from sentrylite.dashboard import app
    print(f"\n  SentryLite dashboard running at http://{args.host}:{args.port}\n")
    app.run(host=args.host, port=args.port, debug=False)


def main():
    parser = argparse.ArgumentParser(description="SentryLite — lightweight SIEM for small teams")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Scan an existing log file once")
    scan_p.add_argument("--log", required=True, help="Path to log file")
    scan_p.add_argument("--rules", default="rules", help="Path to rules directory")
    scan_p.set_defaults(func=cmd_scan)

    watch_p = sub.add_parser("watch", help="Continuously monitor a log file")
    watch_p.add_argument("--log", required=True, help="Path to log file")
    watch_p.add_argument("--rules", default="rules", help="Path to rules directory")
    watch_p.set_defaults(func=cmd_watch)

    dash_p = sub.add_parser("dashboard", help="Launch the web dashboard")
    dash_p.add_argument("--host", default="127.0.0.1")
    dash_p.add_argument("--port", type=int, default=5000)
    dash_p.set_defaults(func=cmd_dashboard)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
