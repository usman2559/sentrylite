"""
dashboard.py — a minimal Flask web UI showing alerts and stats.
Kept to a single file with an inline template to keep the tool
dependency-light and easy to deploy anywhere (even a Raspberry Pi).
"""

from flask import Flask, render_template, jsonify
from . import storage

app = Flask(__name__)


@app.route("/")
def index():
    alerts = storage.get_alerts()
    stats = storage.get_alert_stats()
    return render_template("dashboard.html", alerts=alerts, stats=stats)


@app.route("/api/alerts")
def api_alerts():
    return jsonify(storage.get_alerts())


@app.route("/api/stats")
def api_stats():
    return jsonify(storage.get_alert_stats())


@app.route("/api/acknowledge/<int:alert_id>", methods=["POST"])
def api_acknowledge(alert_id):
    storage.acknowledge_alert(alert_id)
    return jsonify({"status": "ok"})
