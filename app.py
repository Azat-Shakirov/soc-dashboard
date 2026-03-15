"""
SOC Dashboard Flask API — Central data layer for the SOAR pipeline.
Stores alerts in alerts.json, provides REST endpoints for dashboard and n8n.
"""

import json
import os
import logging
from datetime import datetime, timezone

from flask import Flask, request, jsonify
from flask_cors import CORS

app = Flask(__name__)
CORS(app)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger(__name__)

ALERTS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "alerts.json")
alerts = []
alert_counter = 0


# ── Seed Data ────────────────────────────────────────────────────────────────

SEED_ALERTS = [
    {"severity": "CRITICAL", "name": "SSH Brute Force", "source_ip": "192.168.1.45", "destination": "SRV-DC01", "raw_log": "sshd[2847]: Failed password for root from 192.168.1.45 port 52341 ssh2 (attempt 12)", "status": "Investigating", "source": "python"},
    {"severity": "HIGH", "name": "Port Scan Detected", "source_ip": "45.33.32.156", "destination": "10.0.0.1", "raw_log": "kernel: iptables DROP IN=eth0 SRC=45.33.32.156 DPT=22,80,443,3389 multiple ports scanned", "status": "Open", "source": "python"},
    {"severity": "HIGH", "name": "Malware Detected", "source_ip": "10.0.1.50", "destination": "WKSTN-042", "raw_log": "defender: Threat detected Trojan:Win32/Emotet.AG path C:/Users/jsmith/Downloads/invoice.exe", "status": "Investigating", "source": "python"},
    {"severity": "MEDIUM", "name": "Failed Auth x5", "source_ip": "10.0.1.23", "destination": "SRV-AUTH01", "raw_log": "auth: 5 failed login attempts user admin from 10.0.1.23 in 60 seconds", "status": "Open", "source": "python"},
    {"severity": "LOW", "name": "After-Hours Login", "source_ip": "10.0.2.11", "destination": "SRV-FILE01", "raw_log": "sshd: Accepted password for jsmith from 10.0.2.11 port 44821 at 02:31 (outside business hours)", "status": "Closed", "source": "python"},
]


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_alerts():
    """Load alerts from JSON file, or create seed data if missing."""
    global alerts, alert_counter
    if os.path.exists(ALERTS_FILE):
        try:
            with open(ALERTS_FILE, "r") as f:
                alerts = json.load(f)
            if alerts:
                nums = []
                for a in alerts:
                    try:
                        nums.append(int(a["id"].replace("ALT-", "")))
                    except (ValueError, KeyError):
                        pass
                alert_counter = max(nums) if nums else 0
            log.info("Loaded %d alerts from %s", len(alerts), ALERTS_FILE)
            return
        except (json.JSONDecodeError, IOError) as e:
            log.warning("Failed to read %s: %s — recreating with seed data", ALERTS_FILE, e)

    alerts = []
    alert_counter = 0
    for i, seed in enumerate(SEED_ALERTS):
        alert_counter += 1
        base = datetime(2026, 3, 6, 2, 14, 0, tzinfo=timezone.utc)
        from datetime import timedelta
        ts = (base + timedelta(minutes=i * 7)).strftime("%Y-%m-%dT%H:%M:%SZ")
        alert = {
            "id": f"ALT-{alert_counter:04d}",
            "timestamp": ts,
            "severity": seed["severity"],
            "name": seed["name"],
            "source_ip": seed["source_ip"],
            "destination": seed["destination"],
            "raw_log": seed["raw_log"],
            "status": seed["status"],
            "source": seed["source"],
            "enriched": {
                "ip_reputation": 0,
                "country": "",
                "isp": "",
                "tags": [],
                "malware_families": [],
            },
            "analyst_notes": "",
            "escalated": seed["severity"] == "CRITICAL",
            "created_at": ts,
            "updated_at": ts,
        }
        alerts.append(alert)
    save_alerts()
    log.info("Created %s with %d seed alerts", ALERTS_FILE, len(alerts))


def save_alerts():
    """Write alerts list to JSON file."""
    try:
        with open(ALERTS_FILE, "w") as f:
            json.dump(alerts, f, indent=2)
    except IOError as e:
        log.error("Failed to save alerts: %s", e)


# ── Routes ───────────────────────────────────────────────────────────────────


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "alerts_count": len(alerts), "timestamp": now_iso()})


@app.route("/alerts", methods=["GET"])
def get_alerts():
    result = list(alerts)

    severity = request.args.get("severity")
    if severity:
        result = [a for a in result if a["severity"].upper() == severity.upper()]

    status = request.args.get("status")
    if status:
        result = [a for a in result if a["status"].lower() == status.lower()]

    result.sort(key=lambda a: a.get("timestamp", ""), reverse=True)
    return jsonify(result)


@app.route("/alerts", methods=["POST"])
def create_alert():
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "Request body must be JSON"}), 400

    required = ["name", "severity"]
    missing = [f for f in required if f not in data]
    if missing:
        return jsonify({"error": f"Missing required fields: {', '.join(missing)}"}), 400

    global alert_counter
    alert_counter += 1
    ts = now_iso()

    alert = {
        "id": data.get("id") or f"ALT-{alert_counter:04d}",
        "timestamp": data.get("timestamp", ts),
        "severity": data["severity"].upper(),
        "name": data["name"],
        "source_ip": data.get("source_ip", "unknown"),
        "destination": data.get("destination", "unknown"),
        "raw_log": data.get("raw_log", ""),
        "status": data.get("status", "Open"),
        "source": data.get("source", "manual"),
        "enriched": data.get("enriched", {
            "ip_reputation": 0,
            "country": "",
            "isp": "",
            "tags": [],
            "malware_families": [],
        }),
        "analyst_notes": data.get("analyst_notes", ""),
        "escalated": data.get("escalated", False),
        "created_at": ts,
        "updated_at": ts,
    }

    # Don't duplicate the ID if it was auto-generated but already provided
    if data.get("id") and any(a["id"] == data["id"] for a in alerts):
        alert_counter -= 1
        alert["id"] = f"ALT-{alert_counter + 1:04d}"
        alert_counter += 1

    alerts.append(alert)
    save_alerts()

    log.info("NEW ALERT %s [%s] %s — %s → %s (source: %s)",
             alert["id"], alert["severity"], alert["name"],
             alert["source_ip"], alert["destination"], alert["source"])

    return jsonify(alert), 201


@app.route("/alerts/<alert_id>", methods=["PUT"])
def update_alert(alert_id):
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "Request body must be JSON"}), 400

    alert = next((a for a in alerts if a["id"] == alert_id), None)
    if not alert:
        return jsonify({"error": f"Alert {alert_id} not found"}), 404

    updatable = ["status", "analyst_notes", "escalated", "enriched", "severity"]
    for field in updatable:
        if field in data:
            alert[field] = data[field]

    alert["updated_at"] = now_iso()
    save_alerts()

    log.info("UPDATED %s — %s", alert_id, {k: data[k] for k in updatable if k in data})
    return jsonify(alert)


# ── Main ─────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    load_alerts()
    log.info("Flask SOC API starting on http://localhost:5000")
    app.run(host="0.0.0.0", port=5000, debug=True)
