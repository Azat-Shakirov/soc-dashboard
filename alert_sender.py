"""
Alert Sender module — used by Python/Bash detection scripts to push
alerts into the SOAR pipeline via n8n (primary) or Flask API (fallback).

Usage:
    from alert_sender import AlertSender

    sender = AlertSender(
        n8n_webhook_url="http://localhost:5678/webhook/soc-alert",
        fallback_flask_url="http://localhost:5000/alerts"
    )
    sender.send({
        "name": "SSH Brute Force",
        "severity": "CRITICAL",
        "source_ip": "192.168.1.45",
        "destination": "SRV-DC01",
        "raw_log": "sshd[2847]: Failed password for root ...",
    })
"""

import json
import logging
import urllib.request
import urllib.error
from datetime import datetime, timezone

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger(__name__)


class AlertSender:
    """Send security alerts to n8n webhook, with Flask API fallback."""

    def __init__(self, n8n_webhook_url, fallback_flask_url):
        self.n8n_url = n8n_webhook_url
        self.flask_url = fallback_flask_url

    def _post_json(self, url, payload, timeout=5):
        """POST JSON to a URL. Returns (success, response_body)."""
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read().decode("utf-8")
                return True, body
        except (urllib.error.URLError, urllib.error.HTTPError, OSError) as e:
            return False, str(e)

    def send(self, alert_data):
        """
        Send an alert through the pipeline.

        Tries n8n webhook first. If unreachable, falls back to Flask API.
        Returns True if alert was delivered to at least one endpoint.
        """
        # Ensure required fields
        alert = {
            "name": alert_data.get("name", "Unknown Alert"),
            "severity": alert_data.get("severity", "MEDIUM").upper(),
            "source_ip": alert_data.get("source_ip", "unknown"),
            "destination": alert_data.get("destination", "unknown"),
            "raw_log": alert_data.get("raw_log", ""),
            "source": alert_data.get("source", "python"),
            "timestamp": alert_data.get(
                "timestamp",
                datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            ),
        }

        # Try n8n first
        log.info("Sending [%s] %s to n8n webhook...", alert["severity"], alert["name"])
        ok, resp = self._post_json(self.n8n_url, alert)
        if ok:
            log.info("✓ Alert delivered to n8n: %s", resp)
            return True

        log.warning("✗ n8n unreachable (%s) — falling back to Flask API", resp)

        # Fallback to Flask
        log.info("Sending [%s] %s directly to Flask API...", alert["severity"], alert["name"])
        ok, resp = self._post_json(self.flask_url, alert)
        if ok:
            log.info("✓ Alert delivered to Flask API: %s", resp)
            return True

        log.error("✗ Both n8n and Flask API unreachable. Alert NOT delivered.")
        log.error("  Alert: [%s] %s — %s → %s",
                   alert["severity"], alert["name"],
                   alert["source_ip"], alert["destination"])
        return False
