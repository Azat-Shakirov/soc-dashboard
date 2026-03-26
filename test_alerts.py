#!/usr/bin/env python3
"""
Pipeline test script — sends 5 alerts of varying severity through the
SOAR pipeline (n8n → Flask) and reports results.

Usage:
    python test_alerts.py
"""

import time
from alert_sender import AlertSender

N8N_WEBHOOK = "http://localhost:5678/webhook/soc-alert"
FLASK_API = "http://localhost:5000/alerts"

TEST_ALERTS = [
    {
        "name": "SSH Brute Force",
        "severity": "CRITICAL",
        "source_ip": "192.168.1.45",
        "destination": "SRV-DC01",
        "raw_log": "Jan 15 02:14:33 sshd[2847]: Failed password for root from 192.168.1.45 port 52341 ssh2 (attempt 7)",
        "source": "python",
    },
    {
        "name": "Port Scan Detected",
        "severity": "HIGH",
        "source_ip": "45.33.32.156",
        "destination": "10.0.0.1",
        "raw_log": "Jan 15 02:15:01 kernel: iptables DROP IN=eth0 SRC=45.33.32.156 DPT=443 multiple ports",
        "source": "python",
    },
    {
        "name": "Malware Signature Match",
        "severity": "HIGH",
        "source_ip": "10.0.1.50",
        "destination": "WKSTN-042",
        "raw_log": "Jan 15 02:16:44 defender: Threat detected Trojan:Win32/Emotet.AG on WKSTN-042 path C:/Users/temp",
        "source": "python",
    },
    {
        "name": "Failed Auth x5",
        "severity": "MEDIUM",
        "source_ip": "10.0.1.23",
        "destination": "SRV-AUTH01",
        "raw_log": "Jan 15 02:18:09 auth: 5 failed login attempts user admin from 10.0.1.23 in 60 seconds",
        "source": "python",
    },
    {
        "name": "After Hours Login",
        "severity": "LOW",
        "source_ip": "10.0.2.11",
        "destination": "SRV-FILE01",
        "raw_log": "Jan 15 02:31:55 sshd: Accepted password for jsmith from 10.0.2.11 port 44821 at 02:31 (outside hours)",
        "source": "python",
    },
]


def main():
    sender = AlertSender(n8n_webhook_url=N8N_WEBHOOK, fallback_flask_url=FLASK_API)

    print("=" * 60)
    print("  SOC Pipeline Test — Sending 5 alerts")
    print("=" * 60)
    print()

    results = []
    for i, alert in enumerate(TEST_ALERTS, 1):
        print(f"[{i}/5] Sending [{alert['severity']}] {alert['name']}")
        print(f"       {alert['source_ip']} → {alert['destination']}")
        ok = sender.send(alert)
        results.append((alert, ok))
        status = "✓ DELIVERED" if ok else "✗ FAILED"
        print(f"       {status}")
        print()
        if i < len(TEST_ALERTS):
            time.sleep(2)

    print("=" * 60)
    print("  Results")
    print("=" * 60)
    delivered = sum(1 for _, ok in results if ok)
    failed = sum(1 for _, ok in results if not ok)
    print(f"  Delivered: {delivered}/5")
    print(f"  Failed:    {failed}/5")
    print()
    if failed == 0:
        print("  ✓ All alerts delivered successfully!")
        print("  → Check the SOC Dashboard to see them in the alert queue.")
    elif delivered > 0:
        print("  ⚠ Some alerts failed — check that n8n and Flask are running.")
    else:
        print("  ✗ All alerts failed. Make sure at least Flask API is running:")
        print("    python app.py")
    print()


if __name__ == "__main__":
    main()
