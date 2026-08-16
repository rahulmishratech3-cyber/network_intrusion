"""
NIDS-Nexus Enterprise — Multi-Channel Notification Dispatcher
Sends alerts via Slack webhook and/or Email (SMTP).
Debounced: max 1 notification per IP per 5 minutes to prevent spam.
"""

import time
import json
import smtplib
import threading
import requests
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

from config import (
    SLACK_ENABLED, SLACK_WEBHOOK_URL,
    SMTP_ENABLED, SMTP_HOST, SMTP_PORT,
    SMTP_USER, SMTP_PASSWORD, SMTP_TO
)

# Debounce cache: ip -> last_notified_timestamp
_debounce: dict = {}
_debounce_ttl = 300   # 5 minutes
_lock = threading.Lock()


def _is_debounced(ip: str) -> bool:
    now = time.time()
    with _lock:
        last = _debounce.get(ip, 0)
        if now - last < _debounce_ttl:
            return True
        _debounce[ip] = now
    return False


def _send_slack(alert: dict):
    if not SLACK_ENABLED or not SLACK_WEBHOOK_URL:
        return
    severity = alert.get("severity", "MEDIUM")
    color_map = {
        "CRITICAL": "#FF0000",
        "HIGH":     "#FF6600",
        "MEDIUM":   "#FFB300",
        "LOW":      "#36a64f",
    }
    payload = {
        "attachments": [{
            "color": color_map.get(severity, "#888888"),
            "title": f"🚨 NIDS-Nexus — {severity} Threat Detected",
            "fields": [
                {"title": "Type",        "value": alert.get("type", ""),       "short": True},
                {"title": "Category",    "value": alert.get("category", ""),   "short": True},
                {"title": "Severity",    "value": severity,                     "short": True},
                {"title": "Source IP",   "value": alert.get("src_ip", "?"),    "short": True},
                {"title": "Description", "value": alert.get("description", ""), "short": False},
                {"title": "Timestamp",   "value": alert.get("timestamp", ""),  "short": True},
            ],
            "footer": "NIDS-Nexus Enterprise"
        }]
    }
    try:
        requests.post(SLACK_WEBHOOK_URL, json=payload, timeout=5)
    except Exception as e:
        print(f"[NOTIFY] Slack send failed: {e}")


def _send_email(alert: dict):
    if not SMTP_ENABLED or not SMTP_USER or not SMTP_TO:
        return
    severity = alert.get("severity", "MEDIUM")
    subject  = f"[NIDS-Nexus] {severity} ALERT — {alert.get('category', 'Threat')} from {alert.get('src_ip', '?')}"

    body = f"""
NIDS-Nexus Enterprise Security Alert
======================================
Severity:    {severity}
Type:        {alert.get('type', '')}
Category:    {alert.get('category', '')}
Source IP:   {alert.get('src_ip', 'Unknown')}
Destination: {alert.get('dst_ip', 'Unknown')}
Description: {alert.get('description', '')}
Timestamp:   {alert.get('timestamp', '')}

This is an automated alert from your NIDS-Nexus Enterprise deployment.
"""
    msg = MIMEMultipart()
    msg["From"]    = SMTP_USER
    msg["To"]      = SMTP_TO
    msg["Subject"] = subject
    msg.attach(MIMEText(body, "plain"))

    try:
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=10) as server:
            server.starttls()
            server.login(SMTP_USER, SMTP_PASSWORD)
            server.send_message(msg)
    except Exception as e:
        print(f"[NOTIFY] Email send failed: {e}")


def dispatch(alert: dict):
    """
    Dispatch alert notifications asynchronously.
    Only fires for HIGH/CRITICAL alerts. Debounced per source IP.
    """
    severity = alert.get("severity", "LOW")
    if severity not in ("HIGH", "CRITICAL"):
        return

    src_ip = alert.get("src_ip", "unknown")
    if _is_debounced(src_ip):
        return

    # Fire and forget in background thread
    threading.Thread(target=_send_slack, args=(alert,), daemon=True).start()
    threading.Thread(target=_send_email,  args=(alert,), daemon=True).start()
