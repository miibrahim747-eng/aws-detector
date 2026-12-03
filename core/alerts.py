"""Module 7 (part) - alert generation. Alerts are written to data/alerts.log and optionally e-mailed."""
import os
import smtplib
from datetime import datetime
from email.message import EmailMessage

import config

ALERT_LOG = os.path.join(config.DATA_DIR, "alerts.log")


def generate_alerts(findings, scan_meta):
    """Return alert dicts for Critical/High findings, persist them, e-mail Critical ones if configured."""
    alerts = [{"time": scan_meta["scanned_at"], "severity": f["severity"], "resource": f["resource"],
               "message": f"{f['title']} ({f['service']} {f['resource_type']})", "finding_id": f["id"]}
              for f in findings if f["severity"] in ("Critical", "High")]
    os.makedirs(config.DATA_DIR, exist_ok=True)
    with open(ALERT_LOG, "a", encoding="utf-8") as fh:
        for a in alerts:
            fh.write(f"{a['time']} [{a['severity'].upper()}] {a['resource']}: {a['message']}\n")
    critical = [a for a in alerts if a["severity"] == "Critical"]
    scan_meta["email_status"] = "disabled"
    if critical and config.SMTP_HOST and config.ALERT_TO:
        try:
            msg = EmailMessage()
            msg["Subject"] = f"[AWS Security] {len(critical)} CRITICAL misconfiguration(s) detected"
            msg["From"], msg["To"] = config.ALERT_FROM or config.SMTP_USER, config.ALERT_TO
            msg.set_content("\n".join(f"- {a['resource']}: {a['message']}" for a in critical))
            with smtplib.SMTP(config.SMTP_HOST, config.SMTP_PORT, timeout=10) as s:
                s.starttls()
                if config.SMTP_USER:
                    s.login(config.SMTP_USER, config.SMTP_PASSWORD)
                s.send_message(msg)
            scan_meta["email_status"] = "sent"
        except Exception as exc:  # noqa: BLE001
            scan_meta["email_status"] = f"failed: {exc}"
    return alerts


def read_recent(limit=30):
    try:
        with open(ALERT_LOG, encoding="utf-8") as fh:
            return [l.rstrip("\n") for l in fh.readlines()[-limit:]][::-1]
    except OSError:
        return []


def now_iso():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")
