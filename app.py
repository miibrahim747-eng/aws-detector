"""Module 6 - Flask security monitoring dashboard.   Run:  python app.py"""
import json
import os
from datetime import datetime

from flask import (Flask, Response, abort, flash, jsonify, redirect, render_template,
                   request, url_for)

import config
from core import alerts, reports
from core.models import SEVERITIES
from core.risk_engine import classify, summarize
from ml.risk_model import load_metrics
from scanner.aws_client import AWSConnectionError, collect_live
from scanner.demo_data import collect_demo
from scanner.iam_scanner import scan_iam
from scanner.s3_scanner import scan_s3

app = Flask(__name__)
app.secret_key = config.SECRET_KEY

SCAN_FILE = os.path.join(config.DATA_DIR, "last_scan.json")
HISTORY_FILE = os.path.join(config.DATA_DIR, "history.json")


# ---------------------------------------------------------------- pipeline
def run_scan(mode):
    """Collect -> detect -> classify -> alert -> persist."""
    inventory = collect_live() if mode == "live" else collect_demo()
    findings = scan_s3(inventory["s3_buckets"]) + scan_iam(inventory["iam_users"], inventory["iam_account"])
    findings = classify(findings)
    meta = {"mode": inventory["mode"], "account_id": inventory["account_id"], "region": inventory["region"],
            "scanned_at": alerts.now_iso(),
            "resources": {"S3 buckets": len(inventory["s3_buckets"]),
                          "IAM users": len(inventory["iam_users"])}}
    summary = summarize(findings)
    meta["alerts"] = alerts.generate_alerts(findings, meta)
    scan = {"meta": meta, "summary": summary, "findings": findings}
    os.makedirs(config.DATA_DIR, exist_ok=True)
    with open(SCAN_FILE, "w", encoding="utf-8") as fh:
        json.dump(scan, fh, default=str)
    history = _load(HISTORY_FILE, [])
    history.append({"time": meta["scanned_at"], "posture": summary["posture_score"],
                    "total": summary["total"], **summary["counts"]})
    with open(HISTORY_FILE, "w", encoding="utf-8") as fh:
        json.dump(history[-20:], fh)
    return scan


def _load(path, default):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def current_scan():
    scan = _load(SCAN_FILE, None)
    if scan is None and config.ON_VERCEL:
        # serverless instances start empty, so build a demo scan on first request
        scan = run_scan("demo")
    return scan


@app.context_processor
def inject_flags():
    return {"allow_live": config.ALLOW_LIVE}


# ------------------------------------------------------------------ routes
@app.route("/")
def dashboard():
    scan = current_scan()
    if not scan:
        return render_template("dashboard.html", scan=None, mode=config.DEFAULT_MODE)
    counts, total = scan["summary"]["counts"], max(scan["summary"]["total"], 1)
    # conic-gradient stops for the donut chart
    colors = {"Critical": "#b42318", "High": "#e8590c", "Medium": "#e0a82e", "Low": "#3d9a62"}
    stops, acc = [], 0.0
    for sev in ("Critical", "High", "Medium", "Low"):
        end = acc + counts[sev] / total * 100
        stops.append(f"{colors[sev]} {acc:.2f}% {end:.2f}%")
        acc = end
    by_service = {}
    for f in scan["findings"]:
        by_service.setdefault(f["service"], {s: 0 for s in SEVERITIES})[f["severity"]] += 1
    return render_template("dashboard.html", scan=scan, mode=config.DEFAULT_MODE,
                           donut=", ".join(stops) if scan["summary"]["total"] else "#e5e9ee 0% 100%",
                           by_service=by_service, top=scan["findings"][:6],
                           history=_load(HISTORY_FILE, []), metrics=load_metrics(),
                           recent_alerts=alerts.read_recent(8))


@app.route("/scan", methods=["POST"])
def scan_route():
    mode = request.form.get("mode", config.DEFAULT_MODE)
    if mode == "live" and not config.ALLOW_LIVE:
        flash("Live AWS scanning is disabled on this public deployment. Run the app locally to scan a real account.", "err")
        return redirect(url_for("dashboard"))
    try:
        scan = run_scan(mode)
        flash(f"Scan complete ({scan['meta']['mode']} mode): {scan['summary']['total']} findings.", "ok")
    except AWSConnectionError as exc:
        flash(f"Live scan failed: {exc}", "err")
    except Exception as exc:  # noqa: BLE001
        flash(f"Scan failed: {exc}", "err")
    return redirect(url_for("dashboard"))


@app.route("/findings")
def findings_page():
    scan = current_scan()
    if not scan:
        return redirect(url_for("dashboard"))
    sev, svc = request.args.get("severity", ""), request.args.get("service", "")
    items = [f for f in scan["findings"]
             if (not sev or f["severity"] == sev) and (not svc or f["service"] == svc)]
    return render_template("findings.html", scan=scan, findings=items, sev=sev, svc=svc,
                           severities=list(reversed(SEVERITIES)))


@app.route("/alerts")
def alerts_page():
    return render_template("alerts.html", log=alerts.read_recent(100), scan=current_scan())


@app.route("/report")
def report_html():
    scan = current_scan() or abort(404)
    return Response(reports.to_html(scan), mimetype="text/html")


@app.route("/report.csv")
def report_csv():
    scan = current_scan() or abort(404)
    return Response(reports.to_csv(scan), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=aws_security_report.csv"})


@app.route("/report.json")
def report_json():
    scan = current_scan() or abort(404)
    return Response(reports.to_json(scan), mimetype="application/json",
                    headers={"Content-Disposition": "attachment; filename=aws_security_report.json"})


@app.route("/api/findings")
def api_findings():
    scan = current_scan() or abort(404)
    return jsonify(scan)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
