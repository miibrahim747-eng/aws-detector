"""Module 7 (part) - report generation (JSON, CSV, standalone HTML)."""
import csv
import io
import json
from html import escape

COLORS = {"Critical": "#b42318", "High": "#d9480f", "Medium": "#b7791f", "Low": "#2b7a4b"}


def to_json(scan):
    return json.dumps(scan, indent=2, default=str)


def to_csv(scan):
    buf = io.StringIO()
    cols = ["id", "severity", "service", "resource_type", "resource", "rule_id", "title", "description",
            "recommendation", "rule_severity", "ml_severity", "ml_confidence", "risk_score"]
    w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
    w.writeheader()
    w.writerows(scan["findings"])
    return buf.getvalue()


def to_html(scan):
    s, meta = scan["summary"], scan["meta"]
    rows = "".join(
        f"<tr><td><span style='background:{COLORS[f['severity']]};color:#fff;padding:2px 8px;border-radius:10px;"
        f"font-size:12px'>{f['severity']}</span></td><td>{escape(f['service'])}</td>"
        f"<td>{escape(f['resource'])}</td><td><b>{escape(f['title'])}</b><br>{escape(f['description'])}</td>"
        f"<td>{escape(f['recommendation'])}</td><td>{f['risk_score']}</td></tr>" for f in scan["findings"])
    cards = "".join(f"<div class='c' style='border-top:4px solid {COLORS[k]}'><b>{v}</b><span>{k}</span></div>"
                    for k, v in s["counts"].items())
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>AWS Security Report</title>
<style>body{{font:14px/1.5 system-ui,sans-serif;margin:32px;color:#1c2430}}h1{{margin:0}}
.cards{{display:flex;gap:12px;margin:20px 0}}.c{{padding:12px 20px;background:#f4f6f8;border-radius:8px;display:flex;flex-direction:column}}
.c b{{font-size:26px}}table{{border-collapse:collapse;width:100%}}th,td{{border-bottom:1px solid #dde2e8;padding:8px;text-align:left;vertical-align:top}}
th{{background:#f4f6f8}}</style></head><body>
<h1>AWS Cloud Security Misconfiguration Report</h1>
<p>Account: {escape(str(meta['account_id']))} &middot; Region: {escape(meta['region'])} &middot; Mode: {meta['mode']} &middot; Scanned: {meta['scanned_at']}</p>
<p>Security posture score: <b>{s['posture_score']}/100</b> &middot; Total findings: <b>{s['total']}</b></p>
<div class="cards">{cards}</div>
<table><tr><th>Risk</th><th>Service</th><th>Resource</th><th>Issue</th><th>Recommended fix</th><th>ML score</th></tr>{rows}</table>
</body></html>"""
