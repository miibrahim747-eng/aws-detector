import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.risk_engine import classify, summarize  # noqa: E402
from scanner.demo_data import collect_demo  # noqa: E402
from scanner.iam_scanner import scan_iam  # noqa: E402
from scanner.s3_scanner import scan_s3  # noqa: E402


def _scan():
    inv = collect_demo()
    return classify(scan_s3(inv["s3_buckets"]) + scan_iam(inv["iam_users"], inv["iam_account"]))


def test_all_severities_present():
    s = summarize(_scan())["counts"]
    assert all(s[k] > 0 for k in ("Critical", "High", "Medium", "Low")), s


def test_public_sensitive_bucket_is_critical():
    f = [x for x in _scan() if x["rule_id"] == "S3-001" and x["resource"] == "customer-pii-backups"]
    assert f and f[0]["severity"] == "Critical"


def test_compliant_resources_have_no_findings():
    res = {f["resource"] for f in _scan()}
    assert "prod-config-store" not in res and "secure-frank" not in res


def test_ml_never_lowers_rule_severity():
    order = ["Low", "Medium", "High", "Critical"]
    for f in _scan():
        assert order.index(f["severity"]) >= order.index(f["rule_severity"])


def test_root_findings():
    ids = {f["rule_id"] for f in _scan()}
    assert {"IAM-001", "IAM-002"} <= ids


def test_flask_routes(tmp_path, monkeypatch):
    import config
    monkeypatch.setattr(config, "DATA_DIR", str(tmp_path))
    import app as appmod
    monkeypatch.setattr(appmod, "SCAN_FILE", str(tmp_path / "scan.json"))
    monkeypatch.setattr(appmod, "HISTORY_FILE", str(tmp_path / "hist.json"))
    from core import alerts
    monkeypatch.setattr(alerts, "ALERT_LOG", str(tmp_path / "alerts.log"))
    c = appmod.app.test_client()
    assert c.get("/").status_code == 200
    assert c.post("/scan", data={"mode": "demo"}).status_code == 302
    for path in ("/", "/findings", "/findings?severity=Critical&service=S3", "/alerts",
                 "/report", "/report.csv", "/report.json", "/api/findings"):
        assert c.get(path).status_code == 200, path
