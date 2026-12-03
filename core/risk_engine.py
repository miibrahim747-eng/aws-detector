"""Combines rule-based severity with the ML prediction into one final risk level.

Policy: the rule severity is a safety floor. If the ML model is confident (>= 0.75) that the risk is
HIGHER than the rule says, the finding is escalated by at most ONE level. ML never lowers a severity.
"""
import math

from core.models import SEV_RANK, SEVERITIES
from ml.risk_model import RiskPredictor

MIN_CONFIDENCE = 0.75
_predictor = None


def _get_predictor():
    global _predictor
    if _predictor is None:
        _predictor = RiskPredictor()
    return _predictor


def classify(findings):
    predictor = _get_predictor()
    for f in findings:
        sev, conf, score = predictor.predict(f)
        f["ml_severity"], f["ml_confidence"], f["risk_score"] = sev, round(conf, 2), score
        final = f["rule_severity"]
        if SEV_RANK[sev] > SEV_RANK[final] and conf >= MIN_CONFIDENCE:
            final = SEVERITIES[SEV_RANK[final] + 1]  # one level at most
            f["escalated_by_ml"] = True
        f["severity"] = final
    findings.sort(key=lambda f: (-SEV_RANK[f["severity"]], -f["risk_score"]))
    return findings


def summarize(findings):
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for f in findings:
        counts[f["severity"]] += 1
    total = len(findings)
    # 0 (worst) .. 100 (clean) posture score; decays smoothly so it never just pins at 0
    penalty = counts["Critical"] * 10 + counts["High"] * 5 + counts["Medium"] * 2 + counts["Low"] * 0.5
    return {"counts": counts, "total": total, "posture_score": round(100 * math.exp(-penalty / 80))}
