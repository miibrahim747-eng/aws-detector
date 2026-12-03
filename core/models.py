"""Finding data structure shared by all scanners."""
import itertools

SEVERITIES = ["Low", "Medium", "High", "Critical"]  # ascending
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

FEATURE_NAMES = ["public_exposure", "data_sensitivity", "privilege_level", "encryption_missing",
                 "mfa_missing", "logging_missing", "key_age_days", "unused_days", "wildcard_scope"]

_counter = itertools.count(1)


def make_finding(service, resource_type, resource, rule_id, title, description,
                 recommendation, rule_severity, **features):
    """Create a finding. `features` are the inputs of the ML risk model."""
    feats = {name: 0 for name in FEATURE_NAMES}
    feats["data_sensitivity"] = 1
    feats.update(features)
    return {
        "id": f"F-{next(_counter):04d}",
        "service": service,
        "resource_type": resource_type,
        "resource": resource,
        "rule_id": rule_id,
        "title": title,
        "description": description,
        "recommendation": recommendation,
        "rule_severity": rule_severity,
        "features": feats,
        # filled in later by the risk engine
        "ml_severity": None,
        "ml_confidence": None,
        "risk_score": None,
        "severity": rule_severity,
    }
