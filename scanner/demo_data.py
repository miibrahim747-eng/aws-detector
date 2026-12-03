"""Simulated AWS account used in demo mode (no credentials needed).

It is deliberately full of realistic mistakes so every detection rule fires.
"""
_FULL_BLOCK = {"BlockPublicAcls": True, "IgnorePublicAcls": True,
               "BlockPublicPolicy": True, "RestrictPublicBuckets": True}
_NO_BLOCK = {k: False for k in _FULL_BLOCK}


def _bucket(name, **kw):
    base = {"name": name, "region": "us-east-1", "acl_public": False, "policy_public": False,
            "public_access_block": dict(_FULL_BLOCK), "encryption": True, "versioning": True,
            "logging": True, "sensitivity": 1, "errors": []}
    base.update(kw)
    return base


def _key(i, age, last_used, active=True):
    return {"id": f"AKIAEXAMPLE{i:08d}", "age_days": age, "last_used_days": last_used, "active": active}


def _user(name, **kw):
    base = {"name": name, "console_access": True, "mfa": True, "keys": [], "admin_access": False,
            "statements": [], "direct_policies": [], "groups": ["Developers"], "last_login_days": 3}
    base.update(kw)
    return base


def collect_demo():
    buckets = [
        _bucket("customer-pii-backups", acl_public=True, public_access_block=dict(_NO_BLOCK),
                encryption=False, versioning=False, logging=False, sensitivity=3),
        _bucket("company-website-assets", policy_public=True,
                public_access_block={**_FULL_BLOCK, "BlockPublicPolicy": False, "RestrictPublicBuckets": False},
                sensitivity=1, logging=False),
        _bucket("finance-reports-2026", encryption=False, versioning=False, sensitivity=3),
        _bucket("dev-test-uploads", public_access_block={**_FULL_BLOCK, "BlockPublicAcls": False},
                encryption=False, versioning=False, logging=False, sensitivity=1),
        _bucket("internal-app-logs", logging=False, versioning=False, sensitivity=2),
        _bucket("ml-training-data", encryption=True, versioning=False, sensitivity=2),
        _bucket("prod-config-store"),  # fully compliant
    ]
    users = [
        _user("admin-alice", admin_access=True, mfa=False, direct_policies=["AdministratorAccess"],
              groups=[], keys=[_key(1, 410, 2)]),
        _user("dev-bob", mfa=False, keys=[_key(2, 220, 150), _key(3, 30, 1)],
              direct_policies=["S3FullAccessInline"],
              statements=[{"actions": ["s3:*"], "resources": ["*"]}]),
        _user("ci-pipeline", console_access=False, mfa=False, groups=[],
              keys=[_key(4, 540, None)], direct_policies=["ci-deploy"],
              statements=[{"actions": ["*"], "resources": ["*"]}]),
        _user("analyst-carol", mfa=True, keys=[], last_login_days=12),
        _user("contractor-dave", mfa=False, last_login_days=130, keys=[_key(5, 95, 95)],
              direct_policies=["ReadOnlyEC2"],
              statements=[{"actions": ["ec2:Describe*"], "resources": ["*"]}]),
        _user("ops-erin", mfa=True, keys=[_key(6, 20, 0)],
              statements=[{"actions": ["iam:*"], "resources": ["*"]}],
              direct_policies=["IAMManager"]),
        _user("secure-frank", mfa=True, keys=[_key(7, 15, 1)]),  # compliant
    ]
    account = {"root_mfa": False, "root_access_keys": 1,
               "password_policy": {"min_length": 8, "require_symbols": False, "require_numbers": True,
                                   "require_upper": False, "require_lower": True}}
    return {"mode": "demo", "account_id": "123456789012 (simulated)", "region": "us-east-1",
            "s3_buckets": buckets, "iam_users": users, "iam_account": account}
