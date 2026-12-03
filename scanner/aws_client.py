"""Module 1 - AWS Resource Monitoring.

Collectors return *normalised* dictionaries so the same detection rules run on
live AWS data and on demo data. Only read-only AWS API calls are used.

Minimum IAM permissions for live mode (attach to the scanning identity):
  s3:ListAllMyBuckets, s3:GetBucketLocation, s3:GetBucketAcl, s3:GetBucketPolicyStatus,
  s3:GetBucketPublicAccessBlock, s3:GetEncryptionConfiguration, s3:GetBucketVersioning,
  s3:GetBucketLogging, s3:GetBucketTagging,
  iam:ListUsers, iam:GetLoginProfile, iam:ListMFADevices, iam:ListAccessKeys,
  iam:GetAccessKeyLastUsed, iam:ListAttachedUserPolicies, iam:ListUserPolicies,
  iam:GetUserPolicy, iam:GetPolicy, iam:GetPolicyVersion, iam:ListGroupsForUser,
  iam:GetAccountSummary, iam:GetAccountPasswordPolicy
(The AWS-managed "SecurityAudit" policy covers all of these.)
"""
from datetime import datetime, timezone

import config


class AWSConnectionError(Exception):
    pass


def _session():
    try:
        import boto3  # imported lazily so demo mode works without boto3
    except ImportError as exc:
        raise AWSConnectionError(
            "boto3 is not installed. Run: pip install boto3") from exc
    kwargs = {"region_name": config.AWS_REGION}
    if config.AWS_PROFILE:
        kwargs["profile_name"] = config.AWS_PROFILE
    session = boto3.Session(**kwargs)
    try:
        ident = session.client("sts").get_caller_identity()
    except Exception as exc:  # noqa: BLE001
        raise AWSConnectionError(f"Could not authenticate to AWS: {exc}") from exc
    return session, ident


def _days_since(dt):
    if dt is None:
        return None
    return (datetime.now(timezone.utc) - dt).days


def _sensitivity_from_tags(tags):
    value = " ".join(f"{k}={v}" for k, v in tags.items()).lower()
    if any(w in value for w in ("confidential", "pii", "restricted", "sensitive", "finance", "customer")):
        return 3
    if any(w in value for w in ("internal", "private", "prod")):
        return 2
    return 1


def collect_s3(session):
    from botocore.exceptions import ClientError
    s3 = session.client("s3")
    buckets = []
    for b in s3.list_buckets().get("Buckets", []):
        name = b["Name"]
        item = {"name": name, "region": None, "acl_public": False, "policy_public": False,
                "public_access_block": {"BlockPublicAcls": False, "IgnorePublicAcls": False,
                                        "BlockPublicPolicy": False, "RestrictPublicBuckets": False},
                "encryption": False, "versioning": False, "logging": False,
                "sensitivity": 1, "errors": []}

        def attempt(label, fn):
            try:
                return fn()
            except ClientError as e:
                code = e.response["Error"]["Code"]
                if code not in ("NoSuchPublicAccessBlockConfiguration",
                                "ServerSideEncryptionConfigurationNotFoundError",
                                "NoSuchTagSet", "NoSuchBucketPolicy"):
                    item["errors"].append(f"{label}: {code}")
                return None

        loc = attempt("location", lambda: s3.get_bucket_location(Bucket=name))
        item["region"] = (loc or {}).get("LocationConstraint") or "us-east-1"

        acl = attempt("acl", lambda: s3.get_bucket_acl(Bucket=name))
        if acl:
            for g in acl.get("Grants", []):
                uri = g.get("Grantee", {}).get("URI", "")
                if uri.endswith("/AllUsers") or uri.endswith("/AuthenticatedUsers"):
                    item["acl_public"] = True

        pol = attempt("policy_status", lambda: s3.get_bucket_policy_status(Bucket=name))
        if pol:
            item["policy_public"] = bool(pol["PolicyStatus"].get("IsPublic"))

        pab = attempt("public_access_block", lambda: s3.get_public_access_block(Bucket=name))
        if pab:
            item["public_access_block"] = pab["PublicAccessBlockConfiguration"]

        enc = attempt("encryption", lambda: s3.get_bucket_encryption(Bucket=name))
        item["encryption"] = bool(enc)

        ver = attempt("versioning", lambda: s3.get_bucket_versioning(Bucket=name))
        item["versioning"] = (ver or {}).get("Status") == "Enabled"

        log = attempt("logging", lambda: s3.get_bucket_logging(Bucket=name))
        item["logging"] = bool(log and log.get("LoggingEnabled"))

        tags = attempt("tags", lambda: s3.get_bucket_tagging(Bucket=name))
        tagmap = {t["Key"]: t["Value"] for t in (tags or {}).get("TagSet", [])}
        item["sensitivity"] = _sensitivity_from_tags({**tagmap, "name": name})
        buckets.append(item)
    return buckets


def _statements(doc):
    stmts = doc.get("Statement", [])
    if isinstance(stmts, dict):
        stmts = [stmts]
    out = []
    for s in stmts:
        if s.get("Effect") != "Allow":
            continue
        actions = s.get("Action", [])
        resources = s.get("Resource", [])
        out.append({"actions": [actions] if isinstance(actions, str) else actions,
                    "resources": [resources] if isinstance(resources, str) else resources})
    return out


def collect_iam(session):
    from botocore.exceptions import ClientError
    iam = session.client("iam")
    users = []
    for page in iam.get_paginator("list_users").paginate():
        for u in page["Users"]:
            name = u["UserName"]
            user = {"name": name, "console_access": False, "mfa": False, "keys": [],
                    "admin_access": False, "statements": [], "direct_policies": [],
                    "groups": [], "last_login_days": _days_since(u.get("PasswordLastUsed"))}
            try:
                iam.get_login_profile(UserName=name)
                user["console_access"] = True
            except ClientError:
                pass
            user["mfa"] = bool(iam.list_mfa_devices(UserName=name)["MFADevices"])
            for k in iam.list_access_keys(UserName=name)["AccessKeyMetadata"]:
                lu = iam.get_access_key_last_used(AccessKeyId=k["AccessKeyId"])["AccessKeyLastUsed"]
                user["keys"].append({"id": k["AccessKeyId"], "active": k["Status"] == "Active",
                                     "age_days": _days_since(k["CreateDate"]),
                                     "last_used_days": _days_since(lu.get("LastUsedDate"))})
            user["groups"] = [g["GroupName"] for g in iam.list_groups_for_user(UserName=name)["Groups"]]
            for p in iam.list_attached_user_policies(UserName=name)["AttachedPolicies"]:
                user["direct_policies"].append(p["PolicyName"])
                if p["PolicyName"] == "AdministratorAccess":
                    user["admin_access"] = True
                    continue
                if p["PolicyArn"].startswith("arn:aws:iam::aws:"):
                    continue  # AWS-managed policies other than admin are not parsed
                meta = iam.get_policy(PolicyArn=p["PolicyArn"])["Policy"]
                doc = iam.get_policy_version(PolicyArn=p["PolicyArn"],
                                             VersionId=meta["DefaultVersionId"])["PolicyVersion"]["Document"]
                user["statements"] += _statements(doc)
            for pname in iam.list_user_policies(UserName=name)["PolicyNames"]:
                user["direct_policies"].append(pname)
                doc = iam.get_user_policy(UserName=name, PolicyName=pname)["PolicyDocument"]
                user["statements"] += _statements(doc)
            users.append(user)

    summary = iam.get_account_summary()["SummaryMap"]
    try:
        pp = iam.get_account_password_policy()["PasswordPolicy"]
        policy = {"min_length": pp.get("MinimumPasswordLength", 0),
                  "require_symbols": pp.get("RequireSymbols", False),
                  "require_numbers": pp.get("RequireNumbers", False),
                  "require_upper": pp.get("RequireUppercaseCharacters", False),
                  "require_lower": pp.get("RequireLowercaseCharacters", False)}
    except ClientError:
        policy = None
    account = {"root_mfa": bool(summary.get("AccountMFAEnabled")),
               "root_access_keys": summary.get("AccountAccessKeysPresent", 0),
               "password_policy": policy}
    return users, account


def collect_live():
    session, ident = _session()
    s3 = collect_s3(session)
    users, account = collect_iam(session)
    return {"mode": "live", "account_id": ident["Account"], "region": config.AWS_REGION,
            "s3_buckets": s3, "iam_users": users, "iam_account": account}
