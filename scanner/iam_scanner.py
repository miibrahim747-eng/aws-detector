"""Module 3 - IAM Permission Analysis."""
import config
from core.models import make_finding


def _wildcards(statements):
    """Return (full_admin, service_wildcard, wide_resource) for a list of Allow statements."""
    full_admin = service_wild = False
    for s in statements:
        acts, res = s["actions"], s["resources"]
        star_res = "*" in res
        if "*" in acts and star_res:
            full_admin = True
        elif star_res and any(a.endswith(":*") for a in acts):
            service_wild = True
    return full_admin, service_wild


def scan_iam(users, account):
    findings = []

    # ---- account level ----------------------------------------------------
    if not account["root_mfa"]:
        findings.append(make_finding(
            "IAM", "Root account", "root", "IAM-001", "Root account has no MFA",
            "The root user has unrestricted access to everything and is not protected by MFA.",
            "Enable a hardware or virtual MFA device for the root user immediately.",
            "Critical", privilege_level=3, mfa_missing=1, data_sensitivity=3, wildcard_scope=1))
    if account["root_access_keys"]:
        findings.append(make_finding(
            "IAM", "Root account", "root", "IAM-002", "Root account has active access keys",
            "Root access keys give programmatic, unrestricted access and cannot be scoped down.",
            "Delete root access keys and use IAM roles/users with least privilege.",
            "Critical", privilege_level=3, data_sensitivity=3, wildcard_scope=1, key_age_days=365))
    pp = account["password_policy"]
    if pp is None or pp["min_length"] < config.PASSWORD_MIN_LENGTH or not (
            pp["require_symbols"] and pp["require_numbers"] and pp["require_upper"] and pp["require_lower"]):
        findings.append(make_finding(
            "IAM", "Account", "password-policy", "IAM-003", "Weak account password policy",
            f"Password policy is missing or weaker than recommended (min length "
            f"{config.PASSWORD_MIN_LENGTH}, upper, lower, number and symbol required).",
            "Run: aws iam update-account-password-policy --minimum-password-length 14 "
            "--require-symbols --require-numbers --require-uppercase-characters --require-lowercase-characters",
            "Medium", privilege_level=1, mfa_missing=0.5))

    # ---- user level -------------------------------------------------------
    for u in users:
        name = u["name"]
        full_admin, service_wild = _wildcards(u["statements"])
        is_admin = u["admin_access"] or full_admin
        priv = 3 if is_admin else (2 if service_wild else 1)

        if is_admin:
            findings.append(make_finding(
                "IAM", "User", name, "IAM-004", "User has full administrator privileges",
                "The user holds AdministratorAccess or an Allow * on * statement, violating least privilege.",
                "Replace with a scoped policy, or move admin duties into an assumable role protected by MFA.",
                "High", privilege_level=3, wildcard_scope=1, mfa_missing=0 if u["mfa"] else 1,
                data_sensitivity=3))
        elif service_wild:
            findings.append(make_finding(
                "IAM", "User", name, "IAM-005", "Wildcard service permissions on all resources",
                "A policy allows <service>:* on Resource '*', granting far more than typically needed.",
                "Limit actions to those required and restrict Resource to specific ARNs.",
                "Medium", privilege_level=2, wildcard_scope=1, data_sensitivity=2,
                mfa_missing=0 if u["mfa"] else 1))

        if u["console_access"] and not u["mfa"]:
            findings.append(make_finding(
                "IAM", "User", name, "IAM-006", "Console user without MFA",
                "The user can sign in to the console with only a password.",
                "Require an MFA device and add a policy that denies actions when MFA is absent.",
                "High" if is_admin else "Medium", mfa_missing=1, privilege_level=priv,
                data_sensitivity=2))

        if u["direct_policies"]:
            findings.append(make_finding(
                "IAM", "User", name, "IAM-007", "Policies attached directly to the user",
                "Permissions are attached to the user instead of via groups/roles, which is hard to audit.",
                "Move permissions into IAM groups or roles and detach the direct policies.",
                "Low", privilege_level=priv - 1 if priv > 1 else 0))

        for k in u["keys"]:
            if not k["active"]:
                continue
            if k["age_days"] is not None and k["age_days"] > config.ACCESS_KEY_MAX_AGE_DAYS:
                findings.append(make_finding(
                    "IAM", "Access key", f"{name}/{k['id']}", "IAM-008",
                    f"Access key older than {config.ACCESS_KEY_MAX_AGE_DAYS} days",
                    f"Key is {k['age_days']} days old. Long-lived credentials raise the chance of leakage.",
                    "Rotate the key: create a new one, update applications, then deactivate and delete the old key.",
                    "High" if (k["age_days"] > 365 and is_admin) else "Medium",
                    key_age_days=k["age_days"], privilege_level=priv, wildcard_scope=int(is_admin or service_wild)))
            lu = k["last_used_days"]
            if lu is None or lu > config.ACCESS_KEY_UNUSED_DAYS:
                when = "never been used" if lu is None else f"not been used for {lu} days"
                findings.append(make_finding(
                    "IAM", "Access key", f"{name}/{k['id']}", "IAM-009", "Unused active access key",
                    f"The key has {when} but is still active.",
                    "Deactivate and delete unused access keys.",
                    "Medium" if priv >= 3 else "Low",
                    unused_days=lu if lu is not None else 365, key_age_days=k["age_days"] or 0,
                    privilege_level=priv, wildcard_scope=int(is_admin or service_wild)))

        if u["console_access"] and u["last_login_days"] is not None and u["last_login_days"] > 90:
            findings.append(make_finding(
                "IAM", "User", name, "IAM-010", "Dormant console user",
                f"The user has not signed in for {u['last_login_days']} days.",
                "Disable the login profile or delete the user if no longer needed.",
                "Low", unused_days=u["last_login_days"], privilege_level=priv - 1 if priv > 1 else 0,
                mfa_missing=0 if u["mfa"] else 1))
    return findings
