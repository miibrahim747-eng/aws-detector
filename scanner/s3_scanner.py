"""Module 2 - S3 Security Misconfiguration Detection."""
from core.models import make_finding

CLI_FIX_PAB = ("aws s3api put-public-access-block --bucket {b} --public-access-block-configuration "
               "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true")


def scan_s3(buckets):
    findings = []
    for b in buckets:
        name, sens = b["name"], b["sensitivity"]
        pab = b["public_access_block"]
        publicly_exposed = b["acl_public"] or b["policy_public"]

        if b["acl_public"]:
            findings.append(make_finding(
                "S3", "Bucket", name, "S3-001", "Bucket ACL grants public access",
                "The bucket ACL grants access to AllUsers or AuthenticatedUsers, so anyone on the "
                "internet (or any AWS account) can reach its contents.",
                f"Remove the public ACL grants and enable Block Public Access. CLI: {CLI_FIX_PAB.format(b=name)}",
                "Critical" if sens >= 2 else "High",
                public_exposure=1, data_sensitivity=sens,
                encryption_missing=0 if b["encryption"] else 1,
                logging_missing=0 if b["logging"] else 1))

        if b["policy_public"]:
            findings.append(make_finding(
                "S3", "Bucket", name, "S3-002", "Bucket policy allows public access",
                "The bucket policy is evaluated by AWS as public (Principal '*' without restrictive conditions).",
                "Restrict the policy Principal to specific accounts/roles or serve content through CloudFront "
                "with Origin Access Control, then enable Block Public Access.",
                "Critical" if sens >= 2 else "High",
                public_exposure=1, data_sensitivity=sens,
                encryption_missing=0 if b["encryption"] else 1,
                logging_missing=0 if b["logging"] else 1))

        if not all(pab.get(k) for k in ("BlockPublicAcls", "IgnorePublicAcls",
                                         "BlockPublicPolicy", "RestrictPublicBuckets")):
            missing = [k for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy",
                                   "RestrictPublicBuckets") if not pab.get(k)]
            findings.append(make_finding(
                "S3", "Bucket", name, "S3-003", "Block Public Access not fully enabled",
                f"These S3 Block Public Access settings are off: {', '.join(missing)}. "
                "A future ACL or policy change could expose the bucket accidentally.",
                f"Enable all four settings. CLI: {CLI_FIX_PAB.format(b=name)}",
                "Medium" if not publicly_exposed else "High",
                public_exposure=0.5 if not publicly_exposed else 1, data_sensitivity=sens))

        if not b["encryption"]:
            findings.append(make_finding(
                "S3", "Bucket", name, "S3-004", "Default encryption disabled",
                "Objects are not encrypted at rest by default.",
                "Enable default encryption (SSE-S3 or SSE-KMS). CLI: aws s3api put-bucket-encryption "
                f"--bucket {name} --server-side-encryption-configuration "
                "'{\"Rules\":[{\"ApplyServerSideEncryptionByDefault\":{\"SSEAlgorithm\":\"AES256\"}}]}'",
                "High" if sens == 3 else "Medium",
                data_sensitivity=sens, encryption_missing=1, public_exposure=1 if publicly_exposed else 0))

        if not b["versioning"]:
            findings.append(make_finding(
                "S3", "Bucket", name, "S3-005", "Versioning disabled",
                "Without versioning, accidental deletes or ransomware overwrites cannot be recovered.",
                f"Enable versioning. CLI: aws s3api put-bucket-versioning --bucket {name} "
                "--versioning-configuration Status=Enabled",
                "Medium" if sens == 3 else "Low", data_sensitivity=sens))

        if not b["logging"]:
            findings.append(make_finding(
                "S3", "Bucket", name, "S3-006", "Server access logging disabled",
                "No access logs are recorded, which hinders incident investigation.",
                "Enable server access logging to a dedicated, private log bucket (or CloudTrail data events).",
                "Medium" if sens == 3 else "Low", data_sensitivity=sens, logging_missing=1,
                public_exposure=1 if publicly_exposed else 0))
    return findings
