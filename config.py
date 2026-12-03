"""Central configuration. Override with environment variables."""
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# On Vercel the project folder is read-only; only /tmp is writable (and it is temporary).
ON_VERCEL = bool(os.environ.get("VERCEL"))
DATA_DIR = "/tmp/aws-detector-data" if ON_VERCEL else os.path.join(BASE_DIR, "data")
# A public deployment must never scan a real AWS account, so live mode is disabled there.
ALLOW_LIVE = not ON_VERCEL

# "demo" uses simulated AWS resources (no credentials needed).
# "live" scans the AWS account found by your boto3 credentials (read-only calls).
DEFAULT_MODE = os.environ.get("AWS_SCAN_MODE", "demo") if ALLOW_LIVE else "demo"
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
AWS_PROFILE = os.environ.get("AWS_PROFILE")  # optional named profile

# Thresholds used by the rules
ACCESS_KEY_MAX_AGE_DAYS = 90
ACCESS_KEY_UNUSED_DAYS = 90
PASSWORD_MIN_LENGTH = 14

# Optional e-mail alerts for Critical findings (leave SMTP_HOST empty to disable)
SMTP_HOST = os.environ.get("SMTP_HOST", "")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))
SMTP_USER = os.environ.get("SMTP_USER", "")
SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "")
ALERT_FROM = os.environ.get("ALERT_FROM", "")
ALERT_TO = os.environ.get("ALERT_TO", "")

SECRET_KEY = os.environ.get("FLASK_SECRET_KEY", "change-me-in-production")
