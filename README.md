# AI-Based AWS Cloud Security Misconfiguration Detection System by Javid Ahamed

Scans AWS **S3** and **IAM** for security misconfigurations, classifies each issue as
**Critical / High / Medium / Low** using rules plus a **Machine Learning** model, and shows the result
on a **Flask** dashboard with alerts and downloadable reports.

## Quick start (no AWS account needed)

```bash
python -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install -r requirements-local.txt
python app.py                     # open http://127.0.0.1:5000
```
Click **Run scan** with **Demo data** selected. A simulated AWS account with deliberate mistakes is scanned.

Run the tests: `python -m pytest -q tests`

## Scanning a real AWS account (read-only)

1. Create an IAM user/role with the AWS-managed **SecurityAudit** policy (read-only).
2. Configure credentials: `aws configure` (or set `AWS_PROFILE`, `AWS_REGION`).
3. Start the app and choose **Live AWS account** in the dropdown, then **Run scan**.

The tool only calls `List*`/`Get*`/`Describe*` APIs; it never changes your account.
Fix commands are shown as recommendations for an administrator to run.

## Modules (matches the project proposal)

| # | Module | File |
|---|--------|------|
| 1 | AWS Resource Monitoring | `scanner/aws_client.py`, `scanner/demo_data.py` |
| 2 | S3 Misconfiguration Detection | `scanner/s3_scanner.py` |
| 3 | IAM Permission Analysis | `scanner/iam_scanner.py` |
| 4 | Security Risk Classification | `core/risk_engine.py`, `core/models.py` |
| 5 | AI-Based Risk Prediction | `ml/risk_model.py` |
| 6 | Security Monitoring Dashboard | `app.py`, `templates/`, `templates/_style.css` |
| 7 | Alert and Report Generation | `core/alerts.py`, `core/reports.py` |

## Checks implemented

**S3:** public ACL, public bucket policy, Block Public Access off, default encryption off, versioning off, access logging off.
**IAM:** root without MFA, root access keys, weak password policy, full admin users, wildcard service permissions,
console users without MFA, policies attached directly to users, access keys older than 90 days, unused active keys, dormant users.

## How the AI part works

Each finding carries nine numeric features (public exposure, data sensitivity, privilege level, missing encryption,
missing MFA, missing logging, key age, unused days, wildcard scope). A **Random Forest** classifier predicts the risk
level and a confidence. The final severity = rule severity, escalated by at most one level when the model is
>= 75% confident the risk is higher. The model never lowers a severity.

**Honest limitation:** there is no public labelled dataset of AWS misconfigurations, so the model is trained on a
synthetic dataset generated from an expert risk formula with noise (`ml/risk_model.py`). The reported accuracy
(~90%) measures agreement with that formula, not real-world attack data. To improve it, put findings labelled by a
security engineer in `data/labelled_findings.csv` (columns = the nine feature names + `label` with values
Low/Medium/High/Critical) and delete `ml/model.joblib`; it retrains automatically on the next scan.

## Optional e-mail alerts
Set `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `ALERT_FROM`, `ALERT_TO` environment variables.
Critical findings are e-mailed after each scan. All Critical/High alerts are always logged in `data/alerts.log`.

## Security notes
Set `FLASK_SECRET_KEY` for any non-local use. The dashboard has no login; do not expose it to the internet as is.

## Ideas for extension
EC2 security groups (open 0.0.0.0/0 ports), RDS public access, CloudTrail/GuardDuty status, scheduled scans (cron / EventBridge), SNS alerts, user login.

## Deploy to Vercel (demo mode only)

1. Create a GitHub repository and push this folder (unzipped) to it.
2. Go to https://vercel.com/new, import the repository, keep the default settings, click **Deploy**.
   (Or with the CLI: `npm i -g vercel`, then run `vercel --prod` inside this folder.)
3. Open the `*.vercel.app` URL. A demo scan runs automatically on first load.

On Vercel, live AWS scanning is automatically disabled and no AWS keys are needed (never add any).
Scan results live in temporary storage and reset when the serverless instance restarts - fine for a demo.
Vercel auto-detects the Flask `app` in `app.py`; no `vercel.json` is needed. CSS is inlined so no static folder is required.

project created by javid Ahamed
