# cloud-guard ☁️

**Audit an AWS account for the misconfigurations behind most cloud breaches: public buckets, exposed databases, missing MFA, open SSH, no audit logging. Every finding comes with the exact AWS CLI command to fix it.**

Every sector runs on the cloud now: banks, hospitals, retailers, government. Publicly exposed storage and databases are among the most common causes of large data breaches, and they're almost always a configuration mistake, not a sophisticated hack.

cloud-guard has two parts:
1. **`collect.py`** makes **read-only** calls to an AWS account (list/describe only, nothing is changed) and saves a JSON snapshot.
2. **`cloud_guard.py`** runs 11 CIS-style checks on the snapshot and produces a security score, a terminal summary and an HTML report.

On **"MediSync"**, a deliberately misconfigured *fictional* health-tech account built in an AWS simulator, it found **13 failed checks out of 23 (score 48/100, grade D)**. Those included a publicly readable patient-export bucket, a patient database reachable from the internet, and SSH and PostgreSQL open to the world.

![cloud-guard terminal output](docs/terminal.png)

![cloud-guard report](docs/report.png)

## The checks

| Area | Check | Severity |
|---|---|---|
| Identity | `IAM-1` root account has no access keys · `IAM-2` root account has MFA | CRITICAL |
| Identity | `IAM-3` every console user has MFA | HIGH |
| Identity | `IAM-4` access keys rotated within 90 days · `IAM-5` password policy needs 14+ characters | MEDIUM |
| Storage | `S3-1` bucket not publicly readable · `RDS-1` database not publicly accessible | CRITICAL |
| Storage | `RDS-2` database storage encrypted | HIGH |
| Storage | `S3-2` Block Public Access on · `S3-3` versioning (ransomware recovery) · `EBS-1` disks encrypted | MEDIUM |
| Logging | `LOG-1` CloudTrail recording | HIGH |
| Logging | `LOG-2` CloudTrail covers all regions | MEDIUM |
| Networking | `NET-1` no SSH / RDP / database ports open to `0.0.0.0/0` (port ranges included) | CRITICAL |

The checks follow the areas of the **CIS AWS Foundations Benchmark** and support the "appropriate technical measures" expected under **GDPR Art. 32**, **HIPAA** (healthcare) and **DORA** (EU financial services).

**Score:** checks are weighted by severity (critical 10, high 5, medium 2). The score is the weighted share passed: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, F below that.

## Run it

```bash
pip install -r requirements.txt

# Demo: build the fictional MediSync account in a simulator (moto), collect it, audit it
python make_sample.py
python cloud_guard.py data/snapshot.json --html report.html

# Real account: needs read-only credentials (e.g. the AWS-managed SecurityAudit policy)
python collect.py --region eu-west-1 --out snapshot.json
python cloud_guard.py snapshot.json --html report.html

python -m pytest -q     # 6 tests, including an end-to-end test against the simulated account
```

The exit code is `1` when there are CRITICAL findings, so it can block a CI/CD pipeline.

## How I tested the collector without a real AWS bill

`make_sample.py` uses [moto](https://github.com/getmoto/moto), which simulates AWS APIs locally. It creates the misconfigured MediSync resources (IAM users, S3 buckets, security groups, EBS volumes, an RDS database, a CloudTrail trail) and then runs the **real** `collect.py` against them. The test `test_collector_against_simulated_aws` does the same on every run, so the collector and the checks are tested end to end.

## Limitations (honest ones)

- Single region and single account; a real audit would cover all regions and an AWS Organization.
- It checks bucket ACLs and Block Public Access, but not bucket *policies* (which can also make a bucket public).
- Account-wide Block Public Access isn't checked yet, so `S3-2` can over-report if it's set at account level.
- These are 11 core checks. Tools like AWS Security Hub and Prowler run hundreds. This project shows how such checks work, not a replacement for them.

## Author

Simran Paunikar, final-year BSc Cyber Security & IT Forensics, University of Limerick
