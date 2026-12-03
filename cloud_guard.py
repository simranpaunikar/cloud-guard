#!/usr/bin/env python3
"""
cloud-guard: audit an AWS account snapshot for the misconfigurations behind most cloud breaches.

Checks follow the areas of the CIS AWS Foundations Benchmark (identity, storage, logging, networking)
and every failure comes with a plain-English risk and the exact AWS CLI command to fix it.

Usage:
  python collect.py --out snapshot.json             # read-only collection from a real account
  python cloud_guard.py snapshot.json --html report.html
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass

WEIGHT = {"CRITICAL": 10, "HIGH": 5, "MEDIUM": 2}
RISKY_PORTS = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server", 27017: "MongoDB"}


@dataclass
class Result:
    check: str
    area: str
    title: str
    severity: str
    resource: str
    passed: bool
    detail: str = ""
    fix: str = ""


def run_checks(s: dict) -> list[Result]:
    out: list[Result] = []

    def add(check, area, title, sev, resource, passed, detail="", fix=""):
        out.append(Result(check, area, title, sev, resource, passed, detail, fix))

    # ---- Identity
    acct = s.get("account", {})
    add("IAM-1", "Identity", "Root account has no access keys", "CRITICAL", "root", not acct.get("root_access_keys"),
        "Root access keys give unlimited, unrestricted API access if leaked",
        "Delete root access keys in the console: Security credentials -> Access keys")
    add("IAM-2", "Identity", "Root account protected by MFA", "CRITICAL", "root", bool(acct.get("root_mfa")),
        "A stolen root password alone gives full control of the account",
        "Enable MFA on the root user: console -> Security credentials -> Assign MFA device")
    for u in s.get("users", []):
        if u.get("console_access"):
            add("IAM-3", "Identity", "Console users have MFA", "HIGH", u["name"], u.get("mfa", False),
                f"{u['name']} can sign in to the console with a password only",
                f"aws iam enable-mfa-device --user-name {u['name']} --serial-number <mfa-arn> "
                "--authentication-code1 <code> --authentication-code2 <code>")
        for k in u.get("access_keys", []):
            if k.get("active"):
                add("IAM-4", "Identity", "Access keys rotated within 90 days", "MEDIUM", f"{u['name']}/{k['id'][-4:]}",
                    k.get("age_days", 0) <= 90, f"key is {k.get('age_days')} days old",
                    f"aws iam create-access-key --user-name {u['name']}  # then delete the old key")
    pp = s.get("password_policy") or {}
    add("IAM-5", "Identity", "Password policy requires 14+ characters", "MEDIUM", "account",
        pp.get("MinimumPasswordLength", 0) >= 14,
        f"minimum length is {pp.get('MinimumPasswordLength', 'not set')}",
        "aws iam update-account-password-policy --minimum-password-length 14 --require-symbols --require-numbers")

    # ---- Storage
    for b in s.get("buckets", []):
        add("S3-1", "Storage", "Bucket is not publicly readable", "CRITICAL", b["name"], not b.get("public_acl"),
            "anyone on the internet can list and download its objects",
            f"aws s3api put-public-access-block --bucket {b['name']} --public-access-block-configuration "
            "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true")
        if not b.get("public_acl"):
            add("S3-2", "Storage", "Block Public Access is enabled", "MEDIUM", b["name"], b.get("public_access_blocked", False),
                "not public today, but nothing stops someone making it public by mistake",
                f"aws s3api put-public-access-block --bucket {b['name']} --public-access-block-configuration "
                "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true")
        add("S3-3", "Storage", "Versioning enabled (ransomware recovery)", "MEDIUM", b["name"], b.get("versioning", False),
            "deleted or encrypted objects cannot be recovered",
            f"aws s3api put-bucket-versioning --bucket {b['name']} --versioning-configuration Status=Enabled")
    for v in s.get("volumes", []):
        add("EBS-1", "Storage", "Disk volumes encrypted", "MEDIUM", v["id"], v.get("encrypted", False),
            f"{v.get('size_gb')} GB volume stored unencrypted",
            "aws ec2 enable-ebs-encryption-by-default  # then migrate via an encrypted snapshot copy")
    for d in s.get("databases", []):
        add("RDS-1", "Storage", "Database not publicly accessible", "CRITICAL", d["id"], not d.get("public"),
            f"{d.get('engine')} database has a public endpoint",
            f"aws rds modify-db-instance --db-instance-identifier {d['id']} --no-publicly-accessible --apply-immediately")
        add("RDS-2", "Storage", "Database storage encrypted", "HIGH", d["id"], d.get("encrypted", False),
            "data at rest is unencrypted (an encryption-at-rest expectation under GDPR Art. 32 / HIPAA)",
            f"Snapshot {d['id']}, copy the snapshot with --kms-key-id, restore from the encrypted copy")

    # ---- Logging
    trails = s.get("trails", [])
    logging = [t for t in trails if t.get("logging")]
    add("LOG-1", "Logging", "CloudTrail is recording API activity", "HIGH", "account", bool(logging),
        "no audit log: an incident could not be investigated" if not logging else "",
        f"aws cloudtrail start-logging --name {trails[0]['name']}" if trails else
        "aws cloudtrail create-trail --name org-trail --s3-bucket-name <bucket> --is-multi-region-trail")
    add("LOG-2", "Logging", "CloudTrail covers all regions", "MEDIUM", "account", any(t.get("multi_region") for t in trails),
        "activity in other regions (a common attacker trick) is not recorded",
        f"aws cloudtrail update-trail --name {trails[0]['name']} --is-multi-region-trail" if trails else
        "create a multi-region trail (see LOG-1)")

    # ---- Networking
    for g in s.get("security_groups", []):
        bad, ports = [], []
        for r in g.get("open_to_internet", []):
            lo, hi = r.get("from"), r.get("to")
            if r.get("protocol") in ("-1", -1) or lo is None:
                bad.append("ALL traffic")
                continue
            hits = [p for p in RISKY_PORTS if lo <= p <= hi]
            bad += [f"{RISKY_PORTS[p]} ({p})" for p in hits]
            ports += hits
        add("NET-1", "Networking", "No admin or database ports open to the internet", "CRITICAL",
            f"{g['name']} ({g['id'][-6:]})", not bad, f"0.0.0.0/0 can reach {', '.join(bad)}" if bad else "",
            "\n".join(f"aws ec2 revoke-security-group-ingress --group-id {g['id']} --protocol tcp --port {p} --cidr 0.0.0.0/0"
                      for p in ports) or "remove the 0.0.0.0/0 rule and allow only your office / VPN range")
    return out


def score(results: list[Result]) -> int:
    total = sum(WEIGHT[r.severity] for r in results)
    ok = sum(WEIGHT[r.severity] for r in results if r.passed)
    return round(100 * ok / total) if total else 100


def grade(sc: int) -> str:
    return "A" if sc >= 90 else "B" if sc >= 75 else "C" if sc >= 60 else "D" if sc >= 40 else "F"


# ---- terminal --------------------------------------------------------------------
COL = {"CRITICAL": "\033[97;41m", "HIGH": "\033[30;43m", "MEDIUM": "\033[30;46m"}
RESET, BOLD, DIM, CYAN, GREEN, RED = "\033[0m", "\033[1m", "\033[2m", "\033[96m", "\033[92m", "\033[91m"
BANNER = """
  ╭──────────────────────────────────────────────────────╮
  │   ◆  C L O U D - G U A R D                           │
  │      AWS security posture  ·  CIS-style checks       │
  ╰──────────────────────────────────────────────────────╯
"""
ORDER = ["CRITICAL", "HIGH", "MEDIUM"]


def show(snap, results, color):
    def p(text, code):
        return f"{code}{text}{RESET}" if color else text

    print(p(BANNER, CYAN))
    fails = sorted([r for r in results if not r.passed], key=lambda r: ORDER.index(r.severity))
    sc = score(results)
    print(f"  Account {p(snap.get('account_alias') or snap.get('account_id'), BOLD)} · {snap.get('region')}")
    print(f"  {len(results)} checks · {p(len(results) - len(fails), GREEN)} passed · {p(len(fails), RED)} failed"
          f" · security score {p(f'{sc}/100 (grade {grade(sc)})', BOLD)}\n")
    for r in fails:
        badge = p(f" {r.severity:<8} ", COL[r.severity])
        print(f"  {badge} {p(f'{r.check:<6}', CYAN)} {r.title}: {p(r.resource, BOLD)}")
        print(f"             {p('↳ ' + r.detail, DIM)}")
    print()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Audit an AWS security snapshot.")
    ap.add_argument("snapshot")
    ap.add_argument("--html", help="write an HTML report with fix commands")
    ap.add_argument("--json", help="write all results as JSON")
    ap.add_argument("--no-color", action="store_true")
    a = ap.parse_args(argv)
    if os.name == "nt":
        os.system("")
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except AttributeError:
        pass
    with open(a.snapshot, encoding="utf-8") as fh:
        snap = json.load(fh)
    results = run_checks(snap)
    show(snap, results, not a.no_color)
    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh:
            json.dump([r.__dict__ for r in results], fh, indent=2)
    if a.html:
        from report import render
        with open(a.html, "w", encoding="utf-8") as fh:
            fh.write(render(snap, results, score(results), grade(score(results))))
        print(f"  Report written to {a.html}. Open it in your browser.\n")
    return 1 if any(not r.passed and r.severity == "CRITICAL" for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
