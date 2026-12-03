#!/usr/bin/env python3
"""
Collect a read-only security snapshot of an AWS account into JSON for cloud_guard.py.

Only read / list / describe calls are made: nothing in the account is changed.
Needs credentials with read access (e.g. the AWS-managed SecurityAudit policy).

Usage:
  pip install boto3
  python collect.py --region eu-west-1 --out snapshot.json
"""
from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError

RISKY_PORTS = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server", 27017: "MongoDB"}


def _iam(session) -> dict:
    iam = session.client("iam")
    summary = iam.get_account_summary()["SummaryMap"]
    try:
        policy = iam.get_account_password_policy()["PasswordPolicy"]
    except ClientError:
        policy = None
    users = []
    for u in iam.list_users()["Users"]:
        name = u["UserName"]
        try:
            iam.get_login_profile(UserName=name)
            console = True
        except ClientError:
            console = False
        mfa = bool(iam.list_mfa_devices(UserName=name)["MFADevices"])
        keys = [{"id": k["AccessKeyId"], "active": k["Status"] == "Active",
                 "age_days": (datetime.now(timezone.utc) - k["CreateDate"]).days}
                for k in iam.list_access_keys(UserName=name)["AccessKeyMetadata"]]
        users.append({"name": name, "console_access": console, "mfa": mfa, "access_keys": keys})
    return {"account": {"root_access_keys": bool(summary.get("AccountAccessKeysPresent", 0)),
                        "root_mfa": bool(summary.get("AccountMFAEnabled", 0))},
            "password_policy": policy, "users": users}


def _s3(session) -> list[dict]:
    s3 = session.client("s3")
    out = []
    for b in s3.list_buckets().get("Buckets", []):
        name = b["Name"]
        try:
            pab = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            blocked = all(pab.values())
        except ClientError:
            blocked = False
        grants = s3.get_bucket_acl(Bucket=name)["Grants"]
        public_acl = any(g["Grantee"].get("URI", "").endswith(("/AllUsers", "/AuthenticatedUsers")) for g in grants)
        versioning = s3.get_bucket_versioning(Bucket=name).get("Status") == "Enabled"
        out.append({"name": name, "public_access_blocked": blocked, "public_acl": public_acl, "versioning": versioning})
    return out


def _ec2(session) -> tuple[list[dict], list[dict]]:
    ec2 = session.client("ec2")
    groups = []
    for sg in ec2.describe_security_groups()["SecurityGroups"]:
        open_rules = []
        for perm in sg.get("IpPermissions", []):
            world = [r["CidrIp"] for r in perm.get("IpRanges", []) if r.get("CidrIp") == "0.0.0.0/0"]
            world += [r["CidrIpv6"] for r in perm.get("Ipv6Ranges", []) if r.get("CidrIpv6") == "::/0"]
            if world:
                open_rules.append({"protocol": perm.get("IpProtocol"), "from": perm.get("FromPort"),
                                   "to": perm.get("ToPort"), "cidr": world[0]})
        groups.append({"id": sg["GroupId"], "name": sg["GroupName"], "open_to_internet": open_rules})
    volumes = [{"id": v["VolumeId"], "encrypted": v["Encrypted"], "size_gb": v["Size"]}
               for v in ec2.describe_volumes()["Volumes"]]
    return groups, volumes


def _trails(session) -> list[dict]:
    ct = session.client("cloudtrail")
    out = []
    for t in ct.describe_trails()["trailList"]:
        status = ct.get_trail_status(Name=t["TrailARN"])
        out.append({"name": t["Name"], "multi_region": t.get("IsMultiRegionTrail", False),
                    "logging": status.get("IsLogging", False)})
    return out


def _rds(session) -> list[dict]:
    rds = session.client("rds")
    return [{"id": d["DBInstanceIdentifier"], "engine": d["Engine"], "public": d.get("PubliclyAccessible", False),
             "encrypted": d.get("StorageEncrypted", False)} for d in rds.describe_db_instances()["DBInstances"]]


def collect(region: str, session=None) -> dict:
    session = session or boto3.Session(region_name=region)
    account_id = session.client("sts").get_caller_identity()["Account"]
    groups, volumes = _ec2(session)
    snap = {"account_id": account_id, "region": region,
            "collected_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")}
    snap.update(_iam(session))
    snap.update({"buckets": _s3(session), "security_groups": groups, "volumes": volumes,
                 "trails": _trails(session), "databases": _rds(session)})
    return snap


def main() -> None:
    ap = argparse.ArgumentParser(description="Collect a read-only AWS security snapshot.")
    ap.add_argument("--region", default="eu-west-1")
    ap.add_argument("--out", default="snapshot.json")
    a = ap.parse_args()
    with open(a.out, "w", encoding="utf-8") as fh:
        json.dump(collect(a.region), fh, indent=2, default=str)
    print(f"Snapshot written to {a.out}")


if __name__ == "__main__":
    main()
