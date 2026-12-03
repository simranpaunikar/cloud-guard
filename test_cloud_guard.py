import os

from cloud_guard import run_checks, score

GOOD = {
    "account": {"root_access_keys": False, "root_mfa": True},
    "password_policy": {"MinimumPasswordLength": 14},
    "users": [{"name": "a", "console_access": True, "mfa": True, "access_keys": [{"id": "AKIA1234", "active": True, "age_days": 10}]}],
    "buckets": [{"name": "b", "public_access_blocked": True, "public_acl": False, "versioning": True}],
    "security_groups": [{"id": "sg-123456", "name": "web", "open_to_internet": [{"protocol": "tcp", "from": 443, "to": 443, "cidr": "0.0.0.0/0"}]}],
    "volumes": [{"id": "vol-1", "encrypted": True, "size_gb": 8}],
    "trails": [{"name": "t", "multi_region": True, "logging": True}],
    "databases": [{"id": "db", "engine": "postgres", "public": False, "encrypted": True}],
}


def failed(snap):
    return {r.check for r in run_checks(snap) if not r.passed}


def test_well_configured_account_passes_everything():
    assert failed(GOOD) == set()
    assert score(run_checks(GOOD)) == 100


def test_https_open_is_fine_but_ssh_is_not():
    snap = {**GOOD, "security_groups": [{"id": "sg-999999", "name": "admin",
            "open_to_internet": [{"protocol": "tcp", "from": 22, "to": 22, "cidr": "0.0.0.0/0"}]}]}
    assert failed(snap) == {"NET-1"}


def test_port_range_covering_rdp_is_caught():
    snap = {**GOOD, "security_groups": [{"id": "sg-888888", "name": "wide",
            "open_to_internet": [{"protocol": "tcp", "from": 3000, "to": 4000, "cidr": "0.0.0.0/0"}]}]}
    assert "RDP (3389)" in next(r.detail for r in run_checks(snap) if r.check == "NET-1")


def test_root_keys_and_old_access_key():
    snap = {**GOOD, "account": {"root_access_keys": True, "root_mfa": True},
            "users": [{"name": "ci", "console_access": False, "mfa": False,
                       "access_keys": [{"id": "AKIA9999", "active": True, "age_days": 400}]}]}
    assert failed(snap) == {"IAM-1", "IAM-4"}


def test_public_bucket_and_public_database():
    snap = {**GOOD, "buckets": [{"name": "x", "public_access_blocked": False, "public_acl": True, "versioning": True}],
            "databases": [{"id": "db", "engine": "mysql", "public": True, "encrypted": True}]}
    assert failed(snap) == {"S3-1", "RDS-1"}


def test_collector_against_simulated_aws():
    """End-to-end: build a misconfigured account in moto, collect it, audit it."""
    os.environ.setdefault("AWS_ACCESS_KEY_ID", "testing")
    os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "testing")
    from make_sample import build
    snap = build()
    fails = failed(snap)
    assert {"S3-1", "RDS-1", "RDS-2", "NET-1", "IAM-3", "LOG-1"} <= fails
