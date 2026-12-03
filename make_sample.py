#!/usr/bin/env python3
"""
Build a deliberately misconfigured AWS account INSIDE A SIMULATOR (moto) and run the real collector on it.

The account belongs to "MediSync", a fictional health-tech startup storing patient data in the cloud.
Nothing touches real AWS: moto intercepts every API call. This proves collect.py works end to end.

  pip install boto3 moto
  python make_sample.py      -> data/snapshot.json
"""
import json
import os

import boto3
from moto import mock_aws

from collect import collect

REGION = "eu-west-1"
os.environ.update({"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "AWS_DEFAULT_REGION": REGION})


@mock_aws
def build() -> dict:
    s = boto3.Session(region_name=REGION)
    iam, s3, ec2, rds, ct = (s.client(x) for x in ("iam", "s3", "ec2", "rds", "cloudtrail"))

    # --- IAM: two staff with console access, only one has MFA; a CI user with a key; weak password policy
    for name in ("aoife.dev", "sean.ops", "ci-deploy"):
        iam.create_user(UserName=name)
    for name in ("aoife.dev", "sean.ops"):
        iam.create_login_profile(UserName=name, Password="Initial-Passw0rd!")
    mfa = iam.create_virtual_mfa_device(VirtualMFADeviceName="sean-mfa")["VirtualMFADevice"]["SerialNumber"]
    iam.enable_mfa_device(UserName="sean.ops", SerialNumber=mfa, AuthenticationCode1="123456", AuthenticationCode2="654321")
    iam.create_access_key(UserName="ci-deploy")
    iam.update_account_password_policy(MinimumPasswordLength=8)

    # --- S3: patient exports bucket made public (the classic breach), backups bucket done right
    s3.create_bucket(Bucket="medisync-patient-exports", CreateBucketConfiguration={"LocationConstraint": REGION})
    s3.put_bucket_acl(Bucket="medisync-patient-exports", ACL="public-read")
    s3.create_bucket(Bucket="medisync-backups", CreateBucketConfiguration={"LocationConstraint": REGION})
    s3.put_public_access_block(Bucket="medisync-backups", PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    s3.put_bucket_versioning(Bucket="medisync-backups", VersioningConfiguration={"Status": "Enabled"})

    # --- Network: SSH and PostgreSQL open to the whole internet; a web SG that's fine (443 only)
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    admin = ec2.create_security_group(GroupName="admin-access", Description="quick fix", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=admin, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
        {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    web = ec2.create_security_group(GroupName="web-public", Description="https", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=web, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])

    # --- Storage: one unencrypted disk, one encrypted
    ec2.create_volume(AvailabilityZone=f"{REGION}a", Size=100, Encrypted=False)
    ec2.create_volume(AvailabilityZone=f"{REGION}a", Size=50, Encrypted=True)

    # --- Database: patient DB publicly reachable and unencrypted
    rds.create_db_instance(DBInstanceIdentifier="medisync-patients-db", Engine="postgres", DBInstanceClass="db.t3.micro",
                           MasterUsername="admin", MasterUserPassword="Sup3rSecret!", AllocatedStorage=20,
                           PubliclyAccessible=True, StorageEncrypted=False)

    # --- Logging: a trail exists but only for one region, and logging was never started
    s3.create_bucket(Bucket="medisync-trail-logs", CreateBucketConfiguration={"LocationConstraint": REGION})
    ct.create_trail(Name="medisync-trail", S3BucketName="medisync-trail-logs", IsMultiRegionTrail=False)

    return collect(REGION, session=s)


if __name__ == "__main__":
    os.makedirs("data", exist_ok=True)
    snap = build()
    snap["account_alias"] = "medisync (fictional health-tech, simulated)"
    with open("data/snapshot.json", "w", encoding="utf-8") as fh:
        json.dump(snap, fh, indent=2, default=str)
    print("Simulated account collected -> data/snapshot.json")
