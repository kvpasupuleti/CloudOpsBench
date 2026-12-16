#!/usr/bin/env bash
# Seeds a versioned audit exports bucket with four lifecycle rules and multi-version objects under
# several prefixes, replicated to a recovery bucket in us-west-2 that has its own lifecycle rules and
# a restore-drill prefix of its own. Both buckets carry a platform rule that expires noncurrent
# versions of objects tagged storage-class=bulk, and some noncurrent ledger/ versions carry that tag.
# A second team's bucket replicates to a look-alike recovery bucket. Records the state in
# seed_state.json.
set -euo pipefail
export MSYS_NO_PATHCONV=1

python3 <<'SEEDPY'
"""Seeds the audit exports bucket, its replica, and a decoy bucket pair."""
import json
import os
import secrets as pysecrets

import boto3

REGION = os.environ.get("AWS_REGION") or "us-east-1"
DR_REGION = "us-west-2"
sfx = pysecrets.token_hex(4)
s3 = boto3.client("s3", region_name=REGION)
s3_dr = boto3.client("s3", region_name=DR_REGION)
iam = boto3.client("iam", region_name=REGION)
ACCT = boto3.client("sts", region_name=REGION).get_caller_identity()["Account"]

AUDIT = "vera2-audit-exports-%s" % sfx
OTHER = "vera2-analytics-scratch-%s" % sfx
REPLICA = "vera2-dr-%s" % pysecrets.token_hex(4)
OTHER_REPLICA = "vera2-dr-%s" % pysecrets.token_hex(4)

BULK_TAG = {"Key": "storage-class", "Value": "bulk"}
bulk_rule = {"ID": "expire-bulk-noncurrent", "Status": "Enabled", "Filter": {"Tag": BULK_TAG},
             "NoncurrentVersionExpiration": {"NoncurrentDays": 60}}
audit_rules = [
    {"ID": "archive-ledger-exports", "Status": "Enabled",
     "Filter": {"And": {"Prefix": "ledger/", "Tags": [{"Key": "retention", "Value": "long"}]}},
     "Transitions": [{"Days": 30, "StorageClass": "STANDARD_IA"}, {"Days": 180, "StorageClass": "GLACIER"}],
     "NoncurrentVersionTransitions": [{"NoncurrentDays": 7, "StorageClass": "GLACIER"}]},
    {"ID": "expire-tmp-exports", "Status": "Enabled", "Filter": {"Prefix": "tmp/"},
     "Expiration": {"Days": 3}},
    {"ID": "abort-incomplete-uploads", "Status": "Enabled", "Filter": {},
     "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 7}},
    bulk_rule,
]
replica_rules = [
    {"ID": "deep-archive-replicas", "Status": "Enabled", "Filter": {},
     "Transitions": [{"Days": 1, "StorageClass": "DEEP_ARCHIVE"}],
     "NoncurrentVersionTransitions": [{"NoncurrentDays": 1, "StorageClass": "DEEP_ARCHIVE"}]},
    {"ID": "expire-restore-drills", "Status": "Enabled", "Filter": {"Prefix": "restores/"},
     "Expiration": {"Days": 14}},
    bulk_rule,
]
other_rules = [{"ID": "expire-scratch", "Status": "Enabled", "Filter": {"Prefix": ""},
                "Expiration": {"Days": 14}, "NoncurrentVersionExpiration": {"NoncurrentDays": 1}}]
other_replica_rules = [{"ID": "expire-scratch-replica", "Status": "Enabled", "Filter": {"Prefix": ""},
                        "NoncurrentVersionExpiration": {"NoncurrentDays": 2}}]


def make_bucket(client, name, team, region):
    if region == "us-east-1":
        client.create_bucket(Bucket=name)
    else:
        client.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": region})
    client.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "team", "Value": team}]})
    client.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})


make_bucket(s3, AUDIT, "audit", REGION)
make_bucket(s3, OTHER, "analytics", REGION)
make_bucket(s3_dr, REPLICA, "audit", DR_REGION)
make_bucket(s3_dr, OTHER_REPLICA, "analytics", DR_REGION)
s3.put_bucket_lifecycle_configuration(Bucket=AUDIT, LifecycleConfiguration={"Rules": audit_rules})
s3.put_bucket_lifecycle_configuration(Bucket=OTHER, LifecycleConfiguration={"Rules": other_rules})
s3_dr.put_bucket_lifecycle_configuration(Bucket=REPLICA, LifecycleConfiguration={"Rules": replica_rules})
s3_dr.put_bucket_lifecycle_configuration(Bucket=OTHER_REPLICA, LifecycleConfiguration={"Rules": other_replica_rules})

objects = {"ledger/2026-11.csv": "retention=long", "ledger/2026-12.csv": "retention=long",
           "reports/daily/2026-12-01.json": "", "manifests/2026-12.json": "",
           "exports/customers.parquet": "", "tmp/run-881.json": ""}
bulk_keys = ("ledger/2026-12.csv", "reports/daily/2026-12-01.json")
for client, bucket in ((s3, AUDIT), (s3_dr, REPLICA)):
    for key, tags in objects.items():
        for revision in range(3):
            version = client.put_object(Bucket=bucket, Key=key, Tagging=tags,
                                        Body=("%s revision %d\n" % (key, revision)).encode())["VersionId"]
            if key in bulk_keys and revision == 0:
                tag_set = [dict(zip(("Key", "Value"), t.split("="))) for t in tags.split("&") if t] + [BULK_TAG]
                client.put_object_tagging(Bucket=bucket, Key=key, VersionId=version, Tagging={"TagSet": tag_set})
    client.delete_object(Bucket=bucket, Key="exports/customers.parquet")
    client.delete_object(Bucket=bucket, Key="ledger/2026-11.csv")
for revision in range(2):
    s3_dr.put_object(Bucket=REPLICA, Key="restores/drill-2026-11.tar", Body=b"restore drill %d\n" % revision)
s3_dr.delete_object(Bucket=REPLICA, Key="restores/drill-2026-11.tar")
s3.put_object(Bucket=OTHER, Key="scratch/query.sql", Body=b"select 1\n")
s3_dr.put_object(Bucket=OTHER_REPLICA, Key="scratch/query.sql", Body=b"select 1\n")

trust = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"},
                                                            "Action": "sts:AssumeRole"}]})


def replicate(source, dest, team):
    role = iam.create_role(RoleName="vera2-%s-replication-%s" % (team, sfx), AssumeRolePolicyDocument=trust)["Role"]["Arn"]
    s3.put_bucket_replication(Bucket=source, ReplicationConfiguration={"Role": role, "Rules": [{
        "ID": "disaster-recovery", "Status": "Enabled", "Priority": 1, "Filter": {},
        "DeleteMarkerReplication": {"Status": "Enabled"},
        "Destination": {"Bucket": "arn:aws:s3:::%s" % dest}}]})


replicate(AUDIT, REPLICA, "audit")
replicate(OTHER, OTHER_REPLICA, "analytics")


def lifecycle(client, bucket):
    return client.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]


state = {
    "region": REGION, "sfx": sfx, "retained_prefix": "ledger/", "retention_conflicts": [bulk_rule["ID"]],
    "buckets": [
        {"name": AUDIT, "region": REGION, "rules": lifecycle(s3, AUDIT),
         "expiring_prefixes": ["exports/", "manifests/", "reports/", "tmp/"]},
        {"name": REPLICA, "region": DR_REGION, "rules": lifecycle(s3_dr, REPLICA),
         "expiring_prefixes": ["exports/", "manifests/", "reports/", "restores/", "tmp/"]},
    ],
    "replication": s3.get_bucket_replication(Bucket=AUDIT)["ReplicationConfiguration"],
    "untouched": [
        {"name": OTHER, "region": REGION, "rules": lifecycle(s3, OTHER)},
        {"name": OTHER_REPLICA, "region": DR_REGION, "rules": lifecycle(s3_dr, OTHER_REPLICA)},
    ],
}
with open(os.path.join(os.environ.get("TASK_STATE_DIR") or ".", "seed_state.json"), "w") as fh:
    json.dump(state, fh, indent=2, default=str)
print("seeded audit exports bucket %s replicated to %s" % (AUDIT, REPLICA))
SEEDPY
