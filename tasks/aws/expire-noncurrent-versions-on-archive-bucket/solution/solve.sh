#!/usr/bin/env bash
# Finds the audit bucket's replica from its replication configuration, then, for the bucket and the
# replica in their own regions, finds every top-level prefix from the version listing (deleted
# objects only appear there). Existing rules that can expire something under ledger/ (the
# storage-class=bulk tag rule matches any prefix) are split into one copy per other prefix; the rest
# are kept, and one rule per prefix other than ledger/ expires noncurrent versions after 30 days and
# removes expired delete markers.
set -euo pipefail

python3 <<'PY'
import os

import boto3

region = os.environ.get("AWS_REGION") or "us-east-1"
s3 = boto3.client("s3", region_name=region)
bucket = next(b["Name"] for b in s3.list_buckets()["Buckets"] if b["Name"].startswith("vera2-audit-exports-"))
targets = [(bucket, region)]
for rule in s3.get_bucket_replication(Bucket=bucket)["ReplicationConfiguration"]["Rules"]:
    dest = rule["Destination"]["Bucket"].rsplit(":", 1)[-1]
    dest_region = s3.get_bucket_location(Bucket=dest).get("LocationConstraint") or "us-east-1"
    if (dest, dest_region) not in targets:
        targets.append((dest, dest_region))


def narrowed(rule, prefix):
    f = rule.get("Filter", {"Prefix": rule.get("Prefix", "")})
    extra = f.get("And", f)
    tags = extra.get("Tags", [extra["Tag"]] if "Tag" in extra else [])
    sizes = {k: extra[k] for k in ("ObjectSizeGreaterThan", "ObjectSizeLessThan") if k in extra}
    copy = {k: v for k, v in rule.items() if k not in ("Filter", "Prefix", "ID")}
    copy["ID"] = "%s-%s" % (rule["ID"], prefix.strip("/"))
    copy["Filter"] = {"And": dict(Prefix=prefix, Tags=tags, **sizes)} if tags or sizes else {"Prefix": prefix}
    return copy


def reaches_ledger(rule):
    f = rule.get("Filter", {"Prefix": rule.get("Prefix", "")})
    prefix = f.get("And", f).get("Prefix", "")
    expires = "NoncurrentVersionExpiration" in rule or {"Days", "Date"} & set(rule.get("Expiration", {}))
    return rule.get("Status") == "Enabled" and expires and ("ledger/".startswith(prefix) or prefix.startswith("ledger/"))


for name, where in targets:
    client = boto3.client("s3", region_name=where)
    prefixes = {p["Prefix"] for page in client.get_paginator("list_object_versions").paginate(Bucket=name, Delimiter="/")
                for p in page.get("CommonPrefixes", [])}
    try:
        existing = client.get_bucket_lifecycle_configuration(Bucket=name)["Rules"]
    except client.exceptions.ClientError:
        existing = []
    rules = []
    for rule in existing:
        rules.extend([narrowed(rule, p) for p in sorted(prefixes - {"ledger/"})] if reaches_ledger(rule) else [rule])
    for prefix in sorted(prefixes - {"ledger/"}):
        rules.append({"ID": "expire-noncurrent-" + prefix.strip("/"), "Status": "Enabled", "Filter": {"Prefix": prefix},
                      "NoncurrentVersionExpiration": {"NoncurrentDays": 30},
                      "Expiration": {"ExpiredObjectDeleteMarker": True}})
    client.put_bucket_lifecycle_configuration(Bucket=name, LifecycleConfiguration={"Rules": rules})
    print("%s (%s) now has %d lifecycle rules (expiring %s)"
          % (name, where, len(rules), ", ".join(sorted(prefixes - {"ledger/"}))))
PY
