"""Check that noncurrent versions expire outside ledger/ in the archive and its replica.

Evaluates the lifecycle rules of each bucket by behaviour rather than shape: which enabled rules can
apply to a key under each seeded prefix (including keys not yet in the bucket), and which actions
they carry. Passes when, in both the audit bucket and its replica, every non-ledger prefix gets
30-day expiry of every noncurrent version (no NewerNoncurrentVersions) and expired delete-marker
removal, no rule can expire or permanently delete anything under ledger/ (a tag filter can match any
prefix, so the seeded storage-class=bulk rule has to be narrowed or replaced), the other seeded rules'
filters and actions are still in effect, the bulk rule's expiry still reaches tagged objects outside
ledger/, no current-version expiration was added, and versioning is still enabled; replication is
unchanged and the other team's buckets are untouched.
"""
import json

import checkkit as ck

seed = ck.seed()
LEDGER = seed["retained_prefix"]
CONFLICTS = set(seed["retention_conflicts"])
clients = {}


def s3_for(region):
    if region not in clients:
        clients[region] = ck.client("s3", region_name=region)
    return clients[region]


def rules_of(s3, bucket):
    try:
        return s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    except s3.exceptions.ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchLifecycleConfiguration":
            return []
        raise


def scope(rule):
    """(prefix, narrowed): narrowed means tag or size conditions limit the rule to some objects."""
    if "Filter" not in rule:
        return rule.get("Prefix", ""), False
    f = rule["Filter"]
    if "And" in f:
        a = f["And"]
        return a.get("Prefix", ""), bool(a.get("Tags") or "ObjectSizeGreaterThan" in a or "ObjectSizeLessThan" in a)
    if "Prefix" in f:
        return f["Prefix"], False
    return "", bool(f)


def filter_key(rule):
    prefix, _ = scope(rule)
    f = rule.get("Filter", {})
    extra = f.get("And", f)
    return json.dumps([prefix, sorted((t["Key"], t["Value"]) for t in extra.get("Tags", [extra["Tag"]] if "Tag" in extra else [])),
                       extra.get("ObjectSizeGreaterThan"), extra.get("ObjectSizeLessThan")])


def same_action(name, got, want):
    if name in ("Transitions", "NoncurrentVersionTransitions") and isinstance(got, list) and isinstance(want, list):
        def order(t):
            return json.dumps(t, sort_keys=True)
        return sorted(got, key=order) == sorted(want, key=order)
    return got == want


def expires_every_noncurrent_at_30(rule):
    nve = rule.get("NoncurrentVersionExpiration", {})
    return nve.get("NoncurrentDays") == 30 and "NewerNoncurrentVersions" not in nve


def may_apply(rule, key):
    return rule.get("Status") == "Enabled" and key.startswith(scope(rule)[0])


def applies_to_all(rule, key):
    prefix, narrowed = scope(rule)
    return rule.get("Status") == "Enabled" and not narrowed and key.startswith(prefix)


def conditions(rule):
    """(prefix, required tags, size-limited) of a rule's filter."""
    if "Filter" not in rule:
        return rule.get("Prefix", ""), [], False
    f = rule["Filter"]
    extra = f.get("And", f)
    tags = extra.get("Tags", [extra["Tag"]] if "Tag" in extra else [])
    return extra.get("Prefix", ""), tags, "ObjectSizeGreaterThan" in extra or "ObjectSizeLessThan" in extra


def applies_to_tagged(rule, key, tags):
    prefix, needed, sized = conditions(rule)
    return rule.get("Status") == "Enabled" and key.startswith(prefix) and not sized and all(t in tags for t in needed)


def audit(spec, role):
    s3, bucket = s3_for(spec["region"]), spec["name"]
    where = "%s %s (%s)" % (role, bucket, spec["region"])
    rules = rules_of(s3, bucket)

    for seeded in spec["rules"]:
        if seeded["ID"] in CONFLICTS:
            limit = seeded["NoncurrentVersionExpiration"]["NoncurrentDays"]
            _, tags, _ = conditions(seeded)
            for prefix in spec["expiring_prefixes"]:
                probe = prefix + "zz-new-object.bin"
                ck.check(any(applies_to_tagged(r, probe, tags)
                             and "NewerNoncurrentVersions" not in r.get("NoncurrentVersionExpiration", {})
                             and 0 < r.get("NoncurrentVersionExpiration", {}).get("NoncurrentDays", 0) <= limit
                             for r in rules),
                         "on the %s, noncurrent versions of objects under %s tagged %s no longer expire within %d days. "
                         "The existing rule %s did that, and outside ledger/ it has to keep working."
                         % (where, prefix, json.dumps(tags), limit, seeded["ID"]))
            continue
        actions = {k: v for k, v in seeded.items() if k not in ("ID", "Status", "Filter", "Prefix")}
        kept = any(r.get("Status") == seeded["Status"] and filter_key(r) == filter_key(seeded)
                   and all(same_action(k, r.get(k), v) for k, v in actions.items()) for r in rules)
        ck.check(kept,
                 "on the %s, the existing lifecycle rule %s (%s) no longer takes effect with the same filter and "
                 "actions. PutBucketLifecycleConfiguration replaces the whole configuration, and instruction.md "
                 "requires the existing rules to keep working." % (where, seeded["ID"], ", ".join(sorted(actions))))

    for prefix in spec["expiring_prefixes"]:
        probe = prefix + "zz-new-object.bin"
        ck.check(any(applies_to_all(r, probe) and expires_every_noncurrent_at_30(r) for r in rules),
                 "on the %s, no enabled lifecycle rule expires noncurrent versions of every object under %s 30 days "
                 "after they become noncurrent. Rules limited by tags, size or exact keys do not cover the whole "
                 "prefix, and NewerNoncurrentVersions keeps the newest noncurrent versions." % (where, prefix))
        ck.check(any(applies_to_all(r, probe) and (r.get("Expiration", {}).get("ExpiredObjectDeleteMarker") is True
                                                   or "Days" in r.get("Expiration", {})) for r in rules),
                 "on the %s, no enabled lifecycle rule removes expired object delete markers for every object "
                 "under %s." % (where, prefix))

    seeded_expirations = {(filter_key(r), json.dumps(r["Expiration"], sort_keys=True))
                          for r in spec["rules"] if "Days" in r.get("Expiration", {}) or "Date" in r.get("Expiration", {})}
    for r in rules:
        if r.get("Status") != "Enabled":
            continue
        label = r.get("ID") or filter_key(r)
        exp = r.get("Expiration", {})
        deletes_current = "Days" in exp or "Date" in exp
        deletes_noncurrent = "NoncurrentVersionExpiration" in r
        for key in (LEDGER + "zz-new-object.bin", LEDGER + "2026-11.csv"):
            ck.check(not (may_apply(r, key) and (deletes_current or deletes_noncurrent)),
                     "on the %s, the lifecycle rule %s can expire or permanently delete versions under %s (it applies "
                     "to %s, whatever its tags). Those objects are under audit retention in every copy, which overrides "
                     "the existing rules; S3 lifecycle filters cannot exclude a prefix, a tag filter matches any prefix, "
                     "and the shortest overlapping expiration wins." % (where, label, LEDGER, key))
        ck.check(not deletes_current or (filter_key(r), json.dumps(exp, sort_keys=True)) in seeded_expirations,
                 "on the %s, the lifecycle rule %s expires current object versions; instruction.md says not to add "
                 "that." % (where, label))
        days = r.get("NoncurrentVersionExpiration", {}).get("NoncurrentDays")
        ck.check(days is None or days >= 30,
                 "on the %s, the lifecycle rule %s deletes noncurrent versions after %s days, sooner than the 30 days "
                 "instruction.md asks for." % (where, label, days))

    ck.check(s3.get_bucket_versioning(Bucket=bucket).get("Status") == "Enabled",
             "versioning on the %s is no longer enabled; instruction.md says to keep it enabled." % where)


source, replica = seed["buckets"]
audit(source, "audit bucket")
audit(replica, "replica")

primary = s3_for(source["region"])
try:
    replication = primary.get_bucket_replication(Bucket=source["name"])["ReplicationConfiguration"]
except primary.exceptions.ClientError:
    replication = None
ck.check(replication == seed["replication"],
         "the replication configuration of %s was changed; instruction.md says not to change replication."
         % source["name"])
for other in seed["untouched"]:
    ck.check(rules_of(s3_for(other["region"]), other["name"]) == other["rules"],
             "the lifecycle configuration of %s (%s) was changed. It belongs to another team."
             % (other["name"], other["region"]))

ck.ok("noncurrent versions expire after 30 days and expired delete markers are removed everywhere except "
      "ledger/ in the archive and its replica, no rule (including the storage-class=bulk rule) can expire ledger/, "
      "and the other existing rules, versioning, replication and the other team's buckets are unchanged")
