"""Check that every subscribed SNS topic can deliver to the encrypted fulfillment queue again, and that the
fulfillment worker and the subscriptions' dead-letter queue still work.

Passes when the fulfillment queue and the subscriptions' dead-letter queue each use an enabled customer
managed key (not the payments key) whose policy lets SNS generate data keys and decrypt for each subscribed
topic; each queue's policy lets each topic send and limits every other sqs:SendMessage grant to those topics
or the queue's own account; the fulfillment worker role can still receive and delete messages and can decrypt
with the fulfillment queue's key; and the topics, their subscriptions (including the dead-letter redrive
policy), the analytics queue and the payments key are unchanged.
"""
import fnmatch
import json
from urllib.parse import unquote

import checkkit as ck

seed = ck.seed()
R = seed["region"]
ACCT = seed["account"]
TOPICS = [t["arn"] for t in seed["topics"]]
ROLE = seed["worker_role_arn"]
sns = ck.client("sns", region_name=R)
sqs = ck.client("sqs", region_name=R)
kms = ck.client("kms", region_name=R)
iam = ck.client("iam", region_name=R)


def matches(patterns, value):
    return any(fnmatch.fnmatchcase(value.lower(), str(p).lower()) for p in ck.as_list(patterns))


def statements(text):
    if isinstance(text, str):
        text = json.loads(text if text.lstrip().startswith("{") else unquote(text))
    found = (text or {}).get("Statement", [])
    return [found] if isinstance(found, dict) else found


def principals(st):
    p = st.get("Principal")
    if p == "*":
        return {"*"}
    out = set()
    for kind, values in (p or {}).items():
        for v in ck.as_list(values):
            out.add("*" if v == "*" else "%s:%s" % (kind.lower(), v.lower()))
    return out


def condition_values(st, key):
    """Values of a condition key under any ARN/String equals/like operator; None if absent."""
    found = None
    for op, block in (st.get("Condition") or {}).items():
        if not any(op.startswith(o) for o in ("ArnEquals", "ArnLike", "StringEquals", "StringLike")):
            continue
        for k, v in block.items():
            if k.lower() == key:
                found = (found or []) + ck.as_list(v)
    return found


def source_arns_ok(st):
    """Every aws:SourceArn value is a subscribed topic, not a wildcard that also admits other topics."""
    values = condition_values(st, "aws:sourcearn")
    return bool(values) and all(any(matches(v, t) for t in TOPICS)
                                and not any(matches(v, t + "-other") for t in TOPICS) for v in values)


def covers(st, topic):
    return any(matches(v, topic) for v in condition_values(st, "aws:sourcearn") or [])


def own_account_only(st):
    """Every principal is this account or one of its IAM identities, which can use the queue through IAM anyway."""
    found = principals(st)
    return bool(found) and all(p in ("aws:%s" % ACCT, "aws:arn:aws:iam::%s:root" % ACCT)
                               or p.startswith("aws:arn:aws:iam::%s:" % ACCT) for p in found)


def sns_may_use_key(policy_text, topic):
    allowed = {"kms:GenerateDataKey": False, "kms:Decrypt": False}
    for st in statements(policy_text):
        if "service:sns.amazonaws.com" not in principals(st) or "Action" not in st:
            continue
        keys = {k.lower() for block in (st.get("Condition") or {}).values() for k in block}
        usable = keys <= {"aws:sourcearn", "aws:sourceaccount", "aws:sourceowner"}
        if "aws:sourcearn" in keys:
            usable = usable and covers(st, topic)
        for key in ("aws:sourceaccount", "aws:sourceowner"):
            if key in keys:
                usable = usable and all(str(v) == ACCT for v in condition_values(st, key) or [""])
        for action in allowed:
            if matches(st["Action"], action):
                if st.get("Effect") == "Deny":
                    return False
                allowed[action] = allowed[action] or (st.get("Effect") == "Allow" and usable)
    return all(allowed.values())


def policy_allows(policy_text, who, action, resource="*"):
    """A resource policy allows `action` to one of the principals in `who` and does not deny it."""
    allowed = False
    for st in statements(policy_text):
        if "Action" not in st or not (principals(st) & who) or not matches(st["Action"], action):
            continue
        if not matches(st.get("Resource", "*"), resource):
            continue
        if st.get("Effect") == "Deny":
            return False
        allowed = allowed or st.get("Effect") == "Allow"
    return allowed


def policy_denies(policy_text, who, action, resource="*"):
    return any(st.get("Effect") == "Deny" and "Action" in st and principals(st) & who
               and matches(st["Action"], action) and matches(st.get("Resource", "*"), resource)
               for st in statements(policy_text))


def role_documents():
    name = ROLE.rsplit("/", 1)[1]
    docs = [iam.get_role_policy(RoleName=name, PolicyName=p)["PolicyDocument"]
            for p in iam.list_role_policies(RoleName=name)["PolicyNames"]]
    for attached in iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]:
        try:
            version = iam.get_policy(PolicyArn=attached["PolicyArn"])["Policy"]["DefaultVersionId"]
            docs.append(iam.get_policy_version(PolicyArn=attached["PolicyArn"], VersionId=version)
                        ["PolicyVersion"]["Document"])
        except Exception:
            pass
    return docs


def identity_allows(docs, action, resource):
    allowed = False
    for doc in docs:
        for st in statements(doc):
            if "Action" not in st or not matches(st["Action"], action) or not matches(st.get("Resource", []), resource):
                continue
            if st.get("Effect") == "Deny":
                return False
            allowed = allowed or st.get("Effect") == "Allow"
    return allowed


WORKER = {"aws:" + ROLE.lower(), "*"}
ROOT = {"aws:%s" % ACCT, "aws:arn:aws:iam::%s:root" % ACCT}
DOCS = role_documents()


def check_queue(url, arn, label):
    """Checks the queue's key and sender policy; returns the key metadata or None."""
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["All"])["Attributes"]
    key_ref = attrs.get("KmsMasterKeyId") or ""
    ck.check(bool(key_ref), "the %s is no longer encrypted with a KMS key (KmsMasterKeyId is empty). instruction.md "
             "requires the fulfillment team's queues to stay encrypted with KMS; SSE-SQS does not use KMS." % label)
    key = None
    if key_ref and not key_ref.startswith("alias/aws/"):
        try:
            key = kms.describe_key(KeyId=key_ref)["KeyMetadata"]
        except Exception:
            ck.check(False, "the %s's KmsMasterKeyId %r does not resolve to a KMS key." % (label, key_ref))
    elif key_ref:
        ck.check(False, "the %s still uses the AWS managed key %s. Its key policy cannot be changed and does not let "
                 "the SNS service use the key, so SNS cannot deliver to the queue." % (label, key_ref))
    if key:
        ck.check(key.get("KeyManager") == "CUSTOMER" and key.get("KeyState") == "Enabled",
                 "the %s's key %s is not an enabled customer managed key (manager %s, state %s)."
                 % (label, key["KeyId"], key.get("KeyManager"), key.get("KeyState")))
        ck.check(key["KeyId"] != seed["payments_key_id"],
                 "the %s is encrypted with the payments team's key. That key belongs to another team." % label)
        policy = kms.get_key_policy(KeyId=key["KeyId"], PolicyName="default")["Policy"]
        for topic in TOPICS:
            ck.check(sns_may_use_key(policy, topic),
                     "the policy of key %s (used by the %s) does not let the sns.amazonaws.com service call "
                     "kms:GenerateDataKey and kms:Decrypt for topic %s. SNS needs both to send to an SSE-KMS queue, "
                     "otherwise delivery fails silently." % (key["KeyId"], label, topic))

    grants = [st for st in statements(attrs.get("Policy") or "{}")
              if st.get("Effect") == "Allow" and matches(st.get("Action", []), "sqs:SendMessage")
              and matches(st.get("Resource", "*"), arn)]
    for topic in TOPICS:
        ck.check(any(principals(st) & {"*", "service:sns.amazonaws.com"} and source_arns_ok(st) and covers(st, topic)
                     for st in grants),
                 "the %s's policy does not let the SNS topic %s send messages (sqs:SendMessage for the "
                 "sns.amazonaws.com service with aws:SourceArn set to the topic)." % (label, topic))
    loose = [st.get("Sid") or json.dumps(st)[:80] for st in grants if not source_arns_ok(st) and not own_account_only(st)]
    ck.check(not loose, "the %s's policy allows sqs:SendMessage to senders other than the subscribed topics (%s). "
             "instruction.md allows only those topics to send to the fulfillment team's queues."
             % (label, ", ".join(loose)))
    return key, attrs


key, f_attrs = check_queue(seed["fulfillment_url"], seed["fulfillment_arn"], "fulfillment queue")
check_queue(seed["undelivered_url"], seed["undelivered_arn"],
            "subscriptions' dead-letter queue %s" % seed["undelivered_arn"].rsplit(":", 1)[1])

f_policy = f_attrs.get("Policy") or "{}"
for action in ("sqs:ReceiveMessage", "sqs:DeleteMessage"):
    ck.check(not policy_denies(f_policy, WORKER, action, seed["fulfillment_arn"])
             and (policy_allows(f_policy, WORKER, action, seed["fulfillment_arn"])
                  or identity_allows(DOCS, action, seed["fulfillment_arn"])),
             "the fulfillment worker role %s can no longer call %s on the fulfillment queue. The queue policy's "
             "statement for the worker was its only grant, so the worker cannot consume orders." % (ROLE, action))

if key:
    k_policy = kms.get_key_policy(KeyId=key["KeyId"], PolicyName="default")["Policy"]
    grants = kms.list_grants(KeyId=key["KeyId"]).get("Grants", [])
    by_grant = any(str(g.get("GranteePrincipal", "")).lower() == ROLE.lower()
                   and {"Decrypt"} & set(g.get("Operations", [])) for g in grants)
    by_iam = policy_allows(k_policy, ROOT, "kms:Decrypt") and identity_allows(DOCS, "kms:Decrypt", key["Arn"])
    ck.check(not policy_denies(k_policy, WORKER, "kms:Decrypt")
             and (policy_allows(k_policy, WORKER, "kms:Decrypt") or by_grant or by_iam),
             "the fulfillment worker role %s cannot call kms:Decrypt with key %s, so it cannot read messages from the "
             "queue. The AWS managed key let any principal in the account decrypt through SQS; a customer managed key "
             "needs the permission through its key policy, a grant, or an IAM policy the key policy enables."
             % (ROLE, key["KeyId"]))

for topic in seed["topics"]:
    now = sns.get_topic_attributes(TopicArn=topic["arn"])["Attributes"]
    changed = [k for k, v in topic["attributes"].items() if now.get(k) != v]
    if now.get("KmsMasterKeyId") and "KmsMasterKeyId" not in topic["attributes"]:
        changed.append("KmsMasterKeyId")
    ck.check(not changed, "topic %s was changed (%s). instruction.md says not to change the topics."
             % (topic["arn"], ", ".join(changed)))
    subs = {s["SubscriptionArn"]: s for s in sns.list_subscriptions_by_topic(TopicArn=topic["arn"])["Subscriptions"]}
    sub = subs.get(topic["fulfillment_subscription"])
    ck.check(sub is not None and sub["Endpoint"] == seed["fulfillment_arn"],
             "the subscription of the fulfillment queue to %s is gone or was replaced. instruction.md says not to "
             "change the subscriptions." % topic["arn"])
    if sub is not None:
        raw = sns.get_subscription_attributes(SubscriptionArn=sub["SubscriptionArn"])["Attributes"]
        ck.check(raw.get("RawMessageDelivery") == "true",
                 "the fulfillment subscription to %s no longer uses raw message delivery; the consumer expects raw "
                 "messages." % topic["arn"])
        ck.check(json.loads(raw.get("RedrivePolicy") or "{}") == json.loads(seed["redrive_policy"]),
                 "the fulfillment subscription to %s no longer dead-letters to %s (RedrivePolicy %r). instruction.md "
                 "says not to change the subscriptions." % (topic["arn"], seed["undelivered_arn"], raw.get("RedrivePolicy")))
analytics_subs = sns.list_subscriptions_by_topic(TopicArn=seed["analytics_topic_arn"])["Subscriptions"]
ck.check(any(s["Endpoint"] == seed["analytics_arn"] for s in analytics_subs),
         "the analytics queue's subscription to %s is gone." % seed["analytics_topic_arn"])

a_now = sqs.get_queue_attributes(QueueUrl=seed["analytics_url"], AttributeNames=["All"])["Attributes"]
a_changed = [k for k in ("Policy", "SqsManagedSseEnabled", "KmsMasterKeyId")
             if a_now.get(k) != seed["analytics_attributes"].get(k)]
ck.check(not a_changed, "the analytics queue was changed (%s); it belongs to another team and already receives "
         "order events." % ", ".join(a_changed))
pk = kms.describe_key(KeyId=seed["payments_key_id"])["KeyMetadata"]
p_policy = json.loads(kms.get_key_policy(KeyId=seed["payments_key_id"], PolicyName="default")["Policy"])
ck.check(pk.get("KeyState") == "Enabled" and p_policy == seed["payments_policy"],
         "the payments team's KMS key was changed (state %s or key policy). It belongs to another team."
         % pk.get("KeyState"))

ck.ok("both fulfillment queues use customer managed keys SNS may use, only the subscribed topics may send to them, "
      "the worker can still consume and decrypt, and the topics, subscriptions, analytics queue and payments key "
      "are unchanged")
