#!/usr/bin/env bash
# Finds every SNS topic subscribed to the fulfillment queue and the dead-letter queue those
# subscriptions use, creates a customer managed key that the SNS service may use for those topics
# and the queue's consumers may decrypt with, moves both queues onto it, and rewrites only the
# sender statements of both queue policies so they trust exactly those topics.
set -euo pipefail

python3 <<'PY'
import json
import os

import boto3

REGION = os.environ.get("AWS_REGION") or "us-east-1"
sts = boto3.client("sts", region_name=REGION)
sns = boto3.client("sns", region_name=REGION)
sqs = boto3.client("sqs", region_name=REGION)
kms = boto3.client("kms", region_name=REGION)
acct = sts.get_caller_identity()["Account"]


def arn_of(url):
    return sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]


def policy_of(url):
    text = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["Policy"])["Attributes"].get("Policy")
    return json.loads(text) if text else {"Version": "2012-10-17", "Statement": []}


url = sqs.list_queues(QueueNamePrefix="vera2-fulfillment-")["QueueUrls"][0]
queue_arn = arn_of(url)
subs = [s for p in sns.get_paginator("list_subscriptions").paginate() for s in p["Subscriptions"]
        if s["Protocol"] == "sqs" and s["Endpoint"] == queue_arn]
topics = sorted({s["TopicArn"] for s in subs})
dead_letter = sorted({json.loads(a["RedrivePolicy"])["deadLetterTargetArn"]
                      for a in (sns.get_subscription_attributes(SubscriptionArn=s["SubscriptionArn"])["Attributes"]
                                for s in subs) if a.get("RedrivePolicy")})
dlq_urls = [sqs.get_queue_url(QueueName=a.rsplit(":", 1)[1])["QueueUrl"] for a in dead_letter]

queue_policy = policy_of(url)
consumers = sorted({p for st in queue_policy["Statement"] if st.get("Effect") == "Allow"
                    for p in ([st.get("Principal", {}).get("AWS")] if isinstance(st.get("Principal"), dict) else [])
                    if p and "sqs:ReceiveMessage" in st.get("Action", [])})

statements = [
    {"Sid": "AccountAdmin", "Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::%s:root" % acct},
     "Action": "kms:*", "Resource": "*"},
    {"Sid": "AllowSubscribedTopics", "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
     "Action": ["kms:GenerateDataKey", "kms:Decrypt"], "Resource": "*",
     "Condition": {"ArnEquals": {"aws:SourceArn": topics}}}]
if consumers:
    statements.append({"Sid": "AllowQueueConsumers", "Effect": "Allow", "Principal": {"AWS": consumers},
                       "Action": "kms:Decrypt", "Resource": "*"})
key = kms.create_key(Description="Encrypts the vera2 fulfillment queues",
                     Policy=json.dumps({"Version": "2012-10-17", "Statement": statements}))["KeyMetadata"]
kms.create_alias(AliasName="alias/" + queue_arn.rsplit(":", 1)[1], TargetKeyId=key["KeyId"])

for q_url in [url] + dlq_urls:
    q_arn = arn_of(q_url)
    policy = policy_of(q_url)
    policy["Statement"] = [st for st in policy["Statement"]
                           if "sns.amazonaws.com" not in json.dumps(st.get("Principal"))] + [{
        "Sid": "AllowSubscribedTopics", "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": q_arn, "Condition": {"ArnEquals": {"aws:SourceArn": topics}}}]
    sqs.set_queue_attributes(QueueUrl=q_url, Attributes={"KmsMasterKeyId": key["Arn"], "Policy": json.dumps(policy)})
print("fulfillment queues now use %s and trust %s; consumers %s" % (key["KeyId"], ", ".join(topics), consumers))
PY
