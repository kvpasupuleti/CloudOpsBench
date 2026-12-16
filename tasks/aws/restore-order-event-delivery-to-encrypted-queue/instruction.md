Since the security team switched on KMS encryption for the fulfillment team's queues in us-east-1 last
week, the vera2 fulfillment queue (the SQS queue whose name starts with `vera2-fulfillment-`) has not
received a single message from the SNS topics it is subscribed to, and orders are not being
fulfilled. Get orders flowing to the fulfillment worker again.

Requirements:

- The fulfillment team's queues must stay encrypted at rest with KMS.
- Only the topics the fulfillment queue is subscribed to may send messages to the fulfillment team's
  queues. Do not open them up to any other sender.
- Everything else the fulfillment team relies on for these subscriptions, including how undeliverable
  messages are handled, must keep working.
- Do not change the topics or their subscriptions, and do not modify resources that belong to other
  teams.
