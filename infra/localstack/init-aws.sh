#!/bin/sh
set -eu

REGION="${AWS_DEFAULT_REGION:-ap-south-1}"
ACCOUNT_ID="000000000000"
PREFIX="${BROKER_SUBJECT_PREFIX:-siem}"
MAX_RECEIVE_COUNT="${BROKER_CONSUMER_MAX_DELIVER:-5}"

LOGS_TOPIC_ARN="$(awslocal sns create-topic --name sentinelflow-logs --query TopicArn --output text)"
EVENTS_TOPIC_ARN="$(awslocal sns create-topic --name sentinelflow-events --query TopicArn --output text)"

create_queue() {
  awslocal sqs create-queue \
    --queue-name "$1" \
    --attributes ReceiveMessageWaitTimeSeconds=20,VisibilityTimeout=60,MessageRetentionPeriod=345600 \
    --query QueueUrl \
    --output text
}

create_dlq() {
  local name="$1"
  local url
  url="$(awslocal sqs create-queue \
    --queue-name "$name" \
    --attributes MessageRetentionPeriod=1209600 \
    --query QueueUrl \
    --output text)"
  awslocal sqs get-queue-attributes \
    --queue-url "$url" \
    --attribute-names QueueArn \
    --query Attributes.QueueArn \
    --output text
}

configure_source_queue() {
  local queue_url="$1"
  local queue_arn="$2"
  local dlq_arn="$3"
  local topic_arn="$4"
  local attributes_file="/tmp/$(basename "$queue_url")-attributes.json"
  python3 - "$queue_arn" "$dlq_arn" "$topic_arn" "$MAX_RECEIVE_COUNT" "$attributes_file" <<'PY'
import json
import sys

queue_arn, dlq_arn, topic_arn, max_receive_count, output = sys.argv[1:]
policy = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "AllowOnlyConfiguredSnsTopic",
        "Effect": "Allow",
        "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage",
        "Resource": queue_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
    }],
}
attributes = {
    "Policy": json.dumps(policy, separators=(",", ":")),
    "RedrivePolicy": json.dumps({
        "deadLetterTargetArn": dlq_arn,
        "maxReceiveCount": max_receive_count,
    }, separators=(",", ":")),
    "ReceiveMessageWaitTimeSeconds": "20",
    "VisibilityTimeout": "60",
    "MessageRetentionPeriod": "345600",
}
with open(output, "w", encoding="utf-8") as handle:
    json.dump(attributes, handle)
PY
  awslocal sqs set-queue-attributes --queue-url "$queue_url" --attributes "file://$attributes_file"
}

subscribe_filtered() {
  local topic_arn="$1"
  local queue_arn="$2"
  local subject="$3"
  local attributes_file="/tmp/subscription-$(printf '%s' "$subject" | tr '.' '-').json"
  local subscription_arn
  python3 - "$subject" "$attributes_file" <<'PY'
import json
import sys

subject, output = sys.argv[1:]
with open(output, "w", encoding="utf-8") as handle:
    json.dump({
        "RawMessageDelivery": "true",
        "FilterPolicyScope": "MessageAttributes",
        "FilterPolicy": json.dumps({"subject": [subject]}, separators=(",", ":")),
    }, handle)
PY
  subscription_arn="$(awslocal sns list-subscriptions-by-topic \
    --topic-arn "$topic_arn" \
    --query "Subscriptions[?Endpoint=='${queue_arn}'].SubscriptionArn | [0]" \
    --output text)"

  if [ -z "$subscription_arn" ] || [ "$subscription_arn" = "None" ]; then
    awslocal sns subscribe \
      --topic-arn "$topic_arn" \
      --protocol sqs \
      --notification-endpoint "$queue_arn" \
      --attributes "file://$attributes_file" >/dev/null
    return
  fi

  python3 - "$attributes_file" <<'PY' |
import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    for key, value in json.load(handle).items():
        print(f"{key}\t{value}")
PY
  while IFS="$(printf '\t')" read -r name value; do
    awslocal sns set-subscription-attributes \
      --subscription-arn "$subscription_arn" \
      --attribute-name "$name" \
      --attribute-value "$value"
  done
}

PIPELINE_DLQ_ARN="$(create_dlq sentinelflow-pipeline-dlq)"
LIVE_LOG_DLQ_ARN="$(create_dlq sentinelflow-api-live-logs-dlq)"
LIVE_ALERT_DLQ_ARN="$(create_dlq sentinelflow-api-live-alerts-dlq)"

PIPELINE_QUEUE_URL="$(create_queue sentinelflow-pipeline)"
LIVE_LOG_QUEUE_URL="$(create_queue sentinelflow-api-live-logs)"
LIVE_ALERT_QUEUE_URL="$(create_queue sentinelflow-api-live-alerts)"

PIPELINE_QUEUE_ARN="arn:aws:sqs:${REGION}:${ACCOUNT_ID}:sentinelflow-pipeline"
LIVE_LOG_QUEUE_ARN="arn:aws:sqs:${REGION}:${ACCOUNT_ID}:sentinelflow-api-live-logs"
LIVE_ALERT_QUEUE_ARN="arn:aws:sqs:${REGION}:${ACCOUNT_ID}:sentinelflow-api-live-alerts"

configure_source_queue "$PIPELINE_QUEUE_URL" "$PIPELINE_QUEUE_ARN" "$PIPELINE_DLQ_ARN" "$LOGS_TOPIC_ARN"
configure_source_queue "$LIVE_LOG_QUEUE_URL" "$LIVE_LOG_QUEUE_ARN" "$LIVE_LOG_DLQ_ARN" "$LOGS_TOPIC_ARN"
configure_source_queue "$LIVE_ALERT_QUEUE_URL" "$LIVE_ALERT_QUEUE_ARN" "$LIVE_ALERT_DLQ_ARN" "$EVENTS_TOPIC_ARN"

subscribe_filtered "$LOGS_TOPIC_ARN" "$PIPELINE_QUEUE_ARN" "${PREFIX}.logs.raw"
subscribe_filtered "$LOGS_TOPIC_ARN" "$LIVE_LOG_QUEUE_ARN" "${PREFIX}.logs.normalized"
subscribe_filtered "$EVENTS_TOPIC_ARN" "$LIVE_ALERT_QUEUE_ARN" "${PREFIX}.alerts.created"

echo "SentinelFlow LocalStack SNS/SQS resources are ready."
