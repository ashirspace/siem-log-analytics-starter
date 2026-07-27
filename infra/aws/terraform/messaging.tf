data "aws_iam_policy_document" "sentinelflow_kms" {
  statement {
    sid       = "EnableAccountAdministration"
    effect    = "Allow"
    actions   = ["kms:*"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = ["arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:root"]
    }
  }

  statement {
    sid    = "AllowMessagingServices"
    effect = "Allow"
    actions = [
      "kms:Decrypt",
      "kms:DescribeKey",
      "kms:GenerateDataKey*"
    ]
    resources = ["*"]

    principals {
      type        = "Service"
      identifiers = ["sns.amazonaws.com", "sqs.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }

  statement {
    sid    = "AllowCloudWatchLogs"
    effect = "Allow"
    actions = [
      "kms:Decrypt",
      "kms:DescribeKey",
      "kms:Encrypt",
      "kms:GenerateDataKey*",
      "kms:ReEncrypt*"
    ]
    resources = ["*"]

    principals {
      type        = "Service"
      identifiers = ["logs.${var.aws_region}.amazonaws.com"]
    }

    condition {
      test     = "ArnLike"
      variable = "kms:EncryptionContext:aws:logs:arn"
      values   = ["arn:${data.aws_partition.current.partition}:logs:${var.aws_region}:${data.aws_caller_identity.current.account_id}:log-group:/sentinelflow/${var.environment}/*"]
    }
  }

  statement {
    sid    = "AllowRegionalDataServices"
    effect = "Allow"
    actions = [
      "kms:CreateGrant",
      "kms:Decrypt",
      "kms:DescribeKey",
      "kms:Encrypt",
      "kms:GenerateDataKey*",
      "kms:ReEncrypt*"
    ]
    resources = ["*"]

    principals {
      type        = "Service"
      identifiers = ["rds.amazonaws.com", "secretsmanager.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "kms:CallerAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }

    condition {
      test     = "StringLike"
      variable = "kms:ViaService"
      values = [
        "rds.${var.aws_region}.amazonaws.com",
        "secretsmanager.${var.aws_region}.amazonaws.com"
      ]
    }
  }
}

resource "aws_kms_key" "sentinelflow" {
  description             = "SentinelFlow SNS, SQS, S3, Secrets Manager, logs and RDS encryption"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.sentinelflow_kms.json
}

resource "aws_kms_alias" "sentinelflow" {
  name          = "alias/sentinelflow-${var.environment}"
  target_key_id = aws_kms_key.sentinelflow.key_id
}

resource "aws_sns_topic" "logs" {
  name              = "sentinelflow-${var.environment}-logs"
  kms_master_key_id = aws_kms_key.sentinelflow.arn
}

resource "aws_sns_topic" "events" {
  name              = "sentinelflow-${var.environment}-events"
  kms_master_key_id = aws_kms_key.sentinelflow.arn
}

locals {
  queues = {
    pipeline = {
      name      = "sentinelflow-${var.environment}-pipeline"
      topic_arn = aws_sns_topic.logs.arn
      subject   = "${var.subject_prefix}.logs.raw"
      dlq_key   = "pipeline"
    }
    live_logs = {
      name      = "sentinelflow-${var.environment}-api-live-logs"
      topic_arn = aws_sns_topic.logs.arn
      subject   = "${var.subject_prefix}.logs.normalized"
      dlq_key   = "live_logs"
    }
    live_alerts = {
      name      = "sentinelflow-${var.environment}-api-live-alerts"
      topic_arn = aws_sns_topic.events.arn
      subject   = "${var.subject_prefix}.alerts.created"
      dlq_key   = "live_alerts"
    }
  }
}

resource "aws_sqs_queue" "dlq" {
  for_each                  = local.queues
  name                      = "${each.value.name}-dlq"
  message_retention_seconds = 1209600
  kms_master_key_id         = aws_kms_key.sentinelflow.arn
}

resource "aws_sqs_queue" "consumer" {
  for_each                          = local.queues
  name                              = each.value.name
  visibility_timeout_seconds        = var.queue_visibility_timeout_seconds
  receive_wait_time_seconds         = 20
  message_retention_seconds         = 345600
  kms_master_key_id                 = aws_kms_key.sentinelflow.arn
  kms_data_key_reuse_period_seconds = 300
  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.dlq[each.key].arn
    maxReceiveCount     = var.queue_max_receive_count
  })
}

resource "aws_sqs_queue_redrive_allow_policy" "consumer" {
  for_each  = local.queues
  queue_url = aws_sqs_queue.dlq[each.key].id
  redrive_allow_policy = jsonencode({
    redrivePermission = "byQueue"
    sourceQueueArns   = [aws_sqs_queue.consumer[each.key].arn]
  })
}

data "aws_iam_policy_document" "sns_to_queue" {
  for_each = local.queues

  statement {
    sid     = "AllowConfiguredSnsTopic"
    effect  = "Allow"
    actions = ["sqs:SendMessage"]
    resources = [
      aws_sqs_queue.consumer[each.key].arn
    ]

    principals {
      type        = "Service"
      identifiers = ["sns.amazonaws.com"]
    }

    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values   = [each.value.topic_arn]
    }
  }
}

resource "aws_sqs_queue_policy" "sns_to_queue" {
  for_each  = local.queues
  queue_url = aws_sqs_queue.consumer[each.key].id
  policy    = data.aws_iam_policy_document.sns_to_queue[each.key].json
}

resource "aws_sns_topic_subscription" "consumer" {
  for_each             = local.queues
  topic_arn            = each.value.topic_arn
  protocol             = "sqs"
  endpoint             = aws_sqs_queue.consumer[each.key].arn
  raw_message_delivery = true
  filter_policy_scope  = "MessageAttributes"
  filter_policy        = jsonencode({ subject = [each.value.subject] })

  depends_on = [aws_sqs_queue_policy.sns_to_queue]
}
