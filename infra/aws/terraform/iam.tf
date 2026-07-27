data "aws_iam_policy_document" "ecs_tasks_assume_role" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "api" {
  name               = "sentinelflow-${var.environment}-api"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_assume_role.json
}

resource "aws_iam_role" "worker" {
  name               = "sentinelflow-${var.environment}-worker"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_assume_role.json
}

data "aws_iam_policy_document" "api" {
  statement {
    sid       = "PublishLogsAndEvents"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.logs.arn, aws_sns_topic.events.arn]
  }

  statement {
    sid = "ConsumeLiveQueues"
    actions = [
      "sqs:ReceiveMessage",
      "sqs:DeleteMessage",
      "sqs:ChangeMessageVisibility",
      "sqs:GetQueueAttributes"
    ]
    resources = [
      aws_sqs_queue.consumer["live_logs"].arn,
      aws_sqs_queue.consumer["live_alerts"].arn
    ]
  }

  statement {
    sid       = "ReadApplicationSecrets"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [aws_secretsmanager_secret.application.arn, aws_db_instance.mysql.master_user_secret[0].secret_arn]
  }

  statement {
    sid       = "UseSentinelFlowKmsKey"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = [aws_kms_key.sentinelflow.arn]
  }

  statement {
    sid       = "WriteApiLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.api.arn}:*"]
  }
}

data "aws_iam_policy_document" "worker" {
  statement {
    sid       = "PublishPipelineEvents"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.logs.arn, aws_sns_topic.events.arn]
  }

  statement {
    sid = "ConsumePipelineQueue"
    actions = [
      "sqs:ReceiveMessage",
      "sqs:DeleteMessage",
      "sqs:ChangeMessageVisibility",
      "sqs:GetQueueAttributes"
    ]
    resources = [aws_sqs_queue.consumer["pipeline"].arn]
  }

  statement {
    sid       = "WriteEncryptedArchive"
    actions   = ["s3:PutObject", "s3:AbortMultipartUpload"]
    resources = ["${aws_s3_bucket.archive.arn}/*"]
  }

  statement {
    sid       = "ReadApplicationSecrets"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [aws_secretsmanager_secret.application.arn, aws_db_instance.mysql.master_user_secret[0].secret_arn]
  }

  statement {
    sid       = "UseSentinelFlowKmsKey"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = [aws_kms_key.sentinelflow.arn]
  }

  statement {
    sid       = "WriteWorkerLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.worker.arn}:*"]
  }
}

resource "aws_iam_role_policy" "api" {
  name   = "sentinelflow-api-least-privilege"
  role   = aws_iam_role.api.id
  policy = data.aws_iam_policy_document.api.json
}

resource "aws_iam_role_policy" "worker" {
  name   = "sentinelflow-worker-least-privilege"
  role   = aws_iam_role.worker.id
  policy = data.aws_iam_policy_document.worker.json
}
