resource "aws_cloudwatch_log_group" "api" {
  name              = "/sentinelflow/${var.environment}/api"
  retention_in_days = 90
  kms_key_id        = aws_kms_key.sentinelflow.arn
}

resource "aws_cloudwatch_log_group" "worker" {
  name              = "/sentinelflow/${var.environment}/worker"
  retention_in_days = 90
  kms_key_id        = aws_kms_key.sentinelflow.arn
}

resource "aws_cloudwatch_log_metric_filter" "api_errors" {
  name           = "sentinelflow-${var.environment}-api-errors"
  log_group_name = aws_cloudwatch_log_group.api.name
  pattern        = "{ $.level >= 50 }"

  metric_transformation {
    name      = "ProcessingFailures"
    namespace = "SentinelFlow"
    value     = "1"
  }
}

resource "aws_cloudwatch_log_metric_filter" "worker_warnings_and_errors" {
  name           = "sentinelflow-${var.environment}-worker-warnings-and-errors"
  log_group_name = aws_cloudwatch_log_group.worker.name
  pattern        = "{ $.level >= 40 }"

  metric_transformation {
    name      = "ProcessingFailures"
    namespace = "SentinelFlow"
    value     = "1"
  }
}

locals {
  alarm_actions = var.alarm_topic_arn == null ? [] : [var.alarm_topic_arn]
}

resource "aws_cloudwatch_metric_alarm" "dlq_messages" {
  for_each            = local.queues
  alarm_name          = "sentinelflow-${var.environment}-${each.key}-dlq-messages"
  namespace           = "AWS/SQS"
  metric_name         = "ApproximateNumberOfMessagesVisible"
  dimensions          = { QueueName = aws_sqs_queue.dlq[each.key].name }
  statistic           = "Maximum"
  period              = 60
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = local.alarm_actions
}

resource "aws_cloudwatch_metric_alarm" "processing_failures" {
  alarm_name          = "sentinelflow-${var.environment}-processing-failures"
  namespace           = "SentinelFlow"
  metric_name         = "ProcessingFailures"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = local.alarm_actions
}

resource "aws_cloudwatch_metric_alarm" "unusual_ingest_traffic" {
  alarm_name  = "sentinelflow-${var.environment}-unusual-ingest-traffic"
  namespace   = "AWS/WAFV2"
  metric_name = "AllowedRequests"
  dimensions = {
    WebACL = aws_wafv2_web_acl.api.name
    Region = var.aws_region
    Rule   = "ALL"
  }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = var.unusual_ingest_requests_per_five_minutes
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = local.alarm_actions
}

resource "aws_s3_bucket" "cloudtrail" {
  bucket        = "${var.cloudtrail_bucket_prefix}-${var.environment}-${data.aws_caller_identity.current.account_id}"
  force_destroy = false
}

resource "aws_s3_bucket_public_access_block" "cloudtrail" {
  bucket                  = aws_s3_bucket.cloudtrail.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id
  versioning_configuration { status = "Enabled" }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

data "aws_iam_policy_document" "cloudtrail_bucket" {
  statement {
    sid       = "AWSCloudTrailAclCheck"
    effect    = "Allow"
    actions   = ["s3:GetBucketAcl"]
    resources = [aws_s3_bucket.cloudtrail.arn]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = ["arn:${data.aws_partition.current.partition}:cloudtrail:${var.aws_region}:${data.aws_caller_identity.current.account_id}:trail/sentinelflow-${var.environment}"]
    }
  }

  statement {
    sid       = "AWSCloudTrailWrite"
    effect    = "Allow"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.cloudtrail.arn}/AWSLogs/${data.aws_caller_identity.current.account_id}/*"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = ["arn:${data.aws_partition.current.partition}:cloudtrail:${var.aws_region}:${data.aws_caller_identity.current.account_id}:trail/sentinelflow-${var.environment}"]
    }
  }

  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.cloudtrail.arn, "${aws_s3_bucket.cloudtrail.arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id
  policy = data.aws_iam_policy_document.cloudtrail_bucket.json
}

resource "aws_cloudtrail" "sentinelflow" {
  name                          = "sentinelflow-${var.environment}"
  s3_bucket_name                = aws_s3_bucket.cloudtrail.id
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_log_file_validation    = true
  enable_logging                = true

  depends_on = [aws_s3_bucket_policy.cloudtrail]
}

resource "aws_wafv2_web_acl" "api" {
  name  = "sentinelflow-${var.environment}-api"
  scope = "REGIONAL"

  default_action {
    allow {}
  }

  rule {
    name     = "ingest-rate-limit"
    priority = 1
    action {
      block {}
    }
    statement {
      rate_based_statement {
        aggregate_key_type = "IP"
        limit              = var.waf_rate_limit_per_five_minutes
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "SentinelFlowIngestRateLimit"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "aws-managed-common-rules"
    priority = 2
    override_action {
      none {}
    }
    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesCommonRuleSet"
        vendor_name = "AWS"

        # The application enforces a 240 KB per-event SNS-safe limit. Counting this managed
        # 8 KB body-size rule avoids blocking legitimate security events before API validation.
        rule_action_override {
          name = "SizeRestrictions_BODY"
          action_to_use {
            count {}
          }
        }
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "SentinelFlowCommonRules"
      sampled_requests_enabled   = true
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "SentinelFlowApiWaf"
    sampled_requests_enabled   = true
  }
}

resource "aws_wafv2_web_acl_association" "api" {
  count        = var.api_alb_arn == null ? 0 : 1
  resource_arn = var.api_alb_arn
  web_acl_arn  = aws_wafv2_web_acl.api.arn
}
