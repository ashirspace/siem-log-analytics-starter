output "broker_environment" {
  description = "Non-secret runtime broker configuration."
  value = {
    BROKER_PROVIDER                  = "aws"
    BROKER_SUBJECT_PREFIX            = var.subject_prefix
    AWS_REGION                       = var.aws_region
    AWS_SNS_LOGS_TOPIC_ARN           = aws_sns_topic.logs.arn
    AWS_SNS_EVENTS_TOPIC_ARN         = aws_sns_topic.events.arn
    AWS_SQS_PIPELINE_QUEUE_URL       = aws_sqs_queue.consumer["pipeline"].id
    AWS_SQS_API_LIVE_LOG_QUEUE_URL   = aws_sqs_queue.consumer["live_logs"].id
    AWS_SQS_API_LIVE_ALERT_QUEUE_URL = aws_sqs_queue.consumer["live_alerts"].id
    AWS_SECRETS_MANAGER_SECRET_ID    = aws_secretsmanager_secret.application.id
    AWS_KMS_KEY_ARN                  = aws_kms_key.sentinelflow.arn
  }
}

output "api_task_role_arn" {
  value = aws_iam_role.api.arn
}

output "worker_task_role_arn" {
  value = aws_iam_role.worker.arn
}

output "private_subnet_ids" {
  value = aws_subnet.private[*].id
}

output "api_security_group_id" {
  value = aws_security_group.api.id
}

output "worker_security_group_id" {
  value = aws_security_group.worker.id
}

output "database_endpoint" {
  value     = aws_db_instance.mysql.endpoint
  sensitive = true
}

output "archive_bucket_name" {
  value = aws_s3_bucket.archive.id
}
