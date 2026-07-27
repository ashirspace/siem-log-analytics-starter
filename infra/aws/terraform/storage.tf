resource "aws_s3_bucket" "archive" {
  bucket = "${var.archive_bucket_prefix}-${var.environment}-${data.aws_caller_identity.current.account_id}"
}

resource "aws_s3_bucket_public_access_block" "archive" {
  bucket                  = aws_s3_bucket.archive.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "archive" {
  bucket = aws_s3_bucket.archive.id
  versioning_configuration { status = "Enabled" }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "archive" {
  bucket = aws_s3_bucket.archive.id
  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.sentinelflow.arn
      sse_algorithm     = "aws:kms"
    }
    bucket_key_enabled = true
  }
}

data "aws_iam_policy_document" "archive" {
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.archive.arn, "${aws_s3_bucket.archive.arn}/*"]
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

resource "aws_s3_bucket_policy" "archive" {
  bucket = aws_s3_bucket.archive.id
  policy = data.aws_iam_policy_document.archive.json
}

resource "aws_secretsmanager_secret" "application" {
  name                    = "sentinelflow/${var.environment}/application"
  description             = "Database URL, API-key HMAC, JWT and webhook secrets; populate out of band"
  kms_key_id              = aws_kms_key.sentinelflow.arn
  recovery_window_in_days = 30
}

resource "aws_db_subnet_group" "main" {
  name       = "sentinelflow-${var.environment}"
  subnet_ids = aws_subnet.private[*].id
}

resource "aws_db_instance" "mysql" {
  identifier                      = "sentinelflow-${var.environment}"
  engine                          = "mysql"
  engine_version                  = "8.4"
  instance_class                  = var.db_instance_class
  allocated_storage               = var.db_allocated_storage_gb
  max_allocated_storage           = var.db_allocated_storage_gb * 5
  storage_type                    = "gp3"
  storage_encrypted               = true
  kms_key_id                      = aws_kms_key.sentinelflow.arn
  db_name                         = "sentinelflow"
  username                        = "sentinelflow_admin"
  manage_master_user_password     = true
  master_user_secret_kms_key_id   = aws_kms_key.sentinelflow.arn
  publicly_accessible             = false
  multi_az                        = true
  deletion_protection             = true
  backup_retention_period         = 14
  copy_tags_to_snapshot           = true
  skip_final_snapshot             = false
  final_snapshot_identifier       = "sentinelflow-${var.environment}-final"
  db_subnet_group_name            = aws_db_subnet_group.main.name
  vpc_security_group_ids          = [aws_security_group.database.id]
  enabled_cloudwatch_logs_exports = ["audit", "error", "general", "slowquery"]
}
