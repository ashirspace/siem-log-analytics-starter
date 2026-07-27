variable "aws_region" {
  description = "AWS region for all SentinelFlow resources."
  type        = string
  default     = "ap-south-1"
}

variable "environment" {
  description = "Deployment environment suffix."
  type        = string
  default     = "production"
}

variable "subject_prefix" {
  description = "SNS subject attribute prefix used by the application."
  type        = string
  default     = "siem"
}

variable "vpc_cidr" {
  description = "Private VPC CIDR."
  type        = string
  default     = "10.42.0.0/16"
}

variable "queue_visibility_timeout_seconds" {
  type    = number
  default = 60
}

variable "queue_max_receive_count" {
  type    = number
  default = 5
}

variable "archive_bucket_prefix" {
  type    = string
  default = "sentinelflow-archive"
}

variable "cloudtrail_bucket_prefix" {
  type    = string
  default = "sentinelflow-cloudtrail"
}

variable "db_instance_class" {
  type    = string
  default = "db.t4g.small"
}

variable "db_allocated_storage_gb" {
  type    = number
  default = 100
}

variable "api_ingress_security_group_id" {
  description = "Optional ALB/API Gateway VPC Link security group allowed to reach the API."
  type        = string
  default     = null
}

variable "api_alb_arn" {
  description = "Optional ALB ARN to associate with the WAF web ACL."
  type        = string
  default     = null
}

variable "waf_rate_limit_per_five_minutes" {
  type    = number
  default = 5000
}

variable "unusual_ingest_requests_per_five_minutes" {
  type    = number
  default = 100000
}

variable "alarm_topic_arn" {
  description = "Optional existing SNS topic for operations alarms."
  type        = string
  default     = null
}
