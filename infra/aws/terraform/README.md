# SentinelFlow AWS infrastructure

This stack provisions the private AWS foundation for the existing SentinelFlow application.
It intentionally retains the application's current MySQL schema and processing stages.

## Deploy

```bash
cd infra/aws/terraform
terraform init
terraform fmt -check
terraform validate
terraform plan -out sentinelflow.tfplan
terraform apply sentinelflow.tfplan
terraform output -json broker_environment
```

The documented default region is `ap-south-1`. Configure a remote encrypted Terraform state
backend before team/production use.

## Secrets

Terraform creates secret containers but does not write secret values into state. Populate
`sentinelflow/<environment>/application` out of band with JSON fields for `DATABASE_URL`,
`JWT_ACCESS_SECRET`, `JWT_REFRESH_SECRET`, `API_KEY_HASH_SECRET`, `N8N_WEBHOOK_SECRET`, and any
source/API keys. Attach the emitted API and worker task roles to the respective ECS tasks; do not
set static AWS access keys.

Rotate application secrets by writing a new Secrets Manager version, rolling API/worker tasks,
verifying health, and then disabling the old source/API key. RDS manages its master password in
Secrets Manager. KMS automatic annual rotation is enabled.

## Manual production inputs

- Supply `api_ingress_security_group_id` for the private ALB/API ingress path.
- Supply `api_alb_arn` to associate the provisioned WAF.
- Supply `alarm_topic_arn` to deliver DLQ, processing-failure, and unusual-traffic alarms.
- Populate application secrets and configure the runtime to inject them from Secrets Manager.
- Configure remote encrypted Terraform state, AWS Backup, DNS/TLS, ECS services, and deployment
  pipelines according to the owning AWS account's platform standards.
