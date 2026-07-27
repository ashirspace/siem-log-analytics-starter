# Production architecture

```text
Fluent Bit / HTTP clients
          │ HTTPS + per-source key
          ▼
     Nginx gateway :443
          ▼
       Express API ───── authenticated Socket.IO ───── React dashboard
          │
          ▼
 Amazon SNS logs/events topics
          │
          ▼
 Filtered SQS queues + DLQs → Pipeline worker
 parse → normalize → redact → dedup → store → detect → alert
          │
          ├── MySQL events_hot (72 hours, hourly partitions)
          ├── MySQL alerts + alert_evidence (long lived)
          └── MySQL automation_outbox → signed n8n webhook
```

Only gateway ports 80 and 443 are published. MySQL, API, worker health, retention,
and n8n are private. In AWS, workloads and MySQL run in private subnets and reach SNS,
SQS, S3, Secrets Manager and CloudWatch through VPC endpoints. MySQL is the event store.
The retention service creates future partitions, drops expired partitions, cleans
secondary tables, and records each run.

SNS message attributes route raw logs, normalized logs and created alerts to separate SQS
queues. Messages are deleted only after successful processing; visibility timeouts provide
retry and queue redrive policies move exhausted deliveries to encrypted DLQs.
