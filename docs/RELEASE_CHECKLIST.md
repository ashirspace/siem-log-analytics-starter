# ABP SIEM release checklist

- [ ] `npm ci`
- [ ] `npm run typecheck`
- [ ] `npm run build`
- [ ] `npm test`
- [ ] `npm run db:migrate` against an empty MySQL 8.4 database
- [ ] Production Compose config resolves with real `.env.production`
- [ ] Only gateway ports 80/443 are published
- [ ] Source key accepts valid and rejects missing/invalid/expired/revoked/disabled cases
- [ ] Bulk ingestion reports partial success
- [ ] Duplicate event does not run detection twice
- [ ] Alert, evidence, and outbox commit atomically
- [ ] Unauthorized Socket.IO connection is rejected
- [ ] n8n signed delivery succeeds or enters retry
- [ ] SNS topics and SQS queues/DLQs are KMS encrypted
- [ ] SNS subscription filters route raw, normalized and alert subjects to the correct queues
- [ ] SQS retries, success-only deletion and DLQ redrive are verified
- [ ] Retention creates future partitions and dry-run deletes nothing
- [ ] Events older than 72 hours expire; alerts/evidence remain
- [ ] Run `npm run load-test:ingest -- /absolute/path/to/at-least-10000-events.ndjson`
      with `SIEM_LOADTEST_URL`, `SIEM_SOURCE_API_KEY`, and a short-lived
      `SIEM_ADMIN_TOKEN`; retain its throughput, latency, acceptance, malformed,
      duplicate, alert, queue-backlog, and MySQL-row report
- [ ] `siemctl doctor`, backup/restore test, and reconnect recovery pass
- [ ] Company DNS, TLS, firewall, n8n workflow, backup target, and monitoring are approved

Do not label the pilot production-ready until every applicable item has evidence and a
named owner has accepted any documented limitation.
