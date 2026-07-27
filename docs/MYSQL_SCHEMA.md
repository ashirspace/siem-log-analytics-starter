# MySQL schema

Primary production tables:

- `tenants`, `users`: tenant and dashboard identity.
- `sources`, `source_api_keys`: collector definition, health, counters, HMAC key hashes.
- `event_dedup`: 78-hour uniqueness claims (72 hours plus safety margin).
- `events_hot`: indexed normalized events, partitioned by `received_at`.
- `rules`: enabled state, severity, confidence, base score, prefilter metadata, version.
- `alerts`: long-lived deduplicated investigation summary.
- `alert_evidence`: copied event snapshot; no foreign key to `events_hot`.
- `automation_outbox`: n8n delivery state and retries.
- `dead_letter_events`: redacted permanent pipeline failures.
- `retention_history`, `system_health_history`, `audit_log`: operations and accountability.

IDs are application-generated UUID strings stored as `varchar(36)`. JSON is used only
for documents/evidence/payloads that are naturally nested. Frequently searched event
fields have dedicated columns and indexes.

Run migrations:

```bash
npm run db:migrate
```

Production runs the same migration through the one-shot `migrate` Compose service.
