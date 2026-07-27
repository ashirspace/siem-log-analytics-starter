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
 NATS JetStream (bounded file streams)
          │
          ▼
 Pipeline worker
 parse → normalize → redact → dedup → store → detect → alert
          │
          ├── MySQL events_hot (72 hours, hourly partitions)
          ├── MySQL alerts + alert_evidence (long lived)
          └── MySQL automation_outbox → signed n8n webhook
```

Only gateway ports 80 and 443 are published. MySQL, NATS, API, worker health, retention,
and n8n are private on the backend network. `ARCHIVE_PROVIDER=none` prevents a redundant
raw-event filesystem copy. The retention service creates future partitions, drops
expired partitions, cleans secondary tables, and records each run.

JetStream streams are separated into raw, normalized, and alert/operational streams.
Each has maximum age and maximum bytes, uses file storage, and discards oldest messages
when a limit is reached. Processing consumers use explicit acknowledgements.
