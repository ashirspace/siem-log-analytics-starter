# Production Readiness Checklist

## Ingestion and reliability

- Deploy at least two collectors or collector gateways.
- Enable disk buffering and monitor dropped chunks, queue size, retry count, and lag.
- Put Kafka/Redpanda between collection and processing for burst absorption and replay.
- Use separate topics for raw, normalized, dead-letter, alert, and audit events.
- Add schema validation and route malformed records to a dead-letter topic.
- Preserve the original event in immutable low-cost storage when legal and operational requirements allow it.

## Search and storage

- Use daily or rollover-based indices and lifecycle/retention policies.
- Separate hot search storage from warm/archive storage.
- Size shards by actual event volume and query patterns; do not create many tiny shards.
- Use replicas, snapshots, restore tests, and multi-zone placement.
- Encrypt disks, snapshots, network traffic, and sensitive fields.

## Detection engineering

- Store rules in Git and require pull-request review.
- Add rule tests with positive and negative event fixtures.
- Track rule version, owner, data-source requirements, false-positive notes, and MITRE mapping.
- Add correlation, thresholds, suppression, deduplication, and maintenance windows.
- Measure true positives, false positives, mean time to acknowledge, and mean time to resolve.

## Security

- Use SSO/OIDC, MFA, RBAC, least privilege, and separate analyst/admin roles.
- Never expose OpenSearch, Kafka, databases, or n8n directly to the public internet.
- Authenticate agents with mTLS or short-lived credentials.
- Put secrets in a secret manager and rotate them.
- Redact tokens, passwords, session cookies, payment data, and unnecessary personal data before external notifications or LLM calls.
- Keep an immutable audit trail for searches, rule changes, exports, alert updates, and automated response actions.

## Operations

- Monitor ingestion lag, event rate, parser failures, source silence, index health, disk usage, query latency, and notification failures.
- Create source-silence alerts when an expected log source stops sending data.
- Perform load tests, chaos tests, backup restoration drills, and incident-response tabletop exercises.
- Define on-call ownership, escalation levels, SLAs, and incident severity criteria.
- Document retention, privacy, evidence preservation, and legal-hold requirements with your company.
