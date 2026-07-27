# n8n automation

Alert creation, evidence, and the outbox row commit in one MySQL transaction. The worker
publishes the Socket.IO/NATS alert only after commit. n8n availability therefore cannot
cause an alert to be lost.

The dispatcher sends:

```text
X-SIEM-Signature: HMAC-SHA-256(secret, "<timestamp>.<raw-body>")
X-SIEM-Event-ID: <outbox UUID>
X-SIEM-Timestamp: <UTC ISO timestamp>
```

n8n must reject invalid signatures, timestamps outside its replay window, and previously
seen event IDs. Import/activate a workflow at `N8N_ALERT_WEBHOOK_URL`. Store the same
`N8N_WEBHOOK_SECRET` as an n8n credential, not in workflow JSON.

Retries occur immediately, after 1 minute, 5 minutes, 30 minutes, and 2 hours, then at
the capped interval until `N8N_MAX_ATTEMPTS`. The System Health and alert-detail pages
show pending, delivered, retry, and failed state.
