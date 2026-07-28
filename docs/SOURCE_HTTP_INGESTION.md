# Source HTTP ingestion

The Sources page is the single onboarding surface for website logs. There is no separate
connector page.

## Runtime flow

```text
Website backend
  -> HTTPS POST /api/v1/logs
  -> X-API-Key source authentication
  -> AWS SNS logs topic
  -> SQS pipeline queue
  -> parse, normalize, redact, detect
  -> Live Logs, MySQL evidence, and alerts
```

The public endpoint comes from `PUBLIC_BASE_URL`. Production deployments must expose it
through the TLS gateway. AWS topic and queue identifiers remain deployment environment
configuration and are never sent to the browser.

## Source policy

- A tenant may configure at most three sources.
- At most one source may be active.
- The first source is active automatically when no other source is active.
- A later source is created inactive.
- Activating a source takes a tenant database lock and deactivates every other source in
  the same transaction.
- Inactive source API keys cannot ingest events.
- Deleting a source revokes/removes its keys and transient deduplication state. Historical
  events and alerts are deliberately retained for investigation.
- Existing installations that already contain more than three sources are not
  destructively trimmed by migration. New creation is blocked until an administrator uses
  **Delete Source** to return to the supported limit.

## Backend-generated configuration

Management clients can read:

```text
GET /api/v1/sources/http-configuration
GET /api/v1/sources/:id/config/http
```

The first endpoint returns the deployment endpoint, HTTP method, authentication header,
AWS delivery behavior, sample payload, and limits. The second downloads a source-specific
JSON template that uses `${SIEM_SOURCE_API_KEY}` as a secret placeholder.

Source creation returns the plaintext source key exactly once:

```http
POST /api/v1/sources
Authorization: Bearer <management JWT>
Content-Type: application/json

{"name":"ABP Portal Production","sourceType":"application_json"}
```

The website backend then sends events:

```bash
curl -X POST 'https://siem.example.com/api/v1/logs' \
  -H 'Content-Type: application/json' \
  -H 'X-API-Key: SHOWN_ONCE_SOURCE_KEY' \
  --data '{
    "timestamp":"2026-07-28T12:00:00Z",
    "severity":"critical",
    "eventType":"authentication",
    "eventAction":"login_failed",
    "message":"Repeated login failures",
    "sourceIp":"203.0.113.20"
  }'
```

Do not expose the source key in browser JavaScript. Keep it in the website backend's
secret manager or workload environment.
