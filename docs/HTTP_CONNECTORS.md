# HTTP connectors

HTTP connectors bring logs from APIs and webhook senders into the same durable ingestion
path as every existing SentinelFlow source. They never write to `events_hot`, normalize an
event, or run a detection rule themselves.

## Architecture and data flow

```mermaid
flowchart LR
    A[External REST API] --> B[Connector runner]
    C[External webhook sender] --> D[Webhook API]
    B --> E[AWS SNS logsRaw]
    D --> E
    E --> F[SQS pipeline queue]
    F --> G[Parser]
    G --> H[Normalizer and redaction]
    H --> I[Archive and MySQL events_hot]
    I --> J[Detection engine]
    J --> K[Alerts]
    K --> L[Dashboard and n8n]
```

The repository used NATS and PostgreSQL in an earlier design. The current `Ashir` branch
uses the existing `BrokerProvider` implementation backed by encrypted Amazon SNS/SQS and
the existing MySQL pipeline. Connector code publishes the normal `RawLogMessage` envelope
to `subjects(...).logsRaw`; the worker remains the only parser, normalizer, store, and
detection path.

## Pull versus webhook

- **HTTP Pull** connectors make scheduled or manual JSON requests to an external HTTPS
  endpoint. They support no pagination, cursors, page numbers, same-host next URLs, and
  timestamp checkpoints.
- **Webhook** connectors receive a JSON object or array at
  `/api/connectors/webhook/:connectorId`. A connector-specific `X-Connector-Key` is
  mandatory. Optional HMAC-SHA256 signature verification and IP allowlisting are available.

## Start locally

```bash
cp .env.production.example .env.production
./scripts/siemctl init
docker compose -p abp-siem-local \
  -f compose.production.yml -f compose.localstack.yml \
  --env-file .env.production up -d --build
```

Open `http://localhost:5174/sources`. The LocalStack override uses a dedicated HTTP
gateway on port 5174; production keeps the HTTPS-only gateway on ports 80 and 443.

LocalStack development enables private-network and insecure-HTTP connector requests so a
mock API on the Docker network can be tested. Production config validation rejects
`CONNECTOR_ALLOW_INSECURE_HTTP=true`.

Open the dashboard, sign in, and choose **Sources**. The source workflow returns the
backend-managed HTTP endpoint and a one-time source API key. Websites send events to that
endpoint and the API publishes them to the same AWS SNS/SQS path as every other ingestion
method. The dashboard enforces three configured sources and one active source per tenant.

The outbound pull/webhook connector APIs remain available for automation and backend-only
administration, but they no longer have a separate dashboard page.

## Credentials

Connector rows never contain API tokens, passwords, or webhook secrets. `credentialReference`
stores only an uppercase environment-variable name such as `GENERIC_SECURITY_API_TOKEN`.
Add the actual secret to the deployment's protected `.env.production` or workload secret
injection:

```env
GENERIC_SECURITY_API_TOKEN=replace-with-the-real-secret
```

Restart the API and connector-runner containers after changing environment secrets. The
supported outbound authentication modes are:

- `none`
- `api_key_header`
- `bearer_token`
- `basic_auth`
- `custom_headers` (the referenced environment value is a JSON object)

Webhook API keys are random, shown once, and stored as an HMAC-SHA256 digest. Rotating a
key revokes the previous key immediately. If a webhook signature header is configured,
its referenced environment secret is used to verify `sha256=<hex digest>` over the raw
request body.

## Events path and pagination

`eventsPath` is a simple dot path. Use `data.events` for
`{"data":{"events":[...]}}` or `$` for a top-level array. It deliberately does not execute
JavaScript or templates.

- `cursor`: sends `paginationParameter=<last cursor>` and reads `nextCursorPath`.
- `page_number`: sends page numbers starting at 1 and stops on an empty result.
- `next_url`: reads `nextUrlPath`; the next URL must stay on the originally configured host.
- `timestamp`: sends the previous successful checkpoint in `timestampParameter`.

Checkpoints are committed only after all selected events have been published. Test runs
make one limited request, publish nothing, and never change a checkpoint. Safety caps
bound response bytes, pages, and events for every run.

## Health and scheduling

The runner scans enabled pull connectors every
`CONNECTOR_RUNNER_POLL_INTERVAL_MS`, adds stable per-connector jitter, and uses a MySQL
lease to prevent overlapping executions across runner replicas.

- `healthy`: the last real run succeeded.
- `degraded`: one or two consecutive failures.
- `failing`: three or more consecutive failures.
- `disabled`: execution is disabled.
- `never_run`: no real run has completed.

The detail page shows last success, last event, event totals, failure count, next scheduled
run, checkpoint, and the latest 50 safe run records. Test runs do not change production
health or checkpoints.

## Webhook example

Create a webhook connector and copy the shown-once URL and key:

```bash
curl -X POST 'https://siem.example.com/api/connectors/webhook/CONNECTOR_ID' \
  -H 'Content-Type: application/json' \
  -H 'X-Connector-Key: SHOWN_ONCE_KEY' \
  --data '{"timestamp":"2026-07-28T12:00:00Z","action":"login_failed","source_ip":"203.0.113.9"}'
```

An accepted request returns `202`. Arrays are also supported:

```json
[
  {"id":"evt-1","action":"login_failed"},
  {"id":"evt-2","action":"login_succeeded"}
]
```

## API and permissions

| Endpoint | Permission |
| --- | --- |
| `GET /api/v2/connectors` | `connectors:read` |
| `POST /api/v2/connectors` | `connectors:create` |
| `GET /api/v2/connectors/:id` | `connectors:read` |
| `PATCH /api/v2/connectors/:id` | `connectors:update` |
| `DELETE /api/v2/connectors/:id` | `connectors:delete` |
| `POST /api/v2/connectors/:id/test` | `connectors:execute` |
| `POST /api/v2/connectors/:id/run` | `connectors:execute` |
| `GET /api/v2/connectors/:id/runs` | `connectors:read` |
| `POST /api/v2/connectors/:id/enable` | `connectors:update` |
| `POST /api/v2/connectors/:id/disable` | `connectors:update` |
| `POST /api/v2/connectors/:id/rotate-key` | `connectors:update` |
| `POST /api/connectors/webhook/:connectorId` | connector key |

Every management query includes the authenticated tenant ID. Connector mutations and
executions create immutable audit-log entries.

## Security limits

Pull requests accept HTTPS only in production. DNS is resolved before every request and
redirect. Loopback, link-local, unspecified, and cloud-metadata addresses are always
blocked. Private and carrier-grade NAT ranges require both the connector flag and the
server-wide administrator flag. Cross-host redirects and next-page URLs are rejected.
Authorization headers and credentials are never logged; stored errors are categorized and
redacted. Responses have byte, timeout, page, and event caps.

The first version resolves credentials from process environment variables. Production
teams can replace the resolver with AWS Secrets Manager without changing connector rows.
Rate limits are per process; deployments with multiple API replicas should move webhook
rate-limit counters to a shared store or enforce them at the gateway/WAF.

## Troubleshooting

1. Open the connector detail page and read the newest run's error code.
2. Confirm the credential environment variable exists in both `api` and
   `connector-runner`.
3. Use **Test connection**. It makes one request and shows only status, content type,
   detected count, and sample field names.
4. Check `docker compose logs connector-runner` for secure server diagnostics.
5. Check `/metrics` on the API and port `9300/metrics` on the runner.

Common codes include `AUTHENTICATION_FAILED`, `CONNECTION_TIMEOUT`, `DNS_FAILURE`,
`INVALID_JSON`, `EVENTS_PATH_NOT_FOUND`, `RATE_LIMITED`, `RESPONSE_TOO_LARGE`,
`SSRF_BLOCKED`, and `BROKER_PUBLISH_FAILED`.
