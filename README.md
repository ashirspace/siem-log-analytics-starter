# Sentinel Flow

Sentinel Flow is a configuration-driven SIEM pipeline with one focused workflow:

```text
HTTP + API key
  → durable NATS ingestion
  → configurable parsing and canonical normalization
  → declarative detection and risk scoring
  → MySQL event and alert storage
  → Socket.IO dashboard + signed n8n webhook
```

The API returns `202 Accepted` only after NATS JetStream confirms that the raw log is durable. The worker then parses, normalizes, redacts, stores, scores, and evaluates it automatically. Invalid content is routed to dead-letter storage; transient infrastructure failures use bounded redelivery with exponential backoff.

## Configuration model

Pipeline behavior is external to the implementation:

| Concern | Source |
|---|---|
| API keys, headers, limits, service URLs, retry policy | Environment variables |
| Parser order and custom field mappings | [`config/parsers.json`](config/parsers.json) |
| Canonical severity and outcome mappings | [`config/normalization.json`](config/normalization.json) |
| Detection predicates, thresholds, metadata, and templates | [`config/detection-rules.json`](config/detection-rules.json) |
| Risk weights, alert thresholds, and classification behavior | [`config/risk-scoring.json`](config/risk-scoring.json) |
| Live enabled/severity/confidence/suppression overrides | MySQL `rules` table |

Configuration files are validated with Zod when the worker starts. Invalid files, duplicate rule IDs, unknown parser names, invalid regular expressions, or an unsafe production environment stop startup with a clear error. File changes require a worker restart; approved database overrides refresh on `RULE_OVERRIDES_REFRESH_MS` without a restart.

## Dependencies

- Docker Desktop with Docker Compose, or Node.js 22+ and npm
- MySQL 8.4
- NATS 2.10 with JetStream
- n8n only when automation delivery is enabled

The dashboard, API, worker, MySQL, and NATS are included in the Compose `lite` profile. MySQL is exposed on host port `3308` by default so it can coexist with another local MySQL server; services inside Compose use port `3306`. `DATABASE_URL` is for commands run on the host, while `DATABASE_INTERNAL_URL` uses the Compose service hostname `mysql`. URL-encode special characters in database passwords inside both URLs.

## Run locally with Docker

1. Create the local environment:

   ```bash
   cp .env.example .env
   ```

   Replace every `CHANGE_ME` value in `.env`. Sentinel Flow has no built-in database,
   dashboard, JWT, or ingestion credentials.

2. Build the images and run the database migration:

   ```bash
   docker compose --profile lite build
   docker compose --profile lite up migrate
   ```

3. Bootstrap the configured tenant and dashboard administrator:

   ```bash
   docker compose --profile lite run --rm --no-deps api node packages/database/dist/seed.js
   ```

4. Start the pipeline:

   ```bash
   docker compose --profile lite up -d api worker dashboard
   ```

5. Open:

   - Dashboard: `http://localhost:5174`
   - API health: `http://localhost:4000/api/health`
   - Worker health: `http://localhost:9100/health` when that port is exposed

The ingest key is the unique value you placed in `INGEST_API_KEY`. Keep it server-side.

Stop the stack with `docker compose --profile lite down`. Add `-v` only when you intentionally want to delete MySQL, NATS, and archive volumes.

## Run locally without application containers

Start only the infrastructure:

```bash
docker compose --profile lite up -d mysql nats
npm ci
DATABASE_URL="$DATABASE_URL" npm run db:migrate
npm run db:seed
cp apps/api/.env.example apps/api/.env
cp apps/worker/.env.example apps/worker/.env
cp apps/dashboard/.env.example apps/dashboard/.env
```

Then run these in separate terminals:

```bash
npm run dev:api
npm run dev:worker
npm run dev:dashboard
```

The worker example uses paths relative to `apps/worker`, so its four configuration paths point to `../../config`.

## Production deployment

Create a deployment environment from [`.env.example`](.env.example). At minimum, replace the database password, both JWT secrets, the ingest key, the dashboard origin, and the bootstrap administrator password. Production validation rejects known development database/JWT values, ingest keys shorter than 16 characters, missing ingest keys, and unsigned n8n delivery.

```dotenv
NODE_ENV=production
MYSQL_USER=sentinel
MYSQL_PASSWORD=CHANGE_ME_LONG_RANDOM_DATABASE_PASSWORD
MYSQL_ROOT_PASSWORD=CHANGE_ME_DIFFERENT_LONG_RANDOM_ROOT_PASSWORD
MYSQL_DATABASE=sentinel_flow
MYSQL_PORT=3308
DATABASE_URL=mysql://sentinel:CHANGE_ME_URL_ENCODED_DATABASE_PASSWORD@127.0.0.1:3308/sentinel_flow
DATABASE_INTERNAL_URL=mysql://sentinel:CHANGE_ME_URL_ENCODED_DATABASE_PASSWORD@mysql:3306/sentinel_flow
JWT_ACCESS_SECRET=CHANGE_ME_WITH_AT_LEAST_32_RANDOM_CHARACTERS
JWT_REFRESH_SECRET=CHANGE_ME_WITH_ANOTHER_32_RANDOM_CHARACTERS
INGEST_API_KEY=CHANGE_ME_WITH_A_RANDOM_INGEST_KEY
SEED_TENANT_NAME=production
SEED_ADMIN_EMAIL=soc-admin@example.com
SEED_ADMIN_PASSWORD=CHANGE_ME_WITH_A_STRONG_ADMIN_PASSWORD
CORS_ORIGINS=https://sentinel.example.com
```

Deploy behind a TLS reverse proxy or load balancer. Keep MySQL and NATS on private networks, persist their data volumes, enable automated MySQL backups, and provide NATS credentials for deployments whose network boundary is not fully trusted. Build immutable images and mount reviewed configuration files read-only, as the Compose worker does. The company website should send logs through the authenticated HTTP endpoint; it does not need direct database access.

Run the migration as a one-shot release step, bootstrap the tenant once, and then start the services:

```bash
docker compose --env-file .env.production --profile lite build
docker compose --env-file .env.production --profile lite up migrate
docker compose --env-file .env.production --profile lite run --rm --no-deps \
  api node packages/database/dist/seed.js
docker compose --env-file .env.production --profile lite up -d api worker dashboard
```

For multiple replicas, run one migration job, keep the NATS durable consumer name stable, and deploy the API and worker images from the same release so schema and payload versions remain aligned.

## Connect a website or application

Send logs to one of these endpoints:

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/logs` | One log object, raw JSON string, or ingest envelope |
| `POST` | `/api/logs/bulk` | Array of 1–`INGEST_MAX_BATCH_SIZE` items |

Authentication uses the header named by `INGEST_API_KEY_HEADER`, which defaults to `x-api-key`. Set one key with `INGEST_API_KEY`, or use comma-separated `INGEST_API_KEYS` during key rotation. Keys are compared using timing-safe equality and are never accepted in query parameters.

Optional metadata can be supplied by an envelope or configured headers:

| Metadata | Default header | Fallback |
|---|---|---|
| Source | `x-log-source` | `INGEST_DEFAULT_SOURCE` |
| Source type | `x-log-source-type` | `INGEST_DEFAULT_SOURCE_TYPE` |
| Integration | `x-log-integration` | `INGEST_DEFAULT_INTEGRATION` |
| Parser override | `x-log-parser` | Automatic selection |
| Tenant | `x-tenant-id` | `DEFAULT_TENANT_ID` |
| Idempotency/request ID | `x-request-id` | Generated UUID |

Reuse a stable `x-request-id` when retrying a request. It becomes the JetStream message ID, so broker-level retries are deduplicated. The canonical fingerprint also prevents the same tenant/event from being stored twice.

### Accepted payloads

A direct structured log:

```json
{
  "timestamp": "2026-07-22T09:30:00.000Z",
  "source": "identity-api",
  "severity": "error",
  "eventType": "authentication",
  "action": "login",
  "outcome": "failure",
  "user": "admin",
  "sourceIp": "203.0.113.25",
  "message": "Failed login for admin"
}
```

An envelope is useful when transport metadata must be separate from the raw event:

```json
{
  "source": "identity-api",
  "sourceType": "application",
  "integration": "website-json",
  "parserOverride": "application-json",
  "payload": {
    "time": "2026-07-22T09:30:00.000Z",
    "level": "error",
    "event": { "type": "authentication", "outcome": "failure" },
    "user": { "name": "admin" },
    "source": { "ip": "203.0.113.25" },
    "message": "Failed login for admin"
  }
}
```

The API also accepts a JSON string containing a syslog, Linux auth, Nginx access, or generic key/value line. Request bodies are limited by `INGEST_BODY_LIMIT`; individual raw strings are limited to 65,536 characters.

### curl example

```bash
curl --request POST http://localhost:4000/api/logs \
  --header 'content-type: application/json' \
  --header "x-api-key: $INGEST_API_KEY" \
  --header 'x-request-id: identity-api-20260722-000001' \
  --data '{
    "timestamp":"2026-07-22T09:30:00.000Z",
    "source":"identity-api",
    "severity":"error",
    "eventType":"authentication",
    "outcome":"failure",
    "user":"admin",
    "sourceIp":"203.0.113.25",
    "message":"Failed login for admin"
  }'
```

Expected response:

```http
HTTP/1.1 202 Accepted
content-type: application/json

{"status":"accepted","accepted":1,"requestId":"identity-api-20260722-000001"}
```

`202` means the raw message is durable, not that asynchronous detection has finished. Invalid JSON/schema returns `400`, an invalid key returns `401`, and unavailable infrastructure returns `500` without exposing internal error details.

### Application example

```js
const event = {
  timestamp: new Date().toISOString(),
  source: 'checkout-api',
  severity: 'warning',
  eventType: 'configuration',
  action: 'configuration-change',
  user: 'release-bot',
  message: 'Payment routing policy changed'
};

const response = await fetch('https://sentinel.example.com/api/logs', {
  method: 'POST',
  headers: {
    'content-type': 'application/json',
    'x-api-key': process.env.SENTINEL_FLOW_API_KEY,
    'x-request-id': crypto.randomUUID()
  },
  body: JSON.stringify(event)
});

if (!response.ok) throw new Error(`Sentinel Flow rejected the log: ${response.status}`);
```

Keep the API key server-side. A public browser application must send logs through its own backend; embedding the key in frontend JavaScript exposes it to every visitor.

## Parsing and canonical normalization

Parser selection follows `config/parsers.json`. Specific built-ins run before general parsers, and `fallback-text` must remain last. A custom mapping parser can read nested paths, regex capture groups, constants, and convert values to `string`, `number`, or `stringArray`.

Example custom parser:

```json
{
  "name": "checkout-json",
  "version": "1.0.0",
  "match": {
    "inputType": "object",
    "integrations": ["checkout"],
    "requiredPaths": ["log.message"]
  },
  "fields": {
    "timestamp": { "paths": ["time"] },
    "message": { "paths": ["log.message"] },
    "user": { "paths": ["actor.name"] },
    "sourceIp": { "paths": ["client.address"] },
    "statusCode": { "paths": ["response.status"], "type": "number" }
  }
}
```

Add its name to the top-level parser `order` array. Restart the worker after changing parser or normalization files.

Every accepted input becomes the versioned canonical document below (example abbreviated only where arrays are empty):

```json
{
  "schemaVersion": "1.0.0",
  "id": "1ea8570d-9f5e-45cc-8dd9-4eeb67653d18",
  "fingerprint": "sha256:generated-value",
  "timestamp": "2026-07-22T09:30:00.000Z",
  "receivedAt": "2026-07-22T09:30:00.125Z",
  "processedAt": "2026-07-22T09:30:00.126Z",
  "tenantId": "default",
  "organizationId": "default",
  "source": "identity-api",
  "sourceType": "application",
  "collector": null,
  "integration": "http-json",
  "parser": { "name": "application-json", "version": "1.0.0" },
  "host": { "id": null, "name": null, "ip": [], "criticality": null, "publicFacing": false },
  "user": { "id": null, "name": "admin", "domain": null, "privileged": false },
  "network": { "sourceIp": "203.0.113.25", "sourcePort": null, "destinationIp": null, "destinationPort": null, "protocol": null, "direction": null },
  "http": { "method": null, "url": null, "path": null, "statusCode": null, "userAgent": null },
  "process": { "name": null, "path": null, "pid": null, "parentName": null, "commandLine": null, "hash": null },
  "event": { "category": "authentication", "type": "authentication", "action": null, "outcome": "failure", "code": null, "severity": "high", "riskScore": 55 },
  "message": "Failed login for admin",
  "rawMessage": "{...}",
  "geo": { "country": null, "region": null, "city": null, "latitude": null, "longitude": null },
  "threat": { "reputation": "unknown", "confidence": 0, "matches": [] },
  "mitre": { "tactics": [], "techniques": [] },
  "security": { "redacted": false, "redactedFields": [] },
  "labels": {},
  "tags": [],
  "traceId": null,
  "requestId": "identity-api-20260722-000001"
}
```

The complete required shape is enforced by `packages/event-schema`. Severity aliases, numeric boundaries, outcome aliases, default severity, and schema version come from `config/normalization.json`.

## Declarative detection rules

Rules in `config/detection-rules.json` contain metadata, predicates, thresholds, risk weight, grouping, suppression, and analyst-facing templates. Supported condition operators are `equals`, `notEquals`, `contains`, `regex`, `in`, `exists`, `gte`, and `lte`. Match blocks support `all` and `any`.

Example threshold rule:

```json
{
  "id": "AUTH-FAILED-THRESHOLD-001",
  "version": 1,
  "enabled": true,
  "name": "Repeated failed authentication",
  "description": "Repeated failures for one source.",
  "severity": "critical",
  "confidence": 90,
  "riskWeight": 12,
  "requiredDataSources": ["application-auth"],
  "mitreTactics": ["Credential Access"],
  "mitreTechniques": ["T1110"],
  "groupingFields": ["network.sourceIp", "user.name"],
  "suppressionWindowSeconds": 120,
  "falsePositiveGuidance": "Check for stale automation credentials.",
  "recommendedAction": "Block or rate-limit the source and review targeted accounts.",
  "match": {
    "all": [
      { "field": "event.type", "operator": "equals", "value": "authentication" },
      { "field": "event.outcome", "operator": "equals", "value": "failure" }
    ]
  },
  "threshold": {
    "count": 5,
    "windowSeconds": 300,
    "groupBy": ["network.sourceIp"]
  },
  "titleTemplate": "Repeated failed authentication",
  "explanationTemplate": "{{count}} failures from {{network.sourceIp}} in {{windowSeconds}} seconds."
}
```

The shipped configuration also demonstrates privilege escalation, web injection, non-critical configuration changes, and routine informational activity. Optional Sigma loading is controlled with `ENABLE_SIGMA_RULES`; legacy code-defined rules are disabled by default with `ENABLE_BUILTIN_RULES=false`.

## Risk scoring and four-tier classification

For a fired rule, Sentinel Flow computes:

```text
raw = severity base
    + asset criticality bonus
    + privileged-user bonus
    + bounded threat-confidence bonus
    + public-facing bonus
    + bounded event-frequency bonus
    + multi-stage correlation bonus
    + (rule riskWeight × ruleRiskWeightMultiplier)

risk = round(clamp(raw, minimum, maximum) × rule confidence / 100)
```

Every number in that formula is in `config/risk-scoring.json`. The default classifications are:

| Classification | Score | Creates alert | Stored alert severity | Meaning |
|---|---:|---|---|---|
| Critical | 75–100 | Yes | Critical | Immediate action; examples include a failed-authentication threshold or privilege escalation |
| Non-critical | 40–74 | Yes | Medium | Investigate; examples include unusual traffic or configuration changes |
| Normal | 20–39 | No | Low if enabled later | Expected or low-risk activity retained as a scored event |
| Informational | 0–19 | No | Informational if enabled later | Audit context such as routine rotation, scheduled tasks, or health checks |

Classification names, minimum scores, whether an alert is created, and the resulting alert severity are all configurable. Canonical event severity and alert classification are intentionally separate: severity is source/rule context, while classification is the outcome of the complete risk calculation.

## Socket.IO alerts

Connect a Socket.IO client to the API origin. Event names are configured with `SOCKET_READY_EVENT`, `SOCKET_LOG_EVENT`, and `SOCKET_ALERT_EVENT`.

```js
import { io } from 'socket.io-client';

const socket = io('https://sentinel.example.com');
socket.on('alert:new', (alert) => {
  console.log(alert.classification, alert.riskScore, alert.title);
});
```

Example alert payload:

```json
{
  "id": "dd6c09a8-7056-4eaf-bf41-33caecac511e",
  "createdAt": "2026-07-22T09:31:04.000Z",
  "updatedAt": "2026-07-22T09:31:04.000Z",
  "ruleId": "AUTH-FAILED-THRESHOLD-001",
  "title": "Repeated failed authentication",
  "description": "5 failed authentication events were observed for 203.0.113.25 within 300 seconds.",
  "severity": "critical",
  "status": "open",
  "riskScore": 80,
  "classification": "critical",
  "mitreTactics": ["Credential Access"],
  "mitreTechniques": ["T1110"],
  "eventIds": [],
  "sourceIp": "203.0.113.25",
  "user": "admin",
  "count": 5,
  "sourceEvent": {
    "id": "72f39f07-988b-49eb-aed0-bb605658aafd",
    "source": "identity-api",
    "sourceType": "application",
    "timestamp": "2026-07-22T09:31:03.000Z",
    "requestId": "identity-api-20260722-000005",
    "riskScore": 85
  },
  "rule": {
    "id": "AUTH-FAILED-THRESHOLD-001",
    "version": 1,
    "severity": "critical",
    "confidence": 90,
    "riskWeight": 12
  }
}
```

Socket delivery is real-time and ephemeral; MySQL remains the source of truth for reconnecting clients.

## n8n automation

Create an n8n Webhook node that accepts `POST`, activate the workflow, and configure a URL reachable from the API container:

```dotenv
N8N_ENABLED=true
N8N_ALERT_WEBHOOK_URL=http://n8n:5678/webhook/sentinel-alert
N8N_WEBHOOK_SECRET=a-long-random-shared-secret
N8N_WEBHOOK_SECRET_HEADER=x-sentinel-signature
```

Start the automation profile with `docker compose --profile lite --profile automation up -d`.

Sentinel Flow sends the same alert contract inside this versioned envelope:

```json
{
  "schemaVersion": "1.0.0",
  "type": "sentinel.alert.created",
  "emittedAt": "2026-07-22T09:31:04.050Z",
  "alert": {
    "id": "dd6c09a8-7056-4eaf-bf41-33caecac511e",
    "classification": "critical",
    "riskScore": 80,
    "ruleId": "AUTH-FAILED-THRESHOLD-001",
    "sourceIp": "203.0.113.25"
  }
}
```

When a secret is configured, the selected header contains `sha256=<hex HMAC-SHA256 of the exact raw request body>`. Verify that signature before performing an action. Non-2xx responses and network failures use configured timeout, retry count, and exponential delay. Exhausted delivery causes the durable NATS alert message to be redelivered; n8n workflows should therefore use `alert.id` as their idempotency key.

## Validation

Run the complete static and automated suite:

```bash
npm run build
npm run typecheck
npm test
docker compose config
```

For an end-to-end check, send five failed-authentication events with distinct timestamps/request IDs from one source IP within five minutes. The fifth event should produce a critical alert in MySQL, the dashboard, Socket.IO, and n8n when enabled.

## Relevant structure

```text
apps/api/                    HTTP ingestion, Socket.IO, n8n delivery
apps/worker/                 Durable parse → normalize → detect → alert pipeline
packages/event-schema/       Raw and canonical schemas
packages/parsers/            Built-in and configurable parsers
packages/normalization/      Configurable canonical mapping
packages/detection-engine/   Declarative rules and risk scoring
packages/broker/             NATS JetStream durability and retry
packages/database/           MySQL schema, migrations, bootstrap
config/                      Runtime parser, normalization, rule, and risk files
```
