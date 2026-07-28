# ABP SIEM production pilot

ABP SIEM is a focused security log analytics pilot. It accepts logs
with source-specific API keys, fans them out through encrypted Amazon SNS/SQS, parses
and normalizes them, evaluates detection rules, calculates explainable risk, and keeps
alerts with durable evidence in MySQL 8.4.

Start with [docs/START_HERE.md](docs/START_HERE.md). The production behavior is defined
by `compose.production.yml`, `.env.production`, and the production runbooks.

## Production architecture

```text
Collectors
    │ HTTPS + per-source API key
    ▼
TLS gateway ──► API ──► SNS logs topic
                 │            │
                 │            ▼
                 │     SQS pipeline queue → Worker
                 │     parse → normalize → detect → risk
                 │            │
                 ▼            ▼
            Dashboard ◄── MySQL 8.4
                              │
                  alerts + evidence + outbox
                              │
                              ▼
                         signed n8n webhook

External APIs ──► Connector runner ──► the same SNS logs topic
Webhooks ───────► API webhook route ─► the same SNS logs topic

Retention service: hourly partitions → 72-hour hot-event window
```

Only the gateway publishes host ports in the Compose deployment. MySQL, n8n, the API,
worker, dashboard, and retention service communicate on private networks. Production
AWS messaging uses private VPC endpoints and IAM task roles. MySQL remains the event store.

## Quick start

Requirements: Linux server, Docker Engine, Docker Compose v2, Git, DNS, and a trusted
TLS certificate/key. Local development additionally uses LocalStack.

```bash
git clone --branch Ashir https://github.com/ashirspace/siem-log-analytics-starter.git
cd siem-log-analytics-starter
cp .env.production.example .env.production
./scripts/siemctl init
# Provision infra/aws/terraform and copy its broker outputs into .env.production.
./scripts/siemctl install
./scripts/siemctl start
./scripts/siemctl doctor
```

`siemctl init` generates secrets locally. Never commit `.env.production`, source API
keys, backups, certificates, or n8n credentials.

## Manager commands

```bash
./scripts/siemctl status
./scripts/siemctl logs api
./scripts/siemctl reconnect
./scripts/siemctl test
./scripts/siemctl retention dry-run
./scripts/siemctl backup /secure/backup-directory
./scripts/siemctl restore /secure/backup-directory/<backup>.sql.gz
./scripts/siemctl stop
```

Sources and their backend-generated HTTP configuration are managed in the **Sources**
dashboard section; there is no separate connector UI. Each key is shown once, stored only
as an HMAC digest, and can be rotated or revoked independently. A tenant can configure at
most three sources and activate at most one at a time. Activating a source atomically
deactivates the others. Collector templates are under `collectors/`.

## Repository layout

```text
frontend/                 six-section production operations UI
backend/api/              ingestion, management API, health, authenticated Socket.IO
backend/worker/           parse, normalize, detect, risk, evidence, outbox delivery
backend/connector-runner/ scheduled HTTP collection, checkpoints, health, and metrics
backend/retention/        partition lifecycle, expiry cleanup, retention health
backend/packages/         shared auth, broker, parsing, detection, and redaction libraries
database/                 MySQL schema, seed, and forward-only migrations
collectors/               application, nginx, Linux, and Windows examples
infra/gateway/            TLS reverse-proxy configuration
infra/localstack/         local SNS/SQS initialization
infra/aws/terraform/      private encrypted AWS infrastructure
scripts/siemctl           manager operations CLI
docs/                     architecture, deployment, security, recovery, and runbooks
```

## Validation

```bash
npm ci
npm run typecheck
npm test
npm run build
./scripts/release-check.sh
```

Local AWS-compatible development:

```bash
docker compose -p abp-siem-local \
  -f compose.production.yml -f compose.localstack.yml \
  --env-file .env.production up -d --build
```

The LocalStack override serves the dashboard and API over HTTP at
`http://localhost:5174`; the production Compose file continues to expose the TLS gateway
on ports 80 and 443.

Individual events are capped at 240,000 bytes so the encoded payload and SNS message
attributes remain below the AWS 256 KiB publish limit. Bulk and NDJSON endpoints keep their
existing request flow and apply this limit per event.

Run the migration against MySQL 8.4:

```bash
DATABASE_URL='mysql://siem:<password>@127.0.0.1:3306/siem' npm run db:migrate
```

Run the required ingestion smoke test with at least 10,000 production-shaped,
sanitized NDJSON records:

```bash
SIEM_LOADTEST_URL='https://siem.example.com/api/v1/logs/ndjson' \
SIEM_SOURCE_API_KEY='<one-time-source-key>' \
SIEM_ADMIN_TOKEN='<short-lived-dashboard-access-token>' \
npm run load-test:ingest -- /absolute/path/to/events.ndjson
```

The load report includes acceptance, malformed-event routing, rate limiting,
duplicates, event/alert row deltas, queue backlog, throughput, and p50/p95/p99 request
latency. The administrator token is used only for read-only before/after statistics.

## Documentation

- [Architecture](docs/PRODUCTION_ARCHITECTURE.md)
- [Manager deployment](docs/MANAGER_DEPLOYMENT.md)
- [Source onboarding](docs/SOURCE_ONBOARDING.md)
- [HTTP connectors](docs/HTTP_CONNECTORS.md)
- [Detection and risk](docs/DETECTION_AND_RISK.md)
- [Retention](docs/RETENTION_POLICY.md)
- [n8n automation](docs/N8N_AUTOMATION.md)
- [Recovery runbook](docs/RECOVERY_RUNBOOK.md)
- [Security checklist](docs/SECURITY_CHECKLIST.md)
- [Release checklist](docs/RELEASE_CHECKLIST.md)
- [Troubleshooting](docs/TROUBLESHOOTING.md)

The pilot must not be called production-ready until the release checklist is completed
in the target environment and the remaining external items—DNS, TLS, firewall,
backup destination, n8n workflow, monitoring, and a 10,000-event smoke test—have
recorded evidence and an owner.
