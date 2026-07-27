# ABP SIEM production pilot

ABP SIEM is a focused, single-server security log analytics pilot. It accepts logs
with source-specific API keys, buffers them in bounded NATS JetStream streams, parses
and normalizes them, evaluates detection rules, calculates explainable risk, and keeps
alerts with durable evidence in MySQL 8.4.

Start with [docs/START_HERE.md](docs/START_HERE.md). The production behavior is defined
by `compose.production.yml`, `.env.production`, and the production runbooks—not the
development Compose file.

## Production architecture

```text
Collectors
    │ HTTPS + per-source API key
    ▼
TLS gateway ──► API ──► NATS raw stream
                 │            │
                 │            ▼
                 │     Worker pipeline
                 │     parse → normalize → detect → risk
                 │            │
                 ▼            ▼
            Dashboard ◄── MySQL 8.4
                              │
                  alerts + evidence + outbox
                              │
                              ▼
                         signed n8n webhook

Retention service: hourly partitions → 72-hour hot-event window
```

Only the gateway publishes host ports in production. MySQL, NATS, n8n, the API, the
worker, the dashboard, and retention service communicate on private Docker networks.
Archive storage is disabled by default; MySQL is the single event store.

## Quick start

Requirements: Linux server, Docker Engine, Docker Compose v2, Git, DNS, and a trusted
TLS certificate/key.

```bash
git clone --branch Ashir https://github.com/ashirspace/siem-log-analytics-starter.git
cd siem-log-analytics-starter
cp .env.production.example .env.production
./scripts/siemctl init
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

Sources are created in the **Sources** dashboard section. Each key is shown once,
stored only as an HMAC digest, and can be rotated or revoked independently. Collector
templates are under `collectors/`.

## Repository layout

```text
apps/api/             ingestion, management API, health, authenticated Socket.IO
apps/worker/          parse, normalize, detect, risk, evidence, outbox delivery
apps/retention/       partition lifecycle, expiry cleanup, retention health
apps/dashboard/       six-section production operations UI
packages/database/    MySQL schema and forward-only migrations
packages/broker/      bounded NATS JetStream configuration
packages/*            auth, parsing, normalization, enrichment, detection, redaction
collectors/           application, nginx, Linux, and Windows examples
infra/gateway/        TLS reverse-proxy configuration
scripts/siemctl       manager operations CLI
docs/                 architecture, deployment, security, recovery, and runbooks
```

## Validation

```bash
npm ci
npm run typecheck
npm test
npm run build
./scripts/release-check.sh
```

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
