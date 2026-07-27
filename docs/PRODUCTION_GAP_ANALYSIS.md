# ABP SIEM Production Gap Analysis

Date: 2026-07-26
Branch assessed: `Ashir`

> Historical assessment: this document records the pre-pilot state inspected before the
> implementation. The active architecture is documented in `PRODUCTION_ARCHITECTURE.md`;
> the out-of-scope modules identified below have since been removed.

## Executive summary

The repository is a TypeScript monorepo with an Express API, React dashboard, NATS
JetStream broker adapter, pipeline worker, Drizzle ORM database package, parser and
normalization packages, rule-based detection, Socket.IO, optional n8n delivery, and
Docker Compose. The `Ashir` branch has already migrated the active ORM code to MySQL,
but it is not yet the focused ABP production pilot described in the production brief.

The largest blockers are source authentication, bounded hot-event retention,
long-lived alert evidence, reliable automation delivery, a manager-oriented operating
surface, and production network/TLS defaults. The correct migration is incremental:
preserve the working parser/normalizer/detection pipeline and replace the storage,
authentication, delivery, and operations edges around it.

## Current architecture (source of truth)

1. `backend/api/src/index.ts` exposes authentication and v2 management routes, accepts
   JSON/NDJSON ingestion, publishes raw messages to JetStream, bridges worker events to
   Socket.IO, and calls n8n directly.
2. `backend/packages/broker/src/nats-broker.ts` creates or reconciles JetStream streams and uses
   durable, explicit-ack consumers with retry.
3. `backend/worker/src/pipeline/consumer.ts` parses, normalizes, redacts, archives, stores,
   enriches, detects, and publishes events and alerts.
4. `database` uses Drizzle's MySQL dialect and `mysql2`. The active table is
   named `events`, alerts refer to event IDs through `alert_events`, and source-specific
   ingestion credentials are not modeled.
5. `backend/api/src/index.ts` authenticates ingestion with global environment keys or a
   special website-connection key path.
6. `frontend` is a React/Vite SPA. It has JWT-protected API clients and an
   authenticated Socket.IO client, but production navigation includes incidents,
   reports, feedback, audit, settings, and a website-specific connector.
7. `docker-compose.yml` is a development/profile stack. It exposes MySQL, NATS,
   NATS monitoring, API, dashboard, n8n, and optional services directly.

## Working features to preserve

- MySQL 8.4, `mysql2`, and `drizzle-orm/mysql-core` are already in the active database
  path.
- Parser registry supports JSON, syslog, Linux auth, Nginx access, Windows events,
  generic key-value, fallback text, and ABP audit logs.
- Canonical event validation, normalization, fingerprinting, and redaction have unit
  tests.
- Detection includes pattern, threshold, enrichment, correlation, and Sigma adapters,
  plus risk-score unit tests.
- JetStream publishing waits for the server acknowledgement before API acceptance.
- Durable consumers use explicit acknowledgement, bounded retries, and concurrency.
- JWT login, refresh tokens, role/permission middleware, and account/login throttling
  exist.
- Socket.IO validates the dashboard JWT and joins a tenant-specific room.
- API, worker, parser, normalization, broker, authentication, and detection tests exist.
- Structured logging and Prometheus metrics exist.

## PostgreSQL-specific status

The active database package no longer imports `pg-core`, `postgres`, `pg`, or `jsonb`.
It uses MySQL tables, JSON columns, application-generated UUIDs, MySQL upserts, and
`$returningId()`. Existing SQL migrations are MySQL syntax. One helper script
(`scripts/verify-rbac-live.ts`) still uses PostgreSQL-style `.returning()` and must be
corrected. Historical documentation may still describe the previous PostgreSQL
architecture and must not be treated as authoritative.

## Production blockers

- Global `INGEST_API_KEY(S)` are shared by sources; a leaked key cannot be isolated.
- `sources` lacks operational status, parser selection, counters, enable/disable state,
  and error reporting.
- Hot events are in an unpartitioned `events` table with no automatic 72-hour policy.
- There is no independent dedup table with retention separate from hot events.
- Alerts do not copy a durable evidence snapshot before hot-event deletion.
- n8n is called directly by the API bridge; delivery can be lost during an outage.
- Archive defaults to filesystem and writes a redundant raw copy per event.
- Stream limits are global rather than raw/normalized/alert-specific production bounds.
- Health endpoints do not provide dependency, worker, source, retention, disk, DLQ, or
  n8n delivery state in one manager-readable response.
- Source-management routes are read-only and do not create/rotate/revoke keys.
- The dashboard navigation exposes out-of-scope production modules.
- Development Compose publishes internal service ports and uses unpinned `latest` tags.
- There is no production gateway/TLS configuration or production Compose file.
- There is no automatic retention service, manager control CLI, scoped backup command,
  collector bundle, or release verification script.

## Security gaps

- Shared ingestion secrets and source metadata supplied by callers make source identity
  spoofable.
- API-key hashes are plain SHA-256 for one compatibility path and do not consistently
  use the server-side pepper.
- Per-source ingestion rate limits are absent.
- Production feature gating relies mostly on `NODE_ENV`, not explicit safe-default
  flags.
- Express lacks a single production security-header/error-boundary middleware layer.
- Direct n8n delivery does not use the required event ID/timestamp HMAC envelope or a
  persistent retry state.
- Development Compose publicly exposes data-plane and management ports.
- Raw filesystem archives can retain sensitive material beyond the hot-log policy.

## Storage-growth risks

- `events` grows indefinitely.
- Deduplication relies on the permanent event uniqueness constraint.
- Filesystem raw archives grow independently from MySQL.
- Dead-letter events, delivered webhook history, and operational history have no cleanup
  policy.
- NATS has one broad limit; development defaults permit unlimited bytes.
- Reports and optional analytics/archival components add duplicate copies when enabled.

## Legacy or unused components

Incidents, reports, feedback/tuning, website-only connection flows, ClickHouse, Redis
correlation, MinIO, GeoIP, test generators, compatibility APIs, demo workflows, and
advanced threat-intelligence adapters were identified as outside the production pilot
and were removed during the focused restructuring.

## Exact files and areas requiring modification

- Database/schema/migration: `database/src/schema/*.ts`,
  `database/src/migrate.ts`, `database/src/seed.ts`,
  `database/migrations/*`, `database/drizzle.config.ts`.
- Configuration: `backend/packages/config/src/index.ts`, `.env.example`,
  `.env.production.example`, application environment examples.
- Ingestion/security/health: `backend/api/src/index.ts`, `backend/api/src/health.ts`,
  `backend/api/src/routes/sources.ts`, auth middleware and tests.
- Pipeline/automation: `backend/worker/src/index.ts`,
  `backend/worker/src/pipeline/consumer.ts`,
  `backend/worker/src/pipeline/enrich-and-detect.ts`, plus new outbox dispatcher.
- Storage: `backend/packages/archive/src/*`, plus a new `backend/retention` workspace.
- Broker: `backend/packages/broker/src/nats-broker.ts` and broker configuration/types.
- Dashboard: `frontend/src/App.tsx`,
  `frontend/src/components/Layout.tsx`, `frontend/src/lib/socket.ts`,
  `frontend/src/pages/{Overview,LiveLogs,Alerts,AlertDetail,Rules,Sources}.tsx`,
  and a new System Health page.
- Deployment/operations: `compose.production.yml`, gateway configuration, Dockerfiles,
  `scripts/siemctl`, `scripts/release-check.sh`, and collector templates.
- Documentation: README and the production/manager/runbook documents listed in the
  implementation brief.

## Migration risks

- Renaming `events` to `events_hot` can break existing dashboard, report, worker, and
  correlation queries. All references must move together.
- MySQL partitioning restricts unique keys and foreign keys. The hot table must not be a
  foreign-key parent, and partition columns must participate in unique keys. A practical
  first migration uses time-bucket partitions and separate deduplication.
- Existing alerts only contain event links, not snapshots. Old alerts cannot
  retroactively gain evidence if the linked event has already been removed.
- Changing from global to per-source keys requires managers to create sources and
  redistribute collector credentials before disabling compatibility keys.
- Production Compose TLS requires company-provided certificate/key files and DNS.
- n8n must import and activate a webhook workflow that verifies signatures.

## Proposed implementation sequence

1. Introduce the focused MySQL schema and clean migration.
2. Add HMAC source keys, source CRUD/rotation, and source-derived ingest context.
3. Store hot events with dedup records; snapshot evidence and enqueue automation inside
   the alert transaction.
4. Add the retention service and null archive provider.
5. Add reliable outbox delivery and expanded health state.
6. Apply explicit safe-default feature flags and reduce production routes/navigation.
7. Add production gateway/Compose, collector templates, `siemctl`, backups, and recovery.
8. Update the six production dashboard sections.
9. Run typecheck, build, tests, Compose validation, migration checks, and release checks;
   fix failures before release.
