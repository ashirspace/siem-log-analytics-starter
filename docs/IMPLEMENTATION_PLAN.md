# Implementation Plan — Low-Cost SIEM Platform Rebuild

Source of truth: `low_cost_siem_master_prompt.md` (provided by the user, treated as the
authoritative spec). This document records what exists today, the gap to the spec, the
target low-cost architecture, and the phase-by-phase migration plan.

Status tracking lives in `docs/IMPLEMENTATION_STATUS.md` and is updated after every phase.
This plan is written once and updated only when scope decisions change; day-to-day progress
belongs in the status doc, not here.

## 0. Honest scoping note

The master prompt describes a multi-week, multi-engineer platform build: a ~15-package
monorepo, a 20+ table Postgres schema, a durable NATS JetStream pipeline, a parser/detection/
correlation engine with 25 mandatory rules (each needing positive/negative/boundary tests), a
full alert/incident/feedback lifecycle with RBAC, a 15-page dashboard, n8n workflows, four
report formats, and seven Docker Compose profiles.

This is being implemented iteratively, in the phase order the spec defines, with real working
code and tests at each step (no mocked API responses, no in-memory-only persistence, no
static dashboard numbers). Given realistic turn/context budgets, later phases (7: optional
scale profiles; parts of 5: the full 15-page dashboard; the complete 25-rule detection catalog)
will be built incrementally across sessions. Every session ends with `docs/IMPLEMENTATION_STATUS.md`
stating exactly what is real vs. pending — never a blanket "done" claim that hides gaps.

## 1. Current architecture (as found)

```text
frontend/  (single App.tsx, no router, no auth, no pages other than one dashboard view)
  -> socket.io-client, fetch to backend
backend/   (single Express process)
  -> in-memory arrays (Store class) mirrored to NDJSON append files under ./data
  -> no database, no message broker, no queue, no durable storage
  -> normalize.ts: best-effort field mapping, not a canonical Zod-versioned schema
  -> ruleEngine.ts: 6 inline detection rules, evaluated synchronously against the in-memory
     array, no correlation state persistence, no suppression beyond an in-memory time window
  -> report.ts: computed on demand from in-memory arrays (real data, not fake, but not
     durable — a container restart with volume loss erases it)
  -> no auth, no RBAC, no JWT, no API docs, no tests, no CI
docker-compose.demo.yml       -> backend + frontend only, single "lite-like" pair
docker-compose.infrastructure.yml -> optional/example services (Redpanda, OpenSearch, Postgres,
  Redis, n8n) wired for nothing — the backend never talks to them
rules/sigma/  -> 2 example YAML files, not loaded by any code (decorative)
n8n/          -> markdown workflow descriptions only, no importable JSON
infra/        -> fluent-bit example config, opensearch index template (unused by backend)
samples/      -> 2 static JSON fixtures
scripts/send-demo.sh -> curl wrapper around /api/test/generate
```

Findings relevant to the spec's Phase 0 audit:

- **Working features**: ingestion (single + bulk), normalization, 6 pattern/threshold rules,
  alert lifecycle (open/acknowledged/closed only), incident creation, Socket.IO push, on-demand
  HTML-less JSON report, synthetic generator, Docker demo compose.
- **Demo-only / in-memory-only**: `Store` class — arrays capped at 10k/2k entries, NDJSON is
  append-only with no compaction, no indexes, no query engine, no retention job. This violates
  spec rule "no core component relies only on memory" and must be replaced by Postgres.
- **Hard-coded / missing**: no authentication at all (only a static `x-api-key` for ingestion),
  no tenant concept, no RBAC, no rule versioning, no correlation persistence, no dead-letter
  handling, no archive compression, no GeoIP/threat-intel provider interfaces, no test suite of
  any kind, no OpenAPI, no CI workflow.
- **Security problems**: ingest key compared with `!==` (not constant-time, low severity at
  demo scale but worth fixing), no rate limiting, no payload validation beyond loose Zod
  `.passthrough()`, CORS is a single origin string (fine for demo, insufficient for prod), no
  audit log of any administrative action.
- **Duplicated / unnecessary services**: `docker-compose.infrastructure.yml` includes Redpanda,
  OpenSearch, Redis, n8n as decoration with zero code integration — directly contradicts the
  spec's "do not add a dependency only because it is popular; justify its role." These are kept
  only as optional-profile references going forward, not defaults.
  scaffold. Build/lint/type-check currently pass for the existing demo (verified below).
- **Build status**: `backend` and `frontend` both type-check and build cleanly today (confirmed
  via `npm run build` in each during the earlier Docker session). No test command exists in
  either `package.json`.

## 2. Low-cost target architecture (`lite` profile)

```text
Log Source (curl / synthetic generator / Fluent Bit)
  -> apps/api (Express, Zod, JWT+refresh, Socket.IO)
       - validates + ack's only after NATS JetStream persists the raw event
  -> NATS JetStream (siem.logs.raw, ...normalized, ...enriched, ...dead_letter, alerts.*, ...)
  -> apps/worker (WORKER_MODE=pipeline in lite; parser/enrichment/detection/report modes in scale)
       - parser registry -> normalizer -> redactor -> archive (gzip NDJSON) + Postgres event store
       - enrichment (local files) -> risk scoring -> detection engine -> alert creation
  -> PostgreSQL (events, alerts, incidents, rules, correlation state, audit, users, ...)
  -> apps/api emits Socket.IO events to apps/dashboard (React, TanStack Query, Recharts)
  -> optional: n8n (automation profile) / Ollama (ai profile) / ClickHouse (analytics profile)
```

Provider interfaces (so heavier components can be swapped later without touching business
logic): `EventStoreProvider` (postgres | clickhouse), `ArchiveProvider` (filesystem | minio),
`CorrelationProvider` (postgres | redis), `ThreatIntelProvider` (none | local | otx | ...),
`GeoIpProvider` (none | maxmind_local), `BrokerProvider` (nats | redpanda), `AiProvider` (none |
ollama).

## 3. Monorepo layout adopted

Following the spec's structure (§5), trimmed to what `lite` actually needs first; empty
directories for later profiles are created with `.gitkeep` + a README stub so the shape exists
without pretending unfinished adapters work.

```text
apps/{api,worker,dashboard}
packages/{shared-types,event-schema,parsers,normalization,redaction,enrichment,
          detection-engine,correlation,storage,broker,archive,auth,database,logger,config}
collectors/{fluent-bit,windows}
rules/{sigma,pattern,threshold,correlation,allowlists}
data/{assets,users,threat-intel,geoip,mitre}
n8n/{workflows,setup,credentials-guide}
infra/{docker,postgres,nats}          (+ optional profile dirs added when built)
samples/{linux,windows,nginx,application,attack-scenarios}
archive/.gitkeep
scripts/ tests/ docs/
docker-compose.yml (profiles: lite, automation, analytics, observability, scale, compatibility, full)
.env.example
```

npm workspaces is used (already the package manager in the existing repo; no reason to
introduce pnpm/yarn just to match an aesthetic default — spec explicitly says don't replace a
working tool without reason).

## 4. Database changes

New PostgreSQL schema (Drizzle ORM — chosen over Prisma for lighter runtime footprint and SQL-
first migrations, which suits the "cost-control" and "transparent" spirit of the spec; this is
a judgment call recorded here per spec rule "document actual decisions"). Tables per spec §13:
tenants, organizations, users, roles, api_keys, collectors, sources, assets, events (partitioned
monthly), rules, rule_versions, alerts, alert_events, alert_assignments, alert_comments,
alert_status_history, incidents, incident_alerts, incident_evidence, incident_comments,
feedback, tuning_recommendations, reports, report_schedules, notification_channels,
suppression_rules, allowlists, audit_log, correlation_state.

Indexes: tenant_id, timestamp, source, severity, host, user, source_ip, destination_ip,
event_code, fingerprint (unique for dedup), rule_id. JSONB reserved for `labels`/`raw` only;
all filterable fields get real columns.

## 5. API changes

Full REST surface per spec §19 (auth, logs, alerts, incidents, rules, reports, sources,
collectors, system, search) replacing the current 8 ad-hoc endpoints. OpenAPI generated from
Zod schemas. JWT access + rotating refresh tokens, Argon2 password hashing, RBAC roles per
spec §24.

## 6. Event-flow changes

Synchronous in-process `ingestOne()` is replaced by: API validates -> publishes to
`siem.logs.raw` (ack only after JetStream persists) -> worker durable consumer parses ->
normalizes -> redacts -> writes archive + Postgres -> publishes `siem.logs.normalized` ->
enrichment/detection consumer -> alert creation -> `siem.alerts.created` -> API relays over
Socket.IO. Every stage is independently testable and restart-safe.

## 7. Security risks identified and addressed

1. No auth beyond static key -> full JWT/RBAC + hashed collector API keys.
2. No rate limiting -> add per-IP and per-API-key limits on ingestion and auth endpoints.
3. No audit trail -> `audit_log` table + middleware on all mutating routes.
4. No redaction pipeline -> dedicated `packages/redaction` with tests asserting secrets never
   reach DB rows, archive files, API responses, WebSocket payloads, or logs.
5. Secrets in `.env` committed today (`backend/.env`, `frontend/.env` exist in the repo tree) ->
   confirm `.gitignore` covers them, verify no real secrets, keep only `.env.example` tracked.

## 8. Migration steps (high level)

1. Scaffold monorepo (workspaces, tsconfig base, shared packages skeleton) without deleting the
   working `backend`/`frontend` until replacements are verified equivalent or better.
2. Stand up Postgres + NATS in Docker Compose `lite` profile; write and run migrations.
3. Port canonical event schema, parser registry, normalizer, redactor as packages with unit
   tests, using the existing `normalize.ts`/`ruleEngine.ts` logic as a correctness reference.
4. Build `apps/worker` (pipeline mode) consuming NATS, writing Postgres + gzip archive.
5. Build `apps/api` REST surface on top of Postgres, replacing the in-memory `Store`.
6. Rebuild `apps/dashboard` with routing, auth, and real pages consuming the new API.
7. Add detection engine, correlation, alerts/incidents/feedback workflow.
8. Add reporting, n8n workflow JSON, credential-compromise demo.
9. Remove the old `backend/`/`frontend/` only after the new apps reach parity, verified by
   running the credential-compromise scenario end-to-end against both.
10. Add optional profiles' adapters last, behind interfaces already in place.

## 9. Testing strategy

Vitest across all packages/apps. Parser fixtures (positive/negative). Redaction tests scanning
every persistence/output surface. Detection engine tests: one positive, one negative, one
boundary test per mandatory rule (spec §15). API tests via Supertest. A replay utility
(`scripts/replay.ts`) feeds NDJSON fixtures through the real pipeline and diffs produced alerts
against expected fixtures, exiting non-zero on mismatch, per spec §28. No test may call a real
external network service; NATS/Postgres are provided by Docker Compose (Testcontainers only if
practical without adding CI friction).

## 10. Cost-control decisions (spec §2 applied)

- Drizzle + Postgres only for `lite`; ClickHouse/OpenSearch/Redpanda/Redis/MinIO/Prometheus/
  Grafana/n8n/Ollama are all optional profiles, none required to satisfy acceptance criteria.
- One `apps/worker` binary with `WORKER_MODE` env switch, not N separate services.
- Local filesystem gzip archive by default; MinIO/S3 adapter deferred to `scale` profile.
- Local JSON/CSV enrichment files under `data/`; GeoIP and remote threat-intel default to
  `none`, both provider interfaces built so they're a config flip, not a rewrite.
- `docker-compose.infrastructure.yml`'s decorative services are retired in favor of real,
  profile-gated services that the code actually talks to.

## 11. Resource-budget targets (to be measured, not assumed)

Target for `lite` profile on a laptop: Postgres ~150-300MB RAM idle, NATS ~20-40MB, API/worker
~80-150MB each, dashboard (nginx static) ~10MB. Actual figures will be measured with
`docker stats` during Phase 8 verification and recorded in `docs/COST_OPTIMIZATION.md` —
this plan will not state resource numbers as fact until measured.

## 12. Phase checklist

- [x] Phase 0 — audit + this plan
- [x] Phase 1 — foundation (monorepo, config, logger, Postgres, NATS, Docker lite skeleton) —
      verified via live `docker compose --profile lite up --build`, migrations applied, seed
      run, restart-persistence confirmed. See `docs/IMPLEMENTATION_STATUS.md` for detail.
- [x] Phase 2 — event pipeline (canonical schema, parsers, normalization, redaction, archive,
      Postgres storage, dead-letter path) — verified end-to-end against the live Docker stack,
      including a live test proving a secret embedded in a message never reaches Postgres or
      the raw archive. See `docs/IMPLEMENTATION_STATUS.md`.
- [x] Phase 3 — enrichment + detection engine — 146 tests passing; live-verified against the
      Docker stack (brute-force, distinct-actor threshold, and precursor-marker correlation
      rules all fired correctly on real ingested events; rule sync + Sigma loading confirmed).
      See `docs/IMPLEMENTATION_STATUS.md`.
- [x] Phase 4 — analyst workflow (JWT auth, `/api/v2/alerts`, `/api/v2/incidents`, feedback →
      tuning recommendations, audit trail) — live-verified in the same Docker session: login,
      status transitions, feedback-driven tuning recommendations, incident linking, and audit
      log ordering all confirmed against real Postgres data, including surviving a full
      container restart. See `docs/IMPLEMENTATION_STATUS.md`.
- [x] Phase 5 — React dashboard rebuild (routing, real login, `/api/v2/*`-backed pages) —
      live-verified with headless-Chromium screenshots of every major page, confirming the
      exact alerts/incidents/audit entries created during Phase 3-4's live testing render
      correctly; zero browser console errors; one real CSS bug found and fixed during the pass.
      See `docs/IMPLEMENTATION_STATUS.md`.
- [x] Phase 6 — reporting (real Postgres-backed HTML/CSV/JSON reports), n8n workflows (5 files,
      live-imported into a real n8n instance), and the credential-compromise demo script —
      live-verified end-to-end, including finding and fixing a real bug in the demo's own
      alert-freshness verification logic. See `docs/IMPLEMENTATION_STATUS.md`.
- [x] Phase 7 — optional profile adapters (Redis correlation, MinIO archive, ClickHouse event
      store, Prometheus/Grafana observability) — every adapter live-verified against a real
      running instance of its backing service, then torn down (only `lite` runs by default).
      OpenSearch/Redpanda confirmed to start correctly under the `compatibility` profile with
      no adapter code, matching the spec's own deprioritization of that profile. See
      `docs/IMPLEMENTATION_STATUS.md`, `docs/COST_OPTIMIZATION.md`, `docs/SCALING_PATH.md`.
- [ ] Phase 2 — event pipeline (ingest, NATS, parsers, normalize, redact, archive, storage)
- [ ] Phase 3 — enrichment + detection engine
- [ ] Phase 4 — analyst workflow (alerts/incidents/feedback/audit)
- [ ] Phase 5 — React dashboard rebuild
- [ ] Phase 6 — reporting + n8n + credential-compromise demo
- [ ] Phase 7 — optional scale profiles
- [ ] Phase 8 — verification + final report

## 13. Acceptance criteria

Adopted verbatim from the master prompt §33 (32 criteria covering Docker startup, migrations,
NATS health, ingestion, durability, parsing, normalization, redaction, enrichment, storage,
archive, detection, alerting, dashboard updates, analyst workflow, incidents, feedback,
reporting, the credential-compromise demo, tests, builds, restart persistence, no-memory-only
persistence, no secrets, doc accuracy, and functioning with n8n/AI/GeoIP disabled and without
public internet access after images are pulled). Each criterion will be checked off with an
observed command/output in `docs/IMPLEMENTATION_STATUS.md`, not assumed.
