# Implementation Status

Updated after every phase. States exactly what is real and working vs. pending — never a
blanket "done."

Last updated: 2026-07-17 (Phase 2 complete, Phase 3 next)

## Phase 0 — Audit and plan: COMPLETE

- Repository inspected; findings recorded in `docs/IMPLEMENTATION_PLAN.md`.
- Git repository initialized (none existed before) with a baseline commit of the original
  demo, so the rebuild is reviewable/revertible.
- Confirmed original `backend`/`frontend` build cleanly (`npm run build` in each).

## Phase 1 — Foundation: COMPLETE

What's real and verified (not assumed):

- **Monorepo**: npm workspaces (`apps/api`, `apps/worker`, `apps/dashboard`, `packages/config`,
  `packages/logger`, `packages/auth`, `packages/broker`, `packages/database`). Original
  `backend`/`frontend` moved to `apps/api`/`apps/dashboard` via `git mv` (history preserved),
  not deleted and rewritten — their working ingestion/rule/report logic still runs today and
  will be replaced incrementally in Phase 2-3, not thrown away up front.
- **`packages/config`**: Zod schema for every env var in the spec (§30), zero-cost defaults
  (`EVENT_STORE_PROVIDER=postgres`, `ARCHIVE_PROVIDER=filesystem`, `CORRELATION_PROVIDER=postgres`,
  `THREAT_INTEL_PROVIDER=local`, `GEOIP_PROVIDER=none`, `AI_PROVIDER=none`, `N8N_ENABLED=false`).
  4 unit tests passing.
- **`packages/logger`**: Pino structured logger with sink-level redaction as defense-in-depth
  (the authoritative redactor lands in Phase 2). 3 unit tests passing, including proof that a
  raw `password` field never reaches the log stream.
- **`packages/auth`**: password hashing (bcryptjs — chosen over a native argon2 binding
  specifically to avoid the native-addon Docker build failures this project already hit once;
  documented in `docs/IMPLEMENTATION_PLAN.md` §3), JWT access tokens, hashed/rotatable refresh
  tokens, and the 6-role RBAC permission table from spec §24. 6 unit tests passing.
- **`packages/broker`**: NATS JetStream `BrokerProvider` interface + implementation — durable
  streams, explicit-ack durable consumers with bounded max-deliver and exponential-backoff nak,
  publish that only resolves after JetStream persists, dedupe via `Nats-Msg-Id`. 2 unit tests
  on subject naming; full consume/ack behavior will get integration coverage once Phase 2 wires
  a real consumer.
- **`packages/database`**: Drizzle ORM schema — 30 tables covering every entity in spec §13
  (tenants, users, refresh tokens, API keys, collectors, sources, assets, identities, events,
  dead-letter events, rules, rule versions, suppression/allowlists, alerts + comments + status
  history + events, feedback, tuning recommendations, incidents + comments + evidence + links,
  audit log, correlation state, reports, report schedules, notification channels). Migration
  generated and **applied against a live containerized Postgres**; seed script creates a
  default tenant, a `super_admin` user, and 4 default sources — all verified by direct `psql`
  query against the running container, not assumed from code review.
- **Docker Compose**: single `docker-compose.yml` replacing the old
  `docker-compose.demo.yml`/`docker-compose.infrastructure.yml` pair, with real `profiles:` for
  `lite`/`automation`/`analytics`/`observability`/`scale`/`compatibility`/`full`. Verified:
  `docker compose --profile lite up --build` brings up postgres (healthy), nats (healthy), api,
  worker, and dashboard; `/api/system/readiness` reports `{"postgres":"ok","nats":"ok"}`;
  dashboard responds 200. Restarted all four lite-profile containers and confirmed the seeded
  tenant row survives and readiness self-heals after reconnecting — spec acceptance criterion
  #25 (restart does not lose data) holds for what Phase 1 persists.

Known issues fixed along the way (recorded so they aren't rediscovered):
- A stray `packages/*/node_modules` leftover from pre-workspace installs, and a corrupted
  root `package-lock.json` (several entries missing a `version` field) produced an npm arborist
  crash (`Invalid Version`) on `npm install`. Fixed by deleting the lockfile and reinstalling
  clean. If this recurs, delete `node_modules` + `package-lock.json` at the repo root and
  reinstall rather than patching the lockfile by hand.
- Both app Dockerfiles initially omitted `tsconfig.base.json` from the build context, which
  every package's `tsconfig.json` extends — `tsc` failed to load it and then, confusingly,
  tried to typecheck unrelated `node_modules` type declarations (vite/vitest) instead of
  failing cleanly. Fixed by copying `tsconfig.base.json` alongside `package.json` in both
  Dockerfiles.
- The dashboard's Dockerfile assumed a standalone lockfile from before the workspace
  conversion; fixed by building it from the repo root like the other two apps.

Not yet real (explicitly deferred, not silently skipped):
- The API still serves the *old* in-memory/NDJSON ingestion, rule, and report endpoints
  unchanged — `/api/system/readiness` proves Postgres/NATS connectivity, but ingested logs do
  not yet flow through them. That replacement is Phase 2.
- `apps/worker` connects to Postgres/NATS and exposes a health endpoint, but does not yet
  consume `siem.logs.raw` or run any parser/normalizer/detection logic (Phase 2-3).
- No canonical Zod event schema, parser registry, redaction module, or archive writer yet.
- `npm run demo:credential-compromise` is a stub that prints "pending Phase 6" and exits 1 —
  intentionally, so it fails loudly instead of pretending to work.
- Authentication exists as a library (`packages/auth`) but is not yet wired into any API route;
  every endpoint is still open, same as the original demo.

## Phase 2 — Event pipeline: COMPLETE

New packages, all built and unit-tested, then verified live against the running Docker stack
(not just in isolation):

- **`packages/event-schema`**: versioned canonical Zod schema matching spec §7 exactly (nested
  host/user/network/http/process/event/geo/threat/mitre/security groups), a loose raw-ingest
  schema (object or single text line), severity normalization (5-level scale, string and
  numeric input), and a deterministic SHA-256 fingerprint used both as the NATS dedup `Nats-
  Msg-Id` and the Postgres unique-index key. 9 tests.
- **`packages/redaction`**: value-content patterns (Bearer/Basic auth headers, JWTs, DB
  connection strings, PEM private keys, generic `key=value` secrets, credit-card-shaped
  numbers, OTP codes) plus key-name-based redaction (password, apiKey, token, cookie,
  sessionId, etc. at any nesting depth). 14 tests. **A live end-to-end test against the running
  stack caught a real gap this test suite didn't**: `token=value` alone (not prefixed
  `access_`/`refresh_`/`auth_`) was passing through unredacted. Fixed in
  `packages/redaction/src/patterns.ts` and covered by a new regression test — recorded here so
  it isn't silently rediscovered.
- **`packages/parsers`**: registry + 7 parsers (windows-event-json, linux-auth, nginx-access,
  json, syslog, generic-kv, fallback-text) with explicit priority ordering, parser-name/version
  metadata, an explicit-override mechanism, and a fallback that always matches so ingestion
  never silently drops an event. 20 tests, each parser has at least one positive and one
  negative case; Windows parser also covers a boundary (EventID 4732 → critical).
- **`packages/normalization`**: maps parser output onto the canonical schema — UTC timestamp
  conversion, severity mapping, IPv4/IPv6 validation (invalid IPs are dropped, not propagated),
  outcome normalization, fingerprint computation, parser metadata attachment. 11 tests.
- **`packages/archive`**: `ARCHIVE_PROVIDER=filesystem` implementation writing
  `archive/raw/{tenantId}/{sourceType}/{yyyy}/{mm}/{dd}/{hh}/events.ndjson.gz` — one gzip member
  per event appended to the hour's file (valid concatenated-gzip, no read-decompress-recompress
  cost per write), a per-file JSON manifest recording event id + SHA-256 checksum per entry, a
  `readFile` retrieval utility, and a `purgeOlderThan(days)` retention sweep. 7 tests.
- **`apps/worker` pipeline consumer** (`apps/worker/src/pipeline/consumer.ts`): durable NATS
  consumer on `siem.logs.raw` that runs parse → tenant resolution → normalize → redact →
  archive write → Postgres insert (`ON CONFLICT (tenant_id, fingerprint) DO NOTHING` for
  idempotent redelivery) → publish `siem.logs.normalized`. Failures are classified: bad
  payload shape / parse failure / unknown tenant / schema-validation failure are permanent and
  routed to `dead_letter_events` + `siem.logs.dead_letter` immediately; archive/Postgres/broker
  I/O failures are treated as transient and rethrown so the broker's bounded-retry-with-backoff
  handles them.
- **`apps/api` ingestion**: `POST /api/logs` and `/api/logs/bulk` now also publish the raw
  payload onto `siem.logs.raw` (see "transitional dual-write" note below).

**Live verification performed** (not just unit tests): rebuilt the full `lite` Docker stack,
posted an event containing `password=...` and `token=...` through `POST /api/logs`, and
confirmed by direct `psql` query that the stored `events.message` row has both secrets
replaced with `[REDACTED]` and `events.redacted_fields` lists `["message","rawMessage"]`;
confirmed the on-disk gzip archive file (`docker exec ... zcat`) contains the *same redacted*
JSON, never the raw secret; confirmed the manifest.json checksum entries; confirmed
`dead_letter_events` stayed empty for valid input; restarted every lite-profile container and
confirmed both the Postgres row and the archive file survived.

### Transitional dual-write (intentional, temporary)

The original in-memory `Store`-backed ingestion/detection/Socket.IO path in `apps/api` is left
completely unchanged so the existing demo dashboard keeps working with zero regression. The
API additionally (best-effort, non-blocking) publishes the same raw payload onto
`siem.logs.raw`, which the new durable pipeline processes independently. This means, right
now, **two separate representations of the same event exist**: the old in-memory/NDJSON one
(still driving today's dashboard and the 6 legacy detection rules) and the new durable
Postgres/archive one (not yet read by anything). This is deliberate scaffolding, not an
oversight — Phase 3 moves detection onto the durable pipeline, Phase 4/5 move the API's read
paths and dashboard onto Postgres, and only then does the in-memory `Store` get deleted. Until
that cutover, don't treat `GET /api/logs`/`/api/alerts` as reading from Postgres — they still
read the in-memory store.

### Known gaps, explicitly deferred (not silently skipped)

- No automated integration test exercises the worker pipeline consumer end-to-end (it was
  verified live/manually against the real Docker stack instead, which caught a real bug — see
  above — but that verification isn't repeatable via `npm test`). A Testcontainers- or
  docker-compose-based integration test is deferred to Phase 8's verification pass.
- The dead-letter path (permanent-failure classification → `dead_letter_events` +
  `siem.logs.dead_letter`) is implemented and code-reviewed but not yet exercised live: because
  `fallback-text` always matches, no payload sent so far has actually failed to parse, so
  `dead_letter_events` remains empty. The same is true of the broker's bounded-retry/
  max-deliver exhaustion path. Both are deferred to Phase 8, when a deliberately malformed
  fixture will be used to prove them.
- Only 7 parsers exist (windows-event-json, linux-auth, nginx-access, json, syslog,
  generic-kv, fallback-text). CEF and a Sysmon-specific parser (spec §10) are not implemented;
  Windows/Sysmon JSON currently goes through the generic windows-event-json parser, which
  covers the mandatory detections but not full Sysmon field fidelity.
- `host.ip` is stored as a single value in Postgres (`events.host_ip` is a scalar column) even
  though the canonical schema allows an array; only the first IP is persisted relationally
  (the full array is still in the JSONB `document` column). A relational multi-IP model is
  deferred.
- Enrichment, risk scoring, and detection do not yet run against the durable pipeline's
  normalized events — that's Phase 3.
- Replay utility (spec §28: read NDJSON, run through the real pipeline, diff against expected
  alerts) is deferred to Phase 3, once there are alerts to diff against.

## Phases 3-8

Not started. See `docs/IMPLEMENTATION_PLAN.md` §12 for the checklist and §13 for acceptance
criteria that must be demonstrated, not assumed, before each is marked complete.

## Known limitations right now

- Ingestion, detection, and reporting are still the original in-memory demo logic — real for
  what they do, but not durable and not what Phase 2-3 will replace them with. Don't treat the
  current running system as feature-complete against the master spec; treat it as a verified
  foundation the real pipeline will be built on next.
- `nats` npm package is deprecated upstream in favor of `@nats-io/transport-node`; functionally
  fine today, flagged here as a future dependency migration, not a correctness issue.
- Resource usage has not been measured yet (`docker stats`) — `docs/COST_OPTIMIZATION.md` does
  not exist yet and will be created with measured numbers, not estimates, in Phase 8.
