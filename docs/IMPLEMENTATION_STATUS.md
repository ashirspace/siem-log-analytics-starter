# Implementation Status

Updated after every phase. States exactly what is real and working vs. pending — never a
blanket "done."

Last updated: 2026-07-17 (Phase 1 complete, Phase 2 next)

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

## Phases 2-8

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
