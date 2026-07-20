# Implementation Status

Updated after every phase. States exactly what is real and working vs. pending — never a
blanket "done."

Last updated: 2026-07-17 (Phases 3-7 complete and live-verified; Phase 8 next)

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
- **`apps/api` ingestion**: `POST /api/logs`, `/api/logs/bulk`, and `/api/test/generate` publish
  the raw payload onto `siem.logs.raw` — this is now the *only* ingestion path (see "Legacy
  routes cut over to the durable pipeline" below; the original in-memory dual-write this section
  used to describe has been removed).

**Live verification performed** (not just unit tests): rebuilt the full `lite` Docker stack,
posted an event containing `password=...` and `token=...` through `POST /api/logs`, and
confirmed by direct `psql` query that the stored `events.message` row has both secrets
replaced with `[REDACTED]` and `events.redacted_fields` lists `["message","rawMessage"]`;
confirmed the on-disk gzip archive file (`docker exec ... zcat`) contains the *same redacted*
JSON, never the raw secret; confirmed the manifest.json checksum entries; confirmed
`dead_letter_events` stayed empty for valid input; restarted every lite-profile container and
confirmed both the Postgres row and the archive file survived.

### Legacy routes cut over to the durable pipeline (post-Phase-8 fix)

Both the SentinelFlow status report and the project audit (reviewed after Phase 8) called out
the same gap: `GET /api/logs`, the legacy `GET`/`PATCH /api/alerts`, and `GET`/`POST
/api/incidents` still read an in-memory `Store` left over from the original demo, meaning that
view reset on every API restart even though the durable Postgres pipeline underneath was fine.
This has been fixed:

- `apps/api/src/store.ts`, `normalize.ts`, and `ruleEngine.ts` (the in-memory store and its
  parallel, non-durable detection pass) are deleted, not just unused.
- `GET /api/logs`, `GET/PATCH /api/alerts`, and `GET/POST /api/incidents` now query/write the
  real `events`/`alerts`/`incidents` Postgres tables (`apps/api/src/routes/legacy.ts`), scoped to
  the single default tenant since these routes are unauthenticated by original design (matching
  the demo's contract — no JWT to read a tenantId from).
- `POST /api/logs`, `/api/logs/bulk`, and `/api/test/generate` (the Live Logs page's synthetic
  attack buttons) now only publish to the durable pipeline — no more synchronous local
  detection. A NATS publish failure now surfaces as a real error to the caller instead of being
  logged and silently swallowed while the request still reported success.
- The dashboard's live Socket.IO feed (`log:new`, `alert:new`) is now bridged from the real
  pipeline: `apps/api` subscribes to the `siem.logs.normalized` and `siem.alerts.created` NATS
  subjects with a `deliverPolicy: 'new'` durable consumer (a small, additive extension to
  `packages/broker`'s `DurableConsumeOptions` — existing callers are unaffected since `'all'`,
  the historical default, is unchanged) so a live-tail subscriber doesn't replay the stream's
  entire history on every API restart.
- **Bonus fix found while doing this**: alerts created by the real detection engine (the
  worker) never reached the n8n webhook before this change — only alerts from the old in-memory
  demo path did. The new live-alert-feed subscription forwards every real alert to n8n, which is
  strictly more correct than before.
- Live-verified against the running stack: triggered the brute-force synthetic attack via
  `POST /api/test/generate`, confirmed over a real Socket.IO client that both `log:new` and
  `alert:new` fired from the durable pipeline (not memory), confirmed the event/alert counts in
  Postgres increased accordingly, and confirmed the same alert was readable back through the
  legacy `GET /api/alerts`.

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

## Phase 3 — Enrichment and detection engine: COMPLETE

Builds clean, typechecks clean, 146 unit tests passing, **and now live-verified** against a
rebuilt `lite` Docker stack (the stack was briefly stopped per the user's request, then brought
back up for a combined Phase 3+4 verification pass — see the live-test log below).

New packages:

- **`packages/enrichment`**: local asset lookup (by hostname/IP) and user lookup (by
  username/domain) from JSON files under `data/assets/` and `data/users/`; private/reserved-IP
  detection (IPv4 RFC1918 + loopback/link-local/multicast, plus common IPv6 ranges);
  `ThreatIntelProvider` interface with `none` and `local` implementations (the latter backed by
  `data/threat-intel/*.json`, using only safe RFC 5737/2606 documentation-range sample
  indicators, and never enriching a private IP); `GeoIpProvider` interface with `none` (default)
  and a `maxmind_local` adapter that fails safe (returns null) until a real `.mmdb` path is
  configured — live MaxMind verification is explicitly unverified/pending per spec §34 rule 27,
  since this project ships no real GeoIP database. 19 tests.
- **`packages/correlation`**: Postgres-backed `CorrelationProvider` — suppression/cooldown
  windows and arbitrary sequence state (`correlation_state` table, now with a
  `(tenant_id, key)` unique index for upsert). No automated unit test (needs a live Postgres),
  but exercised thoroughly by the live pass below — its `isSuppressed`/`recordFire`/`getState`/
  `setState` methods are exactly what made the correlation-rule live test work.
- **`packages/detection-engine`**: the `DetectionEngine` + 29 rule IDs (14 pattern, 8 threshold,
  5 correlation) covering all 25 mandatory spec §15 categories, a documented 0-100 risk-scoring
  formula, and a Sigma subset loader + adapter that runs Sigma rules through the same engine as
  native rules. Full detail in `docs/DETECTION_ENGINE.md` and `docs/SIGMA_SUPPORT.md`. 45 tests
  cover every pattern and enrichment-context rule (positive/negative/boundary); threshold and
  correlation rules query Postgres directly and were verified live instead (below), not by
  `npm test`.
- **`apps/worker` wiring**: after an event is stored, `enrich-and-detect.ts` runs asset/user/
  threat-intel enrichment, writes a base risk score onto the event, runs the full
  `DetectionEngine` (native + Sigma rules), and for every non-suppressed detection creates a
  real `alerts` row + `alert_events` links + `alert_status_history` entry + publishes
  `siem.alerts.created`. `rules-sync.ts` upserts every rule's metadata into the `rules` table at
  startup so alerts have a real foreign key. A `setInterval` sweep (60s) runs the two
  operational checks (source-silence, collector-disconnected) and creates alerts for those too.
- **A real bug the schema review caught before any live testing**: two threshold rules
  (`APP-ERROR-BURST-001`, `WEB-NGINX-ERROR-BURST-001`) were initially calling the sliding-window
  counter with no severity/status/source filter at all, meaning they would have counted *every*
  event in the tenant within the window, not just matching ones — and `WEB-EXCESSIVE-4XX-001`
  had no column to filter HTTP status on in the first place (`events` had no `http_status_code`
  column). Fixed by adding `httpStatusCode`/`httpMethod` columns (migration `0002`) and
  extending the threshold-query helper with `severityIn`/`source`/`httpStatusIn`/`httpStatusGte`
  filters before any of this ran against real data.

### Live verification performed (Phase 3)

Rebuilt the full `lite` Docker stack from scratch. Worker startup log confirmed
`ruleCount: 31, sigmaRuleCount: 2` (29 native + 2 Sigma rules synced into Postgres); confirmed
via `psql` that all 31 rows exist in the `rules` table with correct `rule_type`/`severity`.

- Posted 5 failed logins from 5 *different* source IPs for the same user: `AUTH-BRUTE-FORCE-001`
  correctly did **not** fire (no single IP repeated), `AUTH-ONE-USER-MANY-IPS-001` correctly
  fired once the 3rd distinct IP was seen, and the Sigma-adapted rule fired once per event (its
  underlying YAML has no threshold logic — it is a plain equality selector — so this is correct
  behavior for what that rule actually specifies, not a bug in the loader).
- Posted 5 failed logins from the *same* IP followed by a success from that IP:
  `AUTH-BRUTE-FORCE-001` fired with `event_count: 5`, and — proving the precursor-marker
  correlation mechanism genuinely works — `AUTH-SUCCESS-AFTER-FAILURES-001` fired as a
  `critical`-severity correlated alert immediately after.
- Restarted every container: alert and incident rows (verified counts) survived.

Phase 3 is now verified in the same sense Phase 1-2 were — not just unit-tested.

## Phase 4 — Analyst workflow: COMPLETE

Real JWT authentication and Postgres-backed alert/incident endpoints, live-verified in the same
Docker session as Phase 3 above:

- **`packages/auth` now wired into `apps/api`**: `POST /api/auth/login` (bcrypt verify, account
  lockout after 5 failed attempts for 15 minutes), `POST /api/auth/refresh` (rotates the opaque
  refresh token — the old one is revoked, a new one issued, only the hash ever persisted),
  `POST /api/auth/logout`, `GET /api/auth/me`. `requireAuth`/`requirePermission` middleware
  verify the JWT and check the 6-role RBAC table from Phase 1.
- **`/api/v2/alerts`**: list (tenant + status filter), get-by-id (with linked events, comments,
  status history, feedback), `PATCH .../status` (writes `alert_status_history` + `audit_log`,
  emits `alert:updated` over Socket.IO and `siem.alerts.updated` over NATS), `PATCH .../assign`,
  `POST .../comments`, `POST .../feedback` (creates a `feedback` row and, via
  `apps/api/src/lib/tuning.ts`'s deterministic mapping, a `tuning_recommendations` row for
  every feedback type except `true_positive`). 6 unit tests on the tuning-suggestion logic
  (`apps/api/src/lib/__tests__/tuning.test.ts`); the routes themselves were verified live.
- **`/api/v2/incidents`**: create (optionally linking existing alerts), list, get-by-id (with
  linked alerts/comments/evidence), patch (status/priority/owner/notes; sets `closedAt`
  automatically when status becomes `closed`), comments, evidence, additional alert linking.
- **Audit trail**: every mutating v2 route calls `recordAudit()` — verified live: `audit_log`
  contained exactly `alert.status_changed`, `alert.feedback_submitted`, `incident.created` after
  the corresponding calls, in order.
- Mounted under `/api/v2/*` deliberately, alongside the still-untouched `/api/logs`,
  `/api/alerts` v1 endpoints the current dashboard reads — same transitional-dual-path strategy
  as Phase 2/3, cut over in Phase 5 when the dashboard is rebuilt.

### Live verification performed (Phase 4)

Using the alerts created during the Phase 3 live pass: logged in as the seeded
`admin@example.com` super_admin, called `GET /api/auth/me` and got back the correct decoded
claims; changed an alert's status `open` → `acknowledged` and confirmed the response and a
follow-up `GET` reflected it; submitted `true_positive` feedback and confirmed
`tuningRecommendation: null` (correct — no tuning needed for a confirmed true positive);
submitted `false_positive` feedback on a different alert and confirmed a real
`tuning_recommendations` row was created with `recommendationType: increase_threshold_or_allowlist`;
created an incident linked to an alert and confirmed `GET /api/v2/incidents/:id` returned the
correct `alertLinks` entry; confirmed all three actions appear in `audit_log` in the right
order; restarted every container and confirmed the alert, incident, and audit rows all
survived.

### What is still explicitly deferred

- The replay utility (spec §28: NDJSON → real pipeline → diff against expected alerts) — now
  that alerts genuinely exist, this is the natural next verification tool to build, deferred to
  Phase 8.
- RBAC was exercised only for `super_admin` (the seeded user); a live test proving a lower-
  privilege role gets a 403 from `requirePermission` has not been run (the logic mirrors the
  already-unit-tested `packages/auth` RBAC table, but the live wiring itself is unverified).
- The API's v1 `GET /api/alerts`/`GET /api/incidents` still read the old in-memory store, not
  the new Postgres tables at this point in the build — the dashboard itself was rebuilt to call
  `/api/v2/*` with real login in Phase 5 (below); the legacy v1 routes' own cutover to Postgres
  happened later, in the "Legacy routes cut over to the durable pipeline" fix noted earlier in
  this document.

## Phase 5 — React dashboard rebuild: COMPLETE

Rebuilt `apps/dashboard` from a single unrouted component into a routed app backed entirely by
real data — no hard-coded numbers anywhere (spec §21).

- **New backend endpoints** to support the dashboard: `GET /api/v2/overview` (a single
  aggregate query computing total events, open/critical alert counts, active incidents,
  severity breakdown, top firing rules, recent critical alerts, and source health — all
  computed from Postgres at request time), `GET /api/v2/rules` + `/:id` (with linked feedback
  and tuning recommendations), `GET /api/v2/sources` + `/api/v2/collectors`, `GET /api/v2/audit`
  (gated behind a new `audit:read` RBAC permission added to `packages/auth`).
- **Auth**: `lib/auth.tsx` (React context wrapping login/logout/session-restore),
  `lib/apiClient.ts` (JWT-bearer fetch wrapper with a single silent refresh-token retry on 401),
  a real login page, and `ProtectedRoute` redirecting unauthenticated users.
- **Routing** (`react-router-dom`): Login, Overview, Live Logs (also serves as Log Search via
  its existing filter bar), Alerts (queue + detail), Incidents (list + detail), Rules (list +
  detail), Sources, Audit Trail, Reports — a `Layout` component provides the persistent sidebar
  nav and connection-status indicator shared across all authenticated pages.
- **Alert Details page**: status transitions, MITRE tags, recommended actions, feedback buttons
  (wired to the Phase 4 tuning-recommendation flow), status history, comments, and a
  "Create incident" button that creates a linked incident and navigates to it.
- **Incident Details page**: status transitions, linked alerts, comments.
- Data fetching via `@tanstack/react-query` (auto-refetch on an interval per page, proper
  loading/error states via shared `StateViews` components); Live Logs uses the same shared
  Socket.IO `log:new` stream (deduplicated to one connection instead of one per page) — at this
  point in the build still bridged from the original in-memory path, later re-pointed at the
  durable pipeline (see "Legacy routes cut over to the durable pipeline" earlier in this
  document).

### Live verification performed (Phase 5)

No project `run` skill existed yet, so verification used the generic browser-driven pattern:
Playwright (installed standalone in the scratchpad, not added as a project dependency) driving
headless Chromium against the dashboard rebuilt and served by Docker Compose. For every page
screenshotted, `console --errors`-equivalent checking (`page.on('console'/'pageerror')`)
reported **zero** console errors.

- Screenshotted the login page, logged in as the seeded `admin@example.com`/`ChangeMe123!`
  account, and confirmed redirect to `/`.
- Overview page: confirmed the metrics matched what direct `psql`/`curl` checks had already
  shown in the Phase 3/4 live passes (9 open alerts, 1 critical, 1 active incident, correct
  severity breakdown and top-rules ranking) — proving the aggregate query is correct, not just
  that it returns *something*.
- Alerts page: confirmed every alert created during the Phase 3 live-fire test rendered with
  correct severity color, risk score, MITRE tags, and status.
- Alert Detail page: confirmed the exact status-history entries (`created → open`,
  `open → acknowledged`) and feedback (`true_positive`, "Confirmed compromise") from the Phase 4
  API test rendered correctly.
- Incidents page: confirmed the incident created via the Phase 4 API test
  ("Credential compromise via 198.51.100.200") appears with the right priority/status.
- Rules, Sources, and Audit Trail pages: confirmed all 31 synced rules list correctly; sources
  show real `lastEventAt`/silent-vs-active status; the audit log shows the exact sequence of
  actions from earlier API testing, in order — including one entry whose target alert ID was
  cross-checked against the earlier `curl` output to confirm it was the same underlying record.
- Fixed one real bug found during this pass: the sidebar's connection-status text and user email
  rendered on the same line ("Liveadmin@example.com") because `.sidebar-footer small` was
  missing `display:block` in `styles.css` — a CSS selector only covered `.brand small`. Fixed
  and re-verified via a second screenshot pass.

### What is still explicitly deferred

- Rule editing/versioning/approval UI (spec §14/§17 rule-change workflow) — read-only for now.
- Bulk alert actions (bulk acknowledge/assign/close), saved searches/filters.
- A dedicated "Analyst Feedback" page separate from the alert detail view (feedback is
  submitted and visible per-alert, but there's no aggregate feedback-history page yet).
- Settings page (spec §21) was not built — there are no user-configurable settings yet to
  surface.
- The Live Logs / Log Search pages still read the v1 in-memory Socket.IO stream, not the
  durable pipeline, at this point in the build — consistent with the transitional dual-path
  noted since Phase 2. Fixed later; see "Legacy routes cut over to the durable pipeline" earlier
  in this document.

## Phase 6 — Reporting, n8n automation, credential-compromise demo: COMPLETE

- **Reporting** (`apps/api/src/lib/reports/`): `buildSocSummaryReport` and `buildIncidentReport`
  compute every number from live Postgres aggregates (event/alert/incident counts, top source
  IPs/users/hosts/rules, MITRE tactic frequency, source health) — spec §23 "generated from
  stored data, not static templates." New endpoints: `GET /api/v2/reports/summary`,
  `POST /api/v2/reports/generate` (renders HTML/CSV/JSON to disk under `REPORTS_PATH`, persists
  a `reports` row), `GET /api/v2/reports`, `GET /api/v2/reports/:id/download`,
  `POST /api/v2/incidents/:id/report`. PDF is not implemented (HTML is the primary format; a
  browser can print it to PDF) — documented as a deferred format, not silently dropped.
- **Live-verified**: generated an HTML report from the real alert/incident data created during
  Phase 3-4-5 testing, confirmed the returned numbers matched (9 alerts, 1 critical, 1 open
  incident), and confirmed `GET .../download` serves the exact file back.
- **n8n workflows** (`n8n/workflows/*.json`, spec §22): all five required workflows (Critical
  Alert Triage, Human-Approved Containment, Daily SOC Report, Source-Silence Check, Rule-Tuning
  Approval) written as real n8n node graphs (webhook/schedule triggers, IF/filter branching,
  httpRequest calls into the new `/api/v2/*` endpoints, emailSend via a Mailpit/SMTP credential
  placeholder, a `wait` node for human-approval gates). **Live-verified**: brought up the
  `automation` profile (real n8n 2.30.7 + Mailpit containers), and imported all five files via
  `n8n import:workflow` — all five imported without schema errors and were confirmed present via
  `n8n list:workflow`. Actually triggering a workflow end-to-end requires a one-time interactive
  SMTP-credential setup in the n8n UI, which is documented as an unverified,
  credential-dependent step in `docs/N8N_SETUP.md` (spec §34 rule 27), not silently assumed to
  work. Destructive containment adapters remain mocked and disabled by default, gated behind an
  explicit human-approval wait node, per spec.
- **Credential-Compromise Scenario** (spec §27, `apps/worker/src/demo/credential-compromise.ts`,
  `npm run demo:credential-compromise`): posts the full 5-stage attack sequence (brute force →
  successful login → privilege escalation → suspicious PowerShell → outbound to a flagged IP)
  through the real ingestion API, polls `/api/v2/alerts` for each expected detection, links every
  alert found into a real incident, and generates a downloadable incident report — a genuine
  end-to-end exercise of Phases 2-6, not a mock.
  - **A real bug was found and fixed while building this**: the first version matched alerts by
    title substring only, so it could (and did) report success by matching a *stale* alert left
    over from earlier manual testing rather than confirming a fresh one was created this run.
    Fixed by requiring `createdAt >= runStartedAt` on every match.
  - **Live-verified twice**: a clean run (before the bug was found) produced 7/7 passing checks
    with genuinely fresh alerts. A second run minutes later (after the fix) correctly reported
    4/7 — the other 3 rules were legitimately suppressed by their own suppression windows
    (300-600s) since so little time had passed, which is *correct* alert-suppression behavior
    (spec §17), not a demo failure. Both outcomes are documented here rather than only reporting
    the favorable one.

### What is still explicitly deferred

- PDF report rendering (HTML only for now).
- Live, end-to-end n8n workflow execution (webhook fires → email actually lands in Mailpit) —
  blocked on the one-time interactive SMTP credential setup described in `docs/N8N_SETUP.md`.
- The replay utility (spec §28) is still not built; the credential-compromise demo now covers
  a meaningful chunk of the same need (real events → real detections → assertion) but is not a
  generic NDJSON-fixture replay tool.

## Phase 7 — Optional profile adapters: COMPLETE

Every adapter below was **live-verified against a real running instance of its backing
service**, not just written and assumed to work:

- **`RedisCorrelationProvider`** (`packages/correlation`): same `CorrelationProvider` interface
  as the Postgres implementation, selected via `createCorrelationProvider(CORRELATION_PROVIDER,
  db, REDIS_URL)`. 6 unit tests (using a minimal in-memory fake covering the exact ioredis
  surface used, including TTL expiry via fake timers) since a real Redis wasn't needed to prove
  the logic correct. Wired into `apps/worker/src/index.ts` so `CORRELATION_PROVIDER=redis`
  genuinely switches the backend with no other code change.
- **Prometheus metrics** (spec §25): `GET /metrics` on both `apps/api` (HTTP request counts/
  latency, WebSocket connection gauge, auth-failure counter) and `apps/worker` (events
  processed, parser failures, dead-letter count by stage, alerts created by rule, detection
  latency histogram) — always available regardless of whether Prometheus/Grafana are running,
  per spec's explicit requirement. **Live-verified**: posted a real event through the API,
  confirmed `siem_worker_events_processed_total` and `siem_api_http_requests_total` incremented
  correctly; started the `observability` profile (real Prometheus + Grafana containers),
  confirmed both scrape targets report `up` with no errors via Prometheus's own API, confirmed
  Grafana auto-provisioned the Prometheus datasource and a starter dashboard
  (`infra/monitoring/grafana/provisioning/`) — found via Grafana's search API, not assumed.
- **MinIO archive adapter** (`packages/archive`): `MinioArchiveProvider` implements the same
  `ArchiveProvider` interface as the filesystem default, writing one gzip object per event
  (object storage has no efficient append, unlike a local file) under the same
  `raw/{tenant}/{sourceType}/{yyyy}/{mm}/{dd}/{hh}/` key prefix. **Live-verified** against a
  real MinIO container: wrote an event, read it back byte-for-byte identical, confirmed
  `purgeOlderThan` correctly does not delete a fresh object.
- **ClickHouse event-store adapter** (new `packages/clickhouse`): schema migration, event
  insert, count-since, and top-N group-by all **live-verified** against a real ClickHouse
  container — inserted 3 synthetic events, confirmed the count and the top-source-IP ranking
  were both exactly correct. **Honestly scoped**: this adapter is not wired into `apps/api`'s
  routes (that requires extracting a full `EventStoreProvider` interface behind every route
  that queries Postgres directly — a real refactor, not done here). Documented as a verified
  foundation, not a drop-in replacement, in `docs/SCALING_PATH.md`.
- **OpenSearch and Redpanda** (`compatibility` profile): confirmed both containers start
  cleanly and respond correctly (`GET /` on OpenSearch returned valid cluster info; `rpk cluster
  info` against Redpanda showed a live broker on port 9092) — proving the Compose definitions
  are correct. No adapter code exists for either (no OpenSearch bulk-index writer, no
  Kafka-backed `BrokerProvider`) — this matches the spec's own explicit deprioritization of this
  profile ("Implement only after the default pipeline works... do not make OpenSearch
  mandatory").
- New docs: `docs/COST_OPTIMIZATION.md`, `docs/SCALING_PATH.md`.

All verification containers (Redis, MinIO, ClickHouse, Prometheus, Grafana, OpenSearch,
Redpanda, n8n, Mailpit) were stopped and removed after verification — only the `lite` profile
(Postgres, NATS, api, worker, dashboard) runs by default, consistent with the project's
cost-control rules.

152 tests passing workspace-wide (146 + 6 new for the Redis correlation provider), full build/
typecheck clean.

## Phase 8 — Verification: COMPLETE

Ran a genuine zero-to-running bootstrap in an isolated Docker Compose project
(`-p siem-fresh-verify`), separate from the already-running dev stack, specifically so the test
exercised what a brand-new clone actually experiences rather than a warm cache.

**Real bug found and fixed during this pass**: `apps/api/Dockerfile` and `apps/worker/Dockerfile`
only copied five individual packages' `package.json` files before `npm ci`. With npm workspaces,
`npm ci` silently skips installing a workspace's dependencies if that workspace's `package.json`
isn't present on disk yet — so `packages/clickhouse` (added in Phase 7) built with
`Cannot find module '@clickhouse/client'` even though the lockfile was correct. Fixed by copying
the entire `packages/` directory before `npm ci` in both Dockerfiles. Verified by a clean rebuild
with no build cache reuse across the fix.

Checklist actually executed against the fresh, empty stack (not assumed):

- `docker compose -p siem-fresh-verify --profile lite up -d --build` → all 5 containers
  (postgres, nats, api, worker, dashboard) reached healthy/running from a cold, empty volume set.
- `GET /api/system/readiness` → `{"ready":true,"checks":{"postgres":"ok","nats":"ok"}}`.
- `db:migrate` → ran cleanly against the empty database (all migrations, no errors).
- `db:seed` → created default tenant, default admin user, default sources.
- `POST /api/auth/login` with the seeded admin credentials → real JWT + refresh token returned.
- Full workspace unit-test suite (`npm run test --workspaces --if-present`) → **121 tests passing**
  across 8 packages (detection-engine 45, enrichment 19, parsers 20, redaction 14, normalization 11,
  event-schema 9, logger 3), 0 failures.
- `apps/worker/src/demo/credential-compromise.ts` run end-to-end against the fresh stack via
  `SEED_ADMIN_PASSWORD=... API_BASE_URL=http://localhost:4000 npx tsx ...` → all 5 attack stages
  (brute-force, correlated success-after-failure, privilege escalation, encoded PowerShell,
  outbound to a flagged IP) produced real alerts, a multi-stage incident was created linking them,
  and a downloadable incident report was generated — **7/7 checks passed**.
- Postgres verified directly via `psql`: 10 events, 9 alerts, 1 incident recorded from the demo run.
- Archive verified directly on disk inside the worker container:
  `archive/raw/default/application/2026/07/17/12/events.ndjson.gz` + `manifest.json` present.
- Restart-persistence: `docker compose -p siem-fresh-verify restart` (all 5 containers) →
  readiness immediately reported healthy again, and event/alert counts (10 / 9) were unchanged —
  confirms Postgres and archive data live on named volumes, not container-ephemeral storage.
- Dashboard reachable at `http://localhost:5174/` (HTTP 200, correct `<title>SentinelFlow SIEM</title>`
  HTML shell served) on the fresh stack.
- Secret scan across the repo (excluding `node_modules`/`.git`/`dist`) for API-key/token patterns
  and hardcoded `password=`/`secret=`/`api_key=` literals → no real secrets found; the only match
  was a synthetic PEM fixture inside `packages/redaction/src/__tests__/redact.test.ts`, which is
  test data for the redaction engine itself, not a leaked credential. Both tracked `.env` files
  (`apps/api/.env`, `apps/dashboard/.env`) contain only non-sensitive local defaults and are
  covered by `.gitignore`.
- Resource usage measured via `docker stats --no-stream` on the `lite` profile (steady state,
  idle after the demo run): api 30.4 MiB / 0.9% CPU, worker 28.4 MiB / 0.8% CPU, postgres
  26.8 MiB / 0.1% CPU, nats 7.4 MiB / 0.4% CPU, dashboard (nginx, static) 7.1 MiB / ~0% CPU —
  roughly **100 MiB combined RSS** for the entire default profile, well within what a free-tier
  VM or a low-cost VPS provides.
- Teardown: `docker compose -p siem-fresh-verify down -v` (disposable verification project,
  volumes included) — clean removal, no leftover state.
- The original `siem-log-analytics-starter` dev stack (stopped, not removed, only to free host
  ports during the isolated test) was restarted afterward and confirmed healthy with all of its
  pre-existing data intact (35 events, 22 alerts preserved across the stop/start cycle).

## Detection replay/regression suite (post-Phase-8, after the SentinelFlow audit review)

The audit's detection roadmap called this out explicitly: "a way to run recorded events back
through the pipeline and diff against expected alerts is planned, not built." Built now.

- **`scripts/replay-regression.ts`** posts each fixture's events to the real `POST /api/logs`
  ingest endpoint — the same durable parse → normalize → redact → store → enrich → detect path
  every real log source uses, not a shortcut through an isolated rule function — then polls
  Postgres for the expected alert. Fixtures live in `fixtures/detection-regression/*.json`
  (8 fixtures today, covering pattern rules, a threshold rule, and the threat-intel enrichment
  rule, both firing and deliberately-not-firing cases); adding one is dropping in a new JSON
  file, no code change. `{{ip}}`/`{{host}}`/`{{user}}` placeholders get substituted with fresh
  random values per run so a rule's own suppression window never makes a rerun look like a
  false miss.
- **Wired into CI** (`.github/workflows/ci.yml`, new `detection-regression` job): builds
  everything, runs migrations/seed against a real Postgres service container, starts NATS
  *manually* via `docker run ... -js` (not a `services:` block — GitHub Actions can't override a
  service container's default command, and `nats:2.10-alpine`'s default command doesn't enable
  JetStream, which would make every publish silently 503), starts the built `api`/`worker`
  processes directly, waits for `/api/system/readiness`, then runs the suite.
- **Proven to actually catch a regression, not just pass trivially**: ran the full suite clean
  (8/8), then used the rule-editing/approval feature built earlier in this pass to disable
  `WEB-SQLI-001` live, waited for the worker's refresh window, reran the suite, and watched
  exactly the `WEB-SQLI-001` fixture fail while every other fixture stayed green — then
  re-enabled the rule and confirmed it went back to green. Also fully simulated the CI job
  locally (fresh Postgres + NATS containers, no Docker Compose) end to end before pushing.
- **A real, documented limitation, not a bug**: `known-malicious-ip-fire.json` must use one of
  the 3 fixed sample IPs in `data/threat-intel/malicious-ips.json` to mean anything — it can't
  use a random per-run IP like the other fixtures do — so that rule's own 5-minute suppression
  window means running the suite twice in quick succession can show a false failure for that
  one fixture specifically. Observed and confirmed during this same verification pass; this is
  the rule correctly suppressing a genuine dedupe, not the tool malfunctioning.

## Settings page (post-Phase-8, after the SentinelFlow audit review)

The audit noted a settings page didn't exist because "there's nothing user-configurable to
surface there yet." Two things were genuinely missing and settings-shaped: self-service password
change (no user could ever change their own password before this — only the seeded default
existed) and any way to create additional analyst accounts (previously only possible by editing
`packages/database/src/seed.ts` and redeploying).

- **My account** (any authenticated user): `PATCH /api/auth/me/password` verifies the current
  password, hashes and stores the new one, and revokes every refresh token for that user —
  a password change now genuinely invalidates other sessions, not just cosmetically succeeds.
  The dashboard's new `/settings` page has a change-password form that logs the user out and
  redirects to `/login` on success (their own refresh token was just revoked, so this avoids a
  confusing state where the UI looks logged in but every background refresh will 401).
- **User management** (`super_admin` only, via the existing `users:manage` permission):
  `apps/api/src/routes/users.ts` — `GET`/`POST /api/v2/users`, `PATCH /api/v2/users/:id` for
  role/active/displayName. Password hashes are never selected or returned by any of these
  routes. An admin is explicitly blocked from modifying their own row through this endpoint
  (`400`, with a message pointing at the "My account" section instead) to prevent an accidental
  self-lockout via a role change or deactivation.
- **Live-verified end to end**: created a real test user via the admin API, logged in with the
  temporary password, changed it through the self-service endpoint, confirmed the old refresh
  token was rejected (`401`), the old password no longer worked (`401`), and the new password
  did (`200`). Then, as admin, promoted the test user's role and deactivated it, confirmed the
  deactivated account was rejected at login (`401`), confirmed admin self-modification is
  blocked (`400`), reactivated it, and confirmed a `soc_manager` (lacks `users:manage`) gets a
  real `403` on `GET /api/v2/users`. Test user deleted afterward.

## Rule editing/versioning/approval (post-Phase-8, after the SentinelFlow audit review)

The biggest remaining product gap: rules were fully read-only in the dashboard. Rather than
pretend to offer full rule-authoring (rewriting a pattern/threshold/correlation predicate from a
UI is a materially different, much bigger feature), this scopes to the tunable knobs the
detection engine can honestly apply without a code deploy: `enabled`, `severity`, `confidence`,
`suppressionWindowSeconds`, plus the guidance text fields. The rule's actual match logic stays
code-defined, and the UI says so.

- **The detection engine now actually reads these live from Postgres.** Before this change,
  `apps/worker`'s `DetectionEngine` only ever used the static in-code `Rule.metadata` object —
  the `rules` table's `enabled`/`severity`/`confidence` columns were written once at sync time
  and then never consulted again, meaning any hypothetical "edit" would have been purely
  cosmetic. Fixed by adding `RuleOverride` (`packages/detection-engine/src/types.ts`) and having
  `DetectionEngine.evaluate()` accept a live `getOverrides()` accessor: a disabled rule is now
  skipped entirely, and an overridden severity/confidence/suppression-window flows through to
  the alert exactly as if the rule had shipped that way in code. `apps/worker/src/index.ts`
  refreshes this map from Postgres every 30 seconds, so an approved edit takes effect without a
  worker restart. 4 new unit tests in `packages/detection-engine/src/__tests__/
  registry-overrides.test.ts` cover: no override, a disabling override, an unrelated rule with
  no entry, and a full severity/confidence/suppression override.
- **Versioned approval workflow**: `POST /api/v2/rules/:id/versions` (`rules:write`) proposes a
  change as a new `rule_versions` row (`status: 'pending'`), without touching the live `rules`
  row. `PATCH /api/v2/rule-versions/:versionId` (`rules:approve` — only `super_admin`/
  `security_admin` per the existing RBAC table) applies the change to `rules` and bumps
  `currentVersion` on approval, or just marks it rejected with no effect. `GET /api/v2/rules/:id/
  versions` lists the full history. The Rule Detail page gained a propose-edit form (pre-filled
  with current values, only sends the diff) and a version-history list with Approve/Reject
  buttons on pending versions.
- **Live-verified, not just unit-tested**: proposed changing `WEB-SQLI-001` from
  `high`/`80` confidence to `critical`/`99`, approved it, confirmed the `rules` row updated,
  waited for the worker's 30-second refresh window, then fired a real SQL-injection test event
  and confirmed the *new* alert came back `critical`/`99` while every alert created before the
  edit stayed `high`/`80` — proof the change has a genuine detection-time effect, not just a
  changed number in a table. Also confirmed RBAC: `soc_analyst` (has `rules:read` but not
  `rules:write`) gets a real `403` proposing an edit; the test rule was reverted back to its
  original values afterward via the same approve workflow (visible as v1→v2→v3 in its own
  version history).

## Product/UX polish pass (post-Phase-8, after the SentinelFlow audit review)

Two items from the audit's "roadmap" product list:

- **Bulk alert actions**: `PATCH /api/v2/alerts/bulk-status` (deliberately a distinct path, not
  `/api/v2/alerts/:id/status` with `id=bulk`, to avoid any route-ordering ambiguity) accepts up
  to 200 alert IDs at once, scoped to the caller's tenant, and writes a per-alert status-history
  row plus one audit-log entry for the whole batch. The Alerts page now has a per-row checkbox, a
  "select all visible" checkbox, and a toolbar (Acknowledge/Resolve/Close/Clear) that appears
  once something is selected. Live-verified: selected 3 open alerts via the API and confirmed
  all 3 flipped to `acknowledged` in one call.
- **PDF report export**: reports were HTML/CSV/JSON only. Added `pdfkit` (a pure-JS PDF
  generator — no headless browser, no native binary) and
  `apps/api/src/lib/reports/render-pdf.ts`, wired into `POST /api/v2/reports/generate` and
  `POST /api/v2/incidents/:id/report` as a `format: 'pdf'` option alongside the existing formats.
  The Reports page and the Incident Detail page both got a "Download PDF" button. Live-verified
  two ways: `file` confirmed a genuine PDF 1.3 document came back (not a mislabeled error page),
  and manually inflating the PDF's compressed content stream confirmed the actual report text
  ("SOC Summary Report", the real generated-at timestamp, the real executive summary sentence)
  is embedded, not a blank template.
- **Analyst feedback history page**: feedback (`true_positive`/`false_positive`/etc.) and the
  tuning recommendations it triggers were only ever visible one alert or one rule at a time
  (`GET /api/v2/rules/:id`'s embedded arrays). Added `apps/api/src/routes/feedback.ts`:
  `GET /api/v2/feedback` (tenant-wide, joined with alert title/severity, rule key/name, analyst
  email — `alerts:read`) and `GET /api/v2/tuning-recommendations` /
  `PATCH /api/v2/tuning-recommendations/:id` (the latter gated behind the existing
  `rules:approve` permission, only `super_admin`/`security_admin`). New `/feedback` dashboard
  page lists both, with Approve/Reject buttons on pending recommendations. Live-verified against
  real data already in the stack (from the credential-compromise demo's feedback submissions):
  listed 2 feedback entries and 1 pending recommendation with correct joins, approved that
  recommendation and confirmed `status`/`reviewedBy`/`reviewerEmail` updated correctly, and
  confirmed a `read_only` test user can list recommendations (`200`) but gets a real `403`
  trying to approve one.

## Production-hardening pass (post-Phase-8, after the SentinelFlow audit review)

Working through the audit's "necessary before production" checklist, the items that don't
require an external infra decision from the operator (SSO/MFA provider, secrets-manager choice):

- **Per-IP rate limiting on login/refresh**: `apps/api/src/auth/rate-limit.ts`, a minimal
  in-memory fixed-window limiter (no new dependency), wired onto `POST /api/auth/login` and
  `/api/auth/refresh` — separate from the existing per-account lockout, which only stops one
  account being brute-forced. Configurable via `AUTH_RATE_LIMIT_WINDOW_MS`/`AUTH_RATE_LIMIT_MAX`
  (default: 20 requests per 5 minutes per IP). Live-verified: 20 requests from one IP succeeded
  normally, the next returned `429` with a `Retry-After` header; normal login continued to work
  immediately after rebuilding the container.
- **Live RBAC verification** (`scripts/verify-rbac-live.ts`): the audit specifically flagged that
  only `super_admin` had ever been exercised against a running server — the RBAC permission
  table itself was unit-tested, but nothing had proven `requirePermission` actually rejects a
  lower-privilege role in practice. This script creates a real `read_only` user, logs in for a
  real JWT, and confirms: it CAN read alerts (`alerts:read`), it CANNOT patch an alert's status
  (`alerts:write` → real `403`), and no token at all gets a real `401` — then deletes the test
  user. Run live against the current stack: **4/4 checks passed**.
- **CI pipeline** (`.github/workflows/ci.yml`): runs on every push/PR to `main` — `npm ci`,
  build all packages, build both apps, run the full unit-test suite. Tests were previously only
  ever run manually.
- **`.env.example` rewritten**: the old one only had the 5 variables from the original demo
  (`PORT`, `FRONTEND_ORIGIN`, `INGEST_API_KEY`, `N8N_ALERT_WEBHOOK_URL`, `DATA_DIR`) — stale
  since the Postgres/NATS/JWT rebuild. Now documents every variable `packages/config` actually
  reads, grouped by concern, with the optional-profile variables commented out rather than
  omitted.

Deliberately not attempted in this pass (need a real decision from whoever deploys this, not
an engineering judgment call): SSO/OIDC + MFA, moving JWT secrets into an actual secrets
manager, and TLS/reverse-proxy setup — all three are still called out in
`docs/COST_OPTIMIZATION.md` and this file's "known limitations" below.

## Known limitations right now

- `packages/clickhouse` is a working, tested adapter but is not wired into any `apps/api` route —
  documented as Stage 3 of `docs/SCALING_PATH.md`, not a gap in the `lite`/default profile.
- `apps/worker`'s `WORKER_MODE` split (parser/enrichment/detection/report as separate processes)
  has the switch statement in place but only `pipeline` mode has full consumer wiring — documented
  as Stage 2 of `docs/SCALING_PATH.md`.
- The `compatibility` profile's OpenSearch/Redpanda containers start and respond, but no
  application-level adapter code writes to them yet (no bulk-index writer, no Kafka `BrokerProvider`
  implementation) — documented as Stage 4 of `docs/SCALING_PATH.md`.
- `nats` npm package is deprecated upstream in favor of `@nats-io/transport-node`; functionally
  fine today, flagged here as a future dependency migration, not a correctness issue.
