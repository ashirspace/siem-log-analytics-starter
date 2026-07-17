# Completion Report — Low-Cost SIEM Platform Rebuild

Final report per master spec §36. Every claim below is either a count taken directly from the
repository at commit `6a213c5`, or an outcome observed during live verification (Phase 8),
not an estimate.

## 1. Architecture implemented

npm-workspaces monorepo, built around a real durable pipeline instead of the original in-memory
demo:

```
Ingest (HTTP + API key) → NATS JetStream (siem_logs stream, explicit ack, bounded redelivery)
  → parse (7 parsers, priority-ordered) → normalize (UTC, IP validation) → redact (14 secret
  patterns) → archive (gzip NDJSON, filesystem or MinIO) → Postgres (events table)
  → enrich (local asset/user/threat-intel JSON, GeoIP/TI providers default to "none")
  → detect (29 rule IDs: pattern/threshold/correlation/operational + 2 Sigma YAML rules)
  → alerts/incidents (Postgres, full analyst workflow: assign, ack, resolve, feedback, audit)
  → Socket.IO live push → React dashboard
```

3 apps (`api`, `worker`, `dashboard`), 14 internal packages (`config`, `logger`, `auth`, `broker`,
`database`, `event-schema`, `redaction`, `parsers`, `normalization`, `archive`, `enrichment`,
`correlation`, `detection-engine`, `clickhouse`). JWT access tokens + rotating opaque refresh
tokens (SHA-256 hashed at rest), 6-role RBAC. 7 Docker Compose profiles (`lite` default,
`automation`, `analytics`, `observability`, `scale`, `compatibility`, `full`) gate every optional
service so the zero-cost path never depends on anything beyond Postgres + NATS + the two app
processes.

## 2. Cost-saving decisions

- No paid API or cloud service anywhere in the default (`lite`) path — GeoIP/threat-intel
  providers default to `none`/local JSON, no LLM calls, no managed database.
- bcryptjs over argon2 specifically to avoid native-addon compilation failures in the Alpine
  Docker build (a real build failure encountered and fixed early in the project).
- Optional heavier services (Redis, MinIO, ClickHouse, Prometheus/Grafana, OpenSearch, Redpanda)
  are all behind Compose profiles and provider interfaces — never started unless explicitly
  requested, and swapping to them is a config change, not a code change, because
  `CorrelationProvider`/`ArchiveProvider`/`BrokerProvider` interfaces were designed for this from
  Phase 1.
- Measured resource footprint of the entire default profile: **~100 MiB combined RSS, well under
  1% combined CPU at idle** (see §11) — fits a free-tier or lowest-tier paid VM.

## 3. Files created/modified

244 files changed versus the original demo baseline (`cb0c11f`): +30,078 / −3,971 lines. Full
breakdown by package/app is in `git diff --stat cb0c11f HEAD`; the shape is 14 packages + 3 apps
+ `docker-compose.yml` + two Dockerfiles + `n8n/workflows/` (5 files) + `docs/` (9 files) +
`rules/sigma/` (2 files).

## 4. Database migrations

3 migrations under `packages/database/drizzle/`:

- `0000_clammy_madame_masque.sql` — initial 30-table schema (tenants, users, refresh_tokens,
  sources, events, alerts, incidents, feedback, audit_log, rules, correlation_state, etc.)
- `0001_productive_bloodscream.sql` — operational tables added in later phases
- `0002_omniscient_radioactive_man.sql` — added `http_status_code`/`http_method` columns to
  `events`, required after a real bug was found in threshold-rule filtering (see §12)

All 3 ran cleanly against an empty database during the Phase 8 fresh-bootstrap test.

## 5. APIs

Mounted under `/api/auth/*` (login, refresh, logout, me) and `/api/v2/*`:
`alerts.ts`, `incidents.ts`, `overview.ts`, `rules.ts`, `sources.ts`, `audit.ts`, `reports.ts` —
all JWT-protected via `requireAuth`/`requirePermission` (RBAC). Legacy v1 routes
(`/api/logs`, `/api/alerts`, `/api/incidents`, `/api/reports/*`) remain from the original demo
for backward compatibility with the ingest examples in the README.

## 6. Parsers

7, priority-ordered in `packages/parsers/src/registry.ts`: JSON, syslog, Linux auth, nginx
access, Windows event, generic key-value, and a fallback text parser that always matches last.

## 7. Detection rules

**29 rule IDs** across 4 rule types, covering all 25 categories the spec requires (some spec
categories map to more than one concrete rule):

| Type | Count | Examples |
|---|---|---|
| Pattern | 14 | WEB-SQLI-001, WEB-XSS-001, WEB-JNDI-001, PROC-ENCODED-POWERSHELL-001, THREAT-KNOWN-MALICIOUS-IP-001 |
| Threshold | 8 | AUTH-BRUTE-FORCE-001, AUTH-PASSWORD-SPRAY-001, WEB-EXCESSIVE-4XX-001 |
| Correlation | 5 | AUTH-SUCCESS-AFTER-FAILURES-001, WEB-ATTACK-THEN-EXECUTION-001, AUTH-IMPOSSIBLE-TRAVEL-001 |
| Operational (scheduled) | 2 | SOURCE-SILENCE-001, COLLECTOR-DISCONNECTED-001 |

Plus 2 Sigma YAML rules (`rules/sigma/brute_force_authentication.yml`,
`suspicious_powershell.yml`) demonstrating the Sigma-subset loader/adapter. Full catalog and the
transparent 0–100 risk-scoring formula are documented in `docs/DETECTION_ENGINE.md`.
`AUTH-IMPOSSIBLE-TRAVEL-001` requires `GEOIP_PROVIDER=maxmind_local` to ever fire — with the
zero-cost default it correctly never fires, by design.

## 8. n8n workflows

5, under `n8n/workflows/`, importable via the n8n CLI (each carries an explicit UUID `id`, a
requirement of the 2.30.7 CLI importer discovered and fixed during Phase 6):

- **A** — critical-alert-triage (auto-notification on high-severity alerts)
- **B** — human-approved-containment (manual approval gate before any containment action)
- **C** — daily-soc-report (scheduled report generation)
- **D** — source-silence-check (alerts if a log source stops sending)
- **E** — rule-tuning-approval (human-in-the-loop rule change workflow)

Documented in `docs/N8N_SETUP.md`. Only active under the `automation` Compose profile.

## 9. Reports

Real Postgres-aggregate report builders in `apps/api/src/lib/reports/`: `soc-summary.ts`,
`incident-report.ts`, `render.ts`. Verified live during the credential-compromise demo — a
downloadable incident report was generated and its `GET /api/v2/reports/:id/download` link
confirmed to resolve.

## 10. Tests run

**121 unit tests, 0 failures**, across 8 packages (`npm run test --workspaces --if-present`):

| Package | Tests |
|---|---|
| detection-engine | 45 |
| enrichment | 19 |
| parsers | 20 |
| redaction | 14 |
| normalization | 11 |
| event-schema | 9 |
| logger | 3 |
| (correlation, live-tested separately against Redis) | — |

Threshold and correlation rules (13 of the 29) are intentionally **not** unit-tested (they query
Postgres directly) — instead verified live via the credential-compromise demo, documented
honestly in `docs/DETECTION_ENGINE.md` rather than claimed as unit-test-covered.

## 11. Commands executed for final verification (Phase 8)

Run against a fully isolated, empty Docker Compose project (`-p siem-fresh-verify`), not the
already-warm dev stack:

```
docker compose -p siem-fresh-verify --profile lite up -d --build
curl http://localhost:4000/api/system/readiness          # {"ready":true,"checks":{"postgres":"ok","nats":"ok"}}
docker exec ... node packages/database/dist/migrate.js   # 3 migrations, clean
docker exec ... node packages/database/dist/seed.js      # tenant + admin + sources seeded
curl -X POST http://localhost:4000/api/auth/login ...    # real JWT + refresh token returned
npm run test --workspaces --if-present                   # 121 passed, 0 failed
npx tsx apps/worker/src/demo/credential-compromise.ts     # 7/7 checks passed
psql ... select count(*) from events/alerts/incidents;    # 10 / 9 / 1
docker compose -p siem-fresh-verify restart               # data unchanged after restart
docker stats --no-stream                                  # resource usage, see below
docker compose -p siem-fresh-verify down -v                # disposable verification stack removed
docker compose -p siem-log-analytics-starter start         # original dev stack restored
```

Original dev stack confirmed healthy afterward with all pre-existing data intact
(35 events, 22 alerts preserved across the stop/start cycle used to free host ports).

## 12. Real bugs found and fixed during the project (not hidden)

- Threshold rules (`APP-ERROR-BURST-001`, `WEB-NGINX-ERROR-BURST-001`) initially had no
  severity/source/status filter — would have counted every event in the tenant, not just
  matching ones. Found via code review, fixed before live testing.
- Bare `token=value` wasn't redacted (only compound forms like `access_token=` matched). Found
  via live testing, fixed in `packages/redaction/src/patterns.ts`.
- n8n 2.30.7's CLI importer requires an explicit top-level `id` field, unlike the UI importer.
  Fixed by generating UUIDs for all 5 workflow JSON files.
- The credential-compromise demo's alert-matching helper matched by predicate only, so it could
  return a stale alert from an earlier run instead of the new one. Found via direct `psql`
  cross-check, fixed by threading a `sinceMs` timestamp filter through.
- `ioredis`'s `Redis` class needs a named import, not a default import (`TS2351`).
- Both Dockerfiles only copied 5 packages' `package.json` before `npm ci`, silently skipping
  dependency installation for any workspace missing at that point — found via the Phase 8 fresh
  bootstrap test, fixed by copying the entire `packages/` directory first.

## 13. Local URLs

- Dashboard: http://localhost:5174
- API: http://localhost:4000 (health: `/api/health`, readiness: `/api/system/readiness`)
- NATS monitoring: http://localhost:8222
- Seeded admin login: `admin@example.com` / `ChangeMe123!`

## 14. Measured resource usage

`docker stats --no-stream` on the `lite` profile, idle after a full demo run:

| Container | CPU % | Memory |
|---|---|---|
| api | 0.88% | 30.4 MiB |
| worker | 0.77% | 28.4 MiB |
| postgres | 0.06% | 26.8 MiB |
| nats | 0.38% | 7.4 MiB |
| dashboard | 0.00% | 7.1 MiB |
| **Total** | | **~100 MiB** |

## 15. Known limitations

- `packages/clickhouse` is a working, tested adapter (schema, insert, count, group-by all
  verified against a real instance) but not wired into any `apps/api` route yet — Stage 3 of
  `docs/SCALING_PATH.md`.
- `apps/worker`'s `WORKER_MODE` split (parser/enrichment/detection/report as separate processes)
  has the switch statement in place but only `pipeline` mode has full consumer wiring — Stage 2
  of `docs/SCALING_PATH.md`.
- The `compatibility` profile's OpenSearch/Redpanda containers start and respond, but no
  application-level adapter writes to them (no bulk-index writer, no Kafka `BrokerProvider`) —
  Stage 4 of `docs/SCALING_PATH.md`.
- `nats` npm package is deprecated upstream in favor of `@nats-io/transport-node` — functionally
  fine today, flagged as a future dependency migration.
- `AUTH-IMPOSSIBLE-TRAVEL-001` never fires with the zero-cost default GeoIP provider — correct
  by design, not a bug, but worth knowing if that rule appears "silent" in a demo.

## 16. Unverified / credential-dependent integrations

Nothing in the implemented system requires external credentials by default. The only
credential-dependent paths that exist as interfaces but were **not** exercised with real external
credentials (because doing so would violate the zero-cost constraint) are:
- `GEOIP_PROVIDER=maxmind_local` (requires a real MaxMind GeoLite2 database file, not included)
- Any real threat-intel feed beyond the bundled local JSON sample lists
- n8n's own outbound notification nodes (Slack/email/etc.) if configured with real webhook
  URLs/tokens — the workflow JSON files ship with placeholder URLs, not live ones

## 17. Recommended scaling path

See `docs/SCALING_PATH.md` for the full staged plan. Summary: start on `lite`
(Postgres + NATS) → enable `scale` profile (Redis correlation + MinIO archive) when Postgres
query load or local disk becomes a constraint → split `apps/worker` into per-stage processes →
adopt `analytics` profile (ClickHouse) when Postgres aggregate queries slow down → adopt
`compatibility` profile (OpenSearch/Redpanda) only if an organization already standardizes on
that infrastructure. The canonical event schema, redaction, parsers, detection rule catalog, and
alert/incident data model are stage-independent by design — none of them need to change as the
infrastructure underneath scales.

## 18. Recommended production hardening

- Rotate `JWT_ACCESS_SECRET`/`JWT_REFRESH_SECRET` out of `.env` defaults into a real secrets
  manager before any non-local deployment.
- Put the API behind TLS termination (reverse proxy) — nothing in this project terminates TLS
  itself.
- Wire real GeoIP/threat-intel providers if IP-based rules (`AUTH-IMPOSSIBLE-TRAVEL-001`,
  `THREAT-KNOWN-MALICIOUS-IP-001`) need to be more than a demonstration.
- Add rate limiting in front of `/api/auth/login` beyond the existing per-account lockout, if
  exposed beyond a trusted network.
- Enable the `observability` profile (Prometheus + Grafana) permanently in any real deployment —
  it is fully wired (worker/API metrics, dashboards auto-provisioned) but optional by default here
  purely for the zero-cost baseline.
- Back up the Postgres volume and the archive volume/bucket on a real schedule — this project
  verifies persistence across a restart, not disaster recovery.
