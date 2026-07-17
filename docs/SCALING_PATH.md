# Scaling Path

This complements `docs/COST_OPTIMIZATION.md` (which covers *why* each optional service is
optional and how to run without it) with the *order* in which to introduce them as real load
grows, and what changes at each step.

## Stage 0: `lite` (default)

Postgres + NATS + one `WORKER_MODE=pipeline` process. Suitable for a demo, a portfolio project,
or a small SOC ingesting a modest steady volume. Correlation/threshold rules query Postgres
directly per event — simple and correct, but each rule evaluation is its own indexed query.

## Stage 1: `scale` profile — Redis correlation + MinIO archive

Enable when: Postgres query load from threshold/correlation rules becomes a bottleneck, or
local disk for the raw archive is a constraint.

- `CORRELATION_PROVIDER=redis` + `REDIS_URL=redis://redis:6379` — swaps
  `PostgresCorrelationProvider` for `RedisCorrelationProvider` with zero code changes elsewhere
  (verified: `packages/correlation`'s factory selects the implementation from config; both
  satisfy the same `CorrelationProvider` interface, and both are unit/live-tested).
- `ARCHIVE_PROVIDER=minio` + `MINIO_*` — swaps the raw archive to S3-compatible object storage
  (verified live: write/read/purge against a real MinIO instance).

Threshold/correlation *query* logic itself is unchanged — only suppression/sequence state
moves off Postgres. High-volume threshold counting still hits the `events` table.

## Stage 2: separate worker processes (`scale` profile, continued)

`apps/worker`'s `WORKER_MODE` env var already supports splitting `pipeline` into
`parser`/`enrichment`/`detection`/`report` modes running as separate containers sharing the
same NATS consumer groups — the code path exists (`WORKER_MODE` switch in
`apps/worker/src/index.ts`) but only `pipeline` mode is fully wired end-to-end today; the other
modes are a documented next step, not yet built out with their own consumer wiring.

## Stage 3: `analytics` profile — ClickHouse event store

Enable when: event volume makes Postgres aggregate queries (top IPs/users/rules, SOC summary
reports) slow, or retention windows need to grow far beyond what Postgres should hold.

`packages/clickhouse` is a live-verified, working adapter (schema migration, insert, count,
group-by aggregation all confirmed against a real instance) but is **not** wired into
`apps/api`'s routes yet. Adopting it for real means extracting an `EventStoreProvider`
interface behind every route that currently queries `schema.events` via Drizzle directly
(`overview.ts`, `alerts.ts`, `reports/soc-summary.ts`) and providing a ClickHouse
implementation — a scoped, well-understood refactor, not a research problem, but not completed
in this pass.

## Stage 4: `compatibility` profile — OpenSearch and/or Redpanda

Enable when: an organization already standardizes on Elastic/OpenSearch for search, or Kafka
for its broker ecosystem, and wants this project's detection logic without ripping out existing
infrastructure investment.

Both containers were verified to start correctly and respond (`GET /` on OpenSearch,
`rpk cluster info` against Redpanda) under the `compatibility` profile, but no application-level
adapter code exists for either — no OpenSearch bulk-index writer, no Kafka-backed
`BrokerProvider`. `packages/broker`'s interface was designed from Phase 1 specifically so a
`BrokerProvider` implementation using `kafkajs` would not require touching parser/normalizer/
detection code, but that implementation itself is future work.

## What never changes across stages

Canonical event schema, redaction, parsers, the detection-engine rule catalog, and the
alert/incident/feedback data model in Postgres are stage-independent — scaling the
infrastructure underneath does not require rewriting business logic, by design (spec §2 rule
30: "Preserve interfaces so heavier components can be enabled later without rewriting business
logic").
