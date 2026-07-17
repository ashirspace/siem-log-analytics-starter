# Cost Optimization

## Mandatory vs. optional services

| Service | Required for `lite`? | Why |
|---|---|---|
| PostgreSQL | Yes | Event store, alerts, incidents, users, correlation state — all transactional data. |
| NATS JetStream | Yes | Durable message broker for the ingest → parse → detect pipeline. |
| Node.js API + Worker + Dashboard | Yes | The application itself. |
| ClickHouse | No (`analytics` profile) | High-volume event analytics only; Postgres handles the lite profile's expected volume fine. |
| MinIO | No (`scale` profile) | S3-compatible archive; local filesystem is the zero-cost default. |
| Redis | No (`scale` profile) | Faster correlation state; Postgres correlation state works for lite/small-SOC volume. |
| n8n + Mailpit | No (`automation` profile) | Orchestration/notification only — detection and alerting work without it. |
| Prometheus + Grafana | No (`observability` profile) | `/metrics` is exposed by both apps regardless; only the scrape/visualization layer is optional. |
| OpenSearch + Redpanda | No (`compatibility` profile) | Enterprise-migration path only; no code depends on them yet. |

## Why OpenSearch and Redpanda are not default

Both are heavier processes (JVM + Lucene; a full Kafka-compatible broker) than this project's
target audience — a laptop, a small SOC, a portfolio demo — needs. NATS JetStream and Postgres
cover the same durability/query guarantees at a fraction of the memory footprint for the volume
this project is designed for. Both remain available as `compatibility`-profile containers
(verified to start and respond — see `docs/IMPLEMENTATION_STATUS.md` Phase 7) so a real
migration path exists without redesigning the pipeline.

## Running without each optional piece

- **Without n8n** (`N8N_ENABLED=false`, the default): alerts and incidents are still created,
  visible in the dashboard, and reportable. Only external notification/ticketing is skipped.
- **Without GeoIP** (`GEOIP_PROVIDER=none`, the default): every event's `geo` fields stay null.
  `AUTH-IMPOSSIBLE-TRAVEL-001` simply never fires — a documented, correct outcome, not an error.
- **Without external threat intelligence** (`THREAT_INTEL_PROVIDER=local` or `none`): the local
  sample IP/domain/hash lists still drive `THREAT-KNOWN-MALICIOUS-IP-001` and
  `NET-UNUSUAL-OUTBOUND-001`. Setting `none` disables even that.
- **Without AI** (`AI_PROVIDER=none`, the only implemented value): no code path calls an LLM
  anywhere in this project today — this is not a stub being bypassed, there is nothing to bypass.

## Moving from PostgreSQL to ClickHouse

`packages/clickhouse` provides a working, live-verified adapter (migration, insert, count,
top-N group-by — see Phase 7 verification log) but is **not** wired into `apps/api`'s routes.
Doing so for real requires the "storage service interface" the spec describes: extracting every
route in `apps/api/src/routes/{overview,alerts,reports}.ts` that queries `schema.events`
directly behind a common interface, then providing a ClickHouse implementation of it. That
refactor is scoped but not completed — treat `packages/clickhouse` as a verified foundation,
not a drop-in replacement yet.

## Moving from NATS to Redpanda/Kafka

`packages/broker`'s `BrokerProvider` interface was designed from Phase 1 specifically so this
swap doesn't touch parser/normalizer/detection code — only a new `RedpandaBroker` class
implementing the same four methods (`connect`, `ensureStream`/topic-equivalent, `publish`,
`subscribeDurable`) would be needed, using `kafkajs` instead of the `nats` package. Not built —
the `compatibility` profile's Redpanda container was verified to start and accept a client
connection (`rpk cluster info` against a live broker), but no adapter code exists yet.

## Moving from filesystem archive to MinIO or S3

Already done: `packages/archive`'s `createArchiveProvider({ provider: 'minio', ... })` is a
live-verified, working adapter (write, read-back, purge — see Phase 7 verification). Switching
is a config change (`ARCHIVE_PROVIDER=minio` + `MINIO_*` env vars), not a code change, because
`apps/worker`'s pipeline consumer already depends only on the `ArchiveProvider` interface.

## Measured resource usage

Measured with `docker stats --no-stream` against the `lite` profile at idle, after running the
full credential-compromise demo scenario (5 alerts + 1 incident + 1 report generated):

| Container  | CPU % | Memory      |
|------------|-------|-------------|
| api        | 0.88% | 30.4 MiB    |
| worker     | 0.77% | 28.4 MiB    |
| postgres   | 0.06% | 26.8 MiB    |
| nats       | 0.38% | 7.4 MiB     |
| dashboard  | 0.00% | 7.1 MiB     |
| **Total**  |       | **~100 MiB** |

The entire default (`lite`) profile fits comfortably inside a 512 MiB–1 GiB free-tier VM, with
substantial headroom before any of the optional profiles (`scale`, `analytics`, `observability`,
`compatibility`) would be needed.

## Expected scaling limitations

The `lite` profile's Postgres-backed correlation/threshold queries scan the `events` table
directly per rule per event (see `packages/detection-engine`'s threshold helper) rather than
maintaining running counters. This is correct and simple at demo/small-SOC volume but will not
scale to high sustained ingestion rates without either the Redis correlation provider (already
built) taking over counting, or a move to ClickHouse for the event store itself.
