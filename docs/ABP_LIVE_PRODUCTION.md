# ABP Live production integration

## Scope and non-negotiable input

ABP Live is a high-traffic digital property, but its internal log schemas, hosting topology,
CDN/WAF provider, identity system, retention requirements, and measured peak event rate are not
present in this repository. Those facts cannot be inferred safely from the public website.
Production activation therefore requires:

- sanitized examples from every source type;
- average and p95/p99 events per second and bytes per event;
- peak and campaign/election burst multipliers;
- CDN/WAF, load balancer, Kubernetes/container, application, authentication, database-audit,
  cloud-control-plane, and endpoint log inventories;
- required hot-search, warm, archive, evidence, privacy, and legal-hold retention;
- the authoritative client-IP extraction rule for each trusted proxy/CDN hop.

Do not enable automated blocking until detections have been shadowed, reviewed, and tuned against
representative ABP Live traffic.

## Ingestion contract

Send newline-delimited JSON to `/api/ingest/{connectionId}/ndjson` with
`Content-Type: application/x-ndjson`. Gzip is supported. A response is returned only after every
accepted record has been acknowledged by JetStream. Malformed JSON lines are durably routed to
dead-letter processing. Requests and individual events have explicit limits so one producer
cannot exhaust API memory or exceed the broker's message size.

Each record should provide the following real values:

| Purpose | Fields |
|---|---|
| Event identity | `timestamp`, `source` or `service`, `sourceType`, stable source event ID when available |
| Actor | `user`/`userName`, actor or client ID, `sourceIp` |
| Target | `host`, `destinationIp`, `url`, HTTP `method`, service/application name |
| Action | `eventType`, `action`, `outcome`, `statusCode`, `message` |
| Correlation | `traceId`, `requestId`, provider correlation ID |
| Network context | `connectionType`, country/region/city when supplied by an authoritative edge provider |
| Detection context | severity, WAF/CDN rule ID, bot score/classification, IOC tags, process command line when applicable |

`connectionType` accepts `direct`, `third_party`, `vpn`, `proxy`, `tor`, `bot`, or `unknown`.
Only send VPN/proxy/Tor/bot classifications produced by an authoritative network, CDN, WAF, or
threat-intelligence control. Sentinel Flow deliberately does not guess these facts from an IP
address or user-agent string.

Never accept an arbitrary client-supplied `X-Forwarded-For` value as the attacker IP. Normalize
the address at the trusted edge and forward the verified client address as `sourceIp`.
Set `TRUST_PROXY_HOPS` to the exact number of controlled reverse-proxy hops in front of the API;
leave it at `0` when the API is directly reachable. Do not use a broad "trust all proxies"
configuration.

Shared ingestion keys are pinned to `DEFAULT_TENANT_ID`; an `x-tenant-id` header cannot override
that association. Use connection-specific API keys for additional tenants because their tenant
mapping is stored server-side.

## Collector

[`integrations/abp-live/fluent-bit.conf`](../integrations/abp-live/fluent-bit.conf) is a
filesystem-buffered Fluent Bit collector for JSON-line logs. Its runtime variables are required;
it contains no deployment credentials or sample events. Mount durable storage at
`FLUENT_BIT_STORAGE_PATH`, size `FLUENT_BIT_QUEUE_LIMIT` for the longest expected SIEM outage,
and alert before the filesystem reaches capacity.

If, and only if, a backend uses the ABP Framework `AuditLogInfo` format, include
[`fluent-bit-abp-framework-audit.conf`](../integrations/abp-live/fluent-bit-abp-framework-audit.conf).
The dedicated parser preserves application/user/tenant identity, execution time and duration,
client IP, correlation ID, browser information, HTTP method/status/URL, actions, entity changes,
and exception presence.

## Production architecture

The production pilot is intentionally a single Linux server running
`compose.production.yml`.

1. Run collectors close to each source with durable filesystem queues.
2. Expose only the TLS gateway; keep MySQL, NATS, n8n, API, worker, retention, and dashboard
   containers on private Docker networks.
3. Keep `NATS_STREAM_REPLICAS=1` and enforce the configured stream age/byte bounds.
4. Keep correlation state and the 72-hour event window in MySQL.
5. Back up and restore-test MySQL, NATS, and n8n volumes. Keep secrets outside source control.
6. Measure real ABP Live volume before changing capacity. Multi-host scale is a separate,
   explicitly approved architecture project and is not represented by this pilot.

## Accuracy gates

Production promotion requires all of the following:

- parser coverage is measured per source and dead-letter ratio is below the agreed error budget;
- positive and negative fixtures exist for each enabled rule;
- clock skew and timezone handling are verified;
- duplicate delivery, replay, partial outage, broker failover, database failover, and collector
  disk-pressure tests pass;
- alert investigations show the source event evidence, not inferred facts;
- false-positive review and rule approval are owned by named detection engineers;
- health and retention alerts reach the production on-call owner.

## Capacity validation

Use sanitized production-shaped NDJSON. Measure accepted events/second, bytes/second, p95/p99
ingest acknowledgement time, JetStream pending messages, worker processing latency, dead-letter
ratio, MySQL write/query latency, storage growth, and end-to-end alert latency. Increase load
through and beyond the documented peak, then repeat during dependency degradation and recovery.

No capacity claim in GB/TB is valid until this test is run on the selected production
infrastructure with ABP Live's real event-size and burst distribution.

## Fail-closed production behavior

Legacy unauthenticated routes, synthetic attack generators, report/incident modules, optional
analytics stores, GeoIP, and external threat-intelligence adapters are absent from the production
source. Management APIs and Socket.IO require a JWT and are tenant-scoped. A failed
enrichment/detection/alert write leaves the event unacknowledged for bounded JetStream redelivery;
completed detections and alert-event links carry idempotency constraints so retries do not create
duplicate investigations.
