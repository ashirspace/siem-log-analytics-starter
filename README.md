# SentinelFlow SIEM Log Analytics Starter

A practical, locally runnable SIEM learning project with a production-oriented architecture.

It includes:

- React + TypeScript SOC dashboard
- Node.js + Express + Socket.IO backend
- Real-time event streaming
- Log normalization
- Detection rules for brute force, suspicious PowerShell, privilege escalation, web attacks, error bursts, and malware keywords
- Alert acknowledgement and closure
- Synthetic security-log generator for safe testing
- Downloadable HTML security reports
- n8n alert-triage and scheduled-report workflows
- Fluent Bit collection example
- OpenSearch index template
- Sigma rule examples
- Docker Compose demo
- Production schema and hardening checklist

> The runnable demo stores recent events in memory and NDJSON files. This is useful for development and interviews, but it is not the final production storage layer. A real deployment should use a message bus, OpenSearch, PostgreSQL, strong authentication, encrypted transport, retention policies, and monitored redundancy.

## 1. How the system works

```text
Log Source
  -> Collector / API
  -> Normalize common fields
  -> Store and stream the event
  -> Run detection rules
  -> Create alert when a rule matches
  -> Push event and alert to React through WebSocket
  -> Send alert to n8n
  -> n8n creates an incident, sends notifications, and records an audit trail
  -> Scheduled n8n workflow generates daily/weekly reports
```

### Demo path

```text
Synthetic generator or curl
  -> POST /api/logs
  -> Node normalizer
  -> NDJSON storage
  -> Rule engine
  -> Socket.IO
  -> React dashboard
  -> Optional n8n webhook
```

### Production path

```text
Servers / endpoints / apps / cloud
  -> Fluent Bit / OpenTelemetry collector
  -> Kafka or Redpanda
  -> Parser + normalizer + enrichment workers
  -> OpenSearch + raw archive
  -> Sigma/correlation detection service
  -> alert and incident service
  -> n8n notification and response workflows
  -> React SOC dashboard
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full architecture.

## 2. Project structure

```text
siem-log-analytics-starter/
├── backend/                       # Express, Socket.IO, normalizer, rule engine, reports
├── frontend/                      # React/Vite SOC dashboard
├── n8n/                           # Node-by-node workflows
├── infra/fluent-bit/              # Example log collector configuration
├── infra/opensearch/              # Index template
├── rules/sigma/                   # Portable detection rule examples
├── samples/                       # Example JSON logs
├── scripts/                       # Test scripts
├── docs/                          # Architecture, SQL schema, production checklist
├── docker-compose.demo.yml        # Runnable dashboard + API
└── docker-compose.infrastructure.yml # Optional learning infrastructure
```

## 3. Fastest local run with Docker

Prerequisite: Docker Desktop.

```bash
cd siem-log-analytics-starter
docker compose -f docker-compose.demo.yml up --build
```

Open:

- Dashboard: `http://localhost:5173`
- API health: `http://localhost:4000/api/health`

Stop:

```bash
docker compose -f docker-compose.demo.yml down
```

Remove demo data too:

```bash
docker compose -f docker-compose.demo.yml down -v
```

## 4. Run without Docker

Prerequisite: Node.js 20 or newer.

### Terminal 1 — backend

```bash
cd backend
cp .env.example .env
npm install
npm run dev
```

### Terminal 2 — frontend

```bash
cd frontend
cp .env.example .env
npm install
npm run dev
```

Open `http://localhost:5173`.

## 5. Real-time testing

Use the dashboard test buttons, or run:

```bash
./scripts/send-demo.sh bruteforce
./scripts/send-demo.sh webattack
./scripts/send-demo.sh powershell
./scripts/send-demo.sh privilege
./scripts/send-demo.sh normal
```

### Send your own event

```bash
curl -X POST http://localhost:4000/api/logs \
  -H 'content-type: application/json' \
  -H 'x-api-key: demo-key' \
  -d '{
    "timestamp":"2026-07-16T18:00:00.000Z",
    "source":"my-node-api",
    "service":"booking-api",
    "host":"api-01",
    "severity":"error",
    "eventType":"authentication",
    "outcome":"failure",
    "user":"admin",
    "sourceIp":"203.0.113.25",
    "message":"Failed login for admin"
  }'
```

Send that failed-login event five or more times within five minutes to trigger the brute-force rule.

### Bulk ingestion

```bash
curl -X POST http://localhost:4000/api/logs/bulk \
  -H 'content-type: application/json' \
  -H 'x-api-key: demo-key' \
  -d '[
    {"source":"api","severity":"info","message":"Request completed"},
    {"source":"api","severity":"error","message":"Database timeout"}
  ]'
```

## 6. API endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/health` | Service health |
| POST | `/api/logs` | Ingest one event; requires `x-api-key` |
| POST | `/api/logs/bulk` | Ingest up to 1,000 events |
| GET | `/api/logs` | Search recent events |
| GET | `/api/alerts` | Get alerts |
| PATCH | `/api/alerts/:id` | Change alert status |
| POST | `/api/incidents` | Create an incident, normally from n8n |
| GET | `/api/incidents` | Get incidents |
| GET | `/api/reports/summary?hours=24` | Report data for n8n |
| POST | `/api/reports/generate` | Generate report data |
| POST | `/api/test/generate` | Generate safe synthetic logs |

## 7. Canonical event schema

Every log is normalized into these main fields:

```json
{
  "id": "uuid",
  "timestamp": "ISO-8601",
  "receivedAt": "ISO-8601",
  "source": "auth-service",
  "sourceType": "application",
  "host": "auth-01",
  "service": "auth-service",
  "environment": "production",
  "severity": "high",
  "eventType": "authentication",
  "action": "login",
  "outcome": "failure",
  "user": "admin",
  "sourceIp": "203.0.113.25",
  "destinationIp": "10.0.1.15",
  "processName": "powershell.exe",
  "statusCode": 401,
  "url": "/api/login",
  "message": "Failed login",
  "tags": ["internet-facing"]
}
```

Do not allow every source to invent different field names. Field consistency is essential for cross-source correlation.

## 8. Detection rules included

| Rule | Trigger | Severity |
|---|---|---|
| `AUTH-BRUTE-FORCE-001` | Five or more failed authentications from the same source/user in five minutes | High/Critical |
| `IAM-PRIV-ESC-001` | Administrative or sudo privilege change | Critical |
| `PROC-SUSPICIOUS-001` | Encoded shell or download-and-execute command | Critical |
| `WEB-ATTACK-001` | SQLi, XSS, traversal, command-injection, or JNDI pattern | High |
| `APP-ERROR-BURST-001` | Eight high/critical service events in one minute | High |
| `MALWARE-KEYWORD-001` | High-confidence malware/C2 text indicator | Critical |

The demo rules are intentionally understandable. Production rules should be versioned, tested, tuned against false positives, mapped to required data sources, and reviewed by security analysts.

Portable examples are available under `rules/sigma/`.

## 9. n8n automation

Use n8n for orchestration, not as the main high-volume log transport.

### Real-time triage

Open [n8n/ALERT_TRIAGE_WORKFLOW.md](n8n/ALERT_TRIAGE_WORKFLOW.md).

The flow is:

```text
SIEM Alert Webhook
  -> redact and normalize
  -> severity decision
  -> create incident
  -> email/Slack/Teams/PagerDuty
  -> write audit record
  -> return success
```

Set in `backend/.env`:

```env
N8N_ALERT_WEBHOOK_URL=http://localhost:5678/webhook/siem-alert
```

### Daily report

Open [n8n/DAILY_REPORT_WORKFLOW.md](n8n/DAILY_REPORT_WORKFLOW.md).

The flow is:

```text
Schedule Trigger
  -> GET /api/reports/summary?hours=24
  -> create HTML report
  -> urgent/non-urgent route
  -> email report
  -> archive to Drive/S3
  -> record report audit
```

### Low-volume n8n ingestion

Open [n8n/LOW_VOLUME_INGEST_WORKFLOW.md](n8n/LOW_VOLUME_INGEST_WORKFLOW.md). Use it only for a small lab or SaaS webhooks.

## 10. Connect actual server logs

### Application JSON logs

Make your Node/Python/Java application write one JSON object per line. Include timestamp, level/severity, service, host, environment, request ID, trace ID, user ID where appropriate, source IP, action, outcome, and a safe message.

Never log passwords, API keys, authorization headers, session cookies, card data, or complete sensitive request bodies.

### Fluent Bit

The example file is `infra/fluent-bit/fluent-bit.yaml`.

It tails `*.json.log`, stores read offsets, enables filesystem buffering, adds collector/environment fields, and sends records to the demo API.

For production, send to Kafka/Data Prepper/OpenSearch through TLS and authentication instead of directly to this demo endpoint.

### Common sources to onboard

1. Linux authentication, sudo, auditd, systemd, SSH
2. Windows Event Logs and Sysmon
3. Nginx/Apache/WAF/reverse proxy
4. Node/Python/Java application JSON logs
5. MySQL/PostgreSQL audit and slow query logs
6. Firewall, VPN, DNS, DHCP, and proxy logs
7. AWS CloudTrail/GuardDuty/VPC Flow Logs or equivalent cloud logs
8. Identity provider and endpoint-security alerts
9. CI/CD, GitHub, Kubernetes, and container logs

Onboard a few high-value sources first. Validate parsing and detection before adding everything.

## 11. Reports generated by the project

The report contains:

- Executive summary
- Total events and alerts
- Open and critical alerts
- Severity distribution
- Top log sources
- Top source IPs
- Top detection rules
- Recommended actions

The UI downloads an HTML report. n8n can email and archive the same report every day or week.

## 12. Upgrade this demo toward industry level

### Phase 1 — stable MVP

- Add PostgreSQL for users, roles, rules, alerts, incidents, comments, and audit history.
- Add JWT/OIDC authentication and RBAC.
- Add configurable rules instead of hard-coded TypeScript rules.
- Add pagination, saved searches, CSV/JSON export, and case management.
- Add source-health monitoring and silence detection.

### Phase 2 — real ingestion platform

- Fluent Bit or OpenTelemetry agents on hosts.
- Kafka/Redpanda topics: `logs.raw`, `logs.normalized`, `logs.dead-letter`, `alerts`, `audit`.
- Stateless normalization/enrichment consumers.
- OpenSearch hot indices plus raw object-storage archive.
- Index lifecycle, snapshots, restore drills, and capacity alerts.

### Phase 3 — detection engineering

- Sigma rule repository in Git.
- Rule compiler/query executor.
- Threshold and temporal correlation rules.
- Suppression, allowlists, deduplication, and maintenance windows.
- Threat-intelligence enrichment and asset criticality.
- Detection unit tests and replay testing.

### Phase 4 — SOC operations

- Investigation timeline, evidence attachments, analyst comments, ownership, SLA timers, escalation, and incident playbooks.
- SSO, MFA, tenant isolation, immutable audit trail, and field-level access control.
- Jira/ServiceNow/PagerDuty/Slack/Teams integrations.
- Human approval before active containment.

### Phase 5 — scale and resilience

- Multi-node Kafka and OpenSearch.
- Multi-zone deployment and backups.
- Horizontal autoscaling for consumers and API.
- Load tests using realistic events per second and retention requirements.
- Monitoring for lag, dropped logs, parsing failures, index health, search latency, and workflow failure.

Review [docs/PRODUCTION_CHECKLIST.md](docs/PRODUCTION_CHECKLIST.md) and [docs/production-schema.sql](docs/production-schema.sql).

## 13. Important security boundaries

- Do not expose the demo API publicly.
- Change `demo-key` before connecting any real source.
- Use HTTPS/mTLS and private networking.
- Add rate limits and payload-size controls.
- Validate event schemas.
- Redact secrets and personal data.
- Keep n8n credentials in its credential store.
- Do not automatically block IPs, disable users, kill processes, or isolate machines without tested safeguards and human approval.
- Define retention and privacy rules with your company before storing employee/customer logs.

## 14. Portfolio explanation

A concise way to present this project:

> Built a real-time SIEM log-analysis platform using React, Node.js, WebSockets, structured log normalization, rule-based detections, MITRE-aligned alerting, n8n incident automation, and scheduled security reporting, with an upgrade path to Fluent Bit, Kafka, OpenSearch, PostgreSQL, and Sigma rules.
