# SIEM Architecture

```mermaid
flowchart LR
  A[Linux / Windows / Apps / Nginx / Cloud] --> B[Fluent Bit / OTel Collectors]
  B --> C[Kafka or Redpanda]
  C --> D[Parser + Normalizer + Enrichment]
  D --> E[OpenSearch Hot Indices]
  D --> F[Object Storage Raw Archive]
  E --> G[Detection Engine: Sigma + Correlation + ML]
  G --> H[Alerts and Incidents]
  H --> I[n8n Automation]
  I --> J[Email / Slack / Teams / PagerDuty / Jira]
  E --> K[Node API]
  H --> K
  K --> L[React SOC Dashboard via REST + WebSocket]
  I --> M[Daily / Weekly Reports]
```

## Component responsibilities

| Component | Responsibility |
|---|---|
| Fluent Bit / OTel | Read local files, system logs, containers, and application telemetry; parse basic formats; buffer during outages. |
| Kafka / Redpanda | Decouple producers and consumers, absorb bursts, preserve ordering within partitions, and allow replay. |
| Normalizer | Convert vendor-specific fields into one canonical schema and enrich with asset, identity, geo, threat-intel, and environment context. |
| OpenSearch | Fast indexed search, aggregation, dashboards, retention, and security analytics. |
| Detection engine | Thresholds, correlation, Sigma rules, anomaly scoring, suppression, and alert creation. |
| Node backend | Authentication, RBAC, alert/case APIs, report APIs, WebSocket stream, and integration boundaries. |
| React frontend | SOC overview, live event explorer, alert queue, investigation timeline, reports, sources, rules, and administration. |
| MySQL | Events, users, roles, rules, alerts/cases metadata, comments, workflow state, and audit records. |
| n8n | Notifications, approvals, ticket creation, report scheduling, enrichment calls, and controlled response actions. |
