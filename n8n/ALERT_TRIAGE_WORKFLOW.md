# n8n Workflow 1 — Real-time Alert Triage

This workflow receives **alerts**, not every raw log. Raw log ingestion stays in Fluent Bit,
the HTTP API, bounded NATS JetStream, and MySQL.

## Connection

Set this in `backend/.env`:

```env
N8N_ALERT_WEBHOOK_URL=http://localhost:5678/webhook/siem-alert
```

Activate the n8n workflow before using the production webhook URL.

## Node-by-node layout

```text
Webhook (SIEM Alert)
  -> Code (Normalize + Redact)
  -> IF (High or Critical?)
       True -> HTTP Request (Create Incident)
            -> Switch (Critical vs High)
                 Critical -> Send Email / Slack / PagerDuty
                 High     -> Send Email / Teams
       False -> Set (Record Only)
  -> MySQL (Write Audit Record)
  -> Respond to Webhook
```

## 1. Webhook — `SIEM Alert`

- Node: **Webhook**
- HTTP Method: `POST`
- Path: `siem-alert`
- Authentication: Header Auth in production
- Response: `Using Respond to Webhook node`

Expected payload:

```json
{
  "alert": {
    "id": "uuid",
    "ruleId": "AUTH-BRUTE-FORCE-001",
    "title": "Possible brute-force authentication attack",
    "description": "7 failed login attempts...",
    "severity": "high",
    "riskScore": 83,
    "sourceIp": "185.220.101.42",
    "user": "admin",
    "host": "auth-01"
  },
  "event": {
    "id": "uuid",
    "timestamp": "2026-07-16T17:30:00.000Z",
    "message": "Failed login..."
  },
  "source": "siem-demo-backend"
}
```

## 2. Code — `Normalize + Redact`

Mode: **Run Once for Each Item**

```javascript
const payload = $json.body ?? $json;
const alert = payload.alert ?? {};
const event = payload.event ?? {};

const redact = (value = '') => String(value)
  .replace(/Bearer\s+[A-Za-z0-9._-]+/gi, 'Bearer [REDACTED]')
  .replace(/(password|passwd|secret|token|api[_-]?key)\s*[=:]\s*[^\s,;]+/gi, '$1=[REDACTED]')
  .replace(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi, '[REDACTED_EMAIL]');

return {
  json: {
    alertId: alert.id,
    ruleId: alert.ruleId,
    title: alert.title ?? 'SIEM alert',
    description: redact(alert.description),
    priority: String(alert.severity ?? 'medium').toLowerCase(),
    riskScore: Number(alert.riskScore ?? 50),
    sourceIp: alert.sourceIp ?? event.sourceIp ?? null,
    user: alert.user ?? event.user ?? null,
    host: alert.host ?? event.host ?? null,
    eventId: event.id ?? null,
    eventTime: event.timestamp ?? new Date().toISOString(),
    safeMessage: redact(event.message),
    mitreTactics: alert.mitreTactics ?? [],
    mitreTechniques: alert.mitreTechniques ?? [],
    receivedAt: new Date().toISOString()
  }
};
```

## 3. IF — `High or Critical?`

- Condition type: Expression / Boolean
- Value:

```javascript
{{ ['high', 'critical'].includes($json.priority) }}
```

- Is true: continue to incident creation and notification.
- Is false: record the alert but do not page anyone.

## 4. HTTP Request — `Create Incident`

- Method: `POST`
- URL when n8n is on your machine: `http://host.docker.internal:4000/api/incidents`
- URL when n8n is not in Docker: `http://localhost:4000/api/incidents`
- Send Body: JSON

```json
{
  "alertId": "={{ $json.alertId }}",
  "title": "={{ $json.title }}",
  "priority": "={{ $json.priority }}",
  "owner": "SOC Queue",
  "notes": "={{ $json.description + '\nSource IP: ' + ($json.sourceIp ?? 'unknown') + '\nMITRE: ' + $json.mitreTechniques.join(', ') }}"
}
```

## 5. Switch — `Notification Route`

- Mode: Rules
- Rule 1 output name: `critical`
  - Value 1: `={{ $json.priority }}`
  - Operation: `equals`
  - Value 2: `critical`
- Rule 2 output name: `high`
  - Same comparison against `high`
- Fallback output: `standard`

## 6A. Send Email — `Critical SOC Alert`

Use SMTP, Gmail OAuth, Microsoft Outlook, or your company mail account.

Subject:

```text
[CRITICAL SIEM] {{ $json.title }} — Risk {{ $json.riskScore }}
```

HTML body:

```html
<h2 style="color:#b91c1c">Critical SIEM Alert</h2>
<p><strong>Rule:</strong> {{ $json.ruleId }}</p>
<p><strong>Risk:</strong> {{ $json.riskScore }}/100</p>
<p><strong>Host:</strong> {{ $json.host ?? 'unknown' }}</p>
<p><strong>User:</strong> {{ $json.user ?? 'unknown' }}</p>
<p><strong>Source IP:</strong> {{ $json.sourceIp ?? 'unknown' }}</p>
<p><strong>Details:</strong> {{ $json.description }}</p>
<p><strong>MITRE:</strong> {{ $json.mitreTechniques.join(', ') }}</p>
```

## 6B. Slack / Teams / PagerDuty

Use the relevant native node or an **HTTP Request** node to your incoming webhook. Send only redacted data. Never send access tokens, passwords, complete request bodies, or customer PII.

Example Slack JSON body:

```json
{
  "text": "🚨 *{{ $json.priority.toUpperCase() }} SIEM Alert*\n*{{ $json.title }}*\nRisk: {{ $json.riskScore }}/100\nHost: {{ $json.host ?? 'unknown' }}\nSource IP: {{ $json.sourceIp ?? 'unknown' }}"
}
```

## 7. MySQL — `Write Alert Audit`

Create the table once:

```sql
CREATE TABLE IF NOT EXISTS alert_audit (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  alert_id VARCHAR(36) NOT NULL,
  rule_id VARCHAR(255) NOT NULL,
  priority VARCHAR(32) NOT NULL,
  risk_score INT,
  source_ip VARCHAR(45),
  host VARCHAR(255),
  user_name VARCHAR(255),
  action_taken VARCHAR(100),
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)
);
```

Insert query:

```sql
INSERT INTO alert_audit
(alert_id, rule_id, priority, risk_score, source_ip, host, user_name, action_taken)
VALUES
(?, ?, ?, ?, NULLIF(?, ''), ?, ?, ?);
```

Query parameters:

```javascript
{{ [
  $json.alertId,
  $json.ruleId,
  $json.priority,
  $json.riskScore,
  $json.sourceIp ?? '',
  $json.host ?? null,
  $json.user ?? null,
  ['high','critical'].includes($json.priority) ? 'incident_created_and_notified' : 'recorded_only'
] }}
```

## 8. Respond to Webhook

- Status Code: `200`
- Body:

```json
{
  "accepted": true,
  "alertId": "={{ $json.alertId }}",
  "processedAt": "={{ $now }}"
}
```

## Production controls

- Add webhook Header Auth or HMAC signature verification.
- Restrict n8n by private network/VPN.
- Store credentials in n8n Credentials, never directly in nodes.
- Add retry with exponential backoff to notification nodes.
- Add alert deduplication so one attack does not send hundreds of messages.
- Add an approval step before automated containment actions such as disabling users or blocking IPs.
