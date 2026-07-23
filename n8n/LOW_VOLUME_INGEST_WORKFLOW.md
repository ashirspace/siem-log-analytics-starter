# n8n Workflow 3 — Low-volume Lab Ingestion Only

Do not use this workflow as the primary collector for production-scale server logs. It is useful for learning, webhooks from small SaaS applications, or a few events per second.

```text
Webhook (Raw Log)
  -> Code (Normalize Schema)
  -> HTTP Request (POST /api/logs)
  -> Respond to Webhook
```

## Webhook

- Method: POST
- Path: `ingest-log`
- Authentication: Header Auth
- Response: Respond to Webhook node

## Code — Normalize Schema

```javascript
const input = $json.body ?? $json;
return {
  json: {
    timestamp: input.timestamp ?? new Date().toISOString(),
    source: input.source ?? input.service ?? input.host ?? 'unknown',
    sourceType: input.sourceType ?? 'application',
    host: input.host,
    service: input.service,
    environment: input.environment ?? 'production',
    severity: input.severity ?? input.level ?? 'info',
    eventType: input.eventType ?? 'application',
    action: input.action,
    outcome: input.outcome ?? 'unknown',
    user: input.user ?? input.username,
    sourceIp: input.sourceIp ?? input.src_ip,
    destinationIp: input.destinationIp ?? input.dest_ip,
    processName: input.processName ?? input.process,
    statusCode: input.statusCode ?? input.status,
    url: input.url,
    message: input.message ?? input.log ?? JSON.stringify(input),
    tags: [...(input.tags ?? []), 'n8n-ingest']
  }
};
```

## HTTP Request

- Method: POST
- URL: `http://host.docker.internal:4000/api/logs`
- Header: `X-API-Key: {{$env.SIEM_INGEST_API_KEY}}`
- Body: `={{ $json }}`
- Content type: JSON

## Respond

```json
{
  "accepted": true,
  "eventId": "={{ $json.event.id }}"
}
```
