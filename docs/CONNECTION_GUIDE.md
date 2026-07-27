# Connection guide

1. Sign in and open **Sources**.
2. Enter a recognizable name and choose Application JSON, Nginx, Linux, Windows, or
   Custom HTTP.
3. Create the source and immediately copy the one-time key.
4. Put the key in a root/service-readable secret environment file, never in source code.
5. Use the displayed curl command or download the Fluent Bit configuration.
6. Click **Test** after sending an event.

The endpoint is:

```text
POST https://<siem-host>/api/v1/logs
Content-Type: application/json
X-API-Key: abp_siem_<prefix>_<secret>
```

Bulk clients use `/api/v1/logs/bulk`. A `202` response means SNS accepted the event for
filtered SQS delivery. Retry 429 and 5xx responses with capped exponential backoff. Do not retry 400,
401, 403, 413, or 415 until the request/configuration is corrected.

Collector templates are under `collectors/`. They enable TLS verification, persistent
filesystem buffering, unlimited retry within a 1 GB local cap, and restart-safe offsets.
