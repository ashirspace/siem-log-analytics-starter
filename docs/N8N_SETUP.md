# n8n Automation Setup

n8n is entirely optional — the SIEM works fully with `N8N_ENABLED=false` (the zero-cost
default). This guide covers the `automation` Docker Compose profile, which adds n8n and Mailpit.

## Start the automation profile

```bash
docker compose --profile lite --profile automation up -d
```

- n8n editor: http://localhost:5678
- Mailpit (catches all outbound demo email): http://localhost:8025

## Import the workflows

Five importable workflow files live in `n8n/workflows/`, one per automation defined in the
spec. Each was verified against a real n8n 2.30.7 instance with:

```bash
docker cp n8n/workflows/<file>.json <n8n-container>:/tmp/<file>.json
docker exec <n8n-container> n8n import:workflow --input="/tmp/<file>.json"
```

Or import interactively via the n8n editor: **Workflows → Import from File**.

| File | Purpose |
|---|---|
| `A-critical-alert-triage.json` | Webhook receives a SIEM alert, validates/redacts defensively, creates an internal incident for high/critical severity, emails via Mailpit/SMTP, optionally creates an external ticket (disabled by default), writes an audit record. |
| `B-human-approved-containment.json` | Creates a pending action, notifies the on-call analyst, waits for an approval webhook, and only then calls a **mock** containment adapter — never a live enforcement API. |
| `C-daily-soc-report.json` | Scheduled daily; logs in as a service account, calls `POST /api/v2/reports/generate`, routes to an urgent or routine email depending on whether critical alerts are open. |
| `D-source-silence-check.json` | Scheduled every 15 minutes; reads `/api/v2/sources` and emails if any source is silent. This is an optional *external notification* layer — the worker's own 60-second sweep already creates an internal `SOURCE-SILENCE-001` alert regardless of whether this workflow is active. |
| `E-rule-tuning-approval.json` | Notifies a rule owner of a pending tuning recommendation, waits for approval, and only on approval creates a new rule version and runs replay tests — never modifies a live rule automatically. |

## Required environment variables

Set these in n8n's environment (Docker Compose `environment:` block, or n8n's UI variables
feature) — **never** commit real values into the workflow JSON files themselves:

```env
SIEM_API_BASE_URL=http://api:4000        # internal Docker network hostname, not localhost
SIEM_INGEST_API_KEY=demo-key             # change before any real deployment
SIEM_SERVICE_EMAIL=admin@example.com     # a seeded/dedicated service account
SIEM_SERVICE_PASSWORD=...                # that account's password
SIEM_SERVICE_TOKEN=...                   # a long-lived access token, if used instead of login
SOC_NOTIFICATION_EMAIL=soc@example.local
SOC_LEAD_EMAIL=soc-lead@example.local
SECURITY_ADMIN_EMAIL=security-admin@example.local
MOCK_CONTAINMENT_ADAPTER_URL=http://mock-adapter.local/containment   # never a real enforcement API
TICKETING_WEBHOOK_URL=                    # leave blank to keep the optional ticket node disabled
```

## Required credentials (configure in the n8n UI, not in JSON)

- **SMTP** — point at Mailpit for local testing (`host: mailpit`, `port: 1025`, no auth). Each
  workflow references a credential named `Mailpit (local SMTP, no auth)` with a placeholder ID
  (`PLACEHOLDER_SMTP_CREDENTIAL_ID`) that you must replace with a credential you create in the
  n8n UI after import — n8n will prompt you to re-select the credential on first open.

## Connecting the SIEM to n8n

Set in the API's environment:

```env
N8N_ALERT_WEBHOOK_URL=http://n8n:5678/webhook/siem-alert
```

The API's `forwardAlertToN8n` (in the original in-memory ingestion path) posts every newly
created alert here best-effort — a failure to reach n8n never blocks or fails ingestion.

## Verified vs. unverified

**Verified**: all five workflow files import cleanly into a real, running n8n 2.30.7 instance
(no schema errors) and were confirmed via `n8n list:workflow`. Mailpit and n8n both start and
respond over HTTP under the `automation` profile.

**Not verified** (documented, not hidden): actually triggering each workflow end-to-end
(webhook → node execution → email delivered to Mailpit) requires configuring the SMTP
credential through the n8n UI first, which is an interactive, one-time setup step outside what
a script can do non-interactively. Treat live execution of each workflow as an unverified,
credential-dependent integration per the project's own rule (do not claim end-to-end automation
works until you've completed that one manual credential step and clicked "Execute Workflow").
