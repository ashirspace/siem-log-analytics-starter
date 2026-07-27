# Recovery runbook

Start with non-destructive checks:

```bash
sudo ./scripts/siemctl status
sudo ./scripts/siemctl doctor
sudo ./scripts/siemctl logs api
sudo ./scripts/siemctl logs worker
```

Restore dependency order without deleting volumes:

```bash
sudo ./scripts/siemctl reconnect
```

Reconnect starts and waits for MySQL, then NATS, recreates worker/API containers, starts
dashboard/gateway, verifies readiness, and sends an ingestion test when
`SIEM_TEST_API_KEY` is available.

- MySQL failed: check disk space and MySQL logs; do not remove `mysql_data`.
- NATS failed: check NATS logs and volume permissions; do not remove `nats_data`.
- Worker failed: correct the reported parser/config error, then restart worker.
- n8n failed: alerts remain in `automation_outbox` and retry after n8n recovers.
- Retention failed: run dry-run, correct the partition error, then run retention.
- Source disconnected: verify collector service, DNS/TLS, local buffer, key status, and
  source enablement.
