# Troubleshooting

| Symptom | Check | Recovery |
|---|---|---|
| Ingestion 401 | Key copied fully, not expired/revoked | Rotate the source key and update collector secret |
| Ingestion 403 | Source enabled | Enable it in Sources |
| Ingestion 429 | Source rate limit, collector burst | Reduce batch rate or raise the source limit |
| Ingestion 413 | Body/batch size | Split batches below configured limits |
| Source disconnected | Fluent Bit service, TLS/DNS, local buffer | Correct collector config, then send a test |
| API not ready | `/health/dependencies` | Recover MySQL, then verify SNS/SQS IAM and endpoints |
| Worker unhealthy | Worker logs and dependency health | `siemctl reconnect` |
| n8n retry/failed | Webhook active and secret equal | Fix workflow; pending rows retry automatically |
| Retention failed | `siemctl retention dry-run` | Correct partition/disk issue, then run |
| Disk above 85% | Docker volumes/logs | Extend disk; verify retention; do not delete volumes blindly |

Normal users receive a request ID instead of internal stack/database errors. Use that ID
to correlate structured API logs.
