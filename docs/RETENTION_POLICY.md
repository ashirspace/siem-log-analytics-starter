# Retention policy

Ordinary normalized events remain in `events_hot` for 72 hours by default. The table is
range-partitioned on `received_at`; the retention service creates hourly partitions at
least 24 hours ahead and drops partitions whose upper boundary is at or before the
cutoff. Dropping partitions avoids a large row-by-row event delete.

Alerts and `alert_evidence` are not partition children and are never removed by hot-log
retention. Dedup claims expire after the hot window plus six hours. Dead letters default
to seven days. Delivered/failed outbox history defaults to 30 days.

```bash
./scripts/siemctl retention dry-run
./scripts/siemctl retention run
```

Every run writes `retention_history`, including cutoff, partitions, estimated rows, and
errors. A failure also creates a `system.retention.failed` outbox item for n8n.
