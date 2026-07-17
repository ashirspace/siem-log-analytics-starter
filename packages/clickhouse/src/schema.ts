import type { ClickHouseClient } from '@clickhouse/client';

/**
 * Optional `analytics`-profile high-volume event store (spec §13: "Add a ClickHouse
 * event-store adapter for high-volume analytics"). Columnar schema mirroring the subset of
 * `packages/database`'s `events` table that analytics queries actually need — ClickHouse is
 * not a transactional store, so alert/incident/user/rule tables stay in Postgres regardless of
 * which `EVENT_STORE_PROVIDER` is active.
 */
const CREATE_EVENTS_TABLE = `
CREATE TABLE IF NOT EXISTS events (
  id String,
  tenant_id String,
  fingerprint String,
  timestamp DateTime64(3),
  source String,
  source_type String,
  host_name String,
  user_name String,
  source_ip String,
  destination_ip String,
  event_type String,
  event_outcome String,
  event_code String,
  severity String,
  risk_score Int32,
  http_status_code Nullable(Int32),
  message String,
  document String
) ENGINE = MergeTree()
ORDER BY (tenant_id, timestamp)
`;

export async function migrateClickHouse(client: ClickHouseClient): Promise<void> {
  await client.command({ query: CREATE_EVENTS_TABLE });
}
