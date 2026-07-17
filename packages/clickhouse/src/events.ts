import type { ClickHouseClient } from '@clickhouse/client';

export interface ClickHouseEventRow {
  id: string;
  tenant_id: string;
  fingerprint: string;
  timestamp: string; // ISO string; ClickHouse client serializes to DateTime64
  source: string;
  source_type: string;
  host_name: string;
  user_name: string;
  source_ip: string;
  destination_ip: string;
  event_type: string;
  event_outcome: string;
  event_code: string;
  severity: string;
  risk_score: number;
  http_status_code: number | null;
  message: string;
  document: string; // JSON-stringified full canonical event, mirroring Postgres's jsonb document column
}

export async function insertEvent(client: ClickHouseClient, row: ClickHouseEventRow): Promise<void> {
  await client.insert({ table: 'events', values: [row], format: 'JSONEachRow' });
}

export async function insertEvents(client: ClickHouseClient, rows: ClickHouseEventRow[]): Promise<void> {
  if (rows.length === 0) return;
  await client.insert({ table: 'events', values: rows, format: 'JSONEachRow' });
}

export async function countEventsSince(client: ClickHouseClient, tenantId: string, sinceIso: string): Promise<number> {
  const result = await client.query({
    query: `SELECT count() AS value FROM events WHERE tenant_id = {tenantId:String} AND timestamp >= {since:DateTime64(3)}`,
    query_params: { tenantId, since: sinceIso },
    format: 'JSONEachRow'
  });
  const rows = await result.json<{ value: string }>();
  return Number(rows[0]?.value ?? 0);
}

export async function topByField(
  client: ClickHouseClient,
  tenantId: string,
  field: 'source_ip' | 'user_name' | 'host_name',
  sinceIso: string,
  limit = 10
): Promise<Array<{ name: string; count: number }>> {
  const result = await client.query({
    query: `SELECT ${field} AS name, count() AS value FROM events WHERE tenant_id = {tenantId:String} AND timestamp >= {since:DateTime64(3)} AND ${field} != '' GROUP BY ${field} ORDER BY value DESC LIMIT {limit:UInt32}`,
    query_params: { tenantId, since: sinceIso, limit },
    format: 'JSONEachRow'
  });
  const rows = await result.json<{ name: string; value: string }>();
  return rows.map((row) => ({ name: row.name, count: Number(row.value) }));
}
