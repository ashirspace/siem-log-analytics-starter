import { createClient, type ClickHouseClient } from '@clickhouse/client';

export function createClickHouseClient(url: string): ClickHouseClient {
  return createClient({ url });
}

export type { ClickHouseClient };
