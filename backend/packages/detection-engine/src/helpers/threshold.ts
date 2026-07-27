import type { Database } from '@siem/database';
import { schema } from '@siem/database';
import type { Severity } from '@siem/event-schema';
import { and, eq, gte, inArray, sql } from 'drizzle-orm';

export interface ThresholdQuery {
  tenantId: string;
  windowSeconds: number;
  now: Date;
  eventType?: string;
  eventOutcome?: string;
  sourceIp?: string;
  userName?: string;
  destinationIp?: string;
  source?: string;
  sourceType?: string;
  severityIn?: Severity[];
  httpStatusIn?: number[];
  httpStatusGte?: number;
}

export interface ThresholdResult {
  count: number;
  eventIds: string[];
  firstSeen: string;
  lastSeen: string;
}

function buildConditions(query: ThresholdQuery) {
  const windowStart = new Date(query.now.getTime() - query.windowSeconds * 1000);
  const conditions = [eq(schema.events.tenantId, query.tenantId), gte(schema.events.timestamp, windowStart)];
  if (query.eventType) conditions.push(eq(schema.events.eventType, query.eventType));
  if (query.eventOutcome) conditions.push(eq(schema.events.eventOutcome, query.eventOutcome));
  if (query.sourceIp) conditions.push(eq(schema.events.sourceIp, query.sourceIp));
  if (query.userName) conditions.push(eq(schema.events.userName, query.userName));
  if (query.destinationIp) conditions.push(eq(schema.events.destinationIp, query.destinationIp));
  if (query.source) conditions.push(eq(schema.events.source, query.source));
  if (query.sourceType) conditions.push(eq(schema.events.sourceType, query.sourceType));
  if (query.severityIn?.length) conditions.push(inArray(schema.events.severity, query.severityIn));
  if (query.httpStatusIn?.length) conditions.push(inArray(schema.events.httpStatusCode, query.httpStatusIn));
  if (query.httpStatusGte !== undefined) conditions.push(gte(schema.events.httpStatusCode, query.httpStatusGte));
  return conditions;
}

/**
 * True sliding-window count, queried directly against the indexed `events` table rather than
 * maintained in a separate counter (see backend/packages/correlation's module doc for the rationale).
 * Always includes the just-stored current event, since it already satisfies the same filter
 * that produced the count.
 */
export async function countRecentEvents(db: Database, query: ThresholdQuery): Promise<ThresholdResult> {
  const rows = await db
    .select({ id: schema.events.id, timestamp: schema.events.timestamp })
    .from(schema.events)
    .where(and(...buildConditions(query)))
    .orderBy(schema.events.timestamp);

  return {
    count: rows.length,
    eventIds: rows.map((row) => row.id),
    firstSeen: (rows[0]?.timestamp ?? query.now).toISOString(),
    lastSeen: (rows.at(-1)?.timestamp ?? query.now).toISOString()
  };
}

/** Distinct-value count for "one source attacking many users" / "one user attacked from many
 * sources" style rules — counts distinct `countField` values among matching rows. */
export async function countDistinctRecent(
  db: Database,
  query: ThresholdQuery,
  distinctField: 'userName' | 'sourceIp'
): Promise<{ distinctCount: number; eventIds: string[] }> {
  const column = distinctField === 'userName' ? schema.events.userName : schema.events.sourceIp;
  const rows = await db
    .select({ id: schema.events.id, value: column })
    .from(schema.events)
    .where(and(...buildConditions(query), sql`${column} is not null`));

  const distinctValues = new Set(rows.map((row) => row.value));
  return { distinctCount: distinctValues.size, eventIds: rows.map((row) => row.id) };
}
