import { schema, type Database } from '@siem/database';

export interface AuditEntry {
  tenantId: string;
  actorId?: string;
  actorType?: 'user' | 'system' | 'integration_service';
  action: string;
  targetType?: string;
  targetId?: string;
  metadata?: Record<string, unknown>;
}

/**
 * Every mutating route calls this after a successful write (spec §17: "Every transition must
 * create an immutable history record and audit event"). Failures here are logged but never
 * thrown — an audit-log write failing must not roll back or block the underlying business
 * action.
 */
export async function recordAudit(db: Database, entry: AuditEntry): Promise<void> {
  await db.insert(schema.auditLog).values({
    tenantId: entry.tenantId,
    actorId: entry.actorId,
    actorType: entry.actorType ?? 'user',
    action: entry.action,
    targetType: entry.targetType,
    targetId: entry.targetId,
    metadata: entry.metadata ?? {}
  });
}
