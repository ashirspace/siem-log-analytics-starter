import type { BrokerProvider, MessageHandler } from '@siem/broker';
import { subjects } from '@siem/broker';
import { getDb, schema } from '@siem/database';
import { defaultParserRegistry, ParseError, type ParserRegistry } from '@siem/parsers';
import { normalizeToCanonicalEvent } from '@siem/normalization';
import { redactObject } from '@siem/redaction';
import type { ArchiveProvider } from '@siem/archive';
import type { Logger } from '@siem/logger';
import type { CanonicalEvent } from '@siem/event-schema';
import type { GeoIpProvider } from '@siem/enrichment';
import { and, eq } from 'drizzle-orm';
import { ZodError } from 'zod';
import { resolveTenantUuid } from './tenant.js';
import type { RawLogMessage } from './raw-message.js';
import { deadLetterTotal, eventsProcessedTotal, parserFailuresTotal } from '../metrics.js';

export type StoredEventRow = typeof schema.events.$inferSelect;
export type OnEventStored = (eventRow: StoredEventRow, event: CanonicalEvent, tenantUuid: string) => Promise<void>;

export interface PipelineDeps {
  broker: BrokerProvider;
  archive: ArchiveProvider;
  streamPrefix: string;
  logger: Logger;
  geoIp?: GeoIpProvider;
  registry?: ParserRegistry;
  onEventStored?: OnEventStored;
  eventRetentionHours?: number;
  deadLetterRetentionDays?: number;
}

function isRawLogMessage(value: unknown): value is RawLogMessage {
  if (!value || typeof value !== 'object') return false;
  const record = value as Record<string, unknown>;
  return typeof record.source === 'string' && typeof record.sourceType === 'string' && 'payload' in record;
}

/**
 * The `WORKER_MODE=pipeline` consumer: parse -> normalize -> redact -> archive -> store ->
 * publish normalized, per spec §2/§8. Errors are classified so a permanently-bad payload
 * (fails to parse, fails schema validation) is routed to the dead-letter subject/table
 * immediately instead of being retried forever, while a transient failure (DB/disk hiccup) is
 * rethrown so the broker's bounded-retry/backoff takes over (spec §8).
 */
export function createPipelineHandler(deps: PipelineDeps): MessageHandler {
  const db = getDb();
  const registry = deps.registry ?? defaultParserRegistry;
  const subjectNames = subjects(deps.streamPrefix);

  async function deadLetter(stage: string, reason: string, payload: unknown, deliveryCount: number): Promise<void> {
    deadLetterTotal.inc({ stage });
    deps.logger.warn({ stage, reason, deliveryCount }, 'Routing message to dead letter');
    try {
      const tenantUuid = await resolveTenantUuid(db, 'default');
      await db.insert(schema.deadLetterEvents).values({
        tenantId: tenantUuid,
        sourceId: isRawLogMessage(payload) ? payload.sourceId : null,
        sourceName: isRawLogMessage(payload) ? payload.source : null,
        stage,
        reason,
        payload: payload as object,
        deliveryAttempts: deliveryCount,
        expiresAt: new Date(Date.now() + (deps.deadLetterRetentionDays ?? 7) * 86_400_000)
      });
    } catch (error) {
      deps.logger.error({ err: error }, 'Failed to persist dead-letter record');
    }
    try {
      await deps.broker.publish(subjectNames.logsDeadLetter, { stage, reason, payload });
    } catch (error) {
      deps.logger.error({ err: error }, 'Failed to publish dead-letter event');
    }
  }

  return async function handleRawMessage(data: unknown, meta: { subject: string; deliveryCount: number }): Promise<void> {
    if (!isRawLogMessage(data)) {
      await deadLetter('validate', 'Message is missing required source/sourceType/payload fields', data, meta.deliveryCount);
      return;
    }
    const message = data;

    let parseOutcome;
    try {
      parseOutcome = registry.parse(
        message.payload,
        { source: message.source, sourceType: message.sourceType, integration: message.integration },
        message.parserOverride
      );
    } catch (error) {
      parserFailuresTotal.inc();
      const reason = error instanceof ParseError ? error.message : 'Unknown parser error';
      await deadLetter('parse', reason, message, meta.deliveryCount);
      return;
    }

    const tenantLogicalName = message.tenantId ?? 'default';
    let tenantUuid: string;
    try {
      tenantUuid = await resolveTenantUuid(db, tenantLogicalName);
    } catch (error) {
      // Unknown tenant is permanent for this payload, not a transient infra failure.
      await deadLetter('tenant-resolution', error instanceof Error ? error.message : 'Unknown tenant', message, meta.deliveryCount);
      return;
    }

    let canonicalEvent: CanonicalEvent;
    try {
      canonicalEvent = normalizeToCanonicalEvent(parseOutcome.fields, {
        tenantId: tenantLogicalName,
        source: message.source,
        sourceType: parseOutcome.fields.sourceType ?? message.sourceType,
        collector: message.collector,
        integration: message.integration,
        parserName: parseOutcome.parserName,
        parserVersion: parseOutcome.parserVersion
      });
    } catch (error) {
      const reason = error instanceof ZodError ? JSON.stringify(error.issues) : 'Normalization failed';
      await deadLetter('normalize', reason, message, meta.deliveryCount);
      return;
    }

    const sourceIp = canonicalEvent.network.sourceIp;
    if (sourceIp && deps.geoIp) {
      const existingGeo = canonicalEvent.geo;
      const needsGeo = !existingGeo.country || !existingGeo.region || !existingGeo.city;
      if (needsGeo) {
        try {
          const located = await deps.geoIp.lookup(sourceIp);
          if (located) {
            canonicalEvent = {
              ...canonicalEvent,
              geo: {
                country: existingGeo.country ?? located.country,
                region: existingGeo.region ?? located.region,
                city: existingGeo.city ?? located.city,
                latitude: existingGeo.latitude ?? located.latitude,
                longitude: existingGeo.longitude ?? located.longitude,
                accuracyRadiusKm: existingGeo.accuracyRadiusKm ?? located.accuracyRadiusKm
              }
            };
          }
        } catch (error) {
          // GeoIP is optional enrichment. Never drop an otherwise valid security event because
          // the local database is unavailable or has no record for this address.
          deps.logger.warn(
            { err: error, sourceIp, eventId: canonicalEvent.id },
            'GeoIP lookup failed; continuing without approximate region'
          );
        }
      }
    }

    const redactResult = redactObject(canonicalEvent);
    const redactedEvent = {
      ...redactResult.value,
      security: { redacted: redactResult.redacted, redactedFields: redactResult.redactedFields }
    };

    // Everything below this line is infrastructure I/O — a failure here is transient and
    // rethrown so JetStream retries. ARCHIVE_PROVIDER=none is the production default.
    const archiveResult = await deps.archive.writeEvent(
      redactedEvent.tenantId,
      redactedEvent.sourceType,
      new Date(redactedEvent.timestamp),
      redactedEvent
    );

    // The dedup claim and event insert share one transaction. If the event insert fails, the
    // claim rolls back so JetStream redelivery can try again instead of losing the event.
    try {
      await db.transaction(async (tx) => {
        await tx.insert(schema.eventDedup).values({
          fingerprint: redactedEvent.fingerprint,
          sourceId: message.sourceId ?? message.source,
          expiresAt: new Date(Date.now() + ((deps.eventRetentionHours ?? 72) + 6) * 3_600_000)
        });
        await tx
        .insert(schema.events)
        .values({
          id: redactedEvent.id,
          tenantId: tenantUuid,
          sourceId: message.sourceId,
          fingerprint: redactedEvent.fingerprint,
          schemaVersion: redactedEvent.schemaVersion,
          timestamp: new Date(redactedEvent.timestamp),
          receivedAt: new Date(redactedEvent.receivedAt),
          processedAt: redactedEvent.processedAt ? new Date(redactedEvent.processedAt) : null,
          detectionCompletedAt: null,
          source: redactedEvent.source,
          sourceType: redactedEvent.sourceType,
          collector: redactedEvent.collector,
          integration: redactedEvent.integration,
          parserName: redactedEvent.parser.name,
          parserVersion: redactedEvent.parser.version,
          hostName: redactedEvent.host.name,
          hostIp: redactedEvent.host.ip[0] ?? null,
          userName: redactedEvent.user.name,
          userDomain: redactedEvent.user.domain,
          sourceIp: redactedEvent.network.sourceIp,
          destinationIp: redactedEvent.network.destinationIp,
          eventCategory: redactedEvent.event.category,
          eventType: redactedEvent.event.type,
          eventAction: redactedEvent.event.action,
          eventOutcome: redactedEvent.event.outcome,
          eventCode: redactedEvent.event.code,
          severity: redactedEvent.event.severity,
          riskScore: redactedEvent.event.riskScore,
          httpStatusCode: redactedEvent.http.statusCode,
          httpMethod: redactedEvent.http.method,
          message: redactedEvent.message,
          rawMessage: redactedEvent.rawMessage,
          redacted: redactedEvent.security.redacted,
          redactedFields: redactedEvent.security.redactedFields,
          archivePath: archiveResult.path,
          document: redactedEvent,
          tags: redactedEvent.tags,
          createdAt: new Date()
        });
      });
    } catch (error) {
      const code = typeof error === 'object' && error && 'code' in error ? String(error.code) : '';
      if (code === 'ER_DUP_ENTRY') {
        deps.logger.debug({ fingerprint: redactedEvent.fingerprint }, 'Duplicate event suppressed');
        return;
      }
      throw error;
    }

    await deps.broker.publish(subjectNames.logsNormalized, redactedEvent, { msgId: redactedEvent.fingerprint });

    eventsProcessedTotal.inc();
    deps.logger.debug({ eventId: redactedEvent.id, subject: meta.subject }, 'Event processed through pipeline');

    // MySQL does not return inserted rows. Reload by the unique tenant/fingerprint pair.
    // Detection completion is persisted separately from storage so a transient enrichment,
    // rule-engine, alert-write, or broker failure causes NATS redelivery instead of an acked
    // event that was never investigated.
    const [storedEvent] = await db
      .select()
      .from(schema.events)
      .where(and(eq(schema.events.tenantId, tenantUuid), eq(schema.events.fingerprint, redactedEvent.fingerprint)));
    if (!storedEvent) throw new Error(`Stored event could not be reloaded: ${redactedEvent.fingerprint}`);
    if (!storedEvent.detectionCompletedAt && deps.onEventStored) {
      const eventForDetection = storedEvent.document as CanonicalEvent;
      await deps.onEventStored(storedEvent, eventForDetection, tenantUuid);
      await db
        .update(schema.events)
        .set({ detectionCompletedAt: new Date() })
        .where(
          and(
            eq(schema.events.id, storedEvent.id),
            eq(schema.events.tenantId, tenantUuid)
          )
        );
    }
  };
}
