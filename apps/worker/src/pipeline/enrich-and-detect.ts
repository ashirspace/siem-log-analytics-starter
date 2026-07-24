import { createHash } from 'node:crypto';
import { schema, type Database } from '@siem/database';
import type { BrokerProvider } from '@siem/broker';
import { subjects } from '@siem/broker';
import type { Logger } from '@siem/logger';
import type { CorrelationProvider } from '@siem/correlation';
import {
  AssetEnrichmentProvider,
  UserEnrichmentProvider,
  type ThreatIntelLookup
} from '@siem/enrichment';
import { calculateRiskScore, DetectionEngine, type DetectionContext, type StoredEvent } from '@siem/detection-engine';
import { and, eq } from 'drizzle-orm';
import type { OnEventStored } from './consumer.js';
import { alertsCreatedTotal, detectionDuration } from '../metrics.js';

export interface EnrichAndDetectDeps {
  db: Database;
  broker: BrokerProvider;
  streamPrefix: string;
  logger: Logger;
  correlation: CorrelationProvider;
  assets: AssetEnrichmentProvider;
  users: UserEnrichmentProvider;
  threatIntel: ThreatIntelLookup;
  engine: DetectionEngine;
  ruleIdByKey: Map<string, string>;
}

/** Best-effort: creates/refreshes a `sources` row so source-silence checks (spec §14 rule 20)
 * have real lastEventAt data without requiring separate admin source registration yet. */
async function touchSource(db: Database, tenantUuid: string, name: string, sourceType: string, integration: string | null): Promise<void> {
  const now = new Date();
  await db
    .insert(schema.sources)
    .values({ tenantId: tenantUuid, name, sourceType, integration, lastEventAt: now })
    .onDuplicateKeyUpdate({ set: { sourceType, integration, lastEventAt: now } });
}

export function createEnrichAndDetectHandler(deps: EnrichAndDetectDeps): OnEventStored {
  const subjectNames = subjects(deps.streamPrefix);

  return async (eventRow, event, tenantUuid) => {
    await touchSource(deps.db, tenantUuid, event.source, event.sourceType, event.integration ?? null).catch((error) =>
      deps.logger.warn({ err: error }, 'Failed to update source heartbeat (non-fatal)')
    );

    const assetByHost = deps.assets.lookupByHostname(event.host.name);
    const assetByIp = event.network.sourceIp ? deps.assets.lookupByIp(event.network.sourceIp) : undefined;
    const asset = assetByHost ?? assetByIp;
    const user = deps.users.lookup(event.user.name, event.user.domain);

    const sourceIpThreat = event.network.sourceIp ? await deps.threatIntel.ip(event.network.sourceIp) : [];
    const destinationIpThreat = event.network.destinationIp ? await deps.threatIntel.ip(event.network.destinationIp) : [];
    const maxThreatConfidence = Math.max(0, ...[...sourceIpThreat, ...destinationIpThreat].map((match) => match.confidence));

    const baseRiskScore = calculateRiskScore({
      severity: event.event.severity,
      assetCriticality: asset?.criticality,
      privilegedUser: user?.privileged ?? event.user.privileged,
      maxThreatConfidence,
      publicFacing: asset?.publicFacing,
      relatedEventCount: 1,
      detectionConfidence: 70
    });
    const threatMatches = [...sourceIpThreat, ...destinationIpThreat];
    const enrichedEvent = {
      ...event,
      host: {
        ...event.host,
        criticality: asset?.criticality ?? event.host.criticality,
        owner: asset?.owner ?? event.host.owner,
        businessService: asset?.businessService ?? event.host.businessService,
        publicFacing: asset?.publicFacing ?? event.host.publicFacing
      },
      user: {
        ...event.user,
        department: user?.department ?? event.user.department,
        role: user?.role ?? event.user.role,
        privileged: user?.privileged ?? event.user.privileged,
        accountStatus: user?.accountStatus ?? event.user.accountStatus
      },
      event: { ...event.event, riskScore: baseRiskScore },
      threat: {
        reputation: maxThreatConfidence >= 80 ? 'malicious' as const
          : maxThreatConfidence >= 50 ? 'suspicious' as const
          : event.threat.reputation,
        confidence: Math.max(event.threat.confidence, maxThreatConfidence),
        matches: [
          ...event.threat.matches,
          ...threatMatches.map((match) => `${match.source}:${match.category}:${match.indicator}`)
        ]
      }
    };
    await deps.db
      .update(schema.events)
      .set({ riskScore: baseRiskScore, document: enrichedEvent })
      .where(eq(schema.events.id, eventRow.id));

    const detectionEvent: StoredEvent = { ...enrichedEvent, dbId: eventRow.id };
    const context: DetectionContext = {
      db: deps.db,
      tenantUuid,
      correlation: deps.correlation,
      enrichment: { assetByHost, assetByIp, user, sourceIpThreat, destinationIpThreat }
    };

    const detectionStart = process.hrtime.bigint();
    const fired = await deps.engine.evaluate(detectionEvent, context);
    detectionDuration.observe(Number(process.hrtime.bigint() - detectionStart) / 1e9);

    const completedClaims = new Set<string>();
    try {
      for (const { detection, rule } of fired) {
        const ruleDbId = deps.ruleIdByKey.get(rule.id);
        if (!ruleDbId) {
          deps.logger.warn({ ruleId: rule.id }, 'Rule fired but has no synced database row; skipping alert creation');
          await deps.correlation.releaseSuppression(tenantUuid, detection.dedupeKey);
          completedClaims.add(detection.dedupeKey);
          continue;
        }

        const alertRiskScore = calculateRiskScore({
          severity: rule.severity,
          assetCriticality: asset?.criticality,
          privilegedUser: user?.privileged ?? event.user.privileged,
          maxThreatConfidence,
          publicFacing: asset?.publicFacing,
          relatedEventCount: detection.relatedEventCount,
          detectionConfidence: rule.confidence,
          multiStageCorrelation: detection.multiStageCorrelation
        });
        const detectionIdentity = createHash('sha256')
          .update(JSON.stringify({
            ruleId: rule.id,
            eventIds: [...detection.eventIds].sort(),
            firstSeen: detection.firstSeen,
            lastSeen: detection.lastSeen
          }))
          .digest('hex');

        const insertedIds = await deps.db
          .insert(schema.alerts)
          .values({
            tenantId: tenantUuid,
            ruleId: ruleDbId,
            ruleVersion: rule.version,
            detectionIdentity,
            title: detection.title,
            explanation: detection.explanation,
            severity: rule.severity,
            confidence: rule.confidence,
            riskScore: alertRiskScore,
            status: 'open',
            sourceIp: detection.sourceIp,
            destinationIp: detection.destinationIp,
            userName: detection.userName,
            hostName: detection.hostName,
            firstSeen: new Date(detection.firstSeen),
            lastSeen: new Date(detection.lastSeen),
            eventCount: detection.relatedEventCount,
            mitreTactics: rule.mitreTactics,
            mitreTechniques: rule.mitreTechniques,
            recommendedActions: [rule.recommendedAction],
            dedupeKey: detection.dedupeKey
          })
          .onDuplicateKeyUpdate({ set: { detectionIdentity } })
          .$returningId();

        const [alertRow] = await deps.db
          .select()
          .from(schema.alerts)
          .where(
            and(
              eq(schema.alerts.tenantId, tenantUuid),
              eq(schema.alerts.detectionIdentity, detectionIdentity)
            )
          );
        if (!alertRow) throw new Error(`Alert could not be reloaded for detection ${detectionIdentity}`);

        for (const eventId of detection.eventIds) {
          await deps.db
            .insert(schema.alertEvents)
            .values({ alertId: alertRow.id, eventId })
            .onDuplicateKeyUpdate({ set: { eventId } });
        }
        if (insertedIds.length > 0) {
          await deps.db
            .insert(schema.alertStatusHistory)
            .values({ alertId: alertRow.id, toStatus: 'open', reason: 'Created by detection engine' });
        }

        await deps.broker.publish(subjectNames.alertsCreated, alertRow, { msgId: `alert:${alertRow.id}` });
        completedClaims.add(detection.dedupeKey);
        alertsCreatedTotal.inc({ rule_id: rule.id });
        deps.logger.info(
          { ruleId: rule.id, alertId: alertRow.id, dedupeKey: detection.dedupeKey },
          insertedIds.length > 0 ? 'Alert created' : 'Existing alert recovered and republished'
        );
      }
    } catch (error) {
      await Promise.all(
        fired
          .filter(({ detection }) => !completedClaims.has(detection.dedupeKey))
          .map(({ detection }) =>
            deps.correlation.releaseSuppression(tenantUuid, detection.dedupeKey).catch((releaseError) => {
              deps.logger.error(
                { err: releaseError, dedupeKey: detection.dedupeKey },
                'Failed to release suppression after alert creation failure'
              );
            })
          )
      );
      throw error;
    }
  };
}
