import { schema, type Database } from '@siem/database';
import type { BrokerProvider } from '@siem/broker';
import { subjects } from '@siem/broker';
import type { Logger } from '@siem/logger';
import type { CorrelationProvider } from '@siem/correlation';
import {
  AssetEnrichmentProvider,
  UserEnrichmentProvider,
  type GeoIpProvider,
  type ThreatIntelLookup
} from '@siem/enrichment';
import {
  calculateRiskScore,
  classifyRiskScore,
  DetectionEngine,
  type DetectionContext,
  type RiskScoringConfiguration,
  type StoredEvent
} from '@siem/detection-engine';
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
  geoIp: GeoIpProvider;
  engine: DetectionEngine;
  ruleIdByKey: Map<string, string>;
  riskConfig: RiskScoringConfiguration;
}

/** Best-effort: creates/refreshes a `sources` row so source-silence checks (spec §14 rule 20)
 * have real lastEventAt data without requiring separate admin source registration yet. */
async function touchSource(db: Database, tenantUuid: string, name: string, sourceType: string, integration: string | null): Promise<void> {
  const [existing] = await db
    .select()
    .from(schema.sources)
    .where(and(eq(schema.sources.tenantId, tenantUuid), eq(schema.sources.name, name)));
  if (existing) {
    await db.update(schema.sources).set({ lastEventAt: new Date() }).where(eq(schema.sources.id, existing.id));
  } else {
    await db.insert(schema.sources).values({ tenantId: tenantUuid, name, sourceType, integration, lastEventAt: new Date() });
  }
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

    const baseRiskScore = calculateRiskScore(
      {
        severity: event.event.severity,
        assetCriticality: asset?.criticality,
        privilegedUser: user?.privileged ?? event.user.privileged,
        maxThreatConfidence,
        publicFacing: asset?.publicFacing,
        relatedEventCount: 1,
        detectionConfidence: 100
      },
      deps.riskConfig
    );
    const scoredEvent = { ...event, event: { ...event.event, riskScore: baseRiskScore } };
    await deps.db
      .update(schema.events)
      .set({ riskScore: baseRiskScore, document: scoredEvent })
      .where(eq(schema.events.id, eventRow.id));

    const detectionEvent: StoredEvent = { ...scoredEvent, dbId: eventRow.id };
    const context: DetectionContext = {
      db: deps.db,
      tenantUuid,
      correlation: deps.correlation,
      enrichment: { assetByHost, assetByIp, user, sourceIpThreat, destinationIpThreat }
    };

    const detectionStart = process.hrtime.bigint();
    const fired = await deps.engine.evaluate(detectionEvent, context);
    detectionDuration.observe(Number(process.hrtime.bigint() - detectionStart) / 1e9);

    for (const { detection, rule } of fired) {
      const ruleDbId = deps.ruleIdByKey.get(rule.id);
      if (!ruleDbId) {
        deps.logger.warn({ ruleId: rule.id }, 'Rule fired but has no synced database row; skipping alert creation');
        continue;
      }

      const alertRiskScore = calculateRiskScore(
        {
          severity: rule.severity,
          assetCriticality: asset?.criticality,
          privilegedUser: user?.privileged ?? event.user.privileged,
          maxThreatConfidence,
          publicFacing: asset?.publicFacing,
          relatedEventCount: detection.relatedEventCount,
          detectionConfidence: rule.confidence,
          multiStageCorrelation: detection.multiStageCorrelation,
          ruleRiskWeight: rule.riskWeight
        },
        deps.riskConfig
      );
      const classification = classifyRiskScore(alertRiskScore, deps.riskConfig);
      if (!classification.createAlert) {
        deps.logger.debug(
          { ruleId: rule.id, eventId: eventRow.id, riskScore: alertRiskScore, classification: classification.name },
          'Detection retained as a scored event without creating an alert'
        );
        continue;
      }

      const [alertId] = await deps.db
        .insert(schema.alerts)
        .values({
          tenantId: tenantUuid,
          ruleId: ruleDbId,
          ruleVersion: rule.version,
          title: detection.title,
          explanation: detection.explanation,
          severity: classification.alertSeverity,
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
        .$returningId();
      if (!alertId) continue;
      const [alertRow] = await deps.db.select().from(schema.alerts).where(eq(schema.alerts.id, alertId.id));

      if (!alertRow) continue;

      for (const eventId of detection.eventIds) {
        await deps.db.insert(schema.alertEvents).values({ alertId: alertRow.id, eventId });
      }
      await deps.db.insert(schema.alertStatusHistory).values({ alertId: alertRow.id, toStatus: 'open', reason: 'Created by detection engine' });

      await deps.broker.publish(subjectNames.alertsCreated, {
        ...alertRow,
        classification: classification.name,
        sourceEvent: {
          id: eventRow.id,
          source: scoredEvent.source,
          sourceType: scoredEvent.sourceType,
          timestamp: scoredEvent.timestamp,
          requestId: scoredEvent.requestId,
          riskScore: scoredEvent.event.riskScore
        },
        rule: {
          id: rule.id,
          version: rule.version,
          severity: rule.severity,
          confidence: rule.confidence,
          riskWeight: rule.riskWeight
        }
      });
      alertsCreatedTotal.inc({ rule_id: rule.id });
      deps.logger.info(
        { ruleId: rule.id, alertId: alertRow.id, riskScore: alertRiskScore, classification: classification.name, dedupeKey: detection.dedupeKey },
        'Alert created'
      );
    }
  };
}
