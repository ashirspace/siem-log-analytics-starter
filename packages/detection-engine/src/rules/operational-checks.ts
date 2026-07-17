import type { Database } from '@siem/database';
import { schema } from '@siem/database';
import { and, eq, isNotNull, lt } from 'drizzle-orm';
import type { CorrelationProvider } from '@siem/correlation';
import type { RuleMetadata } from '../types.js';

export interface OperationalDetection {
  ruleId: string;
  title: string;
  explanation: string;
  dedupeKey: string;
  hostName?: string;
}

/**
 * Source-silence and collector-disconnection are not per-event rules — nothing "happens" to
 * trigger them, absence is the signal — so they run on a schedule (see apps/worker's
 * setInterval sweep) rather than through the per-event DetectionEngine.
 */
export const SOURCE_SILENCE_RULE_ID = 'SOURCE-SILENCE-001';
export const COLLECTOR_DISCONNECTED_RULE_ID = 'COLLECTOR-DISCONNECTED-001';

/** RuleMetadata for the two operational checks, so they can be synced into the `rules` table
 * (apps/worker/src/pipeline/rules-sync.ts) exactly like per-event rules, even though they have
 * no `evaluate()` function of their own. */
export const operationalRuleMetadata: RuleMetadata[] = [
  {
    id: SOURCE_SILENCE_RULE_ID,
    version: 1,
    name: 'Log Source Silent',
    description: 'A registered log source has not sent an event within its configured silence threshold.',
    ruleType: 'threshold',
    severity: 'medium',
    confidence: 90,
    requiredDataSources: ['any'],
    mitreTactics: [],
    mitreTechniques: [],
    groupingFields: ['source'],
    suppressionWindowSeconds: 3600,
    falsePositiveGuidance: 'Scheduled maintenance windows or a genuinely idle source can cause this; check for planned downtime first.',
    recommendedAction: 'Verify the collector/agent for this source is running and can reach the ingestion API.'
  },
  {
    id: COLLECTOR_DISCONNECTED_RULE_ID,
    version: 1,
    name: 'Collector Disconnected',
    description: 'A registered collector has not sent a heartbeat within the expected interval.',
    ruleType: 'threshold',
    severity: 'medium',
    confidence: 90,
    requiredDataSources: ['any'],
    mitreTactics: [],
    mitreTechniques: [],
    groupingFields: ['collector'],
    suppressionWindowSeconds: 3600,
    falsePositiveGuidance: 'A collector restart or network blip can cause a brief false alarm; confirm it recovers on its own shortly after.',
    recommendedAction: 'Check the collector host/process and restart it if it has crashed.'
  }
];

export async function checkSourceSilence(
  db: Database,
  correlation: CorrelationProvider,
  tenantUuid: string
): Promise<OperationalDetection[]> {
  const sources = await db.select().from(schema.sources).where(eq(schema.sources.tenantId, tenantUuid));
  const detections: OperationalDetection[] = [];

  for (const source of sources) {
    if (!source.lastEventAt) continue;
    const silentForMs = Date.now() - source.lastEventAt.getTime();
    const thresholdMs = source.silenceThresholdMinutes * 60 * 1000;
    if (silentForMs < thresholdMs) continue;

    const dedupeKey = `${SOURCE_SILENCE_RULE_ID}:${source.id}`;
    if (await correlation.isSuppressed(tenantUuid, dedupeKey)) continue;
    await correlation.recordFire(tenantUuid, dedupeKey, 3600);

    detections.push({
      ruleId: SOURCE_SILENCE_RULE_ID,
      title: 'Log Source Silent',
      explanation: `Source "${source.name}" has not sent an event in over ${source.silenceThresholdMinutes} minutes.`,
      dedupeKey
    });
  }

  return detections;
}

export async function checkCollectorDisconnected(
  db: Database,
  correlation: CorrelationProvider,
  tenantUuid: string,
  disconnectedThresholdMinutes = 10
): Promise<OperationalDetection[]> {
  const cutoff = new Date(Date.now() - disconnectedThresholdMinutes * 60 * 1000);
  const collectors = await db
    .select()
    .from(schema.collectors)
    .where(and(eq(schema.collectors.tenantId, tenantUuid), isNotNull(schema.collectors.lastHeartbeatAt), lt(schema.collectors.lastHeartbeatAt, cutoff)));

  const detections: OperationalDetection[] = [];
  for (const collector of collectors) {
    const dedupeKey = `${COLLECTOR_DISCONNECTED_RULE_ID}:${collector.id}`;
    if (await correlation.isSuppressed(tenantUuid, dedupeKey)) continue;
    await correlation.recordFire(tenantUuid, dedupeKey, 3600);

    detections.push({
      ruleId: COLLECTOR_DISCONNECTED_RULE_ID,
      title: 'Collector Disconnected',
      explanation: `Collector "${collector.name}" has not sent a heartbeat in over ${disconnectedThresholdMinutes} minutes.`,
      dedupeKey
    });
  }
  return detections;
}
