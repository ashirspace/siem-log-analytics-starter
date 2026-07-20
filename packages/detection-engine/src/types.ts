import type { CanonicalEvent, Severity } from '@siem/event-schema';
import type { Database } from '@siem/database';
import type { CorrelationProvider } from '@siem/correlation';
import type { AssetRecord, ThreatMatch, UserRecord } from '@siem/enrichment';

export type RuleType = 'pattern' | 'threshold' | 'correlation' | 'sigma';

/** Every mandatory field from spec §15 — a rule is never allowed to be UI-only metadata. */
export interface RuleMetadata {
  id: string;
  version: number;
  name: string;
  description: string;
  ruleType: RuleType;
  severity: Severity;
  confidence: number;
  riskWeight?: number;
  requiredDataSources: string[];
  mitreTactics: string[];
  mitreTechniques: string[];
  groupingFields: string[];
  timeWindowSeconds?: number;
  suppressionWindowSeconds: number;
  falsePositiveGuidance: string;
  recommendedAction: string;
}

export interface EnrichmentContext {
  assetByHost?: AssetRecord;
  assetByIp?: AssetRecord;
  user?: UserRecord;
  sourceIpThreat: ThreatMatch[];
  destinationIpThreat: ThreatMatch[];
}

export interface DetectionContext {
  db: Database;
  tenantUuid: string;
  correlation: CorrelationProvider;
  enrichment: EnrichmentContext;
}

export interface StoredEvent extends CanonicalEvent {
  dbId: string;
}

export interface Detection {
  ruleId: string;
  title: string;
  explanation: string;
  eventIds: string[];
  firstSeen: string;
  lastSeen: string;
  relatedEventCount: number;
  sourceIp?: string;
  destinationIp?: string;
  userName?: string;
  hostName?: string;
  dedupeKey: string;
  multiStageCorrelation?: boolean;
}

export interface Rule {
  metadata: RuleMetadata;
  evaluate(event: StoredEvent, context: DetectionContext): Promise<Detection | null>;
}

/**
 * The subset of a rule's tunable knobs an analyst can change through the dashboard's
 * edit/approval workflow without a code deploy — everything else (the actual pattern/threshold/
 * correlation predicate) stays code-defined, which the UI states explicitly rather than
 * pretending a full rule-authoring surface exists. Sourced live from the `rules` Postgres table
 * (packages/database/src/schema/rules.ts), refreshed periodically by the worker so an approved
 * edit takes effect without a restart.
 */
export interface RuleOverride {
  enabled: boolean;
  severity: Severity;
  confidence: number;
  suppressionWindowSeconds: number;
}
