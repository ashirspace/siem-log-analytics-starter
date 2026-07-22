import { readFileSync } from 'node:fs';
import { z } from 'zod';
import { severitySchema, type CanonicalEvent } from '@siem/event-schema';
import { countRecentEvents, type ThresholdQuery } from './helpers/threshold.js';
import type { Detection, Rule, StoredEvent } from './types.js';

const conditionSchema = z.object({
  field: z.string().min(1),
  operator: z.enum(['equals', 'notEquals', 'contains', 'regex', 'in', 'exists', 'gte', 'lte']),
  value: z.union([z.string(), z.number(), z.boolean(), z.array(z.union([z.string(), z.number(), z.boolean()]))]).optional()
});

const matchSchema = z
  .object({
    all: z.array(conditionSchema).optional(),
    any: z.array(conditionSchema).optional()
  })
  .refine((value) => Boolean(value.all?.length || value.any?.length), 'match requires at least one all/any condition');

const declarativeRuleSchema = z.object({
  id: z.string().min(1),
  version: z.number().int().positive(),
  enabled: z.boolean().default(true),
  name: z.string().min(1),
  description: z.string().min(1),
  severity: severitySchema,
  confidence: z.number().int().min(0).max(100),
  riskWeight: z.number().min(0).max(100).optional(),
  requiredDataSources: z.array(z.string()).default([]),
  mitreTactics: z.array(z.string()).default([]),
  mitreTechniques: z.array(z.string()).default([]),
  groupingFields: z.array(z.string()).default([]),
  suppressionWindowSeconds: z.number().int().nonnegative(),
  falsePositiveGuidance: z.string().default(''),
  recommendedAction: z.string().default(''),
  match: matchSchema,
  threshold: z
    .object({
      count: z.number().int().positive(),
      windowSeconds: z.number().int().positive(),
      groupBy: z.array(z.string()).default([])
    })
    .optional(),
  titleTemplate: z.string().min(1),
  explanationTemplate: z.string().min(1)
});

export const declarativeRulesConfigurationSchema = z.object({
  version: z.number().int().positive(),
  rules: z.array(declarativeRuleSchema)
});

export type DeclarativeRuleDefinition = z.infer<typeof declarativeRuleSchema>;

export function getEventField(event: CanonicalEvent, path: string): unknown {
  let current: unknown = event;
  for (const segment of path.split('.')) {
    if (!current || typeof current !== 'object') return undefined;
    current = (current as Record<string, unknown>)[segment];
  }
  return current;
}

function compileRegex(pattern: string): RegExp {
  const insensitive = pattern.startsWith('(?i)');
  return new RegExp(insensitive ? pattern.slice(4) : pattern, insensitive ? 'i' : undefined);
}

function matchesCondition(event: StoredEvent, condition: z.infer<typeof conditionSchema>): boolean {
  const actual = getEventField(event, condition.field);
  const expected = condition.value;
  switch (condition.operator) {
    case 'equals':
      return actual === expected;
    case 'notEquals':
      return actual !== expected;
    case 'contains':
      return String(actual ?? '').toLowerCase().includes(String(expected ?? '').toLowerCase());
    case 'regex':
      return compileRegex(String(expected ?? '')).test(String(actual ?? ''));
    case 'in':
      return Array.isArray(expected) && expected.includes(actual as never);
    case 'exists':
      return expected === false ? actual === undefined || actual === null : actual !== undefined && actual !== null;
    case 'gte':
      return Number(actual) >= Number(expected);
    case 'lte':
      return Number(actual) <= Number(expected);
  }
}

function matchesEvent(event: StoredEvent, match: z.infer<typeof matchSchema>): boolean {
  if (match.all?.some((condition) => !matchesCondition(event, condition))) return false;
  if (match.any?.length && !match.any.some((condition) => matchesCondition(event, condition))) return false;
  return true;
}

function renderTemplate(template: string, event: StoredEvent, variables: Record<string, string | number>): string {
  return template.replace(/\{\{([^}]+)}}/g, (_match, rawKey: string) => {
    const key = rawKey.trim();
    const value = variables[key] ?? getEventField(event, key);
    return value === undefined || value === null || value === '' ? 'unknown' : String(value);
  });
}

type QueryField = Exclude<keyof ThresholdQuery, 'tenantId' | 'windowSeconds' | 'now'>;

const thresholdFieldMap: Record<string, QueryField> = {
  'event.type': 'eventType',
  'event.outcome': 'eventOutcome',
  'network.sourceIp': 'sourceIp',
  'network.destinationIp': 'destinationIp',
  'user.name': 'userName',
  source: 'source',
  sourceType: 'sourceType',
  'event.severity': 'severityIn',
  'http.statusCode': 'httpStatusIn'
};

function buildThresholdQuery(definition: DeclarativeRuleDefinition, event: StoredEvent, tenantUuid: string): ThresholdQuery {
  const query: ThresholdQuery = {
    tenantId: tenantUuid,
    windowSeconds: definition.threshold?.windowSeconds ?? 1,
    now: new Date(event.timestamp)
  };
  const conditions = [...(definition.match.all ?? [])];
  for (const condition of conditions) {
    const target = thresholdFieldMap[condition.field];
    if (!target) continue;
    if (target === 'severityIn' && condition.operator === 'in' && Array.isArray(condition.value)) {
      query.severityIn = condition.value.map(String) as ThresholdQuery['severityIn'];
    } else if (target === 'httpStatusIn' && condition.operator === 'in' && Array.isArray(condition.value)) {
      query.httpStatusIn = condition.value.map(Number);
    } else if (target === 'httpStatusIn' && condition.operator === 'gte') {
      query.httpStatusGte = Number(condition.value);
    } else if (condition.operator === 'equals') {
      (query as unknown as Record<string, unknown>)[target] = condition.value;
    }
  }
  for (const field of definition.threshold?.groupBy ?? []) {
    const target = thresholdFieldMap[field];
    const value = getEventField(event, field);
    if (!target || target === 'severityIn' || target === 'httpStatusIn' || value === undefined || value === null) continue;
    (query as unknown as Record<string, unknown>)[target] = value;
  }
  return query;
}

export function createDeclarativeRule(definition: DeclarativeRuleDefinition): Rule {
  const metadata = {
    id: definition.id,
    version: definition.version,
    name: definition.name,
    description: definition.description,
    ruleType: definition.threshold ? ('threshold' as const) : ('pattern' as const),
    severity: definition.severity,
    confidence: definition.confidence,
    riskWeight: definition.riskWeight,
    requiredDataSources: definition.requiredDataSources,
    mitreTactics: definition.mitreTactics,
    mitreTechniques: definition.mitreTechniques,
    groupingFields: definition.groupingFields,
    timeWindowSeconds: definition.threshold?.windowSeconds,
    suppressionWindowSeconds: definition.suppressionWindowSeconds,
    falsePositiveGuidance: definition.falsePositiveGuidance,
    recommendedAction: definition.recommendedAction
  };

  return {
    metadata,
    async evaluate(event, context): Promise<Detection | null> {
      if (!definition.enabled || !matchesEvent(event, definition.match)) return null;

      let eventIds = [event.dbId];
      let count = 1;
      let firstSeen = event.timestamp;
      let lastSeen = event.timestamp;
      if (definition.threshold) {
        const result = await countRecentEvents(context.db, buildThresholdQuery(definition, event, context.tenantUuid));
        if (result.count < definition.threshold.count) return null;
        ({ eventIds, count, firstSeen, lastSeen } = result);
      }

      const variables = { count, windowSeconds: definition.threshold?.windowSeconds ?? 0 };
      const dedupeValues = (definition.groupingFields.length ? definition.groupingFields : ['source'])
        .map((field) => String(getEventField(event, field) ?? 'unknown'))
        .join(':');

      return {
        ruleId: definition.id,
        title: renderTemplate(definition.titleTemplate, event, variables),
        explanation: renderTemplate(definition.explanationTemplate, event, variables),
        eventIds,
        firstSeen,
        lastSeen,
        relatedEventCount: count,
        sourceIp: event.network.sourceIp ?? undefined,
        destinationIp: event.network.destinationIp ?? undefined,
        userName: event.user.name ?? undefined,
        hostName: event.host.name ?? undefined,
        dedupeKey: `${definition.id}:${dedupeValues}`
      };
    }
  };
}

export function loadDeclarativeRules(path: string): Rule[] {
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'));
  } catch (error) {
    throw new Error(`Unable to read detection rules at ${path}`, { cause: error });
  }
  const result = declarativeRulesConfigurationSchema.safeParse(raw);
  if (!result.success) throw new Error(`Invalid detection rules at ${path}: ${result.error.message}`);
  const ids = new Set<string>();
  for (const rule of result.data.rules) {
    if (ids.has(rule.id)) throw new Error(`Duplicate detection rule id "${rule.id}" in ${path}`);
    ids.add(rule.id);
    for (const condition of [...(rule.match.all ?? []), ...(rule.match.any ?? [])]) {
      if (condition.operator === 'regex') compileRegex(String(condition.value ?? ''));
    }
  }
  return result.data.rules.map(createDeclarativeRule);
}
