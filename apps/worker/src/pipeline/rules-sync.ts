import { schema, type Database } from '@siem/database';
import type { RuleMetadata } from '@siem/detection-engine';
import { and, eq } from 'drizzle-orm';

/**
 * Upserts every detection-engine rule's metadata into the `rules` table so alerts can carry a
 * real foreign key (`alerts.rule_id`), and returns a ruleKey -> MySQL UUID map for the
 * pipeline to use when creating alerts. Rules are never implicitly deleted here even if
 * removed from the codebase — that is an explicit admin action (spec §17: rule changes go
 * through versioning/approval, not silent deletion).
 */
export async function syncRulesToDatabase(db: Database, tenantUuid: string, rules: RuleMetadata[]): Promise<Map<string, string>> {
  const ruleIdByKey = new Map<string, string>();

  for (const metadata of rules) {
    const [existing] = await db
      .select()
      .from(schema.rules)
      .where(and(eq(schema.rules.tenantId, tenantUuid), eq(schema.rules.ruleKey, metadata.id)));

    if (existing) {
      await db
        .update(schema.rules)
        .set({
          name: metadata.name,
          description: metadata.description,
          ruleType: metadata.ruleType,
          severity: metadata.severity,
          confidence: metadata.confidence,
          currentVersion: metadata.version,
          mitreTactics: metadata.mitreTactics,
          mitreTechniques: metadata.mitreTechniques,
          requiredDataSources: metadata.requiredDataSources,
          groupingFields: metadata.groupingFields,
          timeWindowSeconds: metadata.timeWindowSeconds,
          suppressionWindowSeconds: metadata.suppressionWindowSeconds,
          falsePositiveGuidance: metadata.falsePositiveGuidance,
          recommendedAction: metadata.recommendedAction,
          updatedAt: new Date()
        })
        .where(eq(schema.rules.id, existing.id));
      ruleIdByKey.set(metadata.id, existing.id);
      continue;
    }

    const [insertedId] = await db
      .insert(schema.rules)
      .values({
        tenantId: tenantUuid,
        ruleKey: metadata.id,
        name: metadata.name,
        description: metadata.description,
        ruleType: metadata.ruleType,
        severity: metadata.severity,
        confidence: metadata.confidence,
        currentVersion: metadata.version,
        mitreTactics: metadata.mitreTactics,
        mitreTechniques: metadata.mitreTechniques,
        requiredDataSources: metadata.requiredDataSources,
        groupingFields: metadata.groupingFields,
        timeWindowSeconds: metadata.timeWindowSeconds,
        suppressionWindowSeconds: metadata.suppressionWindowSeconds,
        falsePositiveGuidance: metadata.falsePositiveGuidance,
        recommendedAction: metadata.recommendedAction
      })
      .$returningId();
    if (!insertedId) throw new Error(`Failed to create database row for rule ${metadata.id}`);
    const [inserted] = await db.select().from(schema.rules).where(eq(schema.rules.id, insertedId.id));

    if (inserted) ruleIdByKey.set(metadata.id, inserted.id);
  }

  return ruleIdByKey;
}
