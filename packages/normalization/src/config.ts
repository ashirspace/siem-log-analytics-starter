import { readFileSync } from 'node:fs';
import { z } from 'zod';
import { severitySchema } from '@siem/event-schema';

export const normalizationConfigurationSchema = z.object({
  version: z.number().int().positive(),
  schemaVersion: z.string().min(1),
  defaultSeverity: severitySchema,
  severityAliases: z.object({
    informational: z.array(z.string()),
    low: z.array(z.string()),
    medium: z.array(z.string()),
    high: z.array(z.string()),
    critical: z.array(z.string())
  }),
  numericSeverityThresholds: z.array(z.object({ minimum: z.number(), severity: severitySchema })).min(1),
  outcomeAliases: z.object({ success: z.array(z.string()), failure: z.array(z.string()) })
});

export type NormalizationConfiguration = z.infer<typeof normalizationConfigurationSchema>;

export function loadNormalizationConfiguration(path: string): NormalizationConfiguration {
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'));
  } catch (error) {
    throw new Error(`Unable to read normalization configuration at ${path}`, { cause: error });
  }
  const result = normalizationConfigurationSchema.safeParse(raw);
  if (!result.success) throw new Error(`Invalid normalization configuration at ${path}: ${result.error.message}`);
  return result.data;
}
