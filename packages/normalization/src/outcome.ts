import type { NormalizationConfiguration } from './config.js';

export function normalizeOutcome(value: string | null | undefined, config: NormalizationConfiguration): 'success' | 'failure' | 'unknown' {
  const normalized = value?.toLowerCase().trim();
  if (!normalized) return 'unknown';
  if (config.outcomeAliases.success.includes(normalized)) return 'success';
  if (config.outcomeAliases.failure.includes(normalized)) return 'failure';
  return 'unknown';
}
