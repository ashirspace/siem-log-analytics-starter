import { z } from 'zod';

export const severityLevels = ['informational', 'low', 'medium', 'high', 'critical'] as const;
export const severitySchema = z.enum(severityLevels);
export type Severity = z.infer<typeof severitySchema>;

/**
 * Maps arbitrary source severity/level strings onto the canonical 5-level scale (spec §11).
 * Falls back to `informational` for anything unrecognized rather than throwing, since a
 * misconfigured source field should degrade gracefully, not break ingestion.
 */
export function normalizeSeverity(value?: string | number | null): Severity {
  if (typeof value === 'number') {
    if (value >= 90) return 'critical';
    if (value >= 70) return 'high';
    if (value >= 40) return 'medium';
    if (value >= 10) return 'low';
    return 'informational';
  }
  const normalized = value?.toString().trim().toLowerCase();
  if (!normalized) return 'informational';
  if (['critical', 'fatal', 'emergency', 'crit', 'alert'].includes(normalized)) return 'critical';
  if (['high', 'error', 'err'].includes(normalized)) return 'high';
  if (['medium', 'warning', 'warn', 'notice'].includes(normalized)) return 'medium';
  if (['low', 'debug'].includes(normalized)) return 'low';
  if (['informational', 'info', 'information'].includes(normalized)) return 'informational';
  return 'informational';
}
