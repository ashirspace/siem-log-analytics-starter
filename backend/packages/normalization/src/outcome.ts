const SUCCESS_VALUES = new Set(['success', 'allowed', 'ok', 'passed', 'accept', 'accepted']);
const FAILURE_VALUES = new Set(['failure', 'failed', 'denied', 'blocked', 'error', 'reject', 'rejected']);

export function normalizeOutcome(value?: string | null): 'success' | 'failure' | 'unknown' {
  const normalized = value?.toLowerCase().trim();
  if (!normalized) return 'unknown';
  if (SUCCESS_VALUES.has(normalized)) return 'success';
  if (FAILURE_VALUES.has(normalized)) return 'failure';
  return 'unknown';
}
