import { ConnectorError } from './types.js';

export function readJsonPath(value: unknown, path?: string | null): unknown {
  if (!path || path === '$') return value;
  const normalized = path.replace(/^\$\.?/, '').replace(/\[(\d+)\]/g, '.$1');
  if (!normalized) return value;
  let cursor: unknown = value;
  for (const segment of normalized.split('.').filter(Boolean)) {
    if (!cursor || typeof cursor !== 'object') return undefined;
    cursor = (cursor as Record<string, unknown>)[segment];
  }
  return cursor;
}

export function extractEvents(value: unknown, path?: string | null): unknown[] {
  const selected = readJsonPath(value, path);
  if (selected === undefined) {
    throw new ConnectorError('EVENTS_PATH_NOT_FOUND', `The configured events path "${path}" was not found`);
  }
  if (Array.isArray(selected)) return selected;
  if (selected && typeof selected === 'object') return [selected];
  if (selected === null) return [];
  throw new ConnectorError('INVALID_RESPONSE', 'The configured events path did not contain an event object or array');
}

export function sampleFields(events: unknown[]): string[] {
  const first = events.find((event) => event && typeof event === 'object' && !Array.isArray(event));
  return first ? Object.keys(first as Record<string, unknown>).slice(0, 20) : [];
}
