import path from 'node:path';

function pad(value: number): string {
  return String(value).padStart(2, '0');
}

function sanitizeSegment(value: string): string {
  return value.replace(/[^a-zA-Z0-9_-]/g, '_') || 'unknown';
}

/**
 * `archive/raw/{tenantId}/{sourceType}/{yyyy}/{mm}/{dd}/{hour}/events.ndjson.gz` per spec §13.
 * Segments are sanitized so a malicious/garbage tenantId or sourceType cannot escape the base
 * directory (path traversal) or produce an invalid filename.
 */
export function buildArchivePath(basePath: string, tenantId: string, sourceType: string, timestamp: Date): string {
  const yyyy = timestamp.getUTCFullYear();
  const mm = pad(timestamp.getUTCMonth() + 1);
  const dd = pad(timestamp.getUTCDate());
  const hh = pad(timestamp.getUTCHours());

  return path.join(
    basePath,
    'raw',
    sanitizeSegment(tenantId),
    sanitizeSegment(sourceType),
    String(yyyy),
    mm,
    dd,
    hh,
    'events.ndjson.gz'
  );
}

export function manifestPathFor(archiveFilePath: string): string {
  return path.join(path.dirname(archiveFilePath), 'manifest.json');
}
