import fs from 'node:fs';
import path from 'node:path';

/** Reads and caches a JSON file once; a missing file resolves to `fallback` rather than
 * throwing, since local enrichment must degrade gracefully, not crash ingestion (spec §12
 * "the platform must still work when no GeoIP database is installed" applies equally here). */
export function loadJsonFile<T>(dataRoot: string, relativePath: string, fallback: T): T {
  const fullPath = path.join(dataRoot, relativePath);
  if (!fs.existsSync(fullPath)) return fallback;
  try {
    return JSON.parse(fs.readFileSync(fullPath, 'utf8')) as T;
  } catch {
    return fallback;
  }
}
