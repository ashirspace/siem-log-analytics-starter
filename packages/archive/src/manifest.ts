import fs from 'node:fs';

export interface ManifestEntry {
  eventId: string;
  checksum: string;
  writtenAt: string;
}

export interface Manifest {
  file: string;
  eventCount: number;
  entries: ManifestEntry[];
}

/** Small, append-only JSON manifest per archive file (spec §13 "metadata manifest",
 * "event-ID links"). Read-modify-write is acceptable at the lite profile's expected volume;
 * a scale-profile archive adapter would batch this instead of rewriting per event. */
export function readManifest(manifestPath: string, archiveFilePath: string): Manifest {
  if (!fs.existsSync(manifestPath)) {
    return { file: archiveFilePath, eventCount: 0, entries: [] };
  }
  try {
    return JSON.parse(fs.readFileSync(manifestPath, 'utf8')) as Manifest;
  } catch {
    return { file: archiveFilePath, eventCount: 0, entries: [] };
  }
}

export function appendManifestEntry(manifestPath: string, archiveFilePath: string, entry: ManifestEntry): void {
  const manifest = readManifest(manifestPath, archiveFilePath);
  manifest.entries.push(entry);
  manifest.eventCount = manifest.entries.length;
  fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));
}
