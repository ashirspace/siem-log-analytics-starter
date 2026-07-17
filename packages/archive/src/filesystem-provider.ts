import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { buildArchivePath, manifestPathFor } from './paths.js';
import { appendManifestEntry } from './manifest.js';
import type { ArchiveProvider, ArchiveReadResult, ArchiveWriteResult } from './types.js';

/**
 * Default `ARCHIVE_PROVIDER=filesystem` implementation. Each event is written as its own gzip
 * member appended to the hour's `.ndjson.gz` file — concatenated gzip members are valid gzip
 * (RFC 1952) and Node's zlib decompresses multi-member streams transparently, so this avoids
 * needing to read-decompress-append-recompress the whole file on every event (which would get
 * slower as the file grows) while still producing one standard, ungzip-able file per hour.
 */
export class FilesystemArchiveProvider implements ArchiveProvider {
  constructor(private readonly basePath: string) {}

  async writeEvent(tenantId: string, sourceType: string, timestamp: Date, event: unknown): Promise<ArchiveWriteResult> {
    const filePath = buildArchivePath(this.basePath, tenantId, sourceType, timestamp);
    await fs.promises.mkdir(path.dirname(filePath), { recursive: true });

    const line = `${JSON.stringify(event)}\n`;
    const compressed = zlib.gzipSync(Buffer.from(line, 'utf8'));
    const checksum = createHash('sha256').update(compressed).digest('hex');

    await fs.promises.appendFile(filePath, compressed);

    const eventId = (event as { id?: string }).id ?? 'unknown';
    appendManifestEntry(manifestPathFor(filePath), filePath, {
      eventId,
      checksum,
      writtenAt: new Date().toISOString()
    });

    return { path: filePath, checksum };
  }

  async readFile(filePath: string): Promise<ArchiveReadResult> {
    const compressed = await fs.promises.readFile(filePath);
    const decompressed = zlib.gunzipSync(compressed).toString('utf8');
    const events = decompressed
      .split('\n')
      .filter(Boolean)
      .map((line) => JSON.parse(line) as unknown);
    return { path: filePath, events };
  }

  async purgeOlderThan(retentionDays: number): Promise<{ filesDeleted: number }> {
    const rawRoot = path.join(this.basePath, 'raw');
    if (!fs.existsSync(rawRoot)) return { filesDeleted: 0 };

    const cutoff = Date.now() - retentionDays * 24 * 60 * 60 * 1000;
    let filesDeleted = 0;

    // raw/{tenant}/{sourceType}/{yyyy}/{mm}/{dd}/{hh}/events.ndjson.gz
    for (const tenant of safeReaddir(rawRoot)) {
      const tenantDir = path.join(rawRoot, tenant);
      for (const sourceType of safeReaddir(tenantDir)) {
        const sourceDir = path.join(tenantDir, sourceType);
        for (const yyyy of safeReaddir(sourceDir)) {
          for (const mm of safeReaddir(path.join(sourceDir, yyyy))) {
            const dayParentDir = path.join(sourceDir, yyyy, mm);
            for (const dd of safeReaddir(dayParentDir)) {
              const dayDate = Date.parse(`${yyyy}-${mm}-${dd}T00:00:00Z`);
              if (!Number.isNaN(dayDate) && dayDate < cutoff) {
                const dayDir = path.join(dayParentDir, dd);
                await fs.promises.rm(dayDir, { recursive: true, force: true });
                filesDeleted += 1;
              }
            }
          }
        }
      }
    }

    return { filesDeleted };
  }
}

function safeReaddir(dir: string): string[] {
  try {
    return fs.readdirSync(dir).filter((entry) => fs.statSync(path.join(dir, entry)).isDirectory());
  } catch {
    return [];
  }
}
