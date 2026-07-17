import { createHash } from 'node:crypto';
import zlib from 'node:zlib';
import { Client as MinioClient } from 'minio';
import type { ArchiveProvider, ArchiveReadResult, ArchiveWriteResult } from './types.js';

function pad(value: number): string {
  return String(value).padStart(2, '0');
}

function sanitizeSegment(value: string): string {
  return value.replace(/[^a-zA-Z0-9_-]/g, '_') || 'unknown';
}

function objectKey(tenantId: string, sourceType: string, timestamp: Date, eventId: string): string {
  const yyyy = timestamp.getUTCFullYear();
  const mm = pad(timestamp.getUTCMonth() + 1);
  const dd = pad(timestamp.getUTCDate());
  const hh = pad(timestamp.getUTCHours());
  return [
    'raw',
    sanitizeSegment(tenantId),
    sanitizeSegment(sourceType),
    String(yyyy),
    mm,
    dd,
    hh,
    `${sanitizeSegment(eventId)}.ndjson.gz`
  ].join('/');
}

async function streamToBuffer(stream: NodeJS.ReadableStream): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of stream) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  return Buffer.concat(chunks);
}

/**
 * Optional `scale`-profile `ArchiveProvider` (spec §13: "Keep MinIO or S3 as an optional
 * archive adapter"). Object storage has no efficient in-place append, so unlike
 * `FilesystemArchiveProvider`'s one-gzip-member-per-hour-file, this writes **one object per
 * event** — the natural unit for S3-compatible storage. Same directory-shaped key prefix
 * (`raw/{tenant}/{sourceType}/{yyyy}/{mm}/{dd}/{hh}/...`) so retention/investigation tooling
 * that only cares about the prefix works unmodified against either provider.
 */
export class MinioArchiveProvider implements ArchiveProvider {
  private ensuredBucket = false;

  constructor(
    private readonly client: MinioClient,
    private readonly bucket: string
  ) {}

  private async ensureBucket(): Promise<void> {
    if (this.ensuredBucket) return;
    const exists = await this.client.bucketExists(this.bucket).catch(() => false);
    if (!exists) await this.client.makeBucket(this.bucket);
    this.ensuredBucket = true;
  }

  async writeEvent(tenantId: string, sourceType: string, timestamp: Date, event: unknown): Promise<ArchiveWriteResult> {
    await this.ensureBucket();
    const eventId = (event as { id?: string }).id ?? createHash('sha1').update(JSON.stringify(event)).digest('hex').slice(0, 12);
    const key = objectKey(tenantId, sourceType, timestamp, eventId);

    const line = `${JSON.stringify(event)}\n`;
    const compressed = zlib.gzipSync(Buffer.from(line, 'utf8'));
    const checksum = createHash('sha256').update(compressed).digest('hex');

    await this.client.putObject(this.bucket, key, compressed, compressed.length, {
      'content-type': 'application/gzip',
      'x-amz-meta-checksum': checksum
    });

    return { path: key, checksum };
  }

  async readFile(path: string): Promise<ArchiveReadResult> {
    const stream = await this.client.getObject(this.bucket, path);
    const compressed = await streamToBuffer(stream);
    const decompressed = zlib.gunzipSync(compressed).toString('utf8');
    const events = decompressed
      .split('\n')
      .filter(Boolean)
      .map((line) => JSON.parse(line) as unknown);
    return { path, events };
  }

  async purgeOlderThan(retentionDays: number): Promise<{ filesDeleted: number }> {
    await this.ensureBucket();
    const cutoff = Date.now() - retentionDays * 24 * 60 * 60 * 1000;
    let filesDeleted = 0;

    const objectsStream = this.client.listObjectsV2(this.bucket, 'raw/', true);
    const toDelete: string[] = [];

    for await (const obj of objectsStream) {
      if (!obj.name) continue;
      // raw/{tenant}/{sourceType}/{yyyy}/{mm}/{dd}/{hh}/{eventId}.ndjson.gz
      const parts = obj.name.split('/');
      const [, , , yyyy, mm, dd] = parts;
      if (!yyyy || !mm || !dd) continue;
      const dayDate = Date.parse(`${yyyy}-${mm}-${dd}T00:00:00Z`);
      if (!Number.isNaN(dayDate) && dayDate < cutoff) toDelete.push(obj.name);
    }

    if (toDelete.length > 0) {
      await this.client.removeObjects(this.bucket, toDelete);
      filesDeleted = toDelete.length;
    }

    return { filesDeleted };
  }
}

export function createMinioClient(endpoint: string, accessKey: string, secretKey: string): MinioClient {
  const url = new URL(endpoint.includes('://') ? endpoint : `http://${endpoint}`);
  return new MinioClient({
    endPoint: url.hostname,
    port: url.port ? Number(url.port) : url.protocol === 'https:' ? 443 : 80,
    useSSL: url.protocol === 'https:',
    accessKey,
    secretKey
  });
}
