import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { buildArchivePath } from '../paths.js';
import { FilesystemArchiveProvider } from '../filesystem-provider.js';

let tempDir: string;

beforeEach(() => {
  tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'siem-archive-test-'));
});

afterEach(() => {
  fs.rmSync(tempDir, { recursive: true, force: true });
});

describe('buildArchivePath', () => {
  it('builds the documented raw/{tenant}/{sourceType}/{yyyy}/{mm}/{dd}/{hh} layout', () => {
    const result = buildArchivePath('/data/archive', 'default', 'linux', new Date('2026-07-17T14:30:00Z'));
    expect(result).toBe('/data/archive/raw/default/linux/2026/07/17/14/events.ndjson.gz');
  });

  it('sanitizes path-traversal attempts in tenant/sourceType segments', () => {
    const result = buildArchivePath('/data/archive', '../../etc', 'passwd', new Date('2026-01-01T00:00:00Z'));
    expect(result).not.toContain('..');
  });
});

describe('FilesystemArchiveProvider', () => {
  it('writes an event as a readable, gzip-compressed NDJSON file', async () => {
    const provider = new FilesystemArchiveProvider(tempDir);
    const event = { id: 'evt-1', message: 'test event' };
    const { path: filePath, checksum } = await provider.writeEvent('default', 'linux', new Date('2026-07-17T10:00:00Z'), event);

    expect(fs.existsSync(filePath)).toBe(true);
    expect(checksum).toHaveLength(64);

    const { events } = await provider.readFile(filePath);
    expect(events).toEqual([event]);
  });

  it('appends multiple events into the same hour bucket as separate gzip members', async () => {
    const provider = new FilesystemArchiveProvider(tempDir);
    const timestamp = new Date('2026-07-17T10:15:00Z');
    await provider.writeEvent('default', 'linux', timestamp, { id: 'evt-1' });
    const { path: filePath } = await provider.writeEvent('default', 'linux', timestamp, { id: 'evt-2' });

    const { events } = await provider.readFile(filePath);
    expect(events).toEqual([{ id: 'evt-1' }, { id: 'evt-2' }]);
  });

  it('writes a manifest recording each event id and checksum', async () => {
    const provider = new FilesystemArchiveProvider(tempDir);
    const { path: filePath } = await provider.writeEvent('default', 'linux', new Date('2026-07-17T10:00:00Z'), {
      id: 'evt-1'
    });
    const manifestPath = path.join(path.dirname(filePath), 'manifest.json');
    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    expect(manifest.eventCount).toBe(1);
    expect(manifest.entries[0].eventId).toBe('evt-1');
  });

  it('separates different tenants and source types into different files', async () => {
    const provider = new FilesystemArchiveProvider(tempDir);
    const timestamp = new Date('2026-07-17T10:00:00Z');
    const a = await provider.writeEvent('tenant-a', 'linux', timestamp, { id: 'evt-a' });
    const b = await provider.writeEvent('tenant-b', 'windows', timestamp, { id: 'evt-b' });
    expect(a.path).not.toBe(b.path);
  });

  it('purges day buckets older than the retention window', async () => {
    const provider = new FilesystemArchiveProvider(tempDir);
    const oldDate = new Date(Date.now() - 200 * 24 * 60 * 60 * 1000);
    const recentDate = new Date();
    await provider.writeEvent('default', 'linux', oldDate, { id: 'old-event' });
    const recent = await provider.writeEvent('default', 'linux', recentDate, { id: 'recent-event' });

    const { filesDeleted } = await provider.purgeOlderThan(90);
    expect(filesDeleted).toBeGreaterThanOrEqual(1);
    expect(fs.existsSync(recent.path)).toBe(true);
  });
});
