import type { ArchiveProvider, ArchiveReadResult, ArchiveWriteResult } from './types.js';

/**
 * Production default. Hot events live only in MySQL and alert evidence is copied to the
 * long-lived alert store, so ordinary logs are not duplicated into an unbounded archive.
 */
export class NullArchiveProvider implements ArchiveProvider {
  async writeEvent(): Promise<ArchiveWriteResult> {
    return { path: '', checksum: '' };
  }

  async readFile(path: string): Promise<ArchiveReadResult> {
    return { path, events: [] };
  }

  async purgeOlderThan(): Promise<{ filesDeleted: number }> {
    return { filesDeleted: 0 };
  }
}
