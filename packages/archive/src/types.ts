export interface ArchiveWriteResult {
  path: string;
  checksum: string;
}

export interface ArchiveReadResult {
  path: string;
  events: unknown[];
}

/**
 * Storage-backend abstraction so MinIO/S3 can be enabled later under the `scale` profile
 * without touching worker pipeline code (spec §13 "Create an archive adapter so MinIO or S3
 * can be enabled later").
 */
export interface ArchiveProvider {
  writeEvent(tenantId: string, sourceType: string, timestamp: Date, event: unknown): Promise<ArchiveWriteResult>;
  readFile(path: string): Promise<ArchiveReadResult>;
  purgeOlderThan(retentionDays: number): Promise<{ filesDeleted: number }>;
}
