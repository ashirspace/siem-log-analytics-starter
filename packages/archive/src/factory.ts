import { FilesystemArchiveProvider } from './filesystem-provider.js';
import { createMinioClient, MinioArchiveProvider } from './minio-provider.js';
import type { ArchiveProvider } from './types.js';
import { NullArchiveProvider } from './null-provider.js';

export interface ArchiveFactoryOptions {
  provider: 'filesystem' | 'minio' | string;
  filesystemPath: string;
  minioEndpoint?: string;
  minioAccessKey?: string;
  minioSecretKey?: string;
  minioBucket?: string;
}

/** Selects the archive backend from `ARCHIVE_PROVIDER` (spec §13/§30). `filesystem` is the
 * zero-cost default; `minio` is the optional `scale`-profile upgrade. */
export function createArchiveProvider(options: ArchiveFactoryOptions): ArchiveProvider {
  if (options.provider === 'none') return new NullArchiveProvider();
  if (options.provider === 'minio') {
    if (!options.minioEndpoint || !options.minioAccessKey || !options.minioSecretKey || !options.minioBucket) {
      throw new Error('ARCHIVE_PROVIDER=minio requires MINIO_ENDPOINT, MINIO_ACCESS_KEY, MINIO_SECRET_KEY, and MINIO_BUCKET');
    }
    const client = createMinioClient(options.minioEndpoint, options.minioAccessKey, options.minioSecretKey);
    return new MinioArchiveProvider(client, options.minioBucket);
  }
  if (options.provider === 'filesystem') return new FilesystemArchiveProvider(options.filesystemPath);
  throw new Error(`Unsupported archive provider: ${options.provider}`);
}
