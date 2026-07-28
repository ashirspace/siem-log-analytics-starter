export const MAX_SOURCES_PER_TENANT = 3;
export const MAX_ACTIVE_SOURCES_PER_TENANT = 1;

export class SourcePolicyError extends Error {
  constructor(
    public readonly code: 'SOURCE_LIMIT_REACHED',
    message: string
  ) {
    super(message);
    this.name = 'SourcePolicyError';
  }
}

export function assertSourceCapacity(currentSourceCount: number): void {
  if (currentSourceCount >= MAX_SOURCES_PER_TENANT) {
    throw new SourcePolicyError(
      'SOURCE_LIMIT_REACHED',
      `A maximum of ${MAX_SOURCES_PER_TENANT} sources can be connected. Delete an existing source before adding another.`
    );
  }
}
