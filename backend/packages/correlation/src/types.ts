export interface CorrelationProvider {
  /** True if `key` fired within its suppression window and should not alert again yet. */
  isSuppressed(tenantId: string, key: string): Promise<boolean>;
  /** Records that `key` just fired, starting a new suppression window. */
  recordFire(tenantId: string, key: string, suppressionWindowSeconds: number): Promise<void>;
  /** Atomically starts a suppression window. False means another worker already owns it. */
  tryAcquireSuppression(tenantId: string, key: string, suppressionWindowSeconds: number): Promise<boolean>;
  /** Releases a claim when durable alert creation fails so a retry is not incorrectly hidden. */
  releaseSuppression(tenantId: string, key: string): Promise<void>;
  /** Arbitrary JSON state for sequence/correlation rules (e.g. "recent brute-force alert for this actor"). */
  getState<T>(tenantId: string, key: string): Promise<T | undefined>;
  setState(tenantId: string, key: string, state: unknown, ttlSeconds: number): Promise<void>;
  /** Removes expired rows; returns how many were deleted. Safe to call repeatedly. */
  cleanupExpired(): Promise<number>;
}
