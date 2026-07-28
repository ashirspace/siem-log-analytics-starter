export function isMysqlDuplicateEntry(error: unknown): boolean {
  let current = error;
  const visited = new Set<unknown>();

  while (typeof current === 'object' && current !== null && !visited.has(current)) {
    visited.add(current);
    const candidate = current as { code?: unknown; errno?: unknown; cause?: unknown };
    if (candidate.code === 'ER_DUP_ENTRY' || candidate.errno === 1062) return true;
    current = candidate.cause;
  }

  return false;
}
