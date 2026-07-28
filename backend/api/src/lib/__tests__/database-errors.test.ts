import { describe, expect, it } from 'vitest';
import { isMysqlDuplicateEntry } from '../database-errors.js';

describe('isMysqlDuplicateEntry', () => {
  it('recognizes a directly reported MySQL duplicate', () => {
    expect(isMysqlDuplicateEntry({ code: 'ER_DUP_ENTRY', errno: 1062 })).toBe(true);
  });

  it('recognizes a duplicate wrapped by the database adapter', () => {
    expect(isMysqlDuplicateEntry({
      name: 'DrizzleQueryError',
      cause: { code: 'ER_DUP_ENTRY', errno: 1062 }
    })).toBe(true);
  });

  it('does not classify unrelated errors as duplicate entries', () => {
    expect(isMysqlDuplicateEntry(new Error('connection failed'))).toBe(false);
  });
});
