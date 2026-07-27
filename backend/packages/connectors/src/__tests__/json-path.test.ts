import { describe, expect, it } from 'vitest';
import { extractEvents, readJsonPath, sampleFields } from '../json-path.js';

describe('connector response extraction', () => {
  it('reads dot and array-index paths', () => {
    expect(readJsonPath({ data: { rows: [{ id: 1 }] } }, 'data.rows[0].id')).toBe(1);
  });

  it('handles arrays, single events, empty results, and missing paths', () => {
    expect(extractEvents({ data: [{ id: 1 }] }, 'data')).toEqual([{ id: 1 }]);
    expect(extractEvents({ data: { id: 1 } }, 'data')).toEqual([{ id: 1 }]);
    expect(extractEvents({ data: null }, 'data')).toEqual([]);
    expect(() => extractEvents({}, 'missing.events')).toThrow(/not found/i);
  });

  it('returns only safe field names for test summaries', () => {
    expect(sampleFields([{ id: 1, actor: 'alice', token: 'not-returned-as-value' }])).toEqual(['id', 'actor', 'token']);
  });
});
