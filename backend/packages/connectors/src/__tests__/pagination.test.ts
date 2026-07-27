import { describe, expect, it } from 'vitest';
import { applyPaginationToUrl, nextPaginationState } from '../pagination.js';

const state = { cursor: 'cursor-1', pageNumber: 1, requestUrl: 'https://api.example.test/events' };

describe('connector pagination and checkpoints', () => {
  it('adds cursor pagination and extracts the next cursor', () => {
    const config = { paginationType: 'cursor', paginationParameter: 'cursor', nextCursorPath: 'data.next' };
    expect(new URL(applyPaginationToUrl(state.requestUrl, config, state)).searchParams.get('cursor')).toBe('cursor-1');
    expect(nextPaginationState({ data: { next: 'cursor-2' } }, state.requestUrl, 2, config, state, 'ignored')).toMatchObject({
      cursor: 'cursor-2',
      hasMore: true
    });
  });

  it('advances page numbers and stops on empty responses', () => {
    const config = { paginationType: 'page_number', paginationParameter: 'page' };
    expect(new URL(applyPaginationToUrl(state.requestUrl, config, state)).searchParams.get('page')).toBe('1');
    expect(nextPaginationState({}, state.requestUrl, 4, config, state, 'ignored')).toMatchObject({ pageNumber: 2, hasMore: true });
    expect(nextPaginationState({}, state.requestUrl, 0, config, state, 'ignored')).toMatchObject({ hasMore: false });
  });

  it('persists timestamp checkpoints from a path or run-start fallback', () => {
    const config = { paginationType: 'timestamp', timestampParameter: 'since', nextCursorPath: 'meta.checkpoint' };
    expect(nextPaginationState({ meta: { checkpoint: '2026-07-28T00:00:00Z' } }, state.requestUrl, 1, config, state, 'fallback').cursor)
      .toBe('2026-07-28T00:00:00Z');
    expect(nextPaginationState({}, state.requestUrl, 1, { ...config, nextCursorPath: null }, state, 'fallback').cursor)
      .toBe('fallback');
  });

  it('resolves relative next URLs but leaves host validation to the safe client', () => {
    const result = nextPaginationState(
      { links: { next: '/events?page=2' } },
      'https://api.example.test/events?page=1',
      2,
      { paginationType: 'next_url', nextUrlPath: 'links.next' },
      state,
      'ignored'
    );
    expect(result.requestUrl).toBe('https://api.example.test/events?page=2');
    expect(result.hasMore).toBe(true);
  });
});
