import { readJsonPath } from './json-path.js';
import { ConnectorError } from './types.js';

export interface PaginationConfig {
  paginationType: string;
  paginationParameter?: string | null;
  nextCursorPath?: string | null;
  nextUrlPath?: string | null;
  timestampParameter?: string | null;
}

export interface PaginationState {
  cursor: string | null;
  pageNumber: number;
  requestUrl: string;
}

export function applyPaginationToUrl(
  rawUrl: string,
  config: PaginationConfig,
  state: PaginationState,
  timestampFallback?: string
): string {
  const url = new URL(rawUrl);
  if (config.paginationType === 'cursor' && config.paginationParameter && state.cursor) {
    url.searchParams.set(config.paginationParameter, state.cursor);
  } else if (config.paginationType === 'page_number' && config.paginationParameter) {
    url.searchParams.set(config.paginationParameter, String(state.pageNumber));
  } else if (config.paginationType === 'timestamp' && config.timestampParameter) {
    const checkpoint = state.cursor ?? timestampFallback;
    if (checkpoint) url.searchParams.set(config.timestampParameter, checkpoint);
  }
  return url.toString();
}

export function nextPaginationState(
  responseBody: unknown,
  responseUrl: string,
  eventCount: number,
  config: PaginationConfig,
  state: PaginationState,
  timestampCheckpoint: string
): PaginationState & { hasMore: boolean } {
  if (config.paginationType === 'cursor') {
    const cursor = scalarCheckpoint(readJsonPath(responseBody, config.nextCursorPath));
    return { ...state, cursor, hasMore: Boolean(cursor) };
  }
  if (config.paginationType === 'page_number') {
    return { ...state, pageNumber: state.pageNumber + 1, cursor: String(state.pageNumber + 1), hasMore: eventCount > 0 };
  }
  if (config.paginationType === 'next_url') {
    const rawNextUrl = readJsonPath(responseBody, config.nextUrlPath);
    if (rawNextUrl === undefined || rawNextUrl === null || rawNextUrl === '') {
      return { ...state, cursor: null, hasMore: false };
    }
    if (typeof rawNextUrl !== 'string') {
      throw new ConnectorError('PAGINATION_ERROR', 'The configured next-URL path did not contain a URL');
    }
    const requestUrl = new URL(rawNextUrl, responseUrl).toString();
    return { ...state, requestUrl, cursor: requestUrl, hasMore: true };
  }
  if (config.paginationType === 'timestamp') {
    const value = config.nextCursorPath ? readJsonPath(responseBody, config.nextCursorPath) : timestampCheckpoint;
    return { ...state, cursor: scalarCheckpoint(value) ?? timestampCheckpoint, hasMore: false };
  }
  return { ...state, hasMore: false };
}

function scalarCheckpoint(value: unknown): string | null {
  if (typeof value === 'string' || typeof value === 'number') return String(value);
  if (value === undefined || value === null) return null;
  throw new ConnectorError('PAGINATION_ERROR', 'The pagination checkpoint must be a string or number');
}
