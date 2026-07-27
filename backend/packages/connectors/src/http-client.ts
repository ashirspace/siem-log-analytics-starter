import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { ConnectorError } from './types.js';
import { assertSafeUrl, type UrlSecurityOptions } from './ssrf.js';

export interface SafeHttpRequest {
  url: string;
  method: 'GET' | 'POST';
  headers: Record<string, string>;
  body?: unknown;
  timeoutMs: number;
  maxResponseBytes: number;
  maxRedirects: number;
  security: UrlSecurityOptions;
  retry?: boolean;
  maxRetries?: number;
  onRequestCompleted?: (durationSeconds: number) => void;
  fetchImpl?: typeof fetch;
}

export interface SafeHttpResponse {
  status: number;
  contentType: string;
  body: unknown;
  finalUrl: string;
}

export async function safeJsonRequest(input: SafeHttpRequest): Promise<SafeHttpResponse> {
  const attempts = input.retry === false ? 1 : Math.max(1, (input.maxRetries ?? 2) + 1);
  let lastError: unknown;
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    try {
      return await performRequest(input);
    } catch (error) {
      lastError = error;
      if (!(error instanceof ConnectorError) || !error.retryable || attempt === attempts - 1) throw error;
      await wait(Math.min(5000, 250 * 2 ** attempt) + Math.floor(Math.random() * 200));
    }
  }
  throw lastError;
}

async function performRequest(input: SafeHttpRequest): Promise<SafeHttpResponse> {
  const firstUrl = await assertSafeUrl(input.url, input.security);
  const configuredHostname = input.security.expectedHostname ?? firstUrl.hostname;
  let currentUrl = firstUrl;
  for (let redirect = 0; redirect <= input.maxRedirects; redirect += 1) {
    let resolvedAddresses: Array<{ address: string; family: number }> = [];
    currentUrl = await assertSafeUrl(currentUrl.toString(), {
      ...input.security,
      expectedHostname: configuredHostname,
      onResolved: (addresses) => {
        resolvedAddresses = addresses;
      }
    });
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), input.timeoutMs);
    const startedAt = process.hrtime.bigint();
    let durationRecorded = false;
    const recordDuration = () => {
      if (durationRecorded) return;
      durationRecorded = true;
      input.onRequestCompleted?.(Number(process.hrtime.bigint() - startedAt) / 1e9);
    };
    try {
      const requestHeaders = { accept: 'application/json', ...input.headers };
      const requestBody = input.method === 'POST' && input.body !== undefined ? JSON.stringify(input.body) : undefined;
      const response = input.fetchImpl
        ? await input.fetchImpl(currentUrl, {
            method: input.method,
            headers: requestHeaders,
            body: requestBody,
            redirect: 'manual',
            signal: controller.signal
          })
        : await pinnedRequest(currentUrl, {
            method: input.method,
            headers: requestHeaders,
            body: requestBody,
            signal: controller.signal,
            maxResponseBytes: input.maxResponseBytes,
            address: resolvedAddresses[0]
          });
      recordDuration();
      if (response.status >= 300 && response.status < 400) {
        const location = response.headers.get('location');
        if (!location || redirect === input.maxRedirects) throw new ConnectorError('INVALID_RESPONSE', 'The remote API returned too many redirects');
        currentUrl = new URL(location, currentUrl);
        continue;
      }
      if (response.status === 401 || response.status === 403) {
        throw new ConnectorError('AUTHENTICATION_FAILED', 'The remote API rejected the configured credential', false, response.status);
      }
      if (response.status === 429) throw new ConnectorError('RATE_LIMITED', 'The remote API rate limit was exceeded', true, 429);
      if (response.status === 408 || response.status >= 500) {
        throw new ConnectorError('INVALID_RESPONSE', `The remote API returned HTTP ${response.status}`, true, response.status);
      }
      if (!response.ok) throw new ConnectorError('INVALID_RESPONSE', `The remote API returned HTTP ${response.status}`, false, response.status);
      const contentType = response.headers.get('content-type')?.split(';')[0]?.trim().toLowerCase() ?? '';
      if (contentType !== 'application/json' && !contentType.endsWith('+json')) {
        throw new ConnectorError('INVALID_RESPONSE', `Expected JSON but received ${contentType || 'an unknown content type'}`, false, response.status);
      }
      const text = await readLimitedBody(response, input.maxResponseBytes);
      try {
        return { status: response.status, contentType, body: text ? JSON.parse(text) : null, finalUrl: currentUrl.toString() };
      } catch {
        throw new ConnectorError('INVALID_JSON', 'The remote API returned malformed JSON', false, response.status);
      }
    } catch (error) {
      recordDuration();
      if (error instanceof ConnectorError) throw error;
      if (error instanceof Error && error.name === 'AbortError') {
        throw new ConnectorError('CONNECTION_TIMEOUT', 'The remote API request timed out', true);
      }
      throw new ConnectorError('DNS_FAILURE', 'The remote API could not be reached', true);
    } finally {
      clearTimeout(timeout);
    }
  }
  throw new ConnectorError('INVALID_RESPONSE', 'The remote API redirect could not be followed');
}

async function pinnedRequest(
  url: URL,
  options: {
    method: 'GET' | 'POST';
    headers: Record<string, string>;
    body?: string;
    signal: AbortSignal;
    maxResponseBytes: number;
    address?: { address: string; family: number };
  }
): Promise<Response> {
  if (!options.address) throw new ConnectorError('DNS_FAILURE', 'The connector hostname did not resolve', true);
  return new Promise<Response>((resolve, reject) => {
    let settled = false;
    const finishReject = (error: unknown) => {
      if (settled) return;
      settled = true;
      reject(error);
    };
    const requester = url.protocol === 'https:' ? httpsRequest : httpRequest;
    const request = requester(url, {
      method: options.method,
      headers: options.headers,
      signal: options.signal,
      lookup: (_hostname, lookupOptions, callback) => {
        const family = options.address!.family as 4 | 6;
        if (typeof lookupOptions === 'object' && lookupOptions.all) {
          (callback as unknown as (error: null, addresses: Array<{ address: string; family: 4 | 6 }>) => void)(
            null,
            [{ address: options.address!.address, family }]
          );
          return;
        }
        callback(null, options.address!.address, family);
      }
    }, (response) => {
      const chunks: Buffer[] = [];
      let total = 0;
      response.on('data', (chunk: Buffer) => {
        total += chunk.byteLength;
        if (total > options.maxResponseBytes) {
          response.destroy();
          finishReject(new ConnectorError('RESPONSE_TOO_LARGE', `The remote response exceeds ${options.maxResponseBytes} bytes`));
          return;
        }
        chunks.push(chunk);
      });
      response.on('error', finishReject);
      response.on('end', () => {
        if (settled) return;
        settled = true;
        const headers = new Headers();
        for (const [name, value] of Object.entries(response.headers)) {
          if (Array.isArray(value)) headers.set(name, value.join(', '));
          else if (value !== undefined) headers.set(name, value);
        }
        resolve(new Response(Buffer.concat(chunks), {
          status: response.statusCode ?? 500,
          statusText: response.statusMessage,
          headers
        }));
      });
    });
    request.on('error', (error) => {
      if (error.name === 'AbortError') finishReject(error);
      else finishReject(new ConnectorError('DNS_FAILURE', 'The remote API could not be reached', true));
    });
    if (options.body !== undefined) request.write(options.body);
    request.end();
  });
}

async function readLimitedBody(response: Response, maxBytes: number): Promise<string> {
  const contentLength = Number(response.headers.get('content-length') ?? 0);
  if (contentLength > maxBytes) throw new ConnectorError('RESPONSE_TOO_LARGE', `The remote response exceeds ${maxBytes} bytes`);
  if (!response.body) return '';
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let total = 0;
  let output = '';
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      throw new ConnectorError('RESPONSE_TOO_LARGE', `The remote response exceeds ${maxBytes} bytes`);
    }
    output += decoder.decode(value, { stream: true });
  }
  return output + decoder.decode();
}

function wait(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
