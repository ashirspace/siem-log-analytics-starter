import { Writable } from 'node:stream';
import { describe, expect, it } from 'vitest';
import pino from 'pino';
import { createLogger } from '../index.js';

function captureLogger() {
  const lines: string[] = [];
  const stream = new Writable({
    write(chunk, _enc, callback) {
      lines.push(chunk.toString());
      callback();
    }
  });
  const logger = pino(
    { redact: { paths: ['password', '*.password', '*.apiKey', '*.token'], censor: '[REDACTED]' } },
    stream
  );
  return { logger, lines };
}

describe('createLogger', () => {
  it('produces a working logger with the configured service name', () => {
    const logger = createLogger({ service: 'test-service', pretty: false });
    expect(logger.bindings().service).toBe('test-service');
  });
});

describe('redaction defaults (sink-level defense in depth)', () => {
  it('never writes a raw password field to the log stream', () => {
    const { logger, lines } = captureLogger();
    logger.info({ password: 'super-secret', user: 'analyst1' }, 'login attempt');
    const output = lines.join('');
    expect(output).not.toContain('super-secret');
    expect(output).toContain('[REDACTED]');
    expect(output).toContain('analyst1');
  });

  it('redacts nested apiKey and token fields', () => {
    const { logger, lines } = captureLogger();
    logger.info({ request: { apiKey: 'key-123', token: 'tok-456' } }, 'ingest call');
    const output = lines.join('');
    expect(output).not.toContain('key-123');
    expect(output).not.toContain('tok-456');
  });
});
