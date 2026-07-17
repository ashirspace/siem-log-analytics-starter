import pino, { type Logger } from 'pino';

/**
 * Defense-in-depth redaction at the log-sink level. The redaction package (packages/redaction,
 * Phase 2) is the authoritative redactor applied to event data before it is ever logged; these
 * paths exist so that a bug in a caller that accidentally logs a raw object still cannot leak
 * common secret field names to stdout/files.
 */
const REDACT_PATHS = [
  'password',
  'req.headers.authorization',
  'req.headers.cookie',
  'req.headers["x-api-key"]',
  '*.password',
  '*.apiKey',
  '*.token',
  '*.accessToken',
  '*.refreshToken',
  '*.authorization'
];

export interface CreateLoggerOptions {
  service: string;
  level?: string;
  pretty?: boolean;
}

export function createLogger(options: CreateLoggerOptions): Logger {
  const level = options.level ?? process.env.LOG_LEVEL ?? 'info';
  const isProd = process.env.NODE_ENV === 'production';

  return pino({
    level,
    redact: { paths: REDACT_PATHS, censor: '[REDACTED]' },
    base: { service: options.service },
    timestamp: pino.stdTimeFunctions.isoTime,
    transport: !isProd && options.pretty !== false ? { target: 'pino-pretty', options: { colorize: true } } : undefined
  });
}

export function withCorrelationId(logger: Logger, correlationId: string): Logger {
  return logger.child({ correlationId });
}

export type { Logger };
