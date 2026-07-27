import { z } from 'zod';

export const CONNECTOR_TYPES = ['http_pull', 'webhook'] as const;
export const AUTHENTICATION_TYPES = ['none', 'api_key_header', 'bearer_token', 'basic_auth', 'custom_headers'] as const;
export const PAGINATION_TYPES = ['none', 'cursor', 'page_number', 'next_url', 'timestamp'] as const;
export const CONNECTOR_HEALTH_STATUSES = ['healthy', 'degraded', 'failing', 'disabled', 'never_run'] as const;
export const CONNECTOR_ERROR_CODES = [
  'AUTHENTICATION_FAILED',
  'CONNECTION_TIMEOUT',
  'DNS_FAILURE',
  'INVALID_RESPONSE',
  'INVALID_JSON',
  'EVENTS_PATH_NOT_FOUND',
  'PAGINATION_ERROR',
  'RATE_LIMITED',
  'RESPONSE_TOO_LARGE',
  'MAX_PAGES_REACHED',
  'MAX_EVENTS_REACHED',
  'BROKER_PUBLISH_FAILED',
  'SSRF_BLOCKED',
  'CONNECTOR_DISABLED',
  'RUN_ALREADY_ACTIVE',
  'UNKNOWN_ERROR'
] as const;

const stringMap = z.record(z.string().max(2000)).default({});

const connectorInputObject = z.object({
    name: z.string().trim().min(2).max(255),
    description: z.string().trim().max(5000).nullable().optional(),
    connectorType: z.enum(CONNECTOR_TYPES),
    source: z.string().trim().min(1).max(255),
    sourceType: z.string().trim().min(1).max(100),
    enabled: z.boolean().default(false),
    baseUrl: z.string().url().max(2048).nullable().optional(),
    httpMethod: z.enum(['GET', 'POST']).default('GET'),
    authenticationType: z.enum(AUTHENTICATION_TYPES).default('none'),
    credentialReference: z.string().trim().regex(/^[A-Z][A-Z0-9_]{1,254}$/).nullable().optional(),
    authenticationConfig: z.record(z.unknown()).default({}),
    headers: stringMap,
    queryParameters: stringMap,
    requestBody: z.unknown().optional(),
    pollingIntervalSeconds: z.number().int().min(30).max(86_400).default(300),
    timeoutMs: z.number().int().min(1000).max(60_000).default(10_000),
    eventsPath: z.string().trim().max(500).nullable().optional(),
    paginationType: z.enum(PAGINATION_TYPES).default('none'),
    paginationParameter: z.string().trim().max(255).nullable().optional(),
    nextCursorPath: z.string().trim().max(500).nullable().optional(),
    nextUrlPath: z.string().trim().max(500).nullable().optional(),
    timestampParameter: z.string().trim().max(255).nullable().optional(),
    parserOverride: z.string().trim().max(100).nullable().optional(),
    maxEventsPerRun: z.number().int().min(1).max(10_000).default(1000),
    maxPagesPerRun: z.number().int().min(1).max(100).default(20),
    allowPrivateNetworks: z.boolean().default(false),
    webhookSignatureHeader: z.string().trim().max(255).nullable().optional(),
    ipAllowlist: z.array(z.string().trim().min(1).max(100)).max(100).default([])
  });

export const connectorInputSchema = connectorInputObject.superRefine((input, context) => {
    if (input.connectorType === 'http_pull' && !input.baseUrl) {
      context.addIssue({ code: z.ZodIssueCode.custom, path: ['baseUrl'], message: 'HTTP Pull connectors require a URL' });
    }
    if (input.connectorType === 'webhook' && input.paginationType !== 'none') {
      context.addIssue({ code: z.ZodIssueCode.custom, path: ['paginationType'], message: 'Webhook connectors do not use pagination' });
    }
    if (input.authenticationType !== 'none' && !input.credentialReference) {
      context.addIssue({ code: z.ZodIssueCode.custom, path: ['credentialReference'], message: 'Authentication requires an environment credential reference' });
    }
    if (input.webhookSignatureHeader && !input.credentialReference) {
      context.addIssue({ code: z.ZodIssueCode.custom, path: ['credentialReference'], message: 'Webhook signature verification requires an environment credential reference' });
    }
    if (input.paginationType === 'cursor' && (!input.paginationParameter || !input.nextCursorPath)) {
      context.addIssue({ code: z.ZodIssueCode.custom, path: ['paginationParameter'], message: 'Cursor pagination requires a parameter and next-cursor path' });
    }
    if (input.paginationType === 'page_number' && !input.paginationParameter) {
      context.addIssue({ code: z.ZodIssueCode.custom, path: ['paginationParameter'], message: 'Page-number pagination requires a page parameter' });
    }
    if (input.paginationType === 'next_url' && !input.nextUrlPath) {
      context.addIssue({ code: z.ZodIssueCode.custom, path: ['nextUrlPath'], message: 'Next-URL pagination requires a response path' });
    }
    if (input.paginationType === 'timestamp' && !input.timestampParameter) {
      context.addIssue({ code: z.ZodIssueCode.custom, path: ['timestampParameter'], message: 'Timestamp pagination requires a timestamp parameter' });
    }
  });

export const connectorPatchSchema = connectorInputObject.partial();

export type ConnectorInput = z.infer<typeof connectorInputSchema>;
export type ConnectorPatch = z.infer<typeof connectorPatchSchema>;
export type ConnectorErrorCode = (typeof CONNECTOR_ERROR_CODES)[number];
export type ConnectorTrigger = 'scheduled' | 'manual' | 'test' | 'webhook';

export interface ConnectorRuntimeLimits {
  defaultTimeoutMs: number;
  maxResponseBytes: number;
  maxEventsPerRun: number;
  maxPagesPerRun: number;
  allowPrivateNetworks: boolean;
  allowInsecureHttp: boolean;
  maxRedirects?: number;
  maxRetries?: number;
}

export interface ConnectorMetricRecorder {
  runStarted?(trigger: ConnectorTrigger): void;
  runCompleted?(trigger: ConnectorTrigger, outcome: 'success' | 'partial' | 'failed', durationSeconds: number): void;
  eventsFetched?(count: number): void;
  eventsPublished?(count: number): void;
  requestCompleted?(durationSeconds: number): void;
  connectorHealth?(status: string, consecutiveFailures: number, lastSuccessAt?: Date): void;
}

export class ConnectorError extends Error {
  constructor(
    public readonly code: ConnectorErrorCode,
    message: string,
    public readonly retryable = false,
    public readonly responseStatus?: number
  ) {
    super(message);
    this.name = 'ConnectorError';
  }
}
