import { z } from 'zod';

const boolFromEnv = z
  .string()
  .optional()
  .transform((value) => value?.toLowerCase() === 'true');
const optionalUrl = z.preprocess(
  (value) => (value === '' ? undefined : value),
  z.string().url().optional()
);

export const envSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  API_PORT: z.coerce.number().int().positive().default(4000),
  DASHBOARD_PORT: z.coerce.number().int().positive().default(5173),
  WORKER_HEALTH_PORT: z.coerce.number().int().positive().default(9100),
  WORKER_CONCURRENCY: z.coerce.number().int().positive().max(128).default(8),
  APP_BASE_URL: z.string().default('http://localhost:4000'),
  PUBLIC_BASE_URL: z.string().default('http://localhost:4000'),
  FRONTEND_ORIGIN: z.string().optional(),
  CORS_ORIGINS: z.string().default('http://localhost:5173'),
  TRUST_PROXY_HOPS: z.coerce.number().int().min(0).max(10).default(0),

  DATABASE_URL: z.string().min(1, 'DATABASE_URL is required'),

  BROKER_PROVIDER: z.literal('aws').default('aws'),
  BROKER_SUBJECT_PREFIX: z.string().min(1).default('siem'),
  BROKER_CONNECT_RETRY_MS: z.coerce.number().int().positive().default(2000),
  BROKER_CONSUMER_MAX_DELIVER: z.coerce.number().int().min(2).max(100).default(5),
  BROKER_CONSUMER_BACKOFF_MS: z.coerce.number().int().positive().default(1000),
  BROKER_MAX_BACKOFF_MS: z.coerce.number().int().positive().default(30_000),
  BROKER_DUPLICATE_WINDOW_MS: z.coerce.number().int().positive().default(5 * 60 * 1000),
  AWS_REGION: z.string().min(1).default('ap-south-1'),
  AWS_ENDPOINT_URL: optionalUrl,
  AWS_SNS_LOGS_TOPIC_ARN: z.string().default('arn:aws:sns:ap-south-1:000000000000:sentinelflow-logs'),
  AWS_SNS_EVENTS_TOPIC_ARN: z.string().default('arn:aws:sns:ap-south-1:000000000000:sentinelflow-events'),
  AWS_SQS_PIPELINE_QUEUE_URL: z.string().url().default('http://localhost:4566/000000000000/sentinelflow-pipeline'),
  AWS_SQS_API_LIVE_LOG_QUEUE_URL: z.string().url().default('http://localhost:4566/000000000000/sentinelflow-api-live-logs'),
  AWS_SQS_API_LIVE_ALERT_QUEUE_URL: z.string().url().default('http://localhost:4566/000000000000/sentinelflow-api-live-alerts'),
  AWS_SQS_VISIBILITY_TIMEOUT_SECONDS: z.coerce.number().int().min(1).max(43_200).default(60),
  AWS_SQS_WAIT_TIME_SECONDS: z.coerce.number().int().min(1).max(20).default(20),
  AWS_SECRETS_MANAGER_SECRET_ID: z.string().optional(),
  AWS_KMS_KEY_ARN: z.string().optional(),

  JWT_ACCESS_SECRET: z.string().min(16, 'JWT_ACCESS_SECRET must contain at least 16 characters'),
  JWT_REFRESH_SECRET: z.string().min(16, 'JWT_REFRESH_SECRET must contain at least 16 characters'),
  JWT_ACCESS_TTL: z.string().default('15m'),
  JWT_REFRESH_TTL: z.string().default('7d'),
  API_KEY_HASH_SECRET: z.string().min(16, 'API_KEY_HASH_SECRET must contain at least 16 characters'),

  // Per-IP request rate limiting on /api/auth/login and /api/auth/refresh — separate from the
  // existing per-account lockout in backend/api/src/auth/routes.ts, which only stops one account
  // being brute-forced. This stops one source hammering the endpoint across many accounts, or
  // just flooding it with requests.
  AUTH_RATE_LIMIT_WINDOW_MS: z.coerce.number().int().positive().default(5 * 60 * 1000),
  AUTH_RATE_LIMIT_MAX: z.coerce.number().int().positive().default(20),

  ENRICHMENT_DATA_PATH: z.string().default('./data'),
  SIGMA_RULES_PATH: z.string().default('./rules/sigma'),
  PARSER_CONFIG_PATH: z.string().default('./config/parsers.json'),
  NORMALIZATION_CONFIG_PATH: z.string().default('./config/normalization.json'),
  DETECTION_RULES_PATH: z.string().default('./config/detection-rules.json'),
  RISK_SCORING_CONFIG_PATH: z.string().default('./config/risk-scoring.json'),
  DEFAULT_TENANT_ID: z.string().min(1).default('default'),
  DEFAULT_ORGANIZATION_ID: z.string().min(1).default('default'),
  ENABLE_BUILTIN_RULES: boolFromEnv.default('false'),
  ENABLE_SIGMA_RULES: boolFromEnv.default('true'),
  RULE_OVERRIDES_REFRESH_MS: z.coerce.number().int().positive().default(30_000),

  EVENT_RETENTION_HOURS: z.coerce.number().int().positive().default(72),
  DEAD_LETTER_RETENTION_DAYS: z.coerce.number().int().positive().default(7),
  OUTBOX_HISTORY_RETENTION_DAYS: z.coerce.number().int().positive().default(30),
  RETENTION_INTERVAL_SECONDS: z.coerce.number().int().positive().default(3600),
  N8N_ENABLED: boolFromEnv.default('false'),
  N8N_WEBHOOK_URL: z.string().optional(),
  N8N_ALERT_WEBHOOK_URL: z.string().optional(),
  N8N_WEBHOOK_SECRET: z.string().optional(),
  N8N_MAX_ATTEMPTS: z.coerce.number().int().positive().default(8),

  INGEST_API_KEY: z.string().min(1).optional(),
  INGEST_API_KEYS: z.string().optional(),
  INGEST_API_KEY_HEADER: z.string().min(1).default('x-api-key'),
  INGEST_SOURCE_HEADER: z.string().min(1).default('x-log-source'),
  INGEST_SOURCE_TYPE_HEADER: z.string().min(1).default('x-log-source-type'),
  INGEST_INTEGRATION_HEADER: z.string().min(1).default('x-log-integration'),
  INGEST_PARSER_HEADER: z.string().min(1).default('x-log-parser'),
  INGEST_TENANT_HEADER: z.string().min(1).default('x-tenant-id'),
  INGEST_DEFAULT_SOURCE: z.string().min(1).default('http-ingest'),
  INGEST_DEFAULT_SOURCE_TYPE: z.string().min(1).default('application'),
  INGEST_DEFAULT_INTEGRATION: z.string().min(1).default('http-json'),
  INGEST_MAX_BATCH_SIZE: z.coerce.number().int().positive().max(10_000).default(1000),
  INGEST_BODY_LIMIT: z.string().min(1).default('16mb'),
  INGEST_PUBLISH_CONCURRENCY: z.coerce.number().int().positive().max(256).default(32),
  // The raw envelope and SNS attributes also count toward SNS' 256 KiB message limit.
  INGEST_MAX_EVENT_BYTES: z.coerce.number().int().positive().max(240_000).default(240_000),
  INGEST_STREAM_MAX_BYTES: z.coerce.number().int().positive().default(256 * 1024 * 1024),
  INGEST_STREAM_MAX_EVENTS: z.coerce.number().int().positive().max(1_000_000).default(100_000),
  SOURCE_DELAYED_AFTER_SECONDS: z.coerce.number().int().positive().default(120),
  SOURCE_DISCONNECTED_AFTER_SECONDS: z.coerce.number().int().positive().default(600),
  CONNECTOR_RUNNER_ENABLED: boolFromEnv.default('true'),
  CONNECTOR_RUNNER_PORT: z.coerce.number().int().positive().default(9300),
  CONNECTOR_RUNNER_POLL_INTERVAL_MS: z.coerce.number().int().min(1000).default(10_000),
  CONNECTOR_DEFAULT_TIMEOUT_MS: z.coerce.number().int().min(1000).max(60_000).default(10_000),
  CONNECTOR_MAX_RESPONSE_BYTES: z.coerce.number().int().min(1024).default(5 * 1024 * 1024),
  CONNECTOR_MAX_EVENTS_PER_RUN: z.coerce.number().int().min(1).max(10_000).default(1000),
  CONNECTOR_MAX_PAGES_PER_RUN: z.coerce.number().int().min(1).max(100).default(20),
  CONNECTOR_ALLOW_PRIVATE_NETWORKS: boolFromEnv.default('false'),
  CONNECTOR_ALLOW_INSECURE_HTTP: boolFromEnv.default('false')
}).superRefine((config, context) => {
  const configuredKeys = [
    ...(config.INGEST_API_KEYS?.split(',') ?? []),
    ...(config.INGEST_API_KEY ? [config.INGEST_API_KEY] : [])
  ].map((key) => key.trim()).filter(Boolean);
  if (config.NODE_ENV === 'production' && configuredKeys.some((key) => key.length < 16)) {
    context.addIssue({ code: z.ZodIssueCode.custom, path: ['INGEST_API_KEYS'], message: 'Production ingest API keys must be at least 16 characters' });
  }
  if (config.NODE_ENV === 'production' && (config.JWT_ACCESS_SECRET.includes('dev-only') || config.JWT_ACCESS_SECRET.length < 32)) {
    context.addIssue({ code: z.ZodIssueCode.custom, path: ['JWT_ACCESS_SECRET'], message: 'Production access secret must be a unique value of at least 32 characters' });
  }
  if (config.NODE_ENV === 'production' && (config.JWT_REFRESH_SECRET.includes('dev-only') || config.JWT_REFRESH_SECRET.length < 32)) {
    context.addIssue({ code: z.ZodIssueCode.custom, path: ['JWT_REFRESH_SECRET'], message: 'Production refresh secret must be a unique value of at least 32 characters' });
  }
  if (config.NODE_ENV === 'production' && config.API_KEY_HASH_SECRET.length < 32) {
    context.addIssue({ code: z.ZodIssueCode.custom, path: ['API_KEY_HASH_SECRET'], message: 'Production API-key HMAC secret must contain at least 32 characters' });
  }
  if (config.NODE_ENV === 'production' && /mysql:\/\/siem:siem@/i.test(config.DATABASE_URL)) {
    context.addIssue({ code: z.ZodIssueCode.custom, path: ['DATABASE_URL'], message: 'Production database credentials must not use the development defaults' });
  }
  if (config.NODE_ENV === 'production' && config.AWS_ENDPOINT_URL) {
    context.addIssue({ code: z.ZodIssueCode.custom, path: ['AWS_ENDPOINT_URL'], message: 'Production must use native AWS service endpoints, not LocalStack' });
  }
  if (config.NODE_ENV === 'production' && config.CONNECTOR_ALLOW_INSECURE_HTTP) {
    context.addIssue({ code: z.ZodIssueCode.custom, path: ['CONNECTOR_ALLOW_INSECURE_HTTP'], message: 'Production HTTP connectors must use HTTPS' });
  }
  if (
    config.NODE_ENV === 'production' &&
    [
      config.AWS_SNS_LOGS_TOPIC_ARN,
      config.AWS_SNS_EVENTS_TOPIC_ARN,
      config.AWS_SQS_PIPELINE_QUEUE_URL,
      config.AWS_SQS_API_LIVE_LOG_QUEUE_URL,
      config.AWS_SQS_API_LIVE_ALERT_QUEUE_URL
    ].some((value) => value.includes('000000000000') || value.includes('localhost'))
  ) {
    context.addIssue({ code: z.ZodIssueCode.custom, path: ['AWS_REGION'], message: 'Production AWS resource identifiers must not use LocalStack defaults' });
  }
  if (config.N8N_ENABLED && !config.N8N_ALERT_WEBHOOK_URL && !config.N8N_WEBHOOK_URL) {
    context.addIssue({ code: z.ZodIssueCode.custom, path: ['N8N_ALERT_WEBHOOK_URL'], message: 'An n8n webhook URL is required when N8N_ENABLED=true' });
  }
  if (config.NODE_ENV === 'production' && config.N8N_ENABLED && (!config.N8N_WEBHOOK_SECRET || config.N8N_WEBHOOK_SECRET.length < 16)) {
    context.addIssue({ code: z.ZodIssueCode.custom, path: ['N8N_WEBHOOK_SECRET'], message: 'Production n8n delivery requires a webhook secret of at least 16 characters' });
  }
});

export type SiemConfig = z.infer<typeof envSchema>;

let cached: SiemConfig | undefined;

/**
 * Parses and validates process.env once per process. Throws with a readable message
 * listing every invalid variable instead of crashing on the first Zod issue, since
 * misconfiguration at startup is the most common self-inflicted outage in this stack.
 */
export function loadConfig(source: NodeJS.ProcessEnv = process.env): SiemConfig {
  if (cached) return cached;
  const result = envSchema.safeParse(source);
  if (!result.success) {
    const issues = result.error.issues.map((issue) => `  - ${issue.path.join('.')}: ${issue.message}`).join('\n');
    throw new Error(`Invalid environment configuration:\n${issues}`);
  }
  cached = result.data;
  return cached;
}

export function resetConfigCacheForTests(): void {
  cached = undefined;
}
