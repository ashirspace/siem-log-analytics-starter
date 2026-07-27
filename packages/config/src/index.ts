import { z } from 'zod';

const boolFromEnv = z
  .string()
  .optional()
  .transform((value) => value?.toLowerCase() === 'true');

export const envSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  API_PORT: z.coerce.number().int().positive().default(4000),
  DASHBOARD_PORT: z.coerce.number().int().positive().default(5173),
  WORKER_HEALTH_PORT: z.coerce.number().int().positive().default(9100),
  WORKER_MODE: z.enum(['pipeline', 'parser', 'enrichment', 'detection', 'report']).default('pipeline'),
  WORKER_CONCURRENCY: z.coerce.number().int().positive().max(128).default(8),
  APP_BASE_URL: z.string().default('http://localhost:4000'),
  PUBLIC_BASE_URL: z.string().default('http://localhost:4000'),
  FRONTEND_ORIGIN: z.string().optional(),
  CORS_ORIGINS: z.string().default('http://localhost:5173'),
  TRUST_PROXY_HOPS: z.coerce.number().int().min(0).max(10).default(0),

  DATABASE_URL: z.string().min(1, 'DATABASE_URL is required'),

  NATS_URL: z.string().default('nats://localhost:4222'),
  NATS_USER: z.string().optional(),
  NATS_PASSWORD: z.string().optional(),
  NATS_STREAM_PREFIX: z.string().default('siem'),
  NATS_CONNECT_MAX_ATTEMPTS: z.coerce.number().int().positive().default(10),
  NATS_CONNECT_RETRY_MS: z.coerce.number().int().positive().default(2000),
  NATS_CONSUMER_MAX_DELIVER: z.coerce.number().int().positive().default(5),
  NATS_CONSUMER_BACKOFF_MS: z.coerce.number().int().positive().default(1000),
  NATS_RECONNECT_WAIT_MS: z.coerce.number().int().positive().default(2000),
  NATS_MAX_RECONNECT_ATTEMPTS: z.coerce.number().int().default(-1),
  NATS_DUPLICATE_WINDOW_MS: z.coerce.number().int().positive().default(120_000),
  NATS_MAX_BACKOFF_MS: z.coerce.number().int().positive().default(30_000),
  NATS_STREAM_REPLICAS: z.coerce.number().int().min(1).max(5).default(1),
  NATS_STREAM_MAX_AGE_SECONDS: z.coerce.number().int().positive().default(7 * 24 * 60 * 60),
  NATS_STREAM_MAX_BYTES: z.coerce.number().int().default(-1),
  NATS_RAW_MAX_AGE_HOURS: z.coerce.number().int().positive().default(6),
  NATS_NORMALIZED_MAX_AGE_HOURS: z.coerce.number().int().positive().default(1),
  NATS_ALERT_MAX_AGE_DAYS: z.coerce.number().int().positive().default(7),
  NATS_RAW_MAX_BYTES: z.coerce.number().int().positive().default(50 * 1024 * 1024 * 1024),
  NATS_EVENT_MAX_BYTES: z.coerce.number().int().positive().default(10 * 1024 * 1024 * 1024),
  NATS_CONSUMER_MAX_ACK_PENDING: z.coerce.number().int().positive().default(2000),

  JWT_ACCESS_SECRET: z.string().min(16, 'JWT_ACCESS_SECRET must contain at least 16 characters'),
  JWT_REFRESH_SECRET: z.string().min(16, 'JWT_REFRESH_SECRET must contain at least 16 characters'),
  JWT_ACCESS_TTL: z.string().default('15m'),
  JWT_REFRESH_TTL: z.string().default('7d'),
  API_KEY_HASH_SECRET: z.string().min(16, 'API_KEY_HASH_SECRET must contain at least 16 characters'),

  // Per-IP request rate limiting on /api/auth/login and /api/auth/refresh — separate from the
  // existing per-account lockout in apps/api/src/auth/routes.ts, which only stops one account
  // being brute-forced. This stops one source hammering the endpoint across many accounts, or
  // just flooding it with requests.
  AUTH_RATE_LIMIT_WINDOW_MS: z.coerce.number().int().positive().default(5 * 60 * 1000),
  AUTH_RATE_LIMIT_MAX: z.coerce.number().int().positive().default(20),

  ARCHIVE_PROVIDER: z.enum(['none', 'filesystem', 'minio']).default('none'),
  ARCHIVE_PATH: z.string().default('./archive'),
  ARCHIVE_RETENTION_DAYS: z.coerce.number().int().positive().default(90),
  REPORTS_PATH: z.string().default('./reports'),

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

  EVENT_STORE_PROVIDER: z.enum(['mysql', 'clickhouse']).default('mysql'),
  EVENT_RETENTION_DAYS: z.coerce.number().int().positive().default(3),
  EVENT_RETENTION_HOURS: z.coerce.number().int().positive().default(72),
  DEAD_LETTER_RETENTION_DAYS: z.coerce.number().int().positive().default(7),
  OUTBOX_HISTORY_RETENTION_DAYS: z.coerce.number().int().positive().default(30),
  RETENTION_INTERVAL_SECONDS: z.coerce.number().int().positive().default(3600),
  CLICKHOUSE_URL: z.string().optional(),

  CORRELATION_PROVIDER: z.enum(['mysql', 'redis']).default('mysql'),
  REDIS_URL: z.string().optional(),

  GEOIP_PROVIDER: z.enum(['none', 'maxmind_local']).default('none'),
  MAXMIND_DB_PATH: z.string().optional(),

  THREAT_INTEL_PROVIDER: z.enum(['none', 'local', 'otx', 'abuseipdb', 'virustotal', 'misp']).default('local'),

  AI_PROVIDER: z.enum(['none', 'ollama']).default('none'),
  OLLAMA_BASE_URL: z.string().optional(),
  OLLAMA_MODEL: z.string().optional(),

  N8N_ENABLED: boolFromEnv.default('false'),
  N8N_WEBHOOK_URL: z.string().optional(),
  N8N_ALERT_WEBHOOK_URL: z.string().optional(),
  N8N_WEBHOOK_SECRET: z.string().optional(),
  N8N_WEBHOOK_SECRET_HEADER: z.string().min(1).default('x-sentinel-signature'),
  N8N_WEBHOOK_TIMEOUT_MS: z.coerce.number().int().positive().default(5000),
  N8N_WEBHOOK_MAX_ATTEMPTS: z.coerce.number().int().positive().default(3),
  N8N_MAX_ATTEMPTS: z.coerce.number().int().positive().default(8),
  N8N_WEBHOOK_RETRY_MS: z.coerce.number().int().positive().default(500),
  ALERT_PAYLOAD_SCHEMA_VERSION: z.string().min(1).default('1.0.0'),
  N8N_ALERT_EVENT_TYPE: z.string().min(1).default('sentinel.alert.created'),
  SOCKET_LOG_EVENT: z.string().min(1).default('log:new'),
  SOCKET_ALERT_EVENT: z.string().min(1).default('alert:new'),
  SOCKET_READY_EVENT: z.string().min(1).default('system:ready'),

  ENABLE_LEGACY_API: boolFromEnv.default('false'),
  ENABLE_TEST_GENERATOR: boolFromEnv.default('false'),
  ENABLE_REPORTS: boolFromEnv.default('false'),
  ENABLE_INCIDENTS: boolFromEnv.default('false'),

  MAIL_PROVIDER: z.enum(['none', 'mailpit', 'smtp']).default('none'),
  SMTP_HOST: z.string().optional(),
  SMTP_PORT: z.coerce.number().int().positive().optional(),
  SMTP_USER: z.string().optional(),
  SMTP_PASSWORD: z.string().optional(),
  MAIL_FROM: z.string().optional(),

  SLACK_WEBHOOK_URL: z.string().optional(),
  TEAMS_WEBHOOK_URL: z.string().optional(),
  DISCORD_WEBHOOK_URL: z.string().optional(),

  TICKETING_PROVIDER: z.enum(['none', 'github', 'jira']).default('none'),
  GITHUB_TOKEN: z.string().optional(),
  GITHUB_REPOSITORY: z.string().optional(),
  JIRA_BASE_URL: z.string().optional(),
  JIRA_EMAIL: z.string().optional(),
  JIRA_API_TOKEN: z.string().optional(),
  JIRA_PROJECT_KEY: z.string().optional(),

  MINIO_ENDPOINT: z.string().optional(),
  MINIO_ACCESS_KEY: z.string().optional(),
  MINIO_SECRET_KEY: z.string().optional(),
  MINIO_BUCKET: z.string().optional(),

  OPENSEARCH_URL: z.string().optional(),
  OPENSEARCH_USERNAME: z.string().optional(),
  OPENSEARCH_PASSWORD: z.string().optional(),

  REDPANDA_BROKERS: z.string().optional(),

  PROMETHEUS_ENABLED: boolFromEnv.default('false'),
  METRICS_PORT: z.coerce.number().int().positive().default(9464),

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
  // Keep comfortably below NATS' default 1 MiB maximum because the raw-message envelope and
  // protocol headers also count toward the broker message size.
  INGEST_MAX_EVENT_BYTES: z.coerce.number().int().positive().max(950_000).default(900_000),
  INGEST_STREAM_MAX_BYTES: z.coerce.number().int().positive().default(256 * 1024 * 1024),
  INGEST_STREAM_MAX_EVENTS: z.coerce.number().int().positive().max(1_000_000).default(100_000)
  ,
  SOURCE_DELAYED_AFTER_SECONDS: z.coerce.number().int().positive().default(120),
  SOURCE_DISCONNECTED_AFTER_SECONDS: z.coerce.number().int().positive().default(600)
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
  if (config.NODE_ENV === 'production' && config.THREAT_INTEL_PROVIDER === 'local') {
    context.addIssue({
      code: z.ZodIssueCode.custom,
      path: ['THREAT_INTEL_PROVIDER'],
      message: 'The bundled local threat-intelligence fixtures are not allowed in production; use none until a licensed feed adapter is configured'
    });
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
