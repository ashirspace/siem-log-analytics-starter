import { z } from 'zod';

const boolFromEnv = z
  .string()
  .optional()
  .transform((value) => value?.toLowerCase() === 'true');

export const envSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  API_PORT: z.coerce.number().int().positive().default(4000),
  DASHBOARD_PORT: z.coerce.number().int().positive().default(5173),
  APP_BASE_URL: z.string().default('http://localhost:4000'),
  CORS_ORIGINS: z.string().default('http://localhost:5173'),

  DATABASE_URL: z.string().default('postgres://siem:siem@localhost:5432/siem'),
  POSTGRES_USER: z.string().default('siem'),
  POSTGRES_PASSWORD: z.string().default('siem'),
  POSTGRES_DB: z.string().default('siem'),

  NATS_URL: z.string().default('nats://localhost:4222'),
  NATS_USER: z.string().optional(),
  NATS_PASSWORD: z.string().optional(),
  NATS_STREAM_PREFIX: z.string().default('siem'),

  JWT_ACCESS_SECRET: z.string().min(16).default('dev-only-access-secret-change-me-0000000000'),
  JWT_REFRESH_SECRET: z.string().min(16).default('dev-only-refresh-secret-change-me-0000000000'),
  JWT_ACCESS_TTL: z.string().default('15m'),
  JWT_REFRESH_TTL: z.string().default('7d'),

  // Per-IP request rate limiting on /api/auth/login and /api/auth/refresh — separate from the
  // existing per-account lockout in apps/api/src/auth/routes.ts, which only stops one account
  // being brute-forced. This stops one source hammering the endpoint across many accounts, or
  // just flooding it with requests.
  AUTH_RATE_LIMIT_WINDOW_MS: z.coerce.number().int().positive().default(5 * 60 * 1000),
  AUTH_RATE_LIMIT_MAX: z.coerce.number().int().positive().default(20),

  ARCHIVE_PROVIDER: z.enum(['filesystem', 'minio']).default('filesystem'),
  ARCHIVE_PATH: z.string().default('./archive'),
  ARCHIVE_RETENTION_DAYS: z.coerce.number().int().positive().default(90),
  REPORTS_PATH: z.string().default('./reports'),

  ENRICHMENT_DATA_PATH: z.string().default('./data'),
  SIGMA_RULES_PATH: z.string().default('./rules/sigma'),

  EVENT_STORE_PROVIDER: z.enum(['postgres', 'clickhouse']).default('postgres'),
  EVENT_RETENTION_DAYS: z.coerce.number().int().positive().default(90),
  CLICKHOUSE_URL: z.string().optional(),

  CORRELATION_PROVIDER: z.enum(['postgres', 'redis']).default('postgres'),
  REDIS_URL: z.string().optional(),

  GEOIP_PROVIDER: z.enum(['none', 'maxmind_local']).default('none'),
  MAXMIND_DB_PATH: z.string().optional(),

  THREAT_INTEL_PROVIDER: z.enum(['none', 'local', 'otx', 'abuseipdb', 'virustotal', 'misp']).default('local'),

  AI_PROVIDER: z.enum(['none', 'ollama']).default('none'),
  OLLAMA_BASE_URL: z.string().optional(),
  OLLAMA_MODEL: z.string().optional(),

  N8N_ENABLED: boolFromEnv.default('false'),
  N8N_WEBHOOK_URL: z.string().optional(),
  N8N_WEBHOOK_SECRET: z.string().optional(),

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

  INGEST_API_KEY: z.string().default('demo-key')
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
