import type express from 'express';
import { schema, type Database } from '@siem/database';
import { and, desc, eq } from 'drizzle-orm';
import { z } from 'zod';
import { requireAuth, requirePermission } from '../auth/middleware.js';
import { recordAudit } from '../lib/audit.js';
import { isMysqlDuplicateEntry } from '../lib/database-errors.js';
import { generateSourceApiKey } from '../lib/source-keys.js';

const SOURCE_TYPES = ['application_json', 'nginx', 'linux', 'windows', 'custom_http'] as const;
const DEFAULT_PARSERS: Record<(typeof SOURCE_TYPES)[number], string> = {
  application_json: 'json',
  nginx: 'nginx-access',
  linux: 'linux-auth',
  windows: 'windows-event',
  custom_http: 'auto'
};

const createSourceSchema = z.object({
  name: z.string().trim().min(2).max(255),
  sourceType: z.enum(SOURCE_TYPES),
  parserName: z.string().trim().min(1).max(100).optional(),
  rateLimitPerMinute: z.number().int().min(60).max(100_000).default(6000)
});
const createKeySchema = z.object({
  expiresAt: z.string().datetime().optional(),
  rateLimitPerMinute: z.number().int().min(60).max(100_000).default(6000)
});

export interface SourceRoutesConfig {
  db: Database;
  accessSecret: string;
  apiKeyHashSecret: string;
  publicBaseUrl: string;
  delayedAfterSeconds: number;
  disconnectedAfterSeconds: number;
}

function sourceHealth(
  source: typeof schema.sources.$inferSelect,
  delayedAfterSeconds: number,
  disconnectedAfterSeconds: number
): 'healthy' | 'delayed' | 'disconnected' | 'disabled' {
  if (!source.enabled) return 'disabled';
  if (!source.lastSeenAt) return 'disconnected';
  const ageSeconds = (Date.now() - source.lastSeenAt.getTime()) / 1000;
  if (ageSeconds >= disconnectedAfterSeconds) return 'disconnected';
  if (ageSeconds >= delayedAfterSeconds) return 'delayed';
  return 'healthy';
}

function sourceResponse(source: typeof schema.sources.$inferSelect, config: SourceRoutesConfig) {
  return {
    ...source,
    health: sourceHealth(source, config.delayedAfterSeconds, config.disconnectedAfterSeconds),
    ingestionEndpoint: `${config.publicBaseUrl.replace(/\/$/, '')}/api/v1/logs`
  };
}

async function findTenantSource(config: SourceRoutesConfig, tenantId: string, id: string) {
  const [source] = await config.db
    .select()
    .from(schema.sources)
    .where(and(eq(schema.sources.id, id), eq(schema.sources.tenantId, tenantId)));
  return source;
}

export function registerSourceRoutes(app: express.Express, config: SourceRoutesConfig): void {
  const auth = requireAuth(config.accessSecret);
  const canRead = [auth, requirePermission('events:read')] as const;
  const canManage = [auth, requirePermission('sources:manage')] as const;

  const list = async (req: express.Request, res: express.Response, next: express.NextFunction) => {
    try {
      const rows = await config.db
        .select()
        .from(schema.sources)
        .where(eq(schema.sources.tenantId, req.user!.tenantId))
        .orderBy(desc(schema.sources.createdAt));
      res.json(rows.map((source) => sourceResponse(source, config)));
    } catch (error) {
      next(error);
    }
  };

  app.get('/api/v1/sources', ...canRead, list);
  app.get('/api/v2/sources', ...canRead, list);

  app.post('/api/v1/sources', ...canManage, async (req, res, next) => {
    try {
      const input = createSourceSchema.parse(req.body);
      const [inserted] = await config.db
        .insert(schema.sources)
        .values({
          tenantId: req.user!.tenantId,
          name: input.name,
          sourceType: input.sourceType,
          parserName: input.parserName ?? DEFAULT_PARSERS[input.sourceType],
          integration: 'http',
          status: 'disconnected'
        })
        .$returningId();
      const source = await findTenantSource(config, req.user!.tenantId, inserted.id);
      if (!source) throw new Error('Created source could not be reloaded');
      const generated = generateSourceApiKey(config.apiKeyHashSecret);
      const [keyId] = await config.db
        .insert(schema.sourceApiKeys)
        .values({
          sourceId: source.id,
          keyPrefix: generated.prefix,
          keyHash: generated.hash,
          rateLimitPerMinute: input.rateLimitPerMinute
        })
        .$returningId();
      await recordAudit(config.db, {
        tenantId: req.user!.tenantId,
        actorId: req.user!.sub,
        action: 'source.created',
        targetType: 'source',
        targetId: source.id,
        metadata: { sourceType: source.sourceType, parserName: source.parserName, keyId: keyId.id }
      });
      const endpoint = `${config.publicBaseUrl.replace(/\/$/, '')}/api/v1/logs`;
      res.status(201).json({
        source: sourceResponse(source, config),
        key: { id: keyId.id, prefix: generated.prefix, plaintext: generated.plaintext, shownOnce: true },
        ingestionEndpoint: endpoint,
        curlCommand: `curl -X POST "${endpoint}" -H "Content-Type: application/json" -H "X-API-Key: ${generated.plaintext}" -d '{"timestamp":"${new Date().toISOString()}","message":"ABP SIEM connection test","eventType":"connection_test"}'`
      });
    } catch (error) {
      if (isMysqlDuplicateEntry(error)) {
        return res.status(409).json({ error: 'A source with this name already exists' });
      }
      next(error);
    }
  });

  app.get('/api/v1/sources/:id', ...canRead, async (req, res, next) => {
    try {
      const source = await findTenantSource(config, req.user!.tenantId, String(req.params.id));
      if (!source) return res.status(404).json({ error: 'Source not found' });
      const keys = await config.db
        .select({
          id: schema.sourceApiKeys.id,
          keyPrefix: schema.sourceApiKeys.keyPrefix,
          enabled: schema.sourceApiKeys.enabled,
          createdAt: schema.sourceApiKeys.createdAt,
          expiresAt: schema.sourceApiKeys.expiresAt,
          lastUsedAt: schema.sourceApiKeys.lastUsedAt,
          revokedAt: schema.sourceApiKeys.revokedAt,
          rateLimitPerMinute: schema.sourceApiKeys.rateLimitPerMinute
        })
        .from(schema.sourceApiKeys)
        .where(eq(schema.sourceApiKeys.sourceId, source.id));
      res.json({ ...sourceResponse(source, config), keys });
    } catch (error) {
      next(error);
    }
  });

  const createKey = async (req: express.Request, res: express.Response, next: express.NextFunction) => {
    try {
      const source = await findTenantSource(config, req.user!.tenantId, String(req.params.id));
      if (!source) return res.status(404).json({ error: 'Source not found' });
      const input = createKeySchema.parse(req.body ?? {});
      const generated = generateSourceApiKey(config.apiKeyHashSecret);
      const [inserted] = await config.db
        .insert(schema.sourceApiKeys)
        .values({
          sourceId: source.id,
          keyPrefix: generated.prefix,
          keyHash: generated.hash,
          expiresAt: input.expiresAt ? new Date(input.expiresAt) : null,
          rateLimitPerMinute: input.rateLimitPerMinute
        })
        .$returningId();
      await recordAudit(config.db, {
        tenantId: req.user!.tenantId,
        actorId: req.user!.sub,
        action: 'source.key_created',
        targetType: 'source',
        targetId: source.id,
        metadata: { keyId: inserted.id, prefix: generated.prefix }
      });
      res.status(201).json({ id: inserted.id, prefix: generated.prefix, plaintext: generated.plaintext, shownOnce: true });
    } catch (error) {
      next(error);
    }
  };

  app.post('/api/v1/sources/:id/keys', ...canManage, createKey);

  app.post('/api/v1/sources/:id/keys/rotate', ...canManage, async (req, res, next) => {
    try {
      const source = await findTenantSource(config, req.user!.tenantId, String(req.params.id));
      if (!source) return res.status(404).json({ error: 'Source not found' });
      const input = createKeySchema.parse(req.body ?? {});
      const generated = generateSourceApiKey(config.apiKeyHashSecret);
      const now = new Date();
      let keyId = '';
      await config.db.transaction(async (tx) => {
        await tx
          .update(schema.sourceApiKeys)
          .set({ enabled: false, revokedAt: now })
          .where(and(eq(schema.sourceApiKeys.sourceId, source.id), eq(schema.sourceApiKeys.enabled, true)));
        const [inserted] = await tx
          .insert(schema.sourceApiKeys)
          .values({
            sourceId: source.id,
            keyPrefix: generated.prefix,
            keyHash: generated.hash,
            expiresAt: input.expiresAt ? new Date(input.expiresAt) : null,
            rateLimitPerMinute: input.rateLimitPerMinute
          })
          .$returningId();
        keyId = inserted.id;
      });
      await recordAudit(config.db, {
        tenantId: req.user!.tenantId,
        actorId: req.user!.sub,
        action: 'source.key_rotated',
        targetType: 'source',
        targetId: source.id,
        metadata: { keyId, prefix: generated.prefix }
      });
      res.status(201).json({ id: keyId, prefix: generated.prefix, plaintext: generated.plaintext, shownOnce: true });
    } catch (error) {
      next(error);
    }
  });

  app.delete('/api/v1/sources/:id/keys/:keyId', ...canManage, async (req, res, next) => {
    try {
      const source = await findTenantSource(config, req.user!.tenantId, String(req.params.id));
      if (!source) return res.status(404).json({ error: 'Source not found' });
      await config.db
        .update(schema.sourceApiKeys)
        .set({ enabled: false, revokedAt: new Date() })
        .where(
          and(
            eq(schema.sourceApiKeys.id, String(req.params.keyId)),
            eq(schema.sourceApiKeys.sourceId, source.id)
          )
        );
      await recordAudit(config.db, {
        tenantId: req.user!.tenantId,
        actorId: req.user!.sub,
        action: 'source.key_revoked',
        targetType: 'source',
        targetId: source.id,
        metadata: { keyId: String(req.params.keyId) }
      });
      res.status(204).end();
    } catch (error) {
      next(error);
    }
  });

  app.post('/api/v1/sources/:id/test', ...canManage, async (req, res, next) => {
    try {
      const source = await findTenantSource(config, req.user!.tenantId, String(req.params.id));
      if (!source) return res.status(404).json({ error: 'Source not found' });
      res.json({
        sourceId: source.id,
        status: sourceHealth(source, config.delayedAfterSeconds, config.disconnectedAfterSeconds),
        lastSeenAt: source.lastSeenAt,
        message: source.lastSeenAt
          ? 'The source has authenticated and delivered an event.'
          : 'No event has arrived yet. Send the generated curl test command and retry.'
      });
    } catch (error) {
      next(error);
    }
  });

  app.patch('/api/v1/sources/:id', ...canManage, async (req, res, next) => {
    try {
      const source = await findTenantSource(config, req.user!.tenantId, String(req.params.id));
      if (!source) return res.status(404).json({ error: 'Source not found' });
      const input = z.object({ enabled: z.boolean() }).parse(req.body);
      await config.db
        .update(schema.sources)
        .set({ enabled: input.enabled, status: input.enabled ? 'disconnected' : 'disabled', updatedAt: new Date() })
        .where(eq(schema.sources.id, source.id));
      const updated = await findTenantSource(config, req.user!.tenantId, source.id);
      res.json(updated ? sourceResponse(updated, config) : null);
    } catch (error) {
      next(error);
    }
  });

  app.get('/api/v1/sources/:id/config/fluent-bit', ...canManage, async (req, res, next) => {
    try {
      const source = await findTenantSource(config, req.user!.tenantId, String(req.params.id));
      if (!source) return res.status(404).json({ error: 'Source not found' });
      const url = new URL(config.publicBaseUrl);
      const tls = url.protocol === 'https:' ? 'On' : 'Off';
      res.type('text/plain').send(`[SERVICE]
    Flush 5
    storage.path \${BUFFER_PATH}
    storage.total_limit_size 1G

[OUTPUT]
    Name http
    Match *
    Host ${url.hostname}
    Port ${url.port || (tls === 'On' ? '443' : '80')}
    URI /api/v1/logs
    Format json
    Header Content-Type application/json
    Header X-API-Key \${SIEM_API_KEY}
    tls ${tls}
    Retry_Limit False
    storage.total_limit_size 1G
`);
    } catch (error) {
      next(error);
    }
  });
}
