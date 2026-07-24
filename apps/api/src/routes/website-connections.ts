import type express from 'express';
import { and, desc, eq, gte } from 'drizzle-orm';
import { z } from 'zod';
import { schema, type Database } from '@siem/database';
import { requireAuth, requirePermission } from '../auth/middleware.js';
import { recordAudit } from '../lib/audit.js';
import {
  generateWebsiteApiKey,
  hashWebsiteApiKey,
  visibleKeyPrefix
} from '../lib/website-keys.js';

export interface WebsiteConnectionRoutesConfig {
  db: Database;
  accessSecret: string;
  ingestApiKeyHeader: string;
}

const websiteInputSchema = z.object({
  websiteUrl: z
    .string()
    .trim()
    .min(1, 'Enter your live application URL')
    .url('Enter a complete URL such as https://example.com')
    .refine((value) => ['http:', 'https:'].includes(new URL(value).protocol), {
      message: 'Application URL must start with http:// or https://'
    }),
  hostingProvider: z.enum([
    'aws',
    'azure',
    'google_cloud',
    'vercel',
    'render',
    'railway',
    'hostinger',
    'digitalocean',
    'vps',
    'docker',
    'other'
  ]).default('other'),
  runtime: z.enum([
    'universal',
    'node',
    'nextjs',
    'python',
    'django_flask',
    'php',
    'laravel',
    'java',
    'spring_boot',
    'dotnet',
    'go',
    'ruby_rails'
  ]).default('universal')
});

const websiteMetadataSchema = websiteInputSchema.pick({
  hostingProvider: true,
  runtime: true
}).partial().refine((value) => Object.keys(value).length > 0, {
  message: 'Select a hosting provider or language/framework'
});

const publicColumns = {
  id: schema.websiteConnections.id,
  websiteUrl: schema.websiteConnections.websiteUrl,
  sourceName: schema.websiteConnections.sourceName,
  hostingProvider: schema.websiteConnections.hostingProvider,
  runtime: schema.websiteConnections.runtime,
  apiKeyPrefix: schema.websiteConnections.apiKeyPrefix,
  active: schema.websiteConnections.active,
  verificationStartedAt: schema.websiteConnections.verificationStartedAt,
  lastReceivedAt: schema.websiteConnections.lastReceivedAt,
  lastTestedAt: schema.websiteConnections.lastTestedAt,
  disconnectedAt: schema.websiteConnections.disconnectedAt,
  createdAt: schema.websiteConnections.createdAt,
  updatedAt: schema.websiteConnections.updatedAt
};

function normalizeWebsiteUrl(input: string): string {
  const parsed = new URL(input);
  parsed.username = '';
  parsed.password = '';
  parsed.search = '';
  parsed.hash = '';
  parsed.pathname = '/';
  return parsed.toString();
}

function sourceNameFromUrl(websiteUrl: string): string {
  return new URL(websiteUrl).hostname.toLowerCase().replace(/^www\./, '');
}

function ingestionPath(connectionId: string): string {
  return `/api/ingest/${connectionId}`;
}

function connectionStatus(connection: {
  active: boolean;
  lastReceivedAt: Date | null;
  verificationStartedAt: Date;
}): 'connected' | 'awaiting_logs' | 'disconnected' {
  if (!connection.active) return 'disconnected';
  if (
    connection.lastReceivedAt &&
    connection.lastReceivedAt.getTime() >= connection.verificationStartedAt.getTime()
  ) {
    return 'connected';
  }
  return 'awaiting_logs';
}

function serializeConnection<T extends {
  active: boolean;
  lastReceivedAt: Date | null;
  verificationStartedAt: Date;
}>(connection: T) {
  return { ...connection, status: connectionStatus(connection) };
}

export function registerWebsiteConnectionRoutes(
  app: express.Express,
  config: WebsiteConnectionRoutesConfig
): void {
  const auth = requireAuth(config.accessSecret);
  const manage = requirePermission('settings:manage');

  app.get('/api/v2/website-connections', auth, manage, async (req, res, next) => {
    try {
      const rows = await config.db
        .select(publicColumns)
        .from(schema.websiteConnections)
        .where(eq(schema.websiteConnections.tenantId, req.user!.tenantId))
        .orderBy(desc(schema.websiteConnections.createdAt));

      res.json(
        rows.map((row) => ({
          ...serializeConnection(row),
          ingestionPath: ingestionPath(row.id),
          apiKeyHeader: config.ingestApiKeyHeader
        }))
      );
    } catch (error) {
      next(error);
    }
  });

  app.post('/api/v2/website-connections', auth, manage, async (req, res, next) => {
    try {
      const input = websiteInputSchema.parse(req.body);
      const websiteUrl = normalizeWebsiteUrl(input.websiteUrl);
      const [existing] = await config.db
        .select({ id: schema.websiteConnections.id, active: schema.websiteConnections.active })
        .from(schema.websiteConnections)
        .where(
          and(
            eq(schema.websiteConnections.tenantId, req.user!.tenantId),
            eq(schema.websiteConnections.websiteUrl, websiteUrl)
          )
        );

      if (existing) {
        return res.status(409).json({
          error: existing.active
            ? 'This backend is already connected. Select it below to view its setup.'
            : 'This backend was disconnected. Regenerate its key to connect it again.'
        });
      }

      const apiKey = generateWebsiteApiKey();
      const [createdId] = await config.db
        .insert(schema.websiteConnections)
        .values({
          tenantId: req.user!.tenantId,
          createdBy: req.user!.sub,
          websiteUrl,
          sourceName: sourceNameFromUrl(websiteUrl),
          hostingProvider: input.hostingProvider,
          runtime: input.runtime,
          apiKeyHash: hashWebsiteApiKey(apiKey),
          apiKeyPrefix: visibleKeyPrefix(apiKey)
        })
        .$returningId();

      const [created] = await config.db
        .select(publicColumns)
        .from(schema.websiteConnections)
        .where(eq(schema.websiteConnections.id, createdId.id));
      if (!created) throw new Error('Created backend connection could not be loaded');

      await recordAudit(config.db, {
        tenantId: req.user!.tenantId,
        actorId: req.user!.sub,
        action: 'website_connection.created',
        targetType: 'website_connection',
        targetId: created.id,
        metadata: {
          websiteUrl,
          sourceName: created.sourceName,
          hostingProvider: created.hostingProvider,
          runtime: created.runtime
        }
      });

      res.status(201).json({
        ...serializeConnection(created),
        apiKey,
        ingestionPath: ingestionPath(created.id),
        apiKeyHeader: config.ingestApiKeyHeader,
        message: 'Copy the API key now. Sentinel Flow stores only its secure hash.'
      });
    } catch (error) {
      next(error);
    }
  });

  app.patch('/api/v2/website-connections/:id', auth, manage, async (req, res, next) => {
    try {
      const connectionId = String(req.params.id);
      const patch = websiteMetadataSchema.parse(req.body);
      const [existing] = await config.db
        .select({ id: schema.websiteConnections.id })
        .from(schema.websiteConnections)
        .where(
          and(
            eq(schema.websiteConnections.id, connectionId),
            eq(schema.websiteConnections.tenantId, req.user!.tenantId)
          )
        );
      if (!existing) return res.status(404).json({ error: 'Backend connection not found' });

      await config.db
        .update(schema.websiteConnections)
        .set({ ...patch, updatedAt: new Date() })
        .where(eq(schema.websiteConnections.id, connectionId));
      const [updated] = await config.db
        .select(publicColumns)
        .from(schema.websiteConnections)
        .where(eq(schema.websiteConnections.id, connectionId));
      if (!updated) throw new Error('Updated backend connection could not be loaded');

      await recordAudit(config.db, {
        tenantId: req.user!.tenantId,
        actorId: req.user!.sub,
        action: 'website_connection.metadata_updated',
        targetType: 'website_connection',
        targetId: connectionId,
        metadata: patch
      });

      res.json({
        ...serializeConnection(updated),
        ingestionPath: ingestionPath(updated.id),
        apiKeyHeader: config.ingestApiKeyHeader
      });
    } catch (error) {
      next(error);
    }
  });

  app.post('/api/v2/website-connections/:id/test', auth, manage, async (req, res, next) => {
    try {
      const connectionId = String(req.params.id);
      const [connection] = await config.db
        .select(publicColumns)
        .from(schema.websiteConnections)
        .where(
          and(
            eq(schema.websiteConnections.id, connectionId),
            eq(schema.websiteConnections.tenantId, req.user!.tenantId)
          )
        );
      if (!connection) return res.status(404).json({ error: 'Backend connection not found' });
      if (!connection.active) {
        return res.status(409).json({
          connected: false,
          status: 'disconnected',
          message: 'This backend is disconnected. Regenerate its API key to reconnect it.'
        });
      }

      const [latestEvent] = await config.db
        .select({
          id: schema.events.id,
          timestamp: schema.events.timestamp,
          receivedAt: schema.events.receivedAt,
          message: schema.events.message
        })
        .from(schema.events)
        .where(
          and(
            eq(schema.events.tenantId, req.user!.tenantId),
            eq(schema.events.integration, `website-http:${connection.id}`),
            gte(schema.events.receivedAt, connection.verificationStartedAt)
          )
        )
        .orderBy(desc(schema.events.receivedAt))
        .limit(1);

      const testedAt = new Date();
      await config.db
        .update(schema.websiteConnections)
        .set({ lastTestedAt: testedAt, updatedAt: testedAt })
        .where(eq(schema.websiteConnections.id, connection.id));

      if (latestEvent) {
        return res.json({
          connected: true,
          status: 'connected',
          message: 'Connection successful. Sentinel Flow received and stored a backend log.',
          lastEvent: latestEvent
        });
      }

      const processing = Boolean(
        connection.lastReceivedAt &&
        connection.lastReceivedAt.getTime() >= connection.verificationStartedAt.getTime()
      );
      return res.json({
        connected: false,
        status: processing ? 'processing' : 'awaiting_logs',
        message: processing
          ? 'A log reached the API and is being processed. Wait a few seconds and test again.'
          : 'No backend log has arrived yet. Paste the snippet into backend code, redeploy it, trigger the instrumented action, and test again.'
      });
    } catch (error) {
      next(error);
    }
  });

  app.get('/api/v2/website-connections/:id/logs', auth, manage, async (req, res, next) => {
    try {
      const connectionId = String(req.params.id);
      const [connection] = await config.db
        .select({ id: schema.websiteConnections.id })
        .from(schema.websiteConnections)
        .where(
          and(
            eq(schema.websiteConnections.id, connectionId),
            eq(schema.websiteConnections.tenantId, req.user!.tenantId)
          )
        );
      if (!connection) return res.status(404).json({ error: 'Backend connection not found' });

      const limit = Math.min(Math.max(Number(req.query.limit ?? 20), 1), 100);
      const rows = await config.db
        .select({
          id: schema.events.id,
          timestamp: schema.events.timestamp,
          severity: schema.events.severity,
          eventType: schema.events.eventType,
          eventAction: schema.events.eventAction,
          eventOutcome: schema.events.eventOutcome,
          sourceIp: schema.events.sourceIp,
          userName: schema.events.userName,
          message: schema.events.message
        })
        .from(schema.events)
        .where(
          and(
            eq(schema.events.tenantId, req.user!.tenantId),
            eq(schema.events.integration, `website-http:${connection.id}`)
          )
        )
        .orderBy(desc(schema.events.timestamp))
        .limit(limit);

      res.json(rows);
    } catch (error) {
      next(error);
    }
  });

  app.post('/api/v2/website-connections/:id/regenerate-key', auth, manage, async (req, res, next) => {
    try {
      const connectionId = String(req.params.id);
      const [existing] = await config.db
        .select({ id: schema.websiteConnections.id })
        .from(schema.websiteConnections)
        .where(
          and(
            eq(schema.websiteConnections.id, connectionId),
            eq(schema.websiteConnections.tenantId, req.user!.tenantId)
          )
        );
      if (!existing) return res.status(404).json({ error: 'Backend connection not found' });

      const apiKey = generateWebsiteApiKey();
      const rotatedAt = new Date();
      await config.db
        .update(schema.websiteConnections)
        .set({
          apiKeyHash: hashWebsiteApiKey(apiKey),
          apiKeyPrefix: visibleKeyPrefix(apiKey),
          active: true,
          verificationStartedAt: rotatedAt,
          lastReceivedAt: null,
          disconnectedAt: null,
          updatedAt: rotatedAt
        })
        .where(eq(schema.websiteConnections.id, connectionId));

      const [updated] = await config.db
        .select(publicColumns)
        .from(schema.websiteConnections)
        .where(eq(schema.websiteConnections.id, connectionId));
      if (!updated) throw new Error('Updated backend connection could not be loaded');

      await recordAudit(config.db, {
        tenantId: req.user!.tenantId,
        actorId: req.user!.sub,
        action: 'website_connection.key_regenerated',
        targetType: 'website_connection',
        targetId: connectionId,
        metadata: { websiteUrl: updated.websiteUrl }
      });

      res.json({
        ...serializeConnection(updated),
        apiKey,
        ingestionPath: ingestionPath(updated.id),
        apiKeyHeader: config.ingestApiKeyHeader,
        message: 'The previous key stopped working immediately. Copy and install this new key.'
      });
    } catch (error) {
      next(error);
    }
  });

  app.post('/api/v2/website-connections/:id/disconnect', auth, manage, async (req, res, next) => {
    try {
      const connectionId = String(req.params.id);
      const [existing] = await config.db
        .select({ id: schema.websiteConnections.id, websiteUrl: schema.websiteConnections.websiteUrl })
        .from(schema.websiteConnections)
        .where(
          and(
            eq(schema.websiteConnections.id, connectionId),
            eq(schema.websiteConnections.tenantId, req.user!.tenantId)
          )
        );
      if (!existing) return res.status(404).json({ error: 'Backend connection not found' });

      const disconnectedAt = new Date();
      await config.db
        .update(schema.websiteConnections)
        .set({ active: false, disconnectedAt, updatedAt: disconnectedAt })
        .where(eq(schema.websiteConnections.id, connectionId));

      await recordAudit(config.db, {
        tenantId: req.user!.tenantId,
        actorId: req.user!.sub,
        action: 'website_connection.disconnected',
        targetType: 'website_connection',
        targetId: connectionId,
        metadata: { websiteUrl: existing.websiteUrl }
      });

      res.json({
        disconnected: true,
        message: 'Backend disconnected. Its ingestion key no longer works.'
      });
    } catch (error) {
      next(error);
    }
  });
}
