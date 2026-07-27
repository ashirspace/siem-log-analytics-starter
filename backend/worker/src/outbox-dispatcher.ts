import { createHmac } from 'node:crypto';
import { schema, type Database } from '@siem/database';
import type { Logger } from '@siem/logger';
import { and, asc, eq, inArray, lte } from 'drizzle-orm';

const RETRY_DELAYS_MS = [0, 60_000, 5 * 60_000, 30 * 60_000, 2 * 60 * 60_000];

export interface OutboxDispatcherOptions {
  db: Database;
  logger: Logger;
  enabled: boolean;
  webhookUrl?: string;
  webhookSecret?: string;
  maxAttempts: number;
  pollIntervalMs?: number;
}

export function signAutomationPayload(timestamp: string, body: string, secret: string): string {
  return createHmac('sha256', secret).update(`${timestamp}.${body}`, 'utf8').digest('hex');
}

function nextDelay(attempt: number): number {
  return RETRY_DELAYS_MS[Math.min(attempt, RETRY_DELAYS_MS.length - 1)] ?? 2 * 60 * 60_000;
}

export function startOutboxDispatcher(options: OutboxDispatcherOptions): () => void {
  if (!options.enabled) {
    options.logger.info('n8n outbox dispatcher disabled by configuration');
    return () => undefined;
  }
  if (!options.webhookUrl || !options.webhookSecret) {
    throw new Error('n8n outbox dispatcher requires N8N_ALERT_WEBHOOK_URL and N8N_WEBHOOK_SECRET');
  }
  const webhookUrl = options.webhookUrl;
  const webhookSecret = options.webhookSecret;

  let running = false;
  const dispatch = async () => {
    if (running) return;
    running = true;
    try {
      const rows = await options.db
        .select()
        .from(schema.automationOutbox)
        .where(
          and(
            inArray(schema.automationOutbox.status, ['pending', 'retry']),
            lte(schema.automationOutbox.nextAttemptAt, new Date())
          )
        )
        .orderBy(asc(schema.automationOutbox.nextAttemptAt))
        .limit(25);

      for (const row of rows) {
        const attempt = row.attemptCount + 1;
        const now = new Date();
        await options.db
          .update(schema.automationOutbox)
          .set({ status: 'processing', attemptCount: attempt, lastAttemptAt: now, updatedAt: now })
          .where(eq(schema.automationOutbox.id, row.id));

        const body = JSON.stringify({ id: row.id, eventType: row.eventType, ...row.payload as object });
        const timestamp = now.toISOString();
        try {
          const response = await fetch(webhookUrl, {
            method: 'POST',
            headers: {
              'content-type': 'application/json',
              'x-siem-signature': signAutomationPayload(timestamp, body, webhookSecret),
              'x-siem-event-id': row.id,
              'x-siem-timestamp': timestamp
            },
            body,
            signal: AbortSignal.timeout(10_000)
          });
          if (!response.ok) throw new Error(`n8n returned HTTP ${response.status}`);
          const deliveredAt = new Date();
          await options.db
            .update(schema.automationOutbox)
            .set({
              status: 'delivered',
              deliveredAt,
              lastError: null,
              updatedAt: deliveredAt
            })
            .where(eq(schema.automationOutbox.id, row.id));
        } catch (error) {
          const exhausted = attempt >= options.maxAttempts;
          const message = error instanceof Error ? error.message.slice(0, 2000) : 'Unknown n8n delivery error';
          await options.db
            .update(schema.automationOutbox)
            .set({
              status: exhausted ? 'failed' : 'retry',
              nextAttemptAt: new Date(Date.now() + nextDelay(attempt)),
              lastError: message,
              updatedAt: new Date()
            })
            .where(eq(schema.automationOutbox.id, row.id));
          options.logger.warn({ outboxId: row.id, attempt, exhausted, error: message }, 'n8n delivery failed');
        }
      }
    } catch (error) {
      options.logger.error({ err: error }, 'Outbox dispatcher sweep failed');
    } finally {
      running = false;
    }
  };

  void dispatch();
  const timer = setInterval(() => void dispatch(), options.pollIntervalMs ?? 5000);
  timer.unref();
  return () => clearInterval(timer);
}
