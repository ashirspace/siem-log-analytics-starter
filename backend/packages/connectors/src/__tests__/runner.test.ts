import { describe, expect, it, vi } from 'vitest';
import type { BrokerProvider } from '@siem/broker';
import { schema, type Database } from '@siem/database';
import { executeConnector, type ConnectorRow } from '../runner.js';
import type { SafeHttpResponse } from '../http-client.js';

const now = new Date('2026-07-28T10:00:00.000Z');
const connectorBase: ConnectorRow = {
  id: 'connector-1',
  tenantId: 'tenant-1',
  name: 'Test connector',
  description: null,
  connectorType: 'http_pull',
  source: 'vendor',
  sourceType: 'saas',
  enabled: true,
  status: 'never_run',
  baseUrl: 'https://api.example.test/events',
  httpMethod: 'GET',
  authenticationType: 'none',
  credentialReference: null,
  authenticationConfig: {},
  headers: {},
  queryParameters: {},
  requestBody: null,
  pollingIntervalSeconds: 300,
  timeoutMs: 10_000,
  eventsPath: 'data.events',
  paginationType: 'cursor',
  paginationParameter: 'cursor',
  nextCursorPath: 'data.next',
  nextUrlPath: null,
  timestampParameter: null,
  parserOverride: 'json',
  lastCursor: 'old-cursor',
  lastRunAt: null,
  lastSuccessAt: null,
  lastFailureAt: null,
  lastEventAt: null,
  consecutiveFailures: 0,
  eventsReceived: 0,
  maxEventsPerRun: 100,
  maxPagesPerRun: 10,
  allowPrivateNetworks: false,
  webhookSignatureHeader: null,
  ipAllowlist: [],
  runLockToken: null,
  runLockUntil: null,
  createdBy: null,
  createdAt: now,
  updatedAt: now
};

const limits = {
  defaultTimeoutMs: 10_000,
  maxResponseBytes: 1024 * 1024,
  maxEventsPerRun: 1000,
  maxPagesPerRun: 20,
  allowPrivateNetworks: false,
  allowInsecureHttp: false
};

describe('connector runner', () => {
  it('publishes cursor pages, creates run history, and commits the cursor after publishing', async () => {
    const state = createFakeState();
    const broker = fakeBroker();
    const responses: SafeHttpResponse[] = [
      jsonResponse({ data: { events: [{ id: 'evt-1' }], next: 'cursor-2' } }),
      jsonResponse({ data: { events: [{ id: 'evt-2' }], next: null } })
    ];
    const request = vi.fn(async () => responses.shift()!);
    const result = await executeConnector({
      db: state.db,
      broker,
      logsRawSubject: 'siem.logs.raw',
      connector: { ...connectorBase },
      trigger: 'manual',
      limits,
      request
    });

    expect(request).toHaveBeenCalledTimes(2);
    expect(broker.publish).toHaveBeenCalledTimes(2);
    expect(result).toMatchObject({ status: 'success', eventsFetched: 2, eventsPublished: 2, nextCursor: null });
    expect(state.connectorUpdates.at(-2)).toMatchObject({ lastCursor: null, status: 'healthy' });
    expect(state.run).toMatchObject({ status: 'success', eventsFetched: 2, eventsPublished: 2 });
  });

  it('does not advance a cursor when broker publishing fails', async () => {
    const state = createFakeState();
    const broker = fakeBroker();
    vi.mocked(broker.publish).mockRejectedValueOnce(new Error('SNS unavailable'));
    await expect(executeConnector({
      db: state.db,
      broker,
      logsRawSubject: 'siem.logs.raw',
      connector: { ...connectorBase },
      trigger: 'manual',
      limits,
      request: async () => jsonResponse({ data: { events: [{ id: 'evt-1' }], next: 'new-cursor' } })
    })).rejects.toMatchObject({ code: 'BROKER_PUBLISH_FAILED' });

    expect(state.connectorUpdates.some((update) => update.lastCursor === 'new-cursor')).toBe(false);
    expect(state.run).toMatchObject({ status: 'failed', errorCode: 'BROKER_PUBLISH_FAILED', nextCursor: 'old-cursor' });
  });

  it('enforces the maximum event count and records a partial run', async () => {
    const state = createFakeState();
    const result = await executeConnector({
      db: state.db,
      broker: fakeBroker(),
      logsRawSubject: 'siem.logs.raw',
      connector: { ...connectorBase, maxEventsPerRun: 1 },
      trigger: 'manual',
      limits,
      request: async () => jsonResponse({ data: { events: [{ id: 'evt-1' }, { id: 'evt-2' }], next: 'next' } })
    });
    expect(result).toMatchObject({ status: 'partial', eventsFetched: 1, errorCode: 'MAX_EVENTS_REACHED' });
    expect(state.run).toMatchObject({ status: 'partial', errorCode: 'MAX_EVENTS_REACHED' });
  });

  it('does not publish or change health during a limited test run', async () => {
    const state = createFakeState();
    const broker = fakeBroker();
    const result = await executeConnector({
      db: state.db,
      broker,
      logsRawSubject: 'siem.logs.raw',
      connector: { ...connectorBase, enabled: false, status: 'disabled' },
      trigger: 'test',
      limits,
      request: async () => jsonResponse({ data: { events: [{ actor: 'alice', action: 'login' }], next: 'new' } })
    });
    expect(result).toMatchObject({ success: true, eventsFetched: 1, eventsPublished: 0, sampleFields: ['actor', 'action'] });
    expect(broker.publish).not.toHaveBeenCalled();
    expect(state.connectorUpdates.some((update) => 'status' in update)).toBe(false);
  });

  it('rejects disabled real runs and overlapping execution', async () => {
    const disabledState = createFakeState();
    await expect(executeConnector({
      db: disabledState.db,
      broker: fakeBroker(),
      logsRawSubject: 'siem.logs.raw',
      connector: { ...connectorBase, enabled: false },
      trigger: 'manual',
      limits,
      request: async () => jsonResponse({})
    })).rejects.toMatchObject({ code: 'CONNECTOR_DISABLED' });

    const lockedState = createFakeState(true);
    await expect(executeConnector({
      db: lockedState.db,
      broker: fakeBroker(),
      logsRawSubject: 'siem.logs.raw',
      connector: { ...connectorBase },
      trigger: 'manual',
      limits,
      request: async () => jsonResponse({})
    })).rejects.toMatchObject({ code: 'RUN_ALREADY_ACTIVE' });
  });
});

function jsonResponse(body: unknown): SafeHttpResponse {
  return { status: 200, contentType: 'application/json', body, finalUrl: 'https://api.example.test/events' };
}

function fakeBroker(): BrokerProvider {
  return {
    connect: vi.fn(),
    close: vi.fn(),
    ensureStream: vi.fn(),
    publish: vi.fn(),
    subscribeDurable: vi.fn(),
    isHealthy: vi.fn(async () => true),
    getBacklog: vi.fn(async () => 0)
  };
}

function createFakeState(lockBusy = false) {
  let runLockToken: string | null = lockBusy ? 'another-run' : null;
  const connectorUpdates: Array<Record<string, unknown>> = [];
  let run: Record<string, unknown> = {};

  const db = {
    update(table: unknown) {
      return {
        set(values: Record<string, unknown>) {
          return {
            async where() {
              if (table === schema.connectors) {
                const acquiring = typeof values.runLockToken === 'string' && values.runLockUntil instanceof Date;
                if (!(lockBusy && acquiring)) {
                  if ('runLockToken' in values) runLockToken = values.runLockToken as string | null;
                  connectorUpdates.push(values);
                }
              } else if (table === schema.connectorRuns) {
                run = { ...run, ...values };
              }
            }
          };
        }
      };
    },
    insert(table: unknown) {
      return {
        values(values: Record<string, unknown>) {
          if (table === schema.connectorRuns) run = { ...values };
          return {
            async $returningId() {
              return [{ id: 'run-1' }];
            }
          };
        }
      };
    },
    select(selection?: Record<string, unknown>) {
      return {
        from(table: unknown) {
          return {
            async where() {
              if (table === schema.connectors) return selection ? [{ token: runLockToken }] : [{ ...connectorBase, runLockToken }];
              if (table === schema.tenants) return [{ name: 'default' }];
              return [];
            }
          };
        }
      };
    }
  } as unknown as Database;

  return {
    db,
    connectorUpdates,
    get run() {
      return run;
    }
  };
}
