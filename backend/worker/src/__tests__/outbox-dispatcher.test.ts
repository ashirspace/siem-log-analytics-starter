import { describe, expect, it } from 'vitest';
import { signAutomationPayload } from '../outbox-dispatcher.js';

describe('n8n outbox signing', () => {
  it('is deterministic and covers timestamp plus body', () => {
    const secret = 'test-only-webhook-secret';
    const body = '{"id":"event-1"}';
    const first = signAutomationPayload('2026-07-26T00:00:00.000Z', body, secret);
    expect(first).toHaveLength(64);
    expect(first).toBe(signAutomationPayload('2026-07-26T00:00:00.000Z', body, secret));
    expect(first).not.toBe(signAutomationPayload('2026-07-26T00:00:01.000Z', body, secret));
  });
});
