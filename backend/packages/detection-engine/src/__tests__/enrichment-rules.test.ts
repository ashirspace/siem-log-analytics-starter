import { describe, expect, it } from 'vitest';
import { buildContext, buildEvent } from './test-helpers.js';
import { knownMaliciousIpRule, unusualOutboundRule, disabledUserLoginRule } from '../rules/enrichment-rules.js';

describe('THREAT-KNOWN-MALICIOUS-IP-001', () => {
  it('fires when the enrichment context has a source-IP threat match (positive)', async () => {
    const ctx = buildContext({ sourceIpThreat: [{ indicator: '203.0.113.66', category: 'c2', confidence: 90, source: 'local' }] });
    const event = buildEvent({ network: { sourceIp: '203.0.113.66' } });
    expect(await knownMaliciousIpRule.evaluate(event, ctx)).not.toBeNull();
  });

  it('does not fire without any threat match (negative)', async () => {
    const ctx = buildContext();
    const event = buildEvent({ network: { sourceIp: '203.0.113.66' } });
    expect(await knownMaliciousIpRule.evaluate(event, ctx)).toBeNull();
  });
});

describe('NET-UNUSUAL-OUTBOUND-001', () => {
  it('fires on a flagged destination IP (positive)', async () => {
    const ctx = buildContext({ destinationIpThreat: [{ indicator: '203.0.113.100', category: 'malware', confidence: 95, source: 'local' }] });
    const event = buildEvent({ network: { destinationIp: '203.0.113.100' } });
    expect(await unusualOutboundRule.evaluate(event, ctx)).not.toBeNull();
  });

  it('does not fire without a destination IP (negative)', async () => {
    const ctx = buildContext();
    const event = buildEvent({});
    expect(await unusualOutboundRule.evaluate(event, ctx)).toBeNull();
  });
});

describe('IAM-DISABLED-USER-LOGIN-001', () => {
  it('fires when a disabled-status user logs in successfully (positive)', async () => {
    const ctx = buildContext({ user: { username: 'former-employee', domain: null, privileged: false, accountStatus: 'disabled' } });
    const event = buildEvent({ event: { type: 'authentication', outcome: 'success' }, user: { name: 'former-employee' } });
    expect(await disabledUserLoginRule.evaluate(event, ctx)).not.toBeNull();
  });

  it('does not fire for an active-status user (negative)', async () => {
    const ctx = buildContext({ user: { username: 'admin', domain: null, privileged: true, accountStatus: 'active' } });
    const event = buildEvent({ event: { type: 'authentication', outcome: 'success' }, user: { name: 'admin' } });
    expect(await disabledUserLoginRule.evaluate(event, ctx)).toBeNull();
  });

  it('does not fire on a failed login attempt by a disabled user (boundary)', async () => {
    const ctx = buildContext({ user: { username: 'former-employee', domain: null, privileged: false, accountStatus: 'disabled' } });
    const event = buildEvent({ event: { type: 'authentication', outcome: 'failure' }, user: { name: 'former-employee' } });
    expect(await disabledUserLoginRule.evaluate(event, ctx)).toBeNull();
  });
});
