import { describe, expect, it } from 'vitest';
import { redactObject, redactString } from '../redact.js';

describe('redactString (value-content patterns)', () => {
  it('redacts a Bearer token', () => {
    const { value, redacted } = redactString('Authorization: Bearer abc123.def456-ghi789');
    expect(redacted).toBe(true);
    expect(value).not.toContain('abc123.def456-ghi789');
    expect(value).toContain('[REDACTED]');
  });

  it('redacts a JWT-shaped string', () => {
    const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dQw4w9WgXcQ';
    const { value, redacted } = redactString(`token=${jwt}`);
    expect(redacted).toBe(true);
    expect(value).not.toContain(jwt);
  });

  it('redacts a database connection string', () => {
    const { value, redacted } = redactString('connecting to postgres://user:hunter2@db.internal:5432/siem');
    expect(redacted).toBe(true);
    expect(value).not.toContain('hunter2');
  });

  it('redacts a PEM private key block', () => {
    const pem = '-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAK...\n-----END RSA PRIVATE KEY-----';
    const { value, redacted } = redactString(pem);
    expect(redacted).toBe(true);
    expect(value).not.toContain('MIIBOgIBAAJBAK');
  });

  it('redacts an inline password=value pattern in free text', () => {
    const { value, redacted } = redactString('login failed for admin password=SuperSecret123!');
    expect(redacted).toBe(true);
    expect(value).not.toContain('SuperSecret123!');
  });

  it('redacts a bare token=value pattern, not just access_token/refresh_token compounds', () => {
    const { value, redacted } = redactString('Failed login for admin token=abc.def.ghi');
    expect(redacted).toBe(true);
    expect(value).not.toContain('abc.def.ghi');
  });

  it('redacts a credit-card-shaped number', () => {
    const { value, redacted } = redactString('card 4111111111111111 declined');
    expect(redacted).toBe(true);
    expect(value).not.toContain('4111111111111111');
  });

  it('leaves ordinary text untouched', () => {
    const { value, redacted } = redactString('user admin logged in from 10.0.0.5');
    expect(redacted).toBe(false);
    expect(value).toBe('user admin logged in from 10.0.0.5');
  });
});

describe('redactObject (key-name + nested value redaction)', () => {
  it('redacts a top-level password field regardless of content', () => {
    const { value, redactedFields } = redactObject({ user: 'admin', password: 'hunter2' });
    expect((value as { password: string }).password).toBe('[REDACTED]');
    expect(redactedFields).toContain('password');
  });

  it('redacts nested apiKey/token/cookie fields at any depth', () => {
    const input = {
      request: {
        headers: { cookie: 'sessionid=abc; other=1', authorization: 'Bearer xyz' },
        body: { apiKey: 'sk-live-1234567890' }
      }
    };
    const { value } = redactObject(input);
    const output = JSON.stringify(value);
    expect(output).not.toContain('sessionid=abc');
    expect(output).not.toContain('sk-live-1234567890');
    expect(output).not.toContain('Bearer xyz');
  });

  it('redacts secrets embedded in free-text message fields', () => {
    const input = { message: 'db connect failed: postgres://svc:s3cret@host/db' };
    const { value } = redactObject(input);
    expect(JSON.stringify(value)).not.toContain('s3cret');
  });

  it('preserves non-sensitive fields unchanged', () => {
    const { value } = redactObject({ user: 'admin', host: 'web-01', severity: 'high' });
    expect(value).toEqual({ user: 'admin', host: 'web-01', severity: 'high' });
  });

  it('handles arrays of objects', () => {
    const { value } = redactObject({ events: [{ password: 'a' }, { password: 'b' }] });
    const arr = (value as { events: Array<{ password: string }> }).events;
    expect(arr[0]?.password).toBe('[REDACTED]');
    expect(arr[1]?.password).toBe('[REDACTED]');
  });

  it('reports every redacted field path so callers can populate security.redactedFields', () => {
    const { redactedFields } = redactObject({ auth: { password: 'x' }, tags: ['ok'] });
    expect(redactedFields).toContain('auth.password');
  });
});
