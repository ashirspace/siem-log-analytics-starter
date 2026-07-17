import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import type { LogEvent, Severity } from './types.js';

const inputSchema = z.object({
  timestamp: z.string().optional(),
  source: z.string().optional(),
  sourceType: z.string().optional(),
  host: z.string().optional(),
  service: z.string().optional(),
  environment: z.string().optional(),
  severity: z.string().optional(),
  level: z.string().optional(),
  eventType: z.string().optional(),
  action: z.string().optional(),
  outcome: z.string().optional(),
  user: z.string().optional(),
  username: z.string().optional(),
  sourceIp: z.string().optional(),
  src_ip: z.string().optional(),
  destinationIp: z.string().optional(),
  dest_ip: z.string().optional(),
  processName: z.string().optional(),
  process: z.string().optional(),
  statusCode: z.coerce.number().optional(),
  status: z.coerce.number().optional(),
  url: z.string().optional(),
  message: z.string().optional(),
  log: z.string().optional(),
  tags: z.array(z.string()).optional()
}).passthrough();

function normalizeSeverity(value?: string): Severity {
  const normalized = value?.toLowerCase();
  if (normalized === 'critical' || normalized === 'fatal' || normalized === 'emergency') return 'critical';
  if (normalized === 'high' || normalized === 'error') return 'high';
  if (normalized === 'medium' || normalized === 'warning' || normalized === 'warn') return 'medium';
  if (normalized === 'low' || normalized === 'debug') return 'low';
  return 'info';
}

function normalizeOutcome(value?: string): LogEvent['outcome'] {
  const normalized = value?.toLowerCase();
  if (['success', 'allowed', 'ok', 'passed'].includes(normalized ?? '')) return 'success';
  if (['failure', 'failed', 'denied', 'blocked', 'error'].includes(normalized ?? '')) return 'failure';
  return 'unknown';
}

export function normalizeLog(input: unknown): LogEvent {
  const parsed = inputSchema.parse(input);
  const raw = parsed as Record<string, unknown>;
  const message = parsed.message ?? parsed.log ?? JSON.stringify(raw);
  const timestamp = parsed.timestamp && !Number.isNaN(Date.parse(parsed.timestamp))
    ? new Date(parsed.timestamp).toISOString()
    : new Date().toISOString();

  return {
    id: randomUUID(),
    timestamp,
    receivedAt: new Date().toISOString(),
    source: parsed.source ?? parsed.service ?? parsed.host ?? 'unknown-source',
    sourceType: parsed.sourceType ?? inferSourceType(message, parsed.service),
    host: parsed.host,
    service: parsed.service,
    environment: parsed.environment ?? 'local',
    severity: normalizeSeverity(parsed.severity ?? parsed.level),
    eventType: parsed.eventType ?? inferEventType(message),
    action: parsed.action,
    outcome: normalizeOutcome(parsed.outcome),
    user: parsed.user ?? parsed.username,
    sourceIp: parsed.sourceIp ?? parsed.src_ip,
    destinationIp: parsed.destinationIp ?? parsed.dest_ip,
    processName: parsed.processName ?? parsed.process,
    statusCode: parsed.statusCode ?? parsed.status,
    url: parsed.url,
    message,
    raw,
    tags: parsed.tags ?? []
  };
}

function inferSourceType(message: string, service?: string): string {
  const text = `${service ?? ''} ${message}`.toLowerCase();
  if (text.includes('nginx') || text.includes('apache') || text.includes('http')) return 'web';
  if (text.includes('windows') || text.includes('event id')) return 'windows';
  if (text.includes('sshd') || text.includes('sudo') || text.includes('linux')) return 'linux';
  if (text.includes('aws') || text.includes('cloudtrail')) return 'cloud';
  return 'application';
}

function inferEventType(message: string): string {
  const text = message.toLowerCase();
  if (text.includes('login') || text.includes('authentication') || text.includes('password')) return 'authentication';
  if (text.includes('sudo') || text.includes('administrator') || text.includes('privilege')) return 'iam';
  if (text.includes('process') || text.includes('powershell') || text.includes('cmd.exe')) return 'process';
  if (text.includes('http') || text.includes('request') || text.includes('status')) return 'web';
  return 'application';
}
