import { z } from 'zod';
import { severitySchema } from './severity.js';

export const CANONICAL_SCHEMA_VERSION = '1.1.0';

const nullableString = z.string().nullable().default(null);
const nullableNumber = z.number().nullable().default(null);
const nullableBool = z.boolean().default(false);

const hostSchema = z.object({
  id: nullableString,
  name: nullableString,
  ip: z.array(z.string()).default([]),
  os: nullableString,
  environment: nullableString,
  criticality: nullableString,
  owner: nullableString,
  businessService: nullableString,
  publicFacing: nullableBool
});

const userSchema = z.object({
  id: nullableString,
  name: nullableString,
  domain: nullableString,
  email: nullableString,
  department: nullableString,
  role: nullableString,
  privileged: nullableBool,
  accountStatus: nullableString
});

const networkSchema = z.object({
  sourceIp: nullableString,
  sourcePort: nullableNumber,
  destinationIp: nullableString,
  destinationPort: nullableNumber,
  protocol: nullableString,
  direction: nullableString
});

const httpSchema = z.object({
  method: nullableString,
  url: nullableString,
  path: nullableString,
  statusCode: nullableNumber,
  userAgent: nullableString
});

const processSchema = z.object({
  name: nullableString,
  path: nullableString,
  pid: nullableNumber,
  parentName: nullableString,
  commandLine: nullableString,
  hash: nullableString
});

const eventDetailSchema = z.object({
  category: nullableString,
  type: nullableString,
  action: nullableString,
  outcome: nullableString,
  code: nullableString,
  severity: severitySchema.default('informational'),
  riskScore: z.number().min(0).max(100).default(0)
});

const geoSchema = z.object({
  country: nullableString,
  region: nullableString,
  city: nullableString,
  latitude: nullableNumber,
  longitude: nullableNumber
});

const threatSchema = z.object({
  reputation: z.enum(['unknown', 'benign', 'suspicious', 'malicious']).default('unknown'),
  confidence: z.number().min(0).max(100).default(0),
  matches: z.array(z.string()).default([])
});

const accessSchema = z.object({
  channel: z.enum(['browser', 'automated-script', 'third-party-app', 'api-client', 'unknown']).default('unknown'),
  networkType: z.enum(['internal', 'public', 'vpn', 'proxy', 'tor', 'hosting', 'unknown']).default('unknown'),
  provider: nullableString,
  isVpn: nullableBool,
  isProxy: nullableBool,
  isTor: nullableBool,
  isHosting: nullableBool
}).default({});

const clientSchema = z.object({
  type: z.enum(['browser', 'automation', 'third-party-app', 'api-client', 'unknown']).default('unknown'),
  name: nullableString,
  clientId: nullableString,
  authType: nullableString
}).default({});

const attackSchema = z.object({
  method: nullableString,
  technique: nullableString,
  initialAccess: z.enum(['not-achieved', 'attempted', 'possible', 'confirmed', 'unknown']).default('unknown'),
  confidence: z.number().min(0).max(100).default(0),
  evidence: z.array(z.string()).default([])
}).default({});

const mitreSchema = z.object({
  tactics: z.array(z.string()).default([]),
  techniques: z.array(z.string()).default([])
});

const securitySchema = z.object({
  redacted: z.boolean().default(false),
  redactedFields: z.array(z.string()).default([])
});

const parserSchema = z.object({
  name: nullableString,
  version: nullableString
});

export const canonicalEventSchema = z.object({
  schemaVersion: z.string().default(CANONICAL_SCHEMA_VERSION),
  id: z.string(),
  fingerprint: z.string(),
  timestamp: z.string(),
  receivedAt: z.string(),
  processedAt: nullableString,

  tenantId: z.string().default('default'),
  organizationId: z.string().default('default'),

  source: z.string(),
  sourceType: z.string(),
  collector: nullableString,
  integration: nullableString,

  parser: parserSchema,

  host: hostSchema,
  user: userSchema,
  network: networkSchema,
  http: httpSchema,
  process: processSchema,
  event: eventDetailSchema,

  message: nullableString,
  rawMessage: nullableString,

  geo: geoSchema,
  threat: threatSchema,
  access: accessSchema,
  client: clientSchema,
  attack: attackSchema,
  mitre: mitreSchema,
  security: securitySchema,

  labels: z.record(z.string()).default({}),
  tags: z.array(z.string()).default([]),
  traceId: nullableString,
  requestId: nullableString
});

export type CanonicalEvent = z.infer<typeof canonicalEventSchema>;
