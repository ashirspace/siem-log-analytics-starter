import { timingSafeEqual } from 'node:crypto';
import type { NextFunction, Request, RequestHandler, Response } from 'express';
import type { SiemConfig } from '@siem/config';
import { rawIngestEnvelopeSchema, rawIngestSchema, type RawLogMessage } from '@siem/event-schema';

function splitApiKeys(config: SiemConfig): string[] {
  return [
    ...(config.INGEST_API_KEYS?.split(',') ?? []),
    ...(config.INGEST_API_KEY ? [config.INGEST_API_KEY] : [])
  ].map((key) => key.trim()).filter(Boolean);
}

function secureEqual(left: string, right: string): boolean {
  const leftBytes = Buffer.from(left);
  const rightBytes = Buffer.from(right);
  return leftBytes.length === rightBytes.length && timingSafeEqual(leftBytes, rightBytes);
}

export function createIngestAuthentication(config: SiemConfig): RequestHandler {
  const keys = splitApiKeys(config);
  if (keys.length === 0) throw new Error('HTTP ingestion is disabled because no INGEST_API_KEY or INGEST_API_KEYS are configured');

  return (request: Request, response: Response, next: NextFunction) => {
    const provided = request.header(config.INGEST_API_KEY_HEADER) ?? '';
    if (!keys.some((key) => secureEqual(provided, key))) {
      response.status(401).json({ error: 'invalid_api_key', message: `Provide a valid key in ${config.INGEST_API_KEY_HEADER}` });
      return;
    }
    next();
  };
}

export function buildRawLogMessage(input: unknown, request: Request, config: SiemConfig, requestId: string): RawLogMessage {
  const isEnvelope = Boolean(input && typeof input === 'object' && !Array.isArray(input) && 'payload' in input);
  const envelope = isEnvelope ? rawIngestEnvelopeSchema.parse(input) : { payload: rawIngestSchema.parse(input) };

  return {
    tenantId: envelope.tenantId ?? request.header(config.INGEST_TENANT_HEADER) ?? config.DEFAULT_TENANT_ID,
    source: envelope.source ?? request.header(config.INGEST_SOURCE_HEADER) ?? config.INGEST_DEFAULT_SOURCE,
    sourceType: envelope.sourceType ?? request.header(config.INGEST_SOURCE_TYPE_HEADER) ?? config.INGEST_DEFAULT_SOURCE_TYPE,
    integration: envelope.integration ?? request.header(config.INGEST_INTEGRATION_HEADER) ?? config.INGEST_DEFAULT_INTEGRATION,
    collector: envelope.collector,
    parserOverride: envelope.parserOverride ?? request.header(config.INGEST_PARSER_HEADER) ?? undefined,
    requestId,
    payload: envelope.payload
  };
}
