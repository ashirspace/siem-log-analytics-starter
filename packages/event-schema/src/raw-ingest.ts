import { z } from 'zod';

/**
 * Accepts either a structured JSON object (passthrough — parsers decide what to do with
 * unknown fields) or a single raw text line (syslog, Nginx access log, etc.). This is
 * intentionally loose: rejecting malformed *structure* happens here at the API boundary;
 * rejecting malformed *content* happens in the parser/normalizer, whose failures route to the
 * dead-letter subject rather than a 400 (spec §7: "route parsing and processing failures to
 * dead-letter storage").
 */
export const rawIngestSchema = z.union([z.string().min(1).max(65_536), z.record(z.unknown())]);

export type RawIngestPayload = z.infer<typeof rawIngestSchema>;

export const rawIngestEnvelopeSchema = z.object({
  tenantId: z.string().min(1).optional(),
  source: z.string().optional(),
  sourceType: z.string().optional(),
  integration: z.string().optional(),
  collector: z.string().optional(),
  parserOverride: z.string().min(1).optional(),
  payload: rawIngestSchema
});

export type RawIngestEnvelope = z.infer<typeof rawIngestEnvelopeSchema>;

export interface RawLogMessage {
  tenantId?: string;
  source: string;
  sourceType: string;
  integration?: string;
  collector?: string;
  parserOverride?: string;
  requestId?: string;
  payload: RawIngestPayload;
}
