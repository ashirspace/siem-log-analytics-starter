export interface RawLogMessage {
  sourceId?: string;
  tenantId?: string;
  source: string;
  sourceType: string;
  integration?: string;
  collector?: string;
  parserOverride?: string;
  payload: unknown;
}
