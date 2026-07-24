export interface RawLogMessage {
  tenantId?: string;
  source: string;
  sourceType: string;
  integration?: string;
  collector?: string;
  parserOverride?: string;
  payload: unknown;
}
