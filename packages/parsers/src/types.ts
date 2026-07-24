export interface ParserContext {
  source?: string;
  sourceType?: string;
  integration?: string;
}

/**
 * Loosely-typed, source-specific field bag. The normalizer (packages/normalization) is what
 * maps these onto the canonical event schema; parsers only need to agree on common aliases
 * (e.g. `user` vs `username`) so one normalizer can serve every parser.
 */
export interface ParsedFields {
  timestamp?: string;
  source?: string;
  sourceType?: string;
  host?: string;
  service?: string;
  environment?: string;
  severity?: string;
  eventType?: string;
  action?: string;
  outcome?: string;
  eventCode?: string;
  user?: string;
  userDomain?: string;
  sourceIp?: string;
  destinationIp?: string;
  processName?: string;
  processCommandLine?: string;
  httpMethod?: string;
  statusCode?: number;
  url?: string;
  userAgent?: string;
  clientId?: string;
  clientName?: string;
  authType?: string;
  message: string;
  tags?: string[];
  raw?: unknown;
}

export interface Parser {
  name: string;
  version: string;
  /** Cheap, order-sensitive check — the first parser (other than the fallback) to return true wins. */
  canParse(input: unknown, ctx: ParserContext): boolean;
  parse(input: unknown, ctx: ParserContext): ParsedFields;
}

export class ParseError extends Error {
  constructor(
    public readonly parserName: string,
    message: string,
    public readonly cause?: unknown
  ) {
    super(`[${parserName}] ${message}`);
    this.name = 'ParseError';
  }
}
