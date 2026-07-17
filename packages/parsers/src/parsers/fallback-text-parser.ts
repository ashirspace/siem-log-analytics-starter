import type { Parser, ParsedFields, ParserContext } from '../types.js';

/**
 * Last-resort parser: always matches, so ingestion never silently drops an event just because
 * no specific parser recognized its shape. Per spec §10 ("do not hide parser failures"), this
 * still records which parser handled it (`fallback-text`) so operators can see how much
 * traffic is going unparsed and prioritize adding a real parser for it.
 */
export const fallbackTextParser: Parser = {
  name: 'fallback-text',
  version: '1.0.0',

  canParse(): boolean {
    return true;
  },

  parse(input: unknown, ctx: ParserContext): ParsedFields {
    const message = typeof input === 'string' ? input : JSON.stringify(input);
    return {
      sourceType: ctx.sourceType ?? 'unknown',
      eventType: 'application',
      message,
      raw: input
    };
  }
};
