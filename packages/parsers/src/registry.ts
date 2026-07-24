import type { Parser, ParsedFields, ParserContext } from './types.js';
import { ParseError } from './types.js';
import { jsonParser } from './parsers/json-parser.js';
import { windowsEventParser } from './parsers/windows-event-parser.js';
import { linuxAuthParser } from './parsers/linux-auth-parser.js';
import { nginxAccessParser } from './parsers/nginx-access-parser.js';
import { syslogParser } from './parsers/syslog-parser.js';
import { genericKvParser } from './parsers/generic-kv-parser.js';
import { fallbackTextParser } from './parsers/fallback-text-parser.js';
import { abpAuditParser } from './parsers/abp-audit-parser.js';

/**
 * Order matters: more specific parsers must be checked before more general ones (windows/
 * linux-auth/nginx before the generic json/syslog/kv parsers), and `fallback-text` must always
 * be last since it matches everything.
 */
export const DEFAULT_PARSERS: Parser[] = [
  abpAuditParser,
  windowsEventParser,
  linuxAuthParser,
  nginxAccessParser,
  jsonParser,
  syslogParser,
  genericKvParser,
  fallbackTextParser
];

export interface ParseOutcome {
  fields: ParsedFields;
  parserName: string;
  parserVersion: string;
}

export class ParserRegistry {
  constructor(private readonly parsers: Parser[] = DEFAULT_PARSERS) {}

  /** Explicit override bypasses auto-selection entirely — spec §10 "explicit parser override". */
  selectParser(input: unknown, ctx: ParserContext, overrideName?: string): Parser {
    if (overrideName) {
      const found = this.parsers.find((parser) => parser.name === overrideName);
      if (!found) throw new ParseError(overrideName, `No parser registered with name "${overrideName}"`);
      return found;
    }
    const match = this.parsers.find((parser) => parser.canParse(input, ctx));
    return match ?? fallbackTextParser;
  }

  parse(input: unknown, ctx: ParserContext = {}, overrideName?: string): ParseOutcome {
    const parser = this.selectParser(input, ctx, overrideName);
    try {
      const fields = parser.parse(input, ctx);
      return { fields, parserName: parser.name, parserVersion: parser.version };
    } catch (error) {
      if (error instanceof ParseError) throw error;
      throw new ParseError(parser.name, 'Unhandled parser exception', error);
    }
  }
}

export const defaultParserRegistry = new ParserRegistry();
