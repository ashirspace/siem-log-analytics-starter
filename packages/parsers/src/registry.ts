import type { Parser, ParsedFields, ParserContext } from './types.js';
import { ParseError } from './types.js';
import { jsonParser } from './parsers/json-parser.js';
import { windowsEventParser } from './parsers/windows-event-parser.js';
import { linuxAuthParser } from './parsers/linux-auth-parser.js';
import { nginxAccessParser } from './parsers/nginx-access-parser.js';
import { syslogParser } from './parsers/syslog-parser.js';
import { genericKvParser } from './parsers/generic-kv-parser.js';
import { fallbackTextParser } from './parsers/fallback-text-parser.js';
import { createConfigurableParser, loadParserConfiguration } from './configurable.js';

/**
 * Order matters: more specific parsers must be checked before more general ones (windows/
 * linux-auth/nginx before the generic json/syslog/kv parsers), and `fallback-text` must always
 * be last since it matches everything.
 */
export const DEFAULT_PARSERS: Parser[] = [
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

const BUILT_IN_PARSERS = new Map(DEFAULT_PARSERS.map((parser) => [parser.name, parser]));

/** Builds the runtime registry entirely from a validated JSON file. Custom mapping parsers can
 * be inserted anywhere in the configured order; unknown or duplicate names fail startup. */
export function loadParserRegistry(path: string): ParserRegistry {
  const config = loadParserConfiguration(path);
  const custom = new Map(config.custom.map((definition) => [definition.name, createConfigurableParser(definition)]));
  const seen = new Set<string>();
  const parsers = config.order.map((name) => {
    if (seen.has(name)) throw new Error(`Parser configuration contains duplicate parser "${name}"`);
    seen.add(name);
    const parser = custom.get(name) ?? BUILT_IN_PARSERS.get(name);
    if (!parser) throw new Error(`Parser configuration references unknown parser "${name}"`);
    return parser;
  });
  for (const name of custom.keys()) {
    if (!seen.has(name)) throw new Error(`Custom parser "${name}" is not present in parser order`);
  }
  if (parsers.at(-1)?.name !== 'fallback-text') throw new Error('fallback-text must be the final configured parser');
  return new ParserRegistry(parsers);
}
