import { readFileSync } from 'node:fs';
import { z } from 'zod';
import type { ParsedFields, Parser, ParserContext } from './types.js';
import { ParseError } from './types.js';

const parsedFieldNames = [
  'timestamp',
  'source',
  'sourceType',
  'host',
  'service',
  'environment',
  'severity',
  'eventType',
  'action',
  'outcome',
  'eventCode',
  'user',
  'userDomain',
  'sourceIp',
  'destinationIp',
  'processName',
  'processCommandLine',
  'httpMethod',
  'statusCode',
  'url',
  'message',
  'tags'
] as const;

const fieldMappingSchema = z
  .object({
    paths: z.array(z.string().min(1)).min(1).optional(),
    capture: z.string().min(1).optional(),
    constant: z.union([z.string(), z.number(), z.array(z.string())]).optional(),
    type: z.enum(['string', 'number', 'stringArray']).default('string')
  })
  .refine((value) => value.paths || value.capture || value.constant !== undefined, 'A mapping needs paths, capture, or constant');

const configurableParserSchema = z.object({
  name: z.string().min(1),
  version: z.string().min(1),
  match: z.object({
    inputType: z.enum(['object', 'text', 'any']).default('any'),
    sourceTypes: z.array(z.string()).optional(),
    integrations: z.array(z.string()).optional(),
    requiredPaths: z.array(z.string()).optional(),
    regex: z.string().optional()
  }),
  extractRegex: z.string().optional(),
  fields: z.record(z.enum(parsedFieldNames), fieldMappingSchema)
});

export const parserConfigurationSchema = z.object({
  version: z.number().int().positive(),
  order: z.array(z.string().min(1)).min(1),
  custom: z.array(configurableParserSchema).default([])
});

export type ParserConfiguration = z.infer<typeof parserConfigurationSchema>;

function getPath(input: unknown, path: string): unknown {
  let current = input;
  for (const segment of path.split('.')) {
    if (!current || typeof current !== 'object') return undefined;
    current = (current as Record<string, unknown>)[segment];
  }
  return current;
}

function asRecord(input: unknown): Record<string, unknown> | undefined {
  if (input && typeof input === 'object' && !Array.isArray(input)) return input as Record<string, unknown>;
  if (typeof input !== 'string') return undefined;
  try {
    const parsed = JSON.parse(input) as unknown;
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : undefined;
  } catch {
    return undefined;
  }
}

function compileRegex(pattern: string): RegExp {
  const caseInsensitive = pattern.startsWith('(?i)');
  return new RegExp(caseInsensitive ? pattern.slice(4) : pattern, caseInsensitive ? 'i' : undefined);
}

function coerce(value: unknown, type: 'string' | 'number' | 'stringArray'): string | number | string[] | undefined {
  if (value === undefined || value === null || value === '') return undefined;
  if (type === 'number') {
    const parsed = Number(value);
    return Number.isFinite(parsed) ? parsed : undefined;
  }
  if (type === 'stringArray') {
    if (Array.isArray(value)) return value.map(String);
    if (typeof value === 'object') return Object.entries(value as Record<string, unknown>).map(([key, item]) => `${key}:${String(item)}`);
    return String(value).split(',').map((item) => item.trim()).filter(Boolean);
  }
  return typeof value === 'string' ? value : JSON.stringify(value);
}

export function createConfigurableParser(definition: z.infer<typeof configurableParserSchema>): Parser {
  const matchRegex = definition.match.regex ? compileRegex(definition.match.regex) : undefined;
  const extractRegex = definition.extractRegex ? compileRegex(definition.extractRegex) : undefined;

  return {
    name: definition.name,
    version: definition.version,

    canParse(input: unknown, context: ParserContext): boolean {
      const record = asRecord(input);
      if (definition.match.inputType === 'object' && !record) return false;
      if (definition.match.inputType === 'text' && typeof input !== 'string') return false;
      if (definition.match.sourceTypes?.length && !definition.match.sourceTypes.includes(context.sourceType ?? '')) return false;
      if (definition.match.integrations?.length && !definition.match.integrations.includes(context.integration ?? '')) return false;
      if (definition.match.requiredPaths?.some((path) => getPath(record, path) === undefined)) return false;
      if (matchRegex && !matchRegex.test(typeof input === 'string' ? input : JSON.stringify(input))) return false;
      return true;
    },

    parse(input: unknown, context: ParserContext): ParsedFields {
      const record = asRecord(input);
      const captures = extractRegex && typeof input === 'string' ? extractRegex.exec(input)?.groups ?? {} : {};
      const output: Record<string, unknown> = {};

      for (const [field, mapping] of Object.entries(definition.fields)) {
        let value: unknown = mapping.constant;
        if (value === undefined && mapping.capture) value = captures[mapping.capture];
        if (value === undefined && mapping.paths) {
          for (const path of mapping.paths) {
            value = getPath(record, path);
            if (value !== undefined && value !== null) break;
          }
        }
        const coerced = coerce(value, mapping.type);
        if (coerced !== undefined) output[field] = coerced;
      }

      output.source ??= context.source;
      output.sourceType ??= context.sourceType;
      output.message ??= typeof input === 'string' ? input : JSON.stringify(input);
      output.raw = input;

      if (typeof output.message !== 'string' || !output.message) {
        throw new ParseError(definition.name, 'Configured parser did not produce a message');
      }
      return output as unknown as ParsedFields;
    }
  };
}

export function loadParserConfiguration(path: string): ParserConfiguration {
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'));
  } catch (error) {
    throw new Error(`Unable to read parser configuration at ${path}`, { cause: error });
  }
  const result = parserConfigurationSchema.safeParse(raw);
  if (!result.success) throw new Error(`Invalid parser configuration at ${path}: ${result.error.message}`);
  return result.data;
}
