import { DEFAULT_SENSITIVE_KEYS, DEFAULT_VALUE_PATTERNS, type RedactionPattern } from './patterns.js';

const CENSOR = '[REDACTED]';

export interface RedactOptions {
  valuePatterns?: RedactionPattern[];
  sensitiveKeys?: RegExp[];
}

export interface RedactResult<T> {
  value: T;
  redacted: boolean;
  redactedFields: string[];
}

/**
 * Applies every value-content pattern to a single string. Deliberately favors over-redaction:
 * the credit-card pattern in particular will also match some non-sensitive 13-16 digit
 * numbers (e.g. an unrelated long numeric ID). For a security tool, silently leaking a real
 * card number is a worse failure mode than occasionally redacting an innocuous number, so this
 * trade-off is intentional, not an oversight.
 */
export function redactString(input: string, options?: RedactOptions): { value: string; redacted: boolean } {
  const patterns = options?.valuePatterns ?? DEFAULT_VALUE_PATTERNS;
  let redacted = false;
  let value = input;
  for (const pattern of patterns) {
    const regex = new RegExp(pattern.regex.source, pattern.regex.flags);
    if (regex.test(value)) {
      redacted = true;
      value = value.replace(new RegExp(pattern.regex.source, pattern.regex.flags), CENSOR);
    }
  }
  return { value, redacted };
}

function isSensitiveKey(key: string, sensitiveKeys: RegExp[]): boolean {
  return sensitiveKeys.some((pattern) => pattern.test(key));
}

/**
 * Recursively redacts a plain-object/array/primitive tree, returning both the redacted copy
 * and the dotted-path list of every field that was touched (stored as
 * `security.redactedFields` on the canonical event per spec §7, so a later reviewer can see
 * *that* something was removed without seeing *what*).
 */
export function redactObject<T>(input: T, options?: RedactOptions, path = ''): RedactResult<T> {
  const sensitiveKeys = options?.sensitiveKeys ?? DEFAULT_SENSITIVE_KEYS;
  const redactedFields: string[] = [];

  function walk(node: unknown, currentPath: string): unknown {
    if (node === null || node === undefined) return node;

    if (typeof node === 'string') {
      const { value, redacted } = redactString(node, options);
      if (redacted) redactedFields.push(currentPath || '(root)');
      return value;
    }

    if (Array.isArray(node)) {
      return node.map((item, index) => walk(item, currentPath ? `${currentPath}[${index}]` : `[${index}]`));
    }

    if (typeof node === 'object') {
      const result: Record<string, unknown> = {};
      for (const [key, value] of Object.entries(node as Record<string, unknown>)) {
        const nextPath = currentPath ? `${currentPath}.${key}` : key;
        if (isSensitiveKey(key, sensitiveKeys)) {
          redactedFields.push(nextPath);
          result[key] = typeof value === 'string' || typeof value === 'number' ? CENSOR : value;
        } else {
          result[key] = walk(value, nextPath);
        }
      }
      return result;
    }

    return node;
  }

  const value = walk(input, path) as T;
  return { value, redacted: redactedFields.length > 0, redactedFields };
}
