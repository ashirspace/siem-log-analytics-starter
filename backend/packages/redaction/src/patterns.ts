export interface RedactionPattern {
  name: string;
  regex: RegExp;
}

/**
 * Value-content patterns: applied to every string regardless of which field it came from,
 * because a secret can leak through a free-text `message` field just as easily as a
 * structured one. Spec §11 lists the minimum required categories; this list is the
 * "configurable redaction patterns" it asks for — callers may extend it via
 * `withAdditionalPatterns` without forking the core matcher.
 */
export const DEFAULT_VALUE_PATTERNS: RedactionPattern[] = [
  { name: 'bearer-token', regex: /\bBearer\s+[A-Za-z0-9\-._~+/]+=*/gi },
  { name: 'basic-auth-header', regex: /\bBasic\s+[A-Za-z0-9+/]+=*/gi },
  { name: 'jwt', regex: /\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g },
  {
    name: 'database-url',
    regex: /\b(postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^\s'"]+/gi
  },
  {
    name: 'private-key-block',
    regex: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----/g
  },
  {
    name: 'key-value-secret',
    regex: /\b(password|passwd|pwd|secret|api[_-]?key|(?:access|refresh|auth(?:orization)?|bearer)?[_-]?token)\s*[:=]\s*['"]?[^\s'",;]+/gi
  },
  { name: 'authorization-header', regex: /\bauthorization\s*:\s*\S+/gi },
  { name: 'cookie-header', regex: /\bcookie\s*:\s*[^\r\n]+/gi },
  { name: 'credit-card', regex: /\b(?:\d[ -]?){13,16}\b/g },
  { name: 'otp-code', regex: /\b(?:otp|one[- ]?time[- ]?(?:code|password))\s*[:=]?\s*\d{4,8}\b/gi }
];

/** Object-key patterns: if a key name matches (case-insensitive), the whole value is redacted
 * regardless of its content, since the key name alone is a strong enough signal (e.g. a field
 * literally named `password`). */
export const DEFAULT_SENSITIVE_KEYS: RegExp[] = [
  /^password$/i,
  /^passwd$/i,
  /^pwd$/i,
  /secret/i,
  /api[_-]?key/i,
  /^token$/i,
  /access[_-]?token/i,
  /refresh[_-]?token/i,
  /^authorization$/i,
  /^cookie$/i,
  /session[_-]?id/i,
  /private[_-]?key/i,
  /^cvv$/i,
  /^ssn$/i,
  /credit[_-]?card/i,
  /^otp$/i,
  /database[_-]?url/i,
  /connection[_-]?string/i
];

export function withAdditionalPatterns(extra: RedactionPattern[]): RedactionPattern[] {
  return [...DEFAULT_VALUE_PATTERNS, ...extra];
}
