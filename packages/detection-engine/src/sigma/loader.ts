import fs from 'node:fs';
import path from 'node:path';
import { parse as parseYaml } from 'yaml';
import type { CanonicalEvent } from '@siem/event-schema';
import { resolveField } from './field-map.js';

export interface SigmaRule {
  id: string;
  title: string;
  status: string;
  level: string;
  description: string;
  logsource: Record<string, string>;
  tags: string[];
  mitreTechniques: string[];
  falsePositives: string[];
  fields: string[];
  filePath: string;
  /** Any construct this loader could not translate into a predicate (spec §14: "report
   * unsupported constructs" — never silently drop them). */
  unsupported: string[];
  predicate: (event: CanonicalEvent) => boolean;
}

type Selection = Record<string, unknown>;

function matchesValue(actual: unknown, expected: unknown): boolean {
  if (Array.isArray(expected)) return expected.some((value) => matchesValue(actual, value));
  if (actual === null || actual === undefined) return false;
  return String(actual).toLowerCase() === String(expected).toLowerCase();
}

function compileSelection(selection: Selection, unsupported: string[]): (event: CanonicalEvent) => boolean {
  const checks: Array<(event: CanonicalEvent) => boolean> = [];

  for (const [rawKey, value] of Object.entries(selection)) {
    const [field, modifier] = rawKey.split('|');
    if (!field) continue;

    if (!modifier) {
      checks.push((event) => matchesValue(resolveField(event, field), value));
      continue;
    }

    if (modifier === 'contains') {
      const needles = (Array.isArray(value) ? value : [value]).map((v) => String(v).toLowerCase());
      checks.push((event) => {
        const actual = String(resolveField(event, field) ?? '').toLowerCase();
        return needles.some((needle) => actual.includes(needle));
      });
      continue;
    }

    if (modifier === 'endswith') {
      const suffixes = (Array.isArray(value) ? value : [value]).map((v) => String(v).toLowerCase());
      checks.push((event) => {
        const actual = String(resolveField(event, field) ?? '').toLowerCase();
        return suffixes.some((suffix) => actual.endsWith(suffix.replace(/\\\\/g, '\\')));
      });
      continue;
    }

    if (modifier === 'startswith') {
      const prefixes = (Array.isArray(value) ? value : [value]).map((v) => String(v).toLowerCase());
      checks.push((event) => {
        const actual = String(resolveField(event, field) ?? '').toLowerCase();
        return prefixes.some((prefix) => actual.startsWith(prefix));
      });
      continue;
    }

    // re|base64|cidr|fieldref and anything else: not implemented by this subset loader.
    unsupported.push(`${field}|${modifier}`);
    checks.push(() => false);
  }

  return (event) => checks.every((check) => check(event));
}

/**
 * Supported condition grammar: a single selection name, `A and B`, `A or B`, `not A`. This is
 * intentionally a small subset of full Sigma condition syntax (no parentheses, no `1 of them`,
 * no counting) — see docs/SIGMA_SUPPORT.md for exactly what is and is not supported.
 */
function compileCondition(
  condition: string,
  compiledSelections: Record<string, (event: CanonicalEvent) => boolean>,
  unsupported: string[]
): (event: CanonicalEvent) => boolean {
  const trimmed = condition.trim();

  const notMatch = trimmed.match(/^not\s+(\S+)$/i);
  const notInner = notMatch?.[1] ? compiledSelections[notMatch[1]] : undefined;
  if (notInner) {
    return (event) => !notInner(event);
  }

  const andMatch = trimmed.match(/^(\S+)\s+and\s+(\S+)$/i);
  const andLeft = andMatch?.[1] ? compiledSelections[andMatch[1]] : undefined;
  const andRight = andMatch?.[2] ? compiledSelections[andMatch[2]] : undefined;
  if (andLeft && andRight) {
    return (event) => andLeft(event) && andRight(event);
  }

  const orMatch = trimmed.match(/^(\S+)\s+or\s+(\S+)$/i);
  const orLeft = orMatch?.[1] ? compiledSelections[orMatch[1]] : undefined;
  const orRight = orMatch?.[2] ? compiledSelections[orMatch[2]] : undefined;
  if (orLeft && orRight) {
    return (event) => orLeft(event) || orRight(event);
  }

  if (compiledSelections[trimmed]) {
    return compiledSelections[trimmed];
  }

  unsupported.push(`condition: ${condition}`);
  return () => false;
}

export function loadSigmaRule(filePath: string): SigmaRule {
  const raw = parseYaml(fs.readFileSync(filePath, 'utf8')) as Record<string, unknown>;
  const unsupported: string[] = [];

  const detection = (raw.detection ?? {}) as Record<string, unknown>;
  const condition = String(detection.condition ?? '');

  const compiledSelections: Record<string, (event: CanonicalEvent) => boolean> = {};
  for (const [name, value] of Object.entries(detection)) {
    if (name === 'condition') continue;
    compiledSelections[name] = compileSelection(value as Selection, unsupported);
  }

  const predicate = condition ? compileCondition(condition, compiledSelections, unsupported) : () => false;
  if (!condition) unsupported.push('missing detection.condition');

  const tags = Array.isArray(raw.tags) ? (raw.tags as string[]) : [];

  return {
    id: String(raw.id ?? path.basename(filePath)),
    title: String(raw.title ?? 'Untitled Sigma rule'),
    status: String(raw.status ?? 'unknown'),
    level: String(raw.level ?? 'medium'),
    description: String(raw.description ?? ''),
    logsource: (raw.logsource ?? {}) as Record<string, string>,
    tags,
    mitreTechniques: tags.filter((tag) => /^attack\.t\d/i.test(tag)).map((tag) => tag.replace(/^attack\./i, '').toUpperCase()),
    falsePositives: Array.isArray(raw.falsepositives) ? (raw.falsepositives as string[]) : [],
    fields: Array.isArray(raw.fields) ? (raw.fields as string[]) : [],
    filePath,
    unsupported,
    predicate
  };
}

export function loadSigmaDirectory(dirPath: string): SigmaRule[] {
  if (!fs.existsSync(dirPath)) return [];
  return fs
    .readdirSync(dirPath)
    .filter((file) => file.endsWith('.yml') || file.endsWith('.yaml'))
    .map((file) => loadSigmaRule(path.join(dirPath, file)));
}
