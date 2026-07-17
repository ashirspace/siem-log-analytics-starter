import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { loadSigmaDirectory, loadSigmaRule } from '../sigma/loader.js';
import { buildEvent } from './test-helpers.js';

const sigmaDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../../rules/sigma');

describe('loadSigmaDirectory', () => {
  it('loads both example rules from rules/sigma with no unsupported constructs', () => {
    const rules = loadSigmaDirectory(sigmaDir);
    expect(rules.length).toBeGreaterThanOrEqual(2);
    for (const rule of rules) {
      expect(rule.unsupported).toEqual([]);
    }
  });

  it('extracts MITRE technique tags', () => {
    const rules = loadSigmaDirectory(sigmaDir);
    const bruteForce = rules.find((rule) => rule.title.includes('Failed Authentication'));
    expect(bruteForce?.mitreTechniques).toContain('T1110');
  });

  it('the brute-force rule predicate matches a failed-authentication event (positive)', () => {
    const rules = loadSigmaDirectory(sigmaDir);
    const bruteForce = rules.find((rule) => rule.title.includes('Failed Authentication'));
    const event = buildEvent({ event: { type: 'authentication', outcome: 'failure' } });
    expect(bruteForce?.predicate(event)).toBe(true);
  });

  it('the brute-force rule predicate does not match a successful login (negative)', () => {
    const rules = loadSigmaDirectory(sigmaDir);
    const bruteForce = rules.find((rule) => rule.title.includes('Failed Authentication'));
    const event = buildEvent({ event: { type: 'authentication', outcome: 'success' } });
    expect(bruteForce?.predicate(event)).toBe(false);
  });

  it('the PowerShell rule requires both the image and command selections (AND condition)', () => {
    const rules = loadSigmaDirectory(sigmaDir);
    const powershell = rules.find((rule) => rule.title.includes('PowerShell'));
    const bothMatch = buildEvent({ process: { name: '\\powershell.exe' }, message: 'ran with -EncodedCommand' });
    const onlyImage = buildEvent({ process: { name: '\\powershell.exe' }, message: 'ran a normal script' });
    expect(powershell?.predicate(bothMatch)).toBe(true);
    expect(powershell?.predicate(onlyImage)).toBe(false);
  });

  it('returns an empty array for a directory that does not exist', () => {
    expect(loadSigmaDirectory('/nonexistent/path')).toEqual([]);
  });
});

describe('loadSigmaRule unsupported-construct reporting', () => {
  it('reports an unsupported condition instead of silently failing', () => {
    // This loader's condition grammar is a documented subset (single/AND/OR/NOT of named
    // selections) -- "1 of them" is valid upstream Sigma syntax but not implemented here.
    const tempFile = path.join(sigmaDir, '..', '..', 'packages', 'detection-engine', 'src', '__tests__', 'fixture-unsupported.yml');
    fs.writeFileSync(
      tempFile,
      'title: Fixture\nid: fixture-1\nlevel: low\nlogsource:\n  category: test\ndetection:\n  selection:\n    eventType: test\n  condition: 1 of them\n'
    );
    try {
      const rule = loadSigmaRule(tempFile);
      expect(rule.unsupported.length).toBeGreaterThan(0);
    } finally {
      fs.unlinkSync(tempFile);
    }
  });
});
