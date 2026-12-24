import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { opengrepToFindings } from '../src/adapters/opengrep.js';
import { loadScans } from '../src/cli/load.js';
import { mergeFindings } from '../src/core/dedup.js';
import { warningLines } from '../src/core/ingest.js';

interface R {
  ruleId: string;
  uri: string;
  line: number;
  snippet?: string;
  fp?: string;
}
interface Rule {
  id: string;
  level?: string;
  tags?: string[];
}

function sarif(rules: Rule[], results: R[]) {
  return {
    runs: [
      {
        tool: {
          driver: {
            semanticVersion: '2.1.0',
            rules: rules.map((r) => ({
              id: r.id,
              defaultConfiguration: r.level ? { level: r.level } : {},
              properties: { precision: 'high', tags: r.tags ?? [] },
            })),
          },
        },
        results: results.map((r) => ({
          ruleId: r.ruleId,
          message: { text: 'MESSAGE-CANARY' },
          fingerprints: r.fp ? { 'matchBasedId/v1': r.fp } : {},
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: r.uri },
                region: { startLine: r.line, ...(r.snippet !== undefined && { snippet: { text: r.snippet } }) },
              },
            },
          ],
        })),
      },
    ],
  };
}

const SEC: Rule = { id: 'rules.js.security.sec-rule', level: 'warning', tags: ['CWE-89: injection', 'CWE-20', 'OWASP-A03'] };
const QUAL: Rule = { id: 'rules.js.best-practice.style-rule', level: 'warning', tags: ['best-practice'] };

describe('opengrep merge carry-through', () => {
  it('keeps cwe, kind and rawId through mergeFindings', () => {
    const f = opengrepToFindings(
      sarif([SEC], [{ ruleId: SEC.id, uri: '/src/a.ts', line: 1, snippet: 'x()', fp: 'abcdef0123456789ffff' }]),
      'r',
    );
    const [m] = mergeFindings(f);
    expect(m?.cwe).toEqual(['CWE-20', 'CWE-89']);
    expect(m?.kind).toBe('security');
    expect(m?.sources[0]?.rawId).toBe('abcdef0123456789');
  });

  it('security wins over quality and cwe is the sorted union when findings merge', () => {
    const [a] = opengrepToFindings(sarif([SEC], [{ ruleId: SEC.id, uri: '/src/a.ts', line: 1, snippet: 'x()' }]), 'r');
    const [q] = opengrepToFindings(sarif([QUAL], [{ ruleId: QUAL.id, uri: '/src/a.ts', line: 1, snippet: 'x()' }]), 'r');
    const [m] = mergeFindings([a!, { ...q!, key: a!.key, id: a!.id, cwe: ['CWE-1'] }]);
    expect(m?.kind).toBe('security');
    expect(m?.cwe).toEqual(['CWE-1', 'CWE-20', 'CWE-89']);
  });

  it('does not add cwe or kind to findings that never had them', () => {
    const f = mergeFindings([
      {
        id: 'sca-1', key: 'k', repo: 'r', category: 'sca', title: 't', severity: 'high', locations: [], advisoryIds: [],
        fixedIn: [], sources: [{ tool: 'osv-scanner' }],
      },
    ]);
    expect('cwe' in f[0]!).toBe(false);
    expect('kind' in f[0]!).toBe(false);
  });
});

describe('opengrep adapter details', () => {
  it('orders by code unit, not by locale', () => {
    const f = opengrepToFindings(
      sarif([SEC], [
        { ruleId: SEC.id, uri: '/src/a.ts', line: 1, snippet: 'x' },
        { ruleId: SEC.id, uri: '/src/B.ts', line: 1, snippet: 'x' },
      ]),
      'r',
    );
    expect(f.map((x) => x.locations[0]?.path)).toEqual(['B.ts', 'a.ts']);
  });

  it('quality findings are always info, even with an unknown level', () => {
    const noLevel: Rule = { id: 'rules.js.best-practice.no-level', tags: [] };
    const f = opengrepToFindings(
      sarif([QUAL, noLevel], [
        { ruleId: QUAL.id, uri: '/src/a.ts', line: 1, snippet: 'x' },
        { ruleId: noLevel.id, uri: '/src/b.ts', line: 1, snippet: 'y' },
      ]),
      'r',
    );
    expect(f.map((x) => [x.kind, x.severity])).toEqual([['quality', 'info'], ['quality', 'info']]);
  });

  it('classifies a rule with only an OWASP tag as security with no cwe', () => {
    const owasp: Rule = { id: 'rules.js.lang.owasp-only', level: 'error', tags: ['OWASP-A01'] };
    const [f] = opengrepToFindings(sarif([owasp], [{ ruleId: owasp.id, uri: '/src/a.ts', line: 1, snippet: 'x' }]), 'r');
    expect(f).toMatchObject({ kind: 'security', severity: 'high', cwe: [] });
  });

  it('uses only the first location', () => {
    const raw = sarif([SEC], [{ ruleId: SEC.id, uri: '/src/a.ts', line: 3, snippet: 'x' }]);
    const res = raw.runs[0]!.results[0]!;
    res.locations.push({ physicalLocation: { artifactLocation: { uri: '/src/z.ts' }, region: { startLine: 9 } } });
    const f = opengrepToFindings(raw, 'r');
    expect(f).toHaveLength(1);
    expect(f[0]?.locations).toEqual([{ path: 'a.ts', startLine: 3 }]);
  });

  it('a missing or blank snippet falls back to a visible line identity', () => {
    const f = opengrepToFindings(
      sarif([SEC], [
        { ruleId: SEC.id, uri: '/src/a.ts', line: 7 },
        { ruleId: SEC.id, uri: '/src/b.ts', line: 8, snippet: '  \n ' },
      ]),
      'r',
    );
    expect(f.map((x) => x.key.split('|')[3])).toEqual(['line:7', 'line:8']);
  });

  it('never stores message or snippet text', () => {
    const f = opengrepToFindings(sarif([SEC], [{ ruleId: SEC.id, uri: '/src/a.ts', line: 1, snippet: 'SNIPPET-CANARY' }]), 'r');
    const text = JSON.stringify(f);
    expect(text).not.toContain('SNIPPET-CANARY');
    expect(text).not.toContain('MESSAGE-CANARY');
  });
});

describe('LINE_IDENTITY warning', () => {
  it('counts line-identified findings and prints counts only', () => {
    const dir = mkdtempSync(join(tmpdir(), 'tickscan-og-'));
    const raw = sarif([SEC], [
      { ruleId: SEC.id, uri: '/src/a.ts', line: 1 },
      { ruleId: SEC.id, uri: '/src/b.ts', line: 2 },
      { ruleId: SEC.id, uri: '/src/c.ts', line: 3, snippet: 'SNIPPET-CANARY' },
    ]);
    writeFileSync(join(dir, 'opengrep-r.sarif'), JSON.stringify(raw));
    const report = loadScans(dir, ['opengrep']);
    expect(report.warnings).toEqual([{ code: 'LINE_IDENTITY', tool: 'opengrep', repo: 'r', count: 2 }]);
    const out = warningLines(report.warnings, []).join('\n');
    expect(out).toContain('2 static-analysis finding(s)');
    expect(out).not.toContain('SNIPPET-CANARY');
    expect(out).not.toContain('MESSAGE-CANARY');
  });

  it('is absent when every finding has a snippet', () => {
    const dir = mkdtempSync(join(tmpdir(), 'tickscan-og-'));
    writeFileSync(join(dir, 'opengrep-r.sarif'), JSON.stringify(sarif([SEC], [{ ruleId: SEC.id, uri: '/src/a.ts', line: 1, snippet: 'x' }])));
    expect(loadScans(dir, ['opengrep']).warnings).toEqual([]);
  });
});
