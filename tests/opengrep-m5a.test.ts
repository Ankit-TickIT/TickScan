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

const loc = (uri: string, line: number) => ({
  physicalLocation: { artifactLocation: { uri }, region: { startLine: line, snippet: { text: 'x' } } },
});
function ingest(raw: unknown) {
  const dir = mkdtempSync(join(tmpdir(), 'tickscan-og-'));
  writeFileSync(join(dir, 'opengrep-r.sarif'), JSON.stringify(raw));
  return loadScans(dir, ['opengrep']);
}

describe('I1: results without a location', () => {
  const build = () => {
    const raw = sarif([SEC], [
      { ruleId: SEC.id, uri: '/src/CANARY-PATH.ts', line: 1, snippet: 'x' },
      { ruleId: SEC.id, uri: '/src/b.ts', line: 2, snippet: 'y' },
      { ruleId: SEC.id, uri: '/src/c.ts', line: 3, snippet: 'z' },
    ]);
    const res = raw.runs[0]!.results as Array<Record<string, unknown>>;
    delete res[1]!.locations;
    res[2]!.locations = [];
    return raw;
  };

  it('counts missing and empty locations and keeps valid findings', () => {
    const stats = { noLocation: 0 };
    const f = opengrepToFindings(build(), 'r', '/src', stats);
    expect(f).toHaveLength(1);
    expect(stats.noLocation).toBe(2);
  });

  it('reports a counts-only warning with no source information', () => {
    const report = ingest(build());
    expect(report.warnings).toEqual([{ code: 'FINDINGS_SKIPPED', tool: 'opengrep', repo: 'r', noLocation: 2 }]);
    const out = warningLines(report.warnings, []).join('\n');
    expect(out).toContain('2 scanner result(s) were skipped');
    for (const c of ['MESSAGE-CANARY', 'CANARY-PATH', SEC.id]) expect(out).not.toContain(c);
    expect(report.results[0]).toMatchObject({ status: 'success', findingCount: 1 });
  });

  it('adds no warning when every result has a location', () => {
    expect(ingest(sarif([SEC], [{ ruleId: SEC.id, uri: '/src/a.ts', line: 1, snippet: 'x' }])).warnings).toEqual([]);
  });

  it('malformed locations still fail the whole input as INVALID_SHAPE', () => {
    const raw = sarif([SEC], [{ ruleId: SEC.id, uri: '/src/a.ts', line: 1, snippet: 'x' }]);
    (raw.runs[0]!.results[0] as Record<string, unknown>).locations = [{ physicalLocation: {} }];
    expect(ingest(raw).results[0]).toMatchObject({ status: 'failed', error: { code: 'INVALID_SHAPE' } });
  });

  it('keeps using only the first location when several are present', () => {
    const raw = sarif([SEC], [{ ruleId: SEC.id, uri: '/src/a.ts', line: 1, snippet: 'x' }]);
    (raw.runs[0]!.results[0] as { locations: unknown[] }).locations.push(loc('/src/z.ts', 9));
    const stats = { noLocation: 0 };
    expect(opengrepToFindings(raw, 'r', '/src', stats)).toHaveLength(1);
    expect(stats.noLocation).toBe(0);
  });
});

describe('I3: escaped identity keys', () => {
  const keyOf = (rule: string, uri: string, snippet = 'x') =>
    opengrepToFindings(sarif([], [{ ruleId: rule, uri, line: 1, snippet }]), 'r')[0]!;

  it('does not collide for rule a|b + path c versus rule a + path b|c', () => {
    const a = keyOf('a|b', '/src/c');
    const b = keyOf('a', '/src/b|c');
    expect(a.key).not.toBe(b.key);
    expect(a.id).not.toBe(b.id);
  });

  it('escapes pipe and percent', () => {
    const f = keyOf('r%1', '/src/p|q%.ts');
    expect(f.key.startsWith('sast|r%251|p%7Cq%25.ts|')).toBe(true);
    expect(f.key.split('|')).toHaveLength(5);
  });

  it('leaves ordinary keys unchanged', () => {
    const f = keyOf('js.security.rule', '/src/dir/a.ts');
    expect(f.key).toMatch(/^sast\|js\.security\.rule\|dir\/a\.ts\|[0-9a-f]{10}\|0$/);
  });

  it('LINE_IDENTITY counts line keys whose path contains a pipe', () => {
    const raw = sarif([SEC], [
      { ruleId: SEC.id, uri: '/src/a|line:3|0.ts', line: 1, snippet: 'x' },
      { ruleId: SEC.id, uri: '/src/p|q.ts', line: 2 },
    ]);
    expect(ingest(raw).warnings).toEqual([{ code: 'LINE_IDENTITY', tool: 'opengrep', repo: 'r', count: 1 }]);
  });
});

describe('I4: deterministic same-line identity', () => {
  const idsOf = (rs: R[]) =>
    opengrepToFindings(sarif([SEC], rs), 'r')
      .map((f) => `${f.key}#${f.id}#${f.sources[0]?.rawId ?? ''}`)
      .sort();

  it('is independent of SARIF result order, including rawId assignment', () => {
    const rs: R[] = [
      { ruleId: SEC.id, uri: '/src/a.ts', line: 5, fp: 'bbbb' },
      { ruleId: SEC.id, uri: '/src/a.ts', line: 5, fp: 'aaaa' },
      { ruleId: SEC.id, uri: '/src/a.ts', line: 5, fp: 'cccc' },
    ];
    const keys = (x: R[]) => opengrepToFindings(sarif([SEC], x), 'r').map((f) => [f.key, f.sources[0]?.rawId]);
    const base = keys(rs);
    expect(keys([...rs].reverse())).toEqual(base);
    expect(keys([rs[1]!, rs[2]!, rs[0]!])).toEqual(base);
    expect(base.map((b) => b[1])).toEqual(['aaaa', 'bbbb', 'cccc']);
    expect(base.map((b) => (b[0] as string).split('|')[4])).toEqual(['0', '1', '2']);
    expect(idsOf(rs)).toEqual(idsOf([...rs].reverse()));
  });

  it('keeps different rules on the same line separate and order independent', () => {
    const other: Rule = { id: 'rules.js.security.other', level: 'error', tags: ['CWE-79'] };
    const rs: R[] = [
      { ruleId: other.id, uri: '/src/a.ts', line: 5 },
      { ruleId: SEC.id, uri: '/src/a.ts', line: 5 },
    ];
    const run = (x: R[]) => opengrepToFindings(sarif([SEC, other], x), 'r').map((f) => f.key);
    expect(run(rs)).toEqual(run([...rs].reverse()));
    expect(new Set(run(rs)).size).toBe(2);
  });

  it('identical findings stay indistinguishable apart from the ordinal suffix', () => {
    const rs: R[] = [
      { ruleId: SEC.id, uri: '/src/a.ts', line: 5 },
      { ruleId: SEC.id, uri: '/src/a.ts', line: 5 },
    ];
    const f = opengrepToFindings(sarif([SEC], rs), 'r');
    expect(f.map((x) => x.key.split('|').slice(0, 4).join('|'))).toEqual([
      f[0]!.key.split('|').slice(0, 4).join('|'),
      f[0]!.key.split('|').slice(0, 4).join('|'),
    ]);
    expect(f.map((x) => x.key.split('|')[4])).toEqual(['0', '1']);
  });

  it('rawId is not part of the key', () => {
    const [a] = opengrepToFindings(sarif([SEC], [{ ruleId: SEC.id, uri: '/src/a.ts', line: 5, fp: 'aaaa' }]), 'r');
    const [b] = opengrepToFindings(sarif([SEC], [{ ruleId: SEC.id, uri: '/src/a.ts', line: 5, fp: 'zzzz' }]), 'r');
    expect(a!.key).toBe(b!.key);
  });
});
