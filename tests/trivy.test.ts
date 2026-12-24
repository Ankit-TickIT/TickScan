import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { ZodError } from 'zod';
import { osvToFindings } from '../src/adapters/osv.js';
import { trivyToFindings, type TrivyStats } from '../src/adapters/trivy.js';
import { loadScans } from '../src/cli/load.js';
import { hasScopeConflict, mergeByAlias, mergeFindings } from '../src/core/dedup.js';
import { buildFixFirst } from '../src/core/fixfirst.js';
import { warningLines } from '../src/core/ingest.js';
import type { Finding } from '../src/core/schema.js';
import { runCli } from './helpers/run-cli.js';

const vuln = (o: Record<string, unknown> = {}) => ({
  VulnerabilityID: 'CVE-2024-0001',
  VendorIDs: ['GHSA-aaaa-aaaa-aaaa'],
  PkgName: 'left-pad',
  InstalledVersion: '1.0.0',
  FixedVersion: '1.0.1',
  Severity: 'HIGH',
  Title: 'Synthetic title',
  ...o,
});
const report = (vulns: unknown[], extra: Record<string, unknown> = {}) => ({
  SchemaVersion: 2,
  Trivy: { Version: '0.99.0' },
  Results: [{ Class: 'lang-pkgs', Type: 'npm', Target: 'package-lock.json', Vulnerabilities: vulns }],
  ...extra,
});
const stats = (): TrivyStats => ({ skippedClasses: {}, skippedEcosystems: {} });
const parse = (r: unknown, s?: TrivyStats) => trivyToFindings(r, 'repo-a', s);

const osv = (groups: { ids: string[]; max_severity?: string }[], vulns: unknown[], o: { name?: string; version?: string; ecosystem?: string; dev?: boolean } = {}) =>
  osvToFindings(
    {
      results: [
        {
          source: { path: '/repo/package-lock.json' },
          packages: [
            {
              package: { name: o.name ?? 'left-pad', version: o.version ?? '1.0.0', ecosystem: o.ecosystem ?? 'npm' },
              ...(o.dev && { dependency_groups: ['dev'] }),
              groups,
              vulnerabilities: vulns,
            },
          ],
        },
      ],
    },
    'repo-a',
  );
const permutations = <T>(xs: T[]): T[][] =>
  xs.length <= 1 ? [xs] : xs.flatMap((x, i) => permutations([...xs.slice(0, i), ...xs.slice(i + 1)]).map((p) => [x, ...p]));

describe('trivy adapter', () => {
  it('maps a vulnerability', () => {
    const [f] = parse(report([vuln()]));
    expect(f).toMatchObject({
      repo: 'repo-a',
      category: 'sca',
      title: 'Synthetic title',
      severity: 'high',
      pkg: { ecosystem: 'npm', name: 'left-pad', version: '1.0.0', scope: 'unknown' },
      advisoryIds: ['CVE-2024-0001', 'GHSA-aaaa-aaaa-aaaa'],
      fixedIn: ['1.0.1'],
      locations: [{ path: 'package-lock.json', scope: 'unknown' }],
    });
    expect(f!.key).toBe('sca|npm|left-pad|1.0.0|GHSA-aaaa-aaaa-aaaa');
    expect(f!.sources).toEqual([{ tool: 'trivy', toolVersion: '0.99.0', rawId: 'CVE-2024-0001' }]);
  });

  it('uses the GHSA as canonical whichever field holds it, and keeps no rawId when primary is canonical', () => {
    const [ghsaPrimary] = parse(report([vuln({ VulnerabilityID: 'GHSA-bbbb-bbbb-bbbb', VendorIDs: undefined })]));
    expect(ghsaPrimary!.key.endsWith('|GHSA-bbbb-bbbb-bbbb')).toBe(true);
    expect(ghsaPrimary!.sources[0]).toEqual({ tool: 'trivy', toolVersion: '0.99.0' });
    const [cveOnly] = parse(report([vuln({ VendorIDs: undefined })]));
    expect(cveOnly!.key.endsWith('|CVE-2024-0001')).toBe(true);
  });

  it('unions, trims and sorts VendorIDs and drops empties', () => {
    const [f] = parse(report([vuln({ VendorIDs: [' GHSA-zzzz ', 'GHSA-aaaa', '', 'CVE-2024-0001'] })]));
    expect(f!.advisoryIds).toEqual(['CVE-2024-0001', 'GHSA-aaaa', 'GHSA-zzzz']);
  });

  it('splits comma-separated fixed versions, deduplicated and sorted; empty is none', () => {
    expect(parse(report([vuln({ FixedVersion: '2.1.0, 1.2.3,1.2.3 , 10.0.0' })]))[0]!.fixedIn).toEqual(['1.2.3', '10.0.0', '2.1.0']);
    expect(parse(report([vuln({ FixedVersion: '' })]))[0]!.fixedIn).toEqual([]);
    expect(parse(report([vuln({ FixedVersion: undefined })]))[0]!.fixedIn).toEqual([]);
  });

  it.each([
    ['CRITICAL', 'critical'], ['high', 'high'], ['Medium', 'medium'], ['LOW', 'low'], ['INFO', 'info'], ['NONE', 'info'],
    ['UNKNOWN', 'unknown'], ['weird', 'unknown'], [undefined, 'unknown'], [null, 'unknown'],
  ])('normalises severity %s to %s', (input, expected) => {
    expect(parse(report([vuln({ Severity: input })]))[0]!.severity).toBe(expected);
  });

  it('falls back to the canonical id when there is no title', () => {
    expect(parse(report([vuln({ Title: undefined })]))[0]!.title).toBe('GHSA-aaaa-aaaa-aaaa');
  });

  it('never reads or stores description, references or metadata', () => {
    const [f] = parse(report([vuln({ Description: 'CANARY_DESC', References: ['CANARY_REF'] })], { Metadata: { RepoURL: 'CANARY_URL', Commit: 'CANARY_COMMIT' } }));
    expect(JSON.stringify(f)).not.toContain('CANARY');
  });

  it('skips unsupported classes and ecosystems with counts by allow-listed label only', () => {
    const s = stats();
    const r = {
      Trivy: { Version: '1' },
      Results: [
        { Class: 'lang-pkgs', Type: 'npm', Target: 'a', Vulnerabilities: [vuln()] },
        { Class: 'config', Type: 'dockerfile', Target: 'CANARY_TARGET', Misconfigurations: [{ Message: 'CANARY_MSG' }] },
        { Class: 'config', Type: 'terraform', Target: 'CANARY_TARGET2' },
        { Class: 'secret', Target: 'CANARY_TARGET3', Secrets: [{ Match: 'CANARY_SECRET' }] },
        { Class: 'CANARY_CLASS', Target: 'x' },
        { Class: 'lang-pkgs', Type: 'pip', Target: 'CANARY_REQ', Vulnerabilities: 'not even an array' },
        { Class: 'lang-pkgs', Type: 'CANARY_TYPE', Target: 'y' },
      ],
    };
    expect(parse(r, s)).toHaveLength(1);
    expect(s.skippedClasses).toEqual({ config: 2, secret: 1, other: 1 });
    expect(s.skippedEcosystems).toEqual({ pip: 1, other: 1 });
  });

  it('treats absent or null Results and Vulnerabilities as a clean result', () => {
    expect(parse({})).toEqual([]);
    expect(parse({ Results: null })).toEqual([]);
    expect(parse({ Results: [{ Class: 'lang-pkgs', Type: 'npm', Vulnerabilities: null }] })).toEqual([]);
    expect(parse({ Results: [{ Class: 'lang-pkgs', Type: 'npm' }] })).toEqual([]);
  });

  it.each([['VulnerabilityID'], ['PkgName'], ['InstalledVersion']])('fails clearly when %s is missing', (field) => {
    const bad = vuln({ [field]: undefined });
    expect(() => parse(report([bad]))).toThrow(ZodError);
    try {
      parse(report([bad]));
    } catch (e) {
      expect((e as ZodError).issues[0]!.path).toEqual(['Results', 0, 'Vulnerabilities', 0, field]);
    }
  });

  it.each([['PkgName', ''], ['PkgName', '   '], ['PkgName', '\t\n'], ['InstalledVersion', ''], ['InstalledVersion', '  ']])(
    'rejects %s = %j',
    (field, value) => {
      expect(() => parse(report([vuln({ [field]: value })]))).toThrow(ZodError);
    },
  );

  it('trims surrounding whitespace from the package name and version', () => {
    const [f] = parse(report([vuln({ PkgName: ' left-pad ', InstalledVersion: ' 1.0.0 ' })]));
    expect(f!.pkg).toMatchObject({ name: 'left-pad', version: '1.0.0' });
  });

  it('fails on an empty or blank vulnerability id, and on a wrong top-level shape', () => {
    expect(() => parse(report([vuln({ VulnerabilityID: '  ' })]))).toThrow(ZodError);
    expect(() => parse([])).toThrow(ZodError);
    expect(() => parse({ Results: 'x' })).toThrow(ZodError);
  });
});

describe('alias merge: OSV + Trivy', () => {
  const o = () => osv([{ ids: ['GHSA-aaaa-aaaa-aaaa'], max_severity: '5.0' }], [{ id: 'GHSA-aaaa-aaaa-aaaa', aliases: ['CVE-2024-0001'], affected: [{ package: { name: 'left-pad' }, ranges: [{ events: [{ fixed: '1.0.2' }] }] }] }]);
  const t = (o: Record<string, unknown> = {}) => parse(report([vuln(o)]));

  it('adds OSV id and aliases to advisoryIds without changing keys or ids', () => {
    const [f] = o();
    expect(f!.advisoryIds).toEqual(['CVE-2024-0001', 'GHSA-aaaa-aaaa-aaaa']);
    expect(f!.key).toBe('sca|npm|left-pad|1.0.0|GHSA-aaaa-aaaa-aaaa');
  });

  it('merges on a shared advisory id: one finding, both sources, severity union, fixed union, one id', () => {
    const merged = mergeFindings([...o(), ...t({ Severity: 'CRITICAL', FixedVersion: '1.0.1, 1.0.3' })]);
    expect(merged).toHaveLength(1);
    const m = merged[0]!;
    expect(m.severity).toBe('critical');
    expect(m.sources).toEqual([
      { tool: 'osv-scanner', severity: 'medium' },
      { tool: 'trivy', toolVersion: '0.99.0', rawId: 'CVE-2024-0001', severity: 'critical' },
    ]);
    expect(m.fixedIn).toEqual(['1.0.1', '1.0.2', '1.0.3']);
    expect(m.advisoryIds).toEqual(['CVE-2024-0001', 'GHSA-aaaa-aaaa-aaaa']);
    expect(m.id).toBe(o()[0]!.id);
    expect(m.key).toBe(o()[0]!.key);
  });

  it('keeps the highest severity regardless of which source is higher; unknown never wins', () => {
    expect(mergeFindings([...o(), ...t({ Severity: 'LOW' })])[0]!.severity).toBe('medium');
    const unknownOsv = osv([{ ids: ['GHSA-aaaa-aaaa-aaaa'] }], [{ id: 'GHSA-aaaa-aaaa-aaaa', aliases: ['CVE-2024-0001'] }]);
    const m = mergeFindings([...unknownOsv, ...t({ Severity: 'LOW' })])[0]!;
    expect(m.severity).toBe('low');
    expect(m.sources.find((s) => s.tool === 'osv-scanner')!.severity).toBe('unknown');
  });

  it('merges a CVE-only Trivy entry with an OSV GHSA through the OSV alias, under the GHSA key', () => {
    const merged = mergeFindings([...o(), ...t({ VendorIDs: undefined })]);
    expect(merged).toHaveLength(1);
    expect(merged[0]!.key).toBe(o()[0]!.key);
    expect(merged[0]!.id).toBe(o()[0]!.id);
  });

  it('merges exactly once: duplicate Trivy entries and one OSV finding become a single finding', () => {
    const merged = mergeFindings([...t(), ...o(), ...t()]);
    expect(merged).toHaveLength(1);
    expect(merged[0]!.sources.map((s) => s.tool)).toEqual(['osv-scanner', 'trivy']);
    expect(mergeByAlias([...t(), ...o(), ...t()]).ambiguous).toBe(0);
  });

  it('keeps different advisories of the same package and version separate', () => {
    const other = t({ VulnerabilityID: 'CVE-2099-7', VendorIDs: ['GHSA-yyyy-yyyy-yyyy'] });
    const merged = mergeFindings([...o(), ...t(), ...other]);
    expect(merged).toHaveLength(2);
    expect(merged.map((f) => f.key.split('|')[4]).sort()).toEqual(['GHSA-aaaa-aaaa-aaaa', 'GHSA-yyyy-yyyy-yyyy']);
    expect(mergeByAlias([...o(), ...t(), ...other]).ambiguous).toBe(0);
  });

  it('does not merge without a shared advisory id', () => {
    const merged = mergeFindings([...o(), ...t({ VulnerabilityID: 'CVE-2099-1', VendorIDs: ['GHSA-zzzz-zzzz-zzzz'] })]);
    expect(merged).toHaveLength(2);
  });

  it.each([
    ['package', { PkgName: 'other' }],
    ['version', { InstalledVersion: '2.0.0' }],
  ])('does not merge a different %s even with a shared advisory', (_l, override) => {
    expect(mergeFindings([...o(), ...t(override)])).toHaveLength(2);
  });

  it('does not merge a different ecosystem even with a shared advisory', () => {
    const other = osv([{ ids: ['GHSA-aaaa-aaaa-aaaa'] }], [{ id: 'GHSA-aaaa-aaaa-aaaa', aliases: ['CVE-2024-0001'] }], { ecosystem: 'PyPI' });
    expect(mergeFindings([...other, ...t()])).toHaveLength(2);
  });

  it('does not merge across repositories', () => {
    const other = trivyToFindings(report([vuln()]), 'repo-b');
    expect(mergeFindings([...o(), ...other])).toHaveLength(2);
  });

  it('follows a transitive alias chain across three findings', () => {
    // OSV (GHSA-1111, CVE-1) -- Trivy (CVE-1, CVE-2) -- a third scanner (CVE-2): the ends share no id.
    const osvF = osv([{ ids: ['GHSA-1111'] }], [{ id: 'GHSA-1111', aliases: ['CVE-1'] }]);
    const tA = t({ VulnerabilityID: 'CVE-1', VendorIDs: ['CVE-2'] });
    const third = t({ VulnerabilityID: 'CVE-2', VendorIDs: undefined }).map((f) => ({ ...f, sources: [{ tool: 'other-scanner' }] }));
    const out = mergeFindings([...third, ...tA, ...osvF]);
    expect(out).toHaveLength(1);
    expect(out[0]!.advisoryIds).toEqual(['CVE-1', 'CVE-2', 'GHSA-1111']);
    expect(out[0]!.key.endsWith('|GHSA-1111')).toBe(true);
  });

  it('refuses an ambiguous bridge: one tool reporting two distinct advisories', () => {
    const osvF = [
      ...osv([{ ids: ['GHSA-aaaa'] }], [{ id: 'GHSA-aaaa', aliases: ['CVE-1'] }]),
      ...osv([{ ids: ['GHSA-bbbb'] }], [{ id: 'GHSA-bbbb', aliases: ['CVE-2'] }]),
    ];
    const bridge = t({ VulnerabilityID: 'CVE-1', VendorIDs: ['CVE-2'] });
    const input = [...osvF, ...bridge];
    expect(mergeByAlias(input).ambiguous).toBe(1);
    const out = mergeFindings(input);
    expect(out).toHaveLength(3);
    expect(out.every((f) => f.advisoryIds.length <= 2)).toBe(true);
  });

  it('is deterministic for every input order and idempotent', () => {
    const input = [...o(), ...t({ Severity: 'HIGH', FixedVersion: '1.0.1' }), ...t({ VulnerabilityID: 'CVE-9', VendorIDs: undefined }), ...t({ PkgName: 'x' })];
    const expected = mergeFindings(input);
    for (const p of permutations(input)) expect(mergeFindings(p)).toEqual(expected);
    expect(mergeFindings(expected)).toEqual(expected);
    expect(mergeFindings([...mergeFindings(input.slice(0, 2)), ...mergeFindings(input.slice(2))])).toEqual(expected);
  });

  it('keeps OSV-only findings unchanged by the alias pass', () => {
    const only = osv([{ ids: ['GHSA-aaaa-aaaa-aaaa'] }, { ids: ['GHSA-bbbb-bbbb-bbbb'] }], [
      { id: 'GHSA-aaaa-aaaa-aaaa', aliases: ['CVE-1'] },
      { id: 'GHSA-bbbb-bbbb-bbbb', aliases: ['CVE-1'] },
    ]);
    expect(mergeFindings(only)).toHaveLength(2);
    expect(mergeByAlias(only)).toEqual({ findings: only, ambiguous: 0 });
  });
});

describe('scope and locations', () => {
  const trivyF = () => parse(report([vuln()]));
  const osvF = (dev = false) => osv([{ ids: ['GHSA-aaaa-aaaa-aaaa'] }], [{ id: 'GHSA-aaaa-aaaa-aaaa', aliases: ['CVE-2024-0001'] }], { dev });

  it('Trivy-only findings are unknown scope', () => {
    const [m] = mergeFindings(trivyF());
    expect(m!.pkg!.scope).toBe('unknown');
    expect(m!.locations).toEqual([{ path: 'package-lock.json', scope: 'unknown' }]);
  });

  it('OSV prod + Trivy unknown keeps prod and shows no scope conflict', () => {
    const [m] = mergeFindings([...osvF(), ...trivyF()]);
    expect(m!.pkg!.scope).toBe('prod');
    expect(m!.locations).toEqual([{ path: 'package-lock.json', scope: 'prod' }]);
    expect(hasScopeConflict(m!)).toBe(false);
  });

  it('OSV dev + Trivy unknown keeps dev', () => {
    const [m] = mergeFindings([...osvF(true), ...trivyF()]);
    expect(m!.locations).toEqual([{ path: 'package-lock.json', scope: 'dev' }]);
  });

  it('keeps a Trivy location on a different path', () => {
    const t2 = parse({ Results: [{ Class: 'lang-pkgs', Type: 'npm', Target: 'sub/package-lock.json', Vulnerabilities: [vuln()] }] });
    const [m] = mergeFindings([...osvF(), ...t2]);
    expect(m!.locations.map((l) => `${l.path}:${l.scope}`)).toEqual(['package-lock.json:prod', 'sub/package-lock.json:unknown']);
  });

  it('does not drop unknown scopes that come from other sources', () => {
    const a = { ...osvF()[0]!, locations: [{ path: 'l.json', scope: 'prod' as const }] };
    const b = { ...osvF()[0]!, locations: [{ path: 'l.json', scope: 'unknown' as const }] };
    expect(mergeFindings([a, b])[0]!.locations).toHaveLength(2);
  });
});

describe('fix-first compatibility', () => {
  it('merged OSV + Trivy findings count once and keep fixes from advisory data only', () => {
    const osvF = osv([{ ids: ['GHSA-aaaa-aaaa-aaaa'], max_severity: '8.0' }], [{ id: 'GHSA-aaaa-aaaa-aaaa', aliases: ['CVE-2024-0001'], affected: [{ package: { name: 'left-pad' }, ranges: [{ events: [{ fixed: '1.0.2' }] }] }] }]);
    const tF = parse(report([vuln({ FixedVersion: '1.0.1, 2.0.0' })]));
    const r = buildFixFirst([...osvF, ...tF]);
    expect(r.totals.findings).toBe(1);
    expect(r.upgrades[0]).toMatchObject({ name: 'left-pad', target: '1.0.1' });
    expect(buildFixFirst([...tF, ...osvF])).toEqual(r);
  });

  it('a Trivy-only finding with no fix is unresolved, never invented', () => {
    const r = buildFixFirst(parse(report([vuln({ FixedVersion: undefined })])));
    expect(r.upgrades).toHaveLength(0);
    expect(r.unresolved[0]).toMatchObject({ reason: 'no-fix-data' });
  });
});

describe('loadScans and CLI with Trivy', () => {
  const dirs: string[] = [];
  afterAll(() => dirs.forEach((d) => rmSync(d, { recursive: true, force: true })));
  const dir = (files: Record<string, unknown>) => {
    const d = mkdtempSync(join(tmpdir(), 'tickscan-trivy-'));
    dirs.push(d);
    for (const [n, body] of Object.entries(files)) writeFileSync(join(d, n), typeof body === 'string' ? body : JSON.stringify(body));
    return d;
  };
  const osvFile = { results: [{ source: { path: '/repo/package-lock.json' }, packages: [{ package: { name: 'left-pad', version: '1.0.0', ecosystem: 'npm' }, groups: [{ ids: ['GHSA-aaaa-aaaa-aaaa'], max_severity: '5.0' }], vulnerabilities: [{ id: 'GHSA-aaaa-aaaa-aaaa', aliases: ['CVE-2024-0001'] }] }] }] };
  const TOOLS = ['osv-scanner', 'trivy'] as const;
  const gl = { 'gitleaks-a.json': '[]' };

  it('an absent Trivy input is not_run and leaves the OSV-only run complete (exit 0)', () => {
    const d = dir({ 'osv-a.json': osvFile, ...gl });
    const r = loadScans(d, TOOLS);
    expect(r.results.find((x) => x.tool === 'trivy')!.status).toBe('not_run');
    const cli = runCli(['summarize', d]);
    expect(cli.status).toBe(0);
    expect(cli.stdout).toContain('COMPLETE');
  });

  it('a Trivy-only directory creates no repos for tools the command does not read, and does not break discovery', () => {
    const d = dir({ 'osv-a.json': osvFile, 'trivy-b.json': report([vuln()]) });
    const r = loadScans(d, TOOLS);
    expect(r.repos).toEqual(['a', 'b']);
    expect(r.results.find((x) => x.tool === 'trivy' && x.repo === 'a')!.status).toBe('missing');
  });

  it('repository ids starting with dev- work for Trivy', () => {
    const d = dir({ 'osv-dev-api.json': osvFile, 'trivy-dev-api.json': report([vuln()]) });
    const r = loadScans(d, TOOLS);
    expect(r.repos).toEqual(['dev-api']);
    expect(r.results.every((x) => x.status === 'success')).toBe(true);
    expect(r.warnings).toEqual([]);
  });

  it('an invalid Trivy input fails (exit 2), is partial with --allow-partial (exit 0), and OSV results remain', () => {
    const d = dir({ 'osv-a.json': osvFile, 'trivy-a.json': { Results: [{ Class: 'lang-pkgs', Type: 'npm', Vulnerabilities: [{ PkgName: 'CANARY_NAME' }] }] }, ...gl });
    const r = loadScans(d, TOOLS);
    const t = r.results.find((x) => x.tool === 'trivy')!;
    expect(t.status).toBe('failed');
    expect(t.error?.code).toBe('INVALID_SHAPE');
    expect(JSON.stringify(t)).not.toContain('CANARY');
    expect(runCli(['summarize', d]).status).toBe(2);
    expect(runCli(['summarize', d, '--allow-partial']).status).toBe(0);
    expect(runCli(['report', '--fix-first', d, '--allow-partial']).stdout).toContain('Fix-first');
  });

  it('malformed Trivy JSON fails with INVALID_JSON', () => {
    const d = dir({ 'osv-a.json': osvFile, 'trivy-a.json': '{CANARY', ...gl });
    const t = loadScans(d, TOOLS).results.find((x) => x.tool === 'trivy')!;
    expect(t.error?.code).toBe('INVALID_JSON');
  });

  it('skipped results become counts-only warnings that do not change the exit code or leak content', () => {
    const body = {
      Results: [
        { Class: 'lang-pkgs', Type: 'npm', Target: 'package-lock.json', Vulnerabilities: [vuln()] },
        { Class: 'config', Target: 'CANARY_TARGET', Misconfigurations: [{ Message: 'CANARY_MSG', CauseMetadata: { Code: 'CANARY_CODE' } }] },
        { Class: 'lang-pkgs', Type: 'gomod', Target: 'CANARY_TARGET2' },
      ],
    };
    const d = dir({ 'osv-a.json': osvFile, 'trivy-a.json': body, ...gl });
    const r = loadScans(d, TOOLS);
    expect(r.warnings).toEqual([
      { code: 'SKIPPED_CLASS', tool: 'trivy', repo: 'a', class: 'config', count: 1 },
      { code: 'SKIPPED_ECOSYSTEM', tool: 'trivy', repo: 'a', type: 'gomod', count: 1 },
    ]);
    const text = warningLines(r.warnings, []).join('\n');
    expect(text).toContain('Trivy result(s) were skipped');
    const cli = runCli(['summarize', d]);
    expect(cli.status).toBe(0);
    expect(cli.out).not.toContain('CANARY');
    expect(cli.stdout).toContain('unsupported result class');
  });

  it('emits a counts-only AMBIGUOUS_ALIAS warning', () => {
    const osv2 = { results: [{ source: { path: '/repo/package-lock.json' }, packages: [{ package: { name: 'left-pad', version: '1.0.0', ecosystem: 'npm' }, groups: [{ ids: ['GHSA-aaaa'] }, { ids: ['GHSA-bbbb'] }], vulnerabilities: [{ id: 'GHSA-aaaa', aliases: ['CVE-1'] }, { id: 'GHSA-bbbb', aliases: ['CVE-2'] }] }] }] };
    const d = dir({ 'osv-a.json': osv2, 'trivy-a.json': report([vuln({ VulnerabilityID: 'CVE-1', VendorIDs: ['CVE-2'] })]), ...gl });
    const r = loadScans(d, TOOLS);
    expect(r.warnings).toEqual([{ code: 'AMBIGUOUS_ALIAS', repo: 'a', count: 1 }]);
    const cli = runCli(['summarize', d]);
    expect(cli.status).toBe(0);
    expect(cli.stdout).toContain('ambiguous');
  });

  it('summarize merges OSV and Trivy findings of the same advisory into one', () => {
    const d = dir({ 'osv-a.json': osvFile, 'trivy-a.json': report([vuln(), vuln({ PkgName: 'trivy-only', VulnerabilityID: 'CVE-5', VendorIDs: undefined })]), ...gl });
    const out = runCli(['summarize', d]).stdout;
    expect(out).toContain('2 findings -> 2 unique issues');
  });
});

describe('regression: other scanners are untouched', () => {
  it('gitleaks and sast findings are not changed by merging', () => {
    const f = (o: Partial<Finding>): Finding => ({
      id: 'x', key: 'k', repo: 'r', category: 'secret', title: 't', severity: 'high', locations: [{ path: 'a', startLine: 1 }],
      advisoryIds: [], fixedIn: [], sources: [{ tool: 'gitleaks' }], ...o,
    });
    const secret = f({});
    const sast = f({ category: 'sast', key: 'sast|a' });
    const out = mergeFindings([secret, sast]);
    expect(out.map((x) => x.sources)).toEqual([[{ tool: 'gitleaks' }], [{ tool: 'gitleaks' }]]);
    expect(mergeByAlias([secret, sast]).findings).toEqual([secret, sast]);
  });
});
