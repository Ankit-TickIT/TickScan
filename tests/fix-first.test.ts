import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { osvToFindings } from '../src/adapters/osv.js';
import { formatScopeAttribution } from '../src/cli/format.js';
import { mergeFindings } from '../src/core/dedup.js';
import type { Finding } from '../src/core/schema.js';
import { runCli } from './helpers/run-cli.js';

type Entry = { name: string; version?: string; groups?: string[]; advisory?: string };
const pkgEntry = ({ name, version = '1.0.0', groups, advisory = 'GHSA-aaaa-bbbb-cccc' }: Entry) => ({
  package: { name, version, ecosystem: 'npm' },
  ...(groups && { dependency_groups: groups }),
  groups: [{ ids: [advisory], max_severity: '9.8' }],
  vulnerabilities: [{ id: advisory, summary: 'critical issue' }],
});
// One OSV file; several [path, packages] pairs model several lockfiles in one repository.
const osvFile = (...sources: Array<[string, Entry[]]>) => ({
  results: sources.map(([path, packages]) => ({ source: { path }, packages: packages.map(pkgEntry) })),
});
const findingsOf = (repo: string, file: ReturnType<typeof osvFile>): Finding[] => mergeFindings(osvToFindings(file, repo));

const permutations = <T>(xs: T[]): T[][] =>
  xs.length <= 1 ? [xs] : xs.flatMap((x, i) => permutations([...xs.slice(0, i), ...xs.slice(i + 1)]).map((p) => [x, ...p]));

describe('formatScopeAttribution', () => {
  const backendProd = findingsOf('cpq-backend', osvFile(['/repo/package-lock.json', [{ name: 'lib' }]]));
  const frontendDev = findingsOf('cpq-frontend', osvFile(['/repo/package-lock.json', [{ name: 'lib', groups: ['dev'] }]]));

  it('attributes each scope to its repository when the same advisory differs across repositories', () => {
    expect(formatScopeAttribution([...backendProd, ...frontendDev])).toBe('cpq-backend:prod, cpq-frontend:dev');
  });

  it('shows a single repository without a conflict marker', () => {
    expect(formatScopeAttribution(frontendDev)).toBe('cpq-frontend:dev');
  });

  it('flags conflicting scopes between lockfiles of the same repository, showing the reconciled scope', () => {
    const f = findingsOf('cpq-backend', osvFile(
      ['/repo/web/package-lock.json', [{ name: 'lib', groups: ['dev'] }]],
      ['/repo/api/package-lock.json', [{ name: 'lib' }]],
    ));
    expect(f).toHaveLength(1);
    expect(formatScopeAttribution(f)).toBe('cpq-backend:prod (conflict: dev, prod)');
  });

  it('shows unknown scope as unknown, and a dev/unknown conflict stays unknown', () => {
    const unknown = findingsOf('cpq-mobile', osvFile(['/repo/package-lock.json', [{ name: 'lib', groups: ['peer'] }]]));
    expect(formatScopeAttribution(unknown)).toBe('cpq-mobile:unknown');
    const mixed = findingsOf('cpq-mobile', osvFile(
      ['/repo/a/package-lock.json', [{ name: 'lib', groups: ['dev'] }]],
      ['/repo/b/package-lock.json', [{ name: 'lib', groups: ['peer'] }]],
    ));
    expect(formatScopeAttribution(mixed)).toBe('cpq-mobile:unknown (conflict: dev, unknown)');
  });

  it('combines several findings of one package in the same repository without double counting', () => {
    const f = findingsOf('cpq-backend', osvFile(['/repo/package-lock.json', [
      { name: 'lib', version: '1.0.0', groups: ['dev'] },
      { name: 'lib', version: '2.0.0' },
    ]]));
    expect(f).toHaveLength(2);
    expect(formatScopeAttribution(f)).toBe('cpq-backend:prod (conflict: dev, prod)');
    expect(formatScopeAttribution([...f, ...f])).toBe('cpq-backend:prod (conflict: dev, prod)');
  });

  it('is independent of input order and sorted by repository', () => {
    const all = [
      ...findingsOf('zeta', osvFile(['/repo/package-lock.json', [{ name: 'lib', groups: ['dev'] }]])),
      ...findingsOf('alpha', osvFile(['/repo/package-lock.json', [{ name: 'lib' }]])),
      ...findingsOf('mid', osvFile(['/repo/package-lock.json', [{ name: 'lib', groups: ['peer'] }]])),
    ];
    const expected = 'alpha:prod, mid:unknown, zeta:dev';
    for (const p of permutations(all)) expect(formatScopeAttribution(p)).toBe(expected);
  });

  it('sanitises repository names and ignores findings without a package', () => {
    const f = findingsOf('bad\u001b[31mrepo', osvFile(['/repo/package-lock.json', [{ name: 'lib' }]]));
    expect(formatScopeAttribution(f)).not.toContain('\u001b');
    expect(formatScopeAttribution([])).toBe('');
  });
});

describe('CLI Fix-First output', () => {
  const dirs: string[] = [];
  afterAll(() => dirs.forEach((d) => rmSync(d, { recursive: true, force: true })));

  function makeScans(): string {
    const dir = mkdtempSync(join(tmpdir(), 'tickscan-fixfirst-'));
    dirs.push(dir);
    const write = (name: string, body: unknown) => writeFileSync(join(dir, name), JSON.stringify(body));
    write('osv-cpq-backend.json', osvFile(['/repo/package-lock.json', [
      { name: 'lib' },
      { name: 'multi', advisory: 'GHSA-1111-1111-1111' },
      { name: 'multi', advisory: 'GHSA-2222-2222-2222' },
    ]]));
    write('osv-cpq-frontend.json', osvFile(['/repo/package-lock.json', [{ name: 'lib', groups: ['dev'] }]]));
    write('osv-cpq-mobile.json', osvFile(
      ['/repo/web/package-lock.json', [{ name: 'lib', groups: ['dev'] }]],
      ['/repo/app/package-lock.json', [{ name: 'lib' }, { name: 'peerlib', groups: ['peer'] }]],
    ));
    for (const r of ['backend', 'frontend', 'mobile']) write(`gitleaks-cpq-${r}.json`, []);
    return dir;
  }

  it('prints repository-to-scope attribution, conflicts and unknown scopes, ranked by priority', () => {
    const r = runCli(['summarize', makeScans()]);
    expect(r.status).toBe(0);
    const out = r.stdout;
    expect(out).toContain('cpq-backend:prod, cpq-frontend:dev, cpq-mobile:prod (conflict: dev, prod)');
    expect(out).toContain("'cpq-mobile:unknown'"); // peerlib: unknown scope
    // same severity: prod before unknown scope, then more repositories first
    // lib (3 repositories) > multi (1 repository) > peerlib (unknown scope)
    const at = (name: string) => out.indexOf(`'${name}'`);
    expect(at('lib')).toBeGreaterThan(-1);
    expect(at('lib')).toBeLessThan(at('multi'));
    expect(at('multi')).toBeLessThan(at('peerlib'));
    // the old combined list is gone
    expect(out).not.toMatch(/'prod, dev'|'dev, prod'/);
  });

  it('is byte-for-byte stable across runs', () => {
    const dir = makeScans();
    expect(runCli(['summarize', dir]).stdout).toBe(runCli(['summarize', dir]).stdout);
  });
});
