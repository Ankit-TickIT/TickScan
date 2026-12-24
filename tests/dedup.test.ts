import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { osvToFindings } from '../src/adapters/osv.js';
import { loadScans } from '../src/cli/load.js';
import { groupByKey, hasScopeConflict, identityHash, identityOf, locationScopes, mergeFindings } from '../src/core/dedup.js';
import { Finding, Identity } from '../src/core/schema.js';
import { canonicalAdvisory, escapeKeyPart } from '../src/core/util.js';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const permutations = <T>(xs: T[]): T[][] =>
  xs.length <= 1 ? [xs] : xs.flatMap((x, i) => permutations([...xs.slice(0, i), ...xs.slice(i + 1)]).map((p) => [x, ...p]));

describe('canonicalAdvisory', () => {
  it('is independent of alias order (all permutations)', () => {
    const ids = ['CVE-2024-2', 'GHSA-bbbb-bbbb-bbbb', 'CVE-2024-1', 'GHSA-aaaa-aaaa-aaaa', 'PYSEC-1'];
    const results = new Set(permutations(ids).map((p) => canonicalAdvisory(p)));
    expect([...results]).toEqual(['GHSA-aaaa-aaaa-aaaa']);
  });

  it.each([
    ['GHSA over CVE and others', ['CVE-1', 'PYSEC-1', 'GHSA-zzzz'], 'GHSA-zzzz'],
    ['CVE over other families', ['RUSTSEC-1', 'CVE-2', 'OSV-1', 'CVE-1'], 'CVE-1'],
    ['lexical order among other families', ['RUSTSEC-2', 'PYSEC-9', 'OSV-3'], 'OSV-3'],
    ['two GHSA ids use lexical order', ['GHSA-bbbb', 'GHSA-aaaa'], 'GHSA-aaaa'],
    ['whitespace is trimmed', ['  GHSA-aaaa  ', 'CVE-1'], 'GHSA-aaaa'],
    ['duplicates and empties are ignored', ['', ' ', 'CVE-1', 'CVE-1'], 'CVE-1'],
    ['family prefix is matched case-insensitively', ['cve-1', 'ghsa-a'], 'ghsa-a'],
  ])('%s', (_label, ids, expected) => {
    expect(canonicalAdvisory(ids)).toBe(expected);
  });

  it.each([[[]], [['']], [['   ', '\t']]])('returns undefined, never an "unknown" identity, for %j', (ids) => {
    expect(canonicalAdvisory(ids)).toBeUndefined();
  });
});

describe('escapeKeyPart', () => {
  it('escapes only % and |', () => {
    expect(escapeKeyPart('a|b%c')).toBe('a%7Cb%25c');
    expect(escapeKeyPart('@scope/pkg-name.v1_2')).toBe('@scope/pkg-name.v1_2');
  });
  it('is injective: an escaped | cannot be confused with a literal %7C', () => {
    expect(escapeKeyPart('a|b')).not.toBe(escapeKeyPart('a%7Cb'));
  });
});

const osvInput = (packages: unknown[]) => ({ results: [{ source: { path: '/repo/package-lock.json' }, packages }] });
const pkg = (name: string, version: string, groups: unknown[], vulnerabilities: unknown[] = []) => ({
  package: { name, version, ecosystem: 'npm' },
  groups,
  vulnerabilities,
});

describe('osv adapter identity', () => {
  it('derives the same key whatever the alias order', () => {
    const keys = permutations(['GHSA-bbbb-bbbb-bbbb', 'GHSA-aaaa-aaaa-aaaa', 'CVE-2024-1']).map(
      (ids) => osvToFindings(osvInput([pkg('p', '1.0.0', [{ ids, max_severity: '5.0' }])]), 'r')[0]!.key,
    );
    expect(new Set(keys)).toEqual(new Set(['sca|npm|p|1.0.0|GHSA-aaaa-aaaa-aaaa']));
  });

  it('keeps advisory ids cleaned and sorted', () => {
    const f = osvToFindings(osvInput([pkg('p', '1.0.0', [{ ids: [' CVE-2 ', 'GHSA-b', 'CVE-2', ''] }])]), 'r')[0]!;
    expect(f.advisoryIds).toEqual(['CVE-2', 'GHSA-b']);
  });

  it('does not let a | in name or version collide with another package', () => {
    const a = osvToFindings(osvInput([pkg('x|1.0.0', 'y', [{ ids: ['GHSA-x'] }])]), 'r')[0]!;
    const b = osvToFindings(osvInput([pkg('x', '1.0.0|y', [{ ids: ['GHSA-x'] }])]), 'r')[0]!;
    expect(a.key).toBe('sca|npm|x%7C1.0.0|y|GHSA-x');
    expect(b.key).toBe('sca|npm|x|1.0.0%7Cy|GHSA-x');
    expect(a.key).not.toBe(b.key);
    expect(a.id).not.toBe(b.id);
  });

  it('leaves ordinary keys unchanged', () => {
    const f = osvToFindings(osvInput([pkg('@scope/p-q.js', '1.2.3-beta.1+build', [{ ids: ['GHSA-aaaa-bbbb-cccc'] }])]), 'r')[0]!;
    expect(f.key).toBe('sca|npm|@scope/p-q.js|1.2.3-beta.1+build|GHSA-aaaa-bbbb-cccc');
  });
});

describe('osv adapter: groups without a usable advisory id', () => {
  it.each([
    ['empty ids', []],
    ['blank ids', ['', '   ']],
  ])('rejects a group with %s that would produce a finding, with no "unknown" fallback', (_label, ids) => {
    const raw = osvInput([pkg('p', '1.0.0', [{ ids, max_severity: '9.9' }])]);
    expect(() => osvToFindings(raw, 'r')).toThrow(z.ZodError);
  });

  it('rejects the whole input rather than dropping the bad group silently', () => {
    const raw = osvInput([pkg('p', '1.0.0', [{ ids: ['GHSA-ok'] }, { ids: [] }])]);
    expect(() => osvToFindings(raw, 'r')).toThrow(z.ZodError);
  });

  it('does not reject packages that produce no finding', () => {
    const raw = osvInput([
      pkg('a', '1.0.0', []),
      { package: { name: 'b', version: '1.0.0', ecosystem: 'npm' } },
      pkg('c', '1.0.0', [{ ids: ['GHSA-ok'] }]),
    ]);
    expect(osvToFindings(raw, 'r').map((f) => f.pkg?.name)).toEqual(['c']);
  });

  it('is reported by the loader as INVALID_SHAPE with the schema path only', () => {
    const dir = mkdtempSync(join(tmpdir(), 'tickscan-ids-'));
    try {
      writeFileSync(join(dir, 'osv-a.json'), JSON.stringify(osvInput([pkg('CANARY_PKG', '1.0.0', [{ ids: [] }])])));
      const res = loadScans(dir, ['osv-scanner']).results[0]!;
      expect(res.status).toBe('failed');
      expect(res.error?.code).toBe('INVALID_SHAPE');
      expect(res.error?.detail).toBe('results.0.packages.0.groups.0.ids: custom');
      expect(JSON.stringify(res)).not.toContain('CANARY_');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// ---------------------------------------------------------------------------------------------
// Merge rules
// ---------------------------------------------------------------------------------------------

type Overrides = Record<string, unknown>;
const KEY = 'sca|npm|pkg|1.0.0|GHSA-a';
const mk = (o: Overrides = {}): Finding =>
  Finding.parse({
    id: 'sca-x', key: KEY, repo: 'r', category: 'sca', title: 't', severity: 'high', score: 7.5,
    locations: [{ path: 'package-lock.json', scope: 'prod' }],
    pkg: { ecosystem: 'npm', name: 'pkg', version: '1.0.0', scope: 'prod' },
    advisoryIds: ['GHSA-a'], fixedIn: [], sources: [{ tool: 'osv-scanner' }], ...o,
  });
const at = (path: string, scope?: string, startLine?: number) => ({ path, ...(scope && { scope }), ...(startLine !== undefined && { startLine }) });
const bothOrders = (a: Finding, b: Finding): Finding => {
  const ab = mergeFindings([a, b]);
  const ba = mergeFindings([b, a]);
  expect(ab).toEqual(ba);
  expect(ab).toHaveLength(1);
  return ab[0]!;
};

describe('merge: severity, score, title, confidence', () => {
  it('highest severity wins and unknown is lowest, in either order', () => {
    const m = bothOrders(mk({ severity: 'unknown', score: undefined }), mk({ severity: 'info', score: 0 }));
    expect(m.severity).toBe('info');
    expect(bothOrders(mk({ severity: 'unknown', score: undefined }), mk({ severity: 'low', score: 2 })).severity).toBe('low');
    expect(bothOrders(mk({ severity: 'unknown', score: undefined }), mk({ severity: 'unknown', score: undefined })).severity).toBe('unknown');
  });

  it('score is the highest among findings with the winning severity', () => {
    expect(bothOrders(mk({ score: 7.1 }), mk({ score: 8.9 })).score).toBe(8.9);
    expect(bothOrders(mk({ score: undefined }), mk({ score: 7.5 })).score).toBe(7.5);
    // a lower-severity finding's score never leaks into the winner
    const m = bothOrders(mk({ severity: 'critical', score: undefined }), mk({ severity: 'high', score: 8.9 }));
    expect(m).toMatchObject({ severity: 'critical' });
    expect(m.score).toBeUndefined();
  });

  it('title comes from the winning severity, with a lexical tie-break', () => {
    expect(bothOrders(mk({ severity: 'high', title: 'B title' }), mk({ severity: 'high', title: 'A title' })).title).toBe('A title');
    expect(bothOrders(mk({ severity: 'low', title: 'A low title' }), mk({ severity: 'high', title: 'Z high title' })).title).toBe('Z high title');
  });

  it('confidence is the highest, and absent when no finding has one', () => {
    expect(bothOrders(mk({ confidence: 'low' }), mk({ confidence: 'high' })).confidence).toBe('high');
    expect(bothOrders(mk({ confidence: 'medium' }), mk({ confidence: 'low' })).confidence).toBe('medium');
    expect(bothOrders(mk({ confidence: undefined }), mk({ confidence: 'low' })).confidence).toBe('low');
    expect(bothOrders(mk(), mk()).confidence).toBeUndefined();
  });
});

describe('merge: sources, locations and unions', () => {
  it('keeps distinct (tool, toolVersion) pairs and drops only exact duplicates', () => {
    const m = bothOrders(
      mk({ sources: [{ tool: 'osv-scanner', toolVersion: '2.0' }, { tool: 'trivy' }] }),
      mk({ sources: [{ tool: 'osv-scanner', toolVersion: '1.0' }, { tool: 'osv-scanner', toolVersion: '2.0' }, { tool: 'osv-scanner' }] }),
    );
    // Two tools merged, so each source also records the severity it reported.
    expect(m.sources).toEqual([
      { tool: 'osv-scanner', severity: 'high' },
      { tool: 'osv-scanner', toolVersion: '1.0', severity: 'high' },
      { tool: 'osv-scanner', toolVersion: '2.0', severity: 'high' },
      { tool: 'trivy', severity: 'high' },
    ]);
  });

  it('keeps distinct (path, line, scope) records, sorted, and removes exact duplicates', () => {
    const m = bothOrders(
      mk({ locations: [at('b/lock.json', 'dev'), at('a/lock.json', 'prod', 3), at('a/lock.json', 'prod')] }),
      mk({ locations: [at('a/lock.json', 'prod', 3), at('a/lock.json', 'dev', 3), at('b/lock.json')] }),
    );
    expect(m.locations).toEqual([
      at('a/lock.json', 'prod'),
      at('a/lock.json', 'dev', 3),
      at('a/lock.json', 'prod', 3),
      at('b/lock.json'),
      at('b/lock.json', 'dev'),
    ]);
  });

  it('advisory ids and fixed versions are sorted unions only', () => {
    const m = bothOrders(
      mk({ advisoryIds: ['GHSA-b', 'CVE-1'], fixedIn: ['10.0.0', '1.2.5'] }),
      mk({ advisoryIds: ['CVE-1', 'GHSA-a'], fixedIn: ['9.0.0', '1.2.5'] }),
    );
    expect(m.advisoryIds).toEqual(['CVE-1', 'GHSA-a', 'GHSA-b']);
    expect(m.fixedIn).toEqual(['1.2.5', '10.0.0', '9.0.0']); // lexical on purpose: no version selection here
  });

  it('does not mutate its input', () => {
    const deepFreeze = <T>(o: T): T => {
      Object.values(o as object).forEach((v) => typeof v === 'object' && v !== null && deepFreeze(v));
      return Object.freeze(o);
    };
    const input = [deepFreeze(mk({ confidence: 'low' })), deepFreeze(mk({ locations: [at('x', 'dev')] }))];
    expect(() => mergeFindings(input)).not.toThrow();
  });
});

describe('merge: scope reconciliation (prod > unknown > optional > dev)', () => {
  const scopeOfMerge = (a: string | undefined, b: string | undefined) =>
    bothOrders(mk({ locations: [at('a/lock.json', a)] }), mk({ locations: [at('b/lock.json', b)] })).pkg!.scope;

  it.each([
    ['prod', 'dev', 'prod'],
    ['prod', 'unknown', 'prod'],
    ['prod', undefined, 'prod'],
    ['unknown', 'optional', 'unknown'],
    ['unknown', 'dev', 'unknown'],
    ['optional', 'dev', 'optional'],
    ['dev', 'dev', 'dev'],
    ['optional', 'optional', 'optional'],
    ['dev', undefined, 'unknown'], // a missing location scope is unknown, never assumed prod or dev
    [undefined, undefined, 'unknown'],
  ])('%s + %s -> %s', (a, b, expected) => {
    expect(scopeOfMerge(a, b)).toBe(expected);
  });

  it('does not take the first finding\'s scope (dev lockfile vs prod lockfile in one repo)', () => {
    const dev = mk({ locations: [at('a/lock.json', 'dev')], pkg: { ecosystem: 'npm', name: 'pkg', version: '1.0.0', scope: 'dev' } });
    const prod = mk({ locations: [at('b/lock.json', 'prod')] });
    expect(bothOrders(dev, prod).pkg!.scope).toBe('prod');
  });

  it('exposes per-location scopes and conflicts', () => {
    const conflict = bothOrders(mk({ locations: [at('a', 'dev')] }), mk({ locations: [at('b', 'prod')] }));
    expect(locationScopes(conflict)).toEqual(['dev', 'prod']);
    expect(hasScopeConflict(conflict)).toBe(true);
    expect(conflict.locations.map((l) => `${l.path}:${l.scope}`)).toEqual(['a:dev', 'b:prod']);
    const agree = bothOrders(mk({ locations: [at('a', 'dev')] }), mk({ locations: [at('b', 'dev')] }));
    expect(hasScopeConflict(agree)).toBe(false);
    expect(locationScopes(mk({ locations: [at('a')] }))).toEqual(['unknown']);
  });

  it('a package finding without locations contributes its own pkg.scope', () => {
    const noLoc = mk({ locations: [], pkg: { ecosystem: 'npm', name: 'pkg', version: '1.0.0', scope: 'dev' } });
    expect(mergeFindings([noLoc])[0]!.pkg!.scope).toBe('dev');
    expect(bothOrders(noLoc, mk({ locations: [at('x', 'optional')] })).pkg!.scope).toBe('optional');
  });

  it('findings without a package keep no scope', () => {
    const secret = Finding.parse({
      id: 's', key: 'secret|k', repo: 'r', category: 'secret', title: 't', severity: 'high', locations: [{ path: 'a.ts', startLine: 1 }],
      sources: [{ tool: 'gitleaks' }],
    });
    expect(mergeFindings([secret, secret])[0]!.pkg).toBeUndefined();
  });
});

describe('merge: repository-specific scope across repos', () => {
  const a1 = mk({ repo: 'A', locations: [at('x/lock.json', 'prod')] });
  const a2 = mk({ repo: 'A', locations: [at('y/lock.json', 'dev')] });
  const b = mk({ repo: 'B', locations: [at('lock.json', 'dev')], pkg: { ecosystem: 'npm', name: 'pkg', version: '1.0.0', scope: 'dev' } });

  it('never merges across repositories and keeps each repository\'s own scope', () => {
    const merged = mergeFindings([b, a2, a1]);
    expect(merged.map((f) => `${f.repo}:${f.pkg!.scope}`)).toEqual(['A:prod', 'B:dev']);
    expect(hasScopeConflict(merged[0]!)).toBe(true);
    expect(hasScopeConflict(merged[1]!)).toBe(false);
  });

  it('groupByKey keeps one group with per-repository scopes', () => {
    const groups = groupByKey(mergeFindings([a1, a2, b]));
    expect([...groups.keys()]).toEqual([KEY]);
    expect(groups.get(KEY)!.map((f) => `${f.repo}:${f.pkg!.scope}`)).toEqual(['A:prod', 'B:dev']);
  });
});

describe('identity collisions', () => {
  const otherPkg = { ecosystem: 'npm', name: 'other', version: '2.0.0', scope: 'prod' };
  const a = mk();
  const b = mk({ pkg: otherPkg });
  const c = mk({ category: 'secret', pkg: undefined, locations: [{ path: 'f.ts', startLine: 1 }] });

  it.each([
    ['different package', a, b],
    ['different category', a, c],
  ])('keeps findings with %s apart, with distinct stable ids', (_label, x, y) => {
    const ab = mergeFindings([x, y]);
    const ba = mergeFindings([y, x]);
    expect(ab).toEqual(ba);
    expect(ab).toHaveLength(2);
    expect(new Set(ab.map((f) => f.id)).size).toBe(2);
    expect(ab.every((f) => f.id.startsWith('sca-x~'))).toBe(true);
    expect(ab.map((f) => f.id)).toEqual([x, y].map((f) => `sca-x~${identityHash(f)}`).sort());
    // merging the merged output again changes nothing, including ids
    expect(mergeFindings(ab)).toEqual(ab);
  });

  it('does not add an id suffix when there is no collision', () => {
    expect(mergeFindings([a, mk(), mk({ key: 'other-key' })]).map((f) => f.id)).toEqual(['sca-x', 'sca-x']);
  });

  it('collisions are scoped to one repository', () => {
    const merged = mergeFindings([a, mk({ repo: 'r2', pkg: otherPkg })]);
    expect(merged.map((f) => f.id)).toEqual(['sca-x', 'sca-x']);
  });

  it('groupByKey does not regroup collided findings, within or across repositories', () => {
    const within = groupByKey(mergeFindings([a, b]));
    expect(within.size).toBe(2);
    expect([...within.keys()].every((k) => k.startsWith(`${KEY}#identity:`))).toBe(true);
    const across = groupByKey([a, mk({ repo: 'r2', pkg: otherPkg })]);
    expect(across.size).toBe(2);
    expect([...across.values()].every((g) => g.length === 1)).toBe(true);
    expect(groupByKey([a, mk({ repo: 'r2' })]).get(KEY)).toHaveLength(2);
  });

  it('collision output order is deterministic', () => {
    const order = mergeFindings([b, a]).map((f) => identityHash(f));
    expect(order).toEqual([...order].sort());
  });
});

describe('determinism properties', () => {
  // mulberry32: small seeded PRNG so the shuffles are reproducible
  const prng = (seed: number) => () => {
    seed |= 0; seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const shuffle = <T>(xs: T[], rnd: () => number): T[] => {
    const out = [...xs];
    for (let i = out.length - 1; i > 0; i--) {
      const j = Math.floor(rnd() * (i + 1));
      [out[i], out[j]] = [out[j]!, out[i]!];
    }
    return out;
  };

  const conflicting = [
    mk({ severity: 'high', score: 7.1, title: 'B', confidence: 'low', locations: [at('a', 'dev')], sources: [{ tool: 'osv-scanner', toolVersion: '1' }], advisoryIds: ['GHSA-a'], fixedIn: ['2.0.0'] }),
    mk({ severity: 'high', score: 8.9, title: 'A', confidence: 'high', locations: [at('b', 'prod')], sources: [{ tool: 'osv-scanner', toolVersion: '2' }], advisoryIds: ['CVE-1'], fixedIn: ['10.0.0'] }),
    mk({ severity: 'unknown', score: undefined, title: '0', locations: [at('c')], sources: [{ tool: 'trivy' }], advisoryIds: ['GHSA-b'] }),
    mk({ severity: 'low', score: 2, title: 'C', confidence: 'medium', locations: [at('d', 'optional', 4)], sources: [{ tool: 'osv-scanner' }], fixedIn: ['9.0.0'] }),
    mk({ severity: 'high', score: 8.9, title: 'A', locations: [at('b', 'prod')], sources: [{ tool: 'osv-scanner', toolVersion: '2' }] }),
  ];

  it('every permutation of a conflicting set merges to the same result', () => {
    const expected = mergeFindings(conflicting);
    expect(expected).toHaveLength(1);
    expect(expected[0]).toMatchObject({ severity: 'high', score: 8.9, title: 'A', confidence: 'high' });
    expect(expected[0]!.pkg!.scope).toBe('prod');
    const all = permutations(conflicting);
    expect(all).toHaveLength(120);
    for (const p of all) expect(mergeFindings(p)).toEqual(expected);
  });

  // a larger multi-repository set with identity collisions, merged in many random orders
  const rnd0 = prng(42);
  const pick = <T>(xs: T[]): T => xs[Math.floor(rnd0() * xs.length)]!;
  const big = Array.from({ length: 48 }, (_, i) => {
    const key = pick(['K1', 'K2', 'K3', 'K4']);
    const name = key === 'K2' ? pick(['p', 'q']) : 'p'; // K2 collides: two identities share one key
    return mk({
      key, repo: pick(['A', 'B', 'C']), pkg: { ecosystem: 'npm', name, version: '1.0.0', scope: 'prod' },
      severity: pick(['critical', 'high', 'medium', 'low', 'info', 'unknown']), score: pick([undefined, 1, 5.5, 9.1]),
      title: pick(['t1', 't2', 't3']), confidence: pick([undefined, 'low', 'high']),
      locations: [at(`lock-${i % 5}.json`, pick(['prod', 'dev', 'optional', 'unknown', undefined]), pick([undefined, 1, 2]))],
      sources: [{ tool: pick(['osv-scanner', 'trivy']), toolVersion: pick([undefined, '1', '2']) }],
      advisoryIds: [`${key}-${pick(['a', 'b'])}`], fixedIn: [pick(['1.0.1', '10.0.0', '9.9.9'])],
    });
  });

  it('random input orders give identical output, and output is sorted', () => {
    const expected = mergeFindings(big);
    expect(expected.length).toBeGreaterThan(3);
    const rnd = prng(7);
    for (let i = 0; i < 40; i++) expect(mergeFindings(shuffle(big, rnd))).toEqual(expected);
    const order = expected.map((f) => `${f.repo}\u0000${f.key}`);
    expect(order).toEqual([...order].sort());
  });

  it('is idempotent: merging merged output changes nothing', () => {
    const once = mergeFindings(big);
    expect(mergeFindings(once)).toEqual(once);
    expect(mergeFindings(shuffle(once, prng(3)))).toEqual(once);
  });

  it('staged merging equals one-shot merging for any split', () => {
    const expected = mergeFindings(big);
    const rnd = prng(11);
    for (let i = 0; i < 25; i++) {
      const s = shuffle(big, rnd);
      const cut = Math.floor(rnd() * s.length);
      const staged = mergeFindings([...mergeFindings(s.slice(0, cut)), ...mergeFindings(s.slice(cut))]);
      expect(staged).toEqual(expected);
    }
  });

  it('groupByKey output is deterministic and collision-aware', () => {
    const merged = mergeFindings(big);
    const expected = [...groupByKey(merged)].map(([k, v]) => [k, v.map((f) => f.id)]);
    const rnd = prng(5);
    for (let i = 0; i < 20; i++) {
      expect([...groupByKey(shuffle(merged, rnd))].map(([k, v]) => [k, v.map((f) => f.id)])).toEqual(expected);
    }
    // K2 has two identities, so its groups carry an identity suffix and none are mixed
    const k2 = [...groupByKey(merged)].filter(([k]) => k.startsWith('K2'));
    expect(k2.length).toBeGreaterThan(1);
    for (const [, members] of k2) expect(new Set(members.map(identityHash)).size).toBe(1);
  });
});

describe('osv adapter: per-location scope', () => {
  const scoped = (dependency_groups?: string[]) =>
    osvToFindings(
      { results: [{ source: { path: '/repo/package-lock.json' }, packages: [{
        package: { name: 'p', version: '1.0.0', ecosystem: 'npm' }, ...(dependency_groups && { dependency_groups }),
        groups: [{ ids: ['GHSA-a'], max_severity: '5.0' }], vulnerabilities: [{ id: 'GHSA-a' }] }] }] },
      'r',
    )[0]!;

  it.each([[['dev'], 'dev'], [['optional'], 'optional'], [['dev', 'optional'], 'dev'], [['peer'], 'unknown']])(
    'records the scope %j on the lockfile location', (groups, expected) => {
      const f = scoped(groups);
      expect(f.locations).toEqual([{ path: 'package-lock.json', scope: expected }]);
      expect(f.pkg!.scope).toBe(expected);
    },
  );
});

// ---------------------------------------------------------------------------------------------
// Secret identity: schema, merge guard, per-location rules
// ---------------------------------------------------------------------------------------------

describe('Identity schema', () => {
  const fp = (c: string) => `v1:${c.repeat(32)}`;
  it('accepts content and location identities', () => {
    expect(Identity.parse({ kind: 'content', fingerprint: fp('a'), keyId: '40c65248' })).toEqual({ kind: 'content', fingerprint: fp('a'), keyId: '40c65248' });
    expect(Identity.parse({ kind: 'location', reason: 'redacted' })).toEqual({ kind: 'location', reason: 'redacted' });
    expect(Identity.parse({ kind: 'location', reason: 'no-secret' })).toEqual({ kind: 'location', reason: 'no-secret' });
  });

  it.each([
    ['unknown kind', { kind: 'plain', fingerprint: fp('a') }],
    ['content without a key id', { kind: 'content', fingerprint: fp('a') }],
    ['content without a fingerprint', { kind: 'content', keyId: '40c65248' }],
    ['fingerprint with another version', { kind: 'content', fingerprint: `v2:${'a'.repeat(32)}`, keyId: '40c65248' }],
    ['fingerprint too short (64 bits)', { kind: 'content', fingerprint: `v1:${'a'.repeat(16)}`, keyId: '40c65248' }],
    ['fingerprint with upper-case hex', { kind: 'content', fingerprint: `v1:${'A'.repeat(32)}`, keyId: '40c65248' }],
    ['a raw-looking value in the fingerprint field', { kind: 'content', fingerprint: 'CANARY_SECRET_VALUE', keyId: '40c65248' }],
    ['key id of the wrong length', { kind: 'content', fingerprint: fp('a'), keyId: '40c652' }],
    ['location without a reason', { kind: 'location' }],
    ['location with an unknown reason', { kind: 'location', reason: 'because' }],
  ])('rejects %s', (_label, value) => {
    expect(Identity.safeParse(value).success).toBe(false);
  });

  it('drops unknown fields instead of carrying them', () => {
    const parsed = Identity.parse({ kind: 'location', reason: 'redacted', secret: 'CANARY_EXTRA' });
    expect(JSON.stringify(parsed)).not.toContain('CANARY_');
  });

  it('is optional on a finding and keeps ruleId on locations', () => {
    const f = Finding.parse({
      id: 'x', key: 'k', repo: 'r', category: 'secret', title: 't', severity: 'high',
      locations: [{ path: 'a.ts', startLine: 1, ruleId: 'aws-access-token' }], sources: [{ tool: 'gitleaks' }],
    });
    expect(f.identity).toBeUndefined();
    expect(f.locations[0]).toEqual({ path: 'a.ts', startLine: 1, ruleId: 'aws-access-token' });
  });
});

describe('identityOf', () => {
  it('keeps the exact original form for SCA findings and for secrets without an identity', () => {
    expect(identityOf(mk())).toBe('["sca",["npm","pkg","1.0.0"]]');
    expect(identityOf(mk({ category: 'secret', pkg: undefined }))).toBe('["secret",null]');
  });

  it('ignores an identity on non-secret findings, so SCA identity cannot change', () => {
    const withId = mk({ identity: { kind: 'location', reason: 'redacted' } });
    expect(identityOf(withId)).toBe(identityOf(mk()));
    expect(identityHash(withId)).toBe(identityHash(mk()));
  });

  it('includes the kind, fingerprint and key id for secrets with a content identity', () => {
    const a = secret({ fp: 'a' });
    expect(identityOf(a)).toBe(`["secret",null,["content","v1:${'a'.repeat(32)}","40c65248"]]`);
    expect(identityOf(a)).not.toBe(identityOf(secret({ fp: 'b' })));
    expect(identityOf(a)).not.toBe(identityOf(secret({ fp: 'a', keyId: '11111111' })));
  });

  it('separates location identities from content identities and by reason', () => {
    const loc = secret({ identity: { kind: 'location', reason: 'redacted' } });
    expect(identityOf(loc)).not.toBe(identityOf(secret({ fp: 'a' })));
    expect(identityOf(loc)).not.toBe(identityOf(secret({ identity: { kind: 'location', reason: 'no-secret' } })));
  });
});

const SECRET_KEY = `secret|v1:${'a'.repeat(32)}`;
function secret(o: { fp?: string; keyId?: string; key?: string; repo?: string; identity?: unknown; locations?: unknown[]; sources?: unknown[]; ruleId?: string; id?: string; severity?: string } = {}): Finding {
  const identity = o.identity ?? { kind: 'content', fingerprint: `v1:${(o.fp ?? 'a').repeat(32)}`, keyId: o.keyId ?? '40c65248' };
  return Finding.parse({
    id: o.id ?? 'secret-x', key: o.key ?? `secret|v1:${(o.fp ?? 'a').repeat(32)}`, repo: o.repo ?? 'r', category: 'secret', title: 'Secret',
    severity: o.severity ?? 'high', confidence: 'medium', identity,
    locations: o.locations ?? [{ path: 'a.ts', startLine: 1, ruleId: 'rule-a' }],
    sources: o.sources ?? [{ tool: 'gitleaks' }], ...(o.ruleId && { ruleId: o.ruleId }),
  });
}
const loc = (path: string, startLine: number | undefined, ruleId?: string, scope?: string) => ({ path, ...(startLine !== undefined && { startLine }), ...(ruleId && { ruleId }), ...(scope && { scope }) });

describe('merge: secret identity', () => {
  it('merges the same fingerprint, keeping every location, rule and source', () => {
    const m = mergeFindings([
      secret({ locations: [loc('a.ts', 10, 'rule-b')], sources: [{ tool: 'gitleaks', toolVersion: '8.21.0' }] }),
      secret({ locations: [loc('b.ts', 3, 'rule-a')], sources: [{ tool: 'trivy' }] }),
      secret({ locations: [loc('a.ts', 99, 'rule-b')], sources: [{ tool: 'gitleaks' }] }),
    ]);
    expect(m).toHaveLength(1);
    expect(m[0]!.locations).toEqual([loc('a.ts', 10, 'rule-b'), loc('a.ts', 99, 'rule-b'), loc('b.ts', 3, 'rule-a')]);
    expect(m[0]!.sources).toEqual([{ tool: 'gitleaks' }, { tool: 'gitleaks', toolVersion: '8.21.0' }, { tool: 'trivy' }]);
    expect(m[0]!.identity).toEqual({ kind: 'content', fingerprint: `v1:${'a'.repeat(32)}`, keyId: '40c65248' });
    expect(m[0]!.ruleId).toBe('rule-a'); // lexically smallest of the rules that matched
  });

  it('the same secret moving to another line keeps one finding and both locations', () => {
    const m = mergeFindings([secret({ locations: [loc('a.ts', 10, 'r')] }), secret({ locations: [loc('a.ts', 14, 'r')] })]);
    expect(m).toHaveLength(1);
    expect(m[0]!.locations.map((l) => l.startLine)).toEqual([10, 14]);
  });

  it('different fingerprints sharing a key are never merged and get distinct stable ids', () => {
    const a = secret({ fp: 'a', key: 'shared-key' });
    const b = secret({ fp: 'b', key: 'shared-key' });
    const ab = mergeFindings([a, b]);
    expect(ab).toHaveLength(2);
    expect(ab).toEqual(mergeFindings([b, a]));
    expect(new Set(ab.map((f) => f.id)).size).toBe(2);
    expect(ab.every((f) => f.id.startsWith('secret-x~'))).toBe(true);
    expect(ab.map((f) => f.id)).toEqual([a, b].map((f) => `secret-x~${identityHash(f)}`).sort());
    expect(mergeFindings(ab)).toEqual(ab);
    expect(new Set(ab.map((f) => f.identity!.kind === 'content' && f.identity!.fingerprint)).size).toBe(2);
  });

  it('two different secrets at the same rule, path and line stay separate', () => {
    const same = { key: 'shared-key', locations: [loc('a.ts', 5, 'generic-api-key')] };
    expect(mergeFindings([secret({ fp: 'a', ...same }), secret({ fp: 'b', ...same })])).toHaveLength(2);
  });

  it('a key id difference keeps findings apart', () => {
    expect(mergeFindings([secret({ key: 'k' }), secret({ key: 'k', keyId: '11111111' })])).toHaveLength(2);
  });

  it('content and location identities never merge, and location reasons stay separate', () => {
    const content = secret({ key: 'k' });
    const redacted = secret({ key: 'k', identity: { kind: 'location', reason: 'redacted' } });
    const none = secret({ key: 'k', identity: { kind: 'location', reason: 'no-secret' } });
    const m = mergeFindings([content, redacted, none]);
    expect(m).toHaveLength(3);
    expect(m).toEqual(mergeFindings([none, content, redacted]));
    expect(new Set(m.map((f) => f.identity!.kind + ('reason' in f.identity! ? f.identity.reason : ''))).size).toBe(3);
  });

  it('identical location identities still merge (same rule, path and line)', () => {
    const id = { kind: 'location', reason: 'redacted' };
    const m = mergeFindings([
      secret({ key: 'secret-loc|r|a.ts|5', identity: id, locations: [loc('a.ts', 5, 'r')] }),
      secret({ key: 'secret-loc|r|a.ts|5', identity: id, locations: [loc('a.ts', 5, 'r')] }),
    ]);
    expect(m).toHaveLength(1);
    expect(m[0]!.locations).toHaveLength(1);
  });

  it('a secret never merges with an SCA finding that has the same key', () => {
    const m = mergeFindings([mk({ key: 'k' }), secret({ key: 'k' })]);
    expect(m).toHaveLength(2);
  });

  it('does not share the identity object with its input', () => {
    const input = secret();
    const [out] = mergeFindings([input]);
    expect(out!.identity).toEqual(input.identity);
    expect(out!.identity).not.toBe(input.identity);
  });

  it('merging stays within a repository, and groupByKey groups the same secret across repositories', () => {
    const merged = mergeFindings([secret({ repo: 'A' }), secret({ repo: 'B', locations: [loc('z.ts', 2, 'rule-a')] }), secret({ repo: 'A', locations: [loc('y.ts', 7, 'rule-a')] })]);
    expect(merged.map((f) => f.repo)).toEqual(['A', 'B']);
    const g = groupByKey(merged);
    expect([...g.keys()]).toEqual([SECRET_KEY]);
    expect(g.get(SECRET_KEY)!.map((f) => f.repo)).toEqual(['A', 'B']);
  });

  it('groupByKey keeps different secret identities that share a key apart', () => {
    const g = groupByKey(mergeFindings([secret({ fp: 'a', key: 'k' }), secret({ fp: 'b', key: 'k' }), secret({ fp: 'a', key: 'k', repo: 'r2' })]));
    expect([...g.keys()].every((k) => k.startsWith('k#identity:'))).toBe(true);
    expect(g.size).toBe(2);
    for (const members of g.values()) expect(new Set(members.map(identityHash)).size).toBe(1);
  });
});

describe('merge: per-location rule ids', () => {
  it('keeps locations that differ only by rule, and removes exact (path, line, scope, rule) duplicates', () => {
    const m = mergeFindings([
      secret({ locations: [loc('a.ts', 5, 'rule-b'), loc('a.ts', 5, 'rule-a'), loc('a.ts', 5, 'rule-a')] }),
      secret({ locations: [loc('a.ts', 5, 'rule-a'), loc('a.ts', 5), loc('a.ts', 5, 'rule-a', 'dev')] }),
    ]);
    expect(m[0]!.locations).toEqual([
      loc('a.ts', 5),
      loc('a.ts', 5, 'rule-a'),
      loc('a.ts', 5, 'rule-b'),
      loc('a.ts', 5, 'rule-a', 'dev'),
    ]);
    expect(new Set(m[0]!.locations.map((l) => JSON.stringify(l))).size).toBe(m[0]!.locations.length);
  });

  it('the display rule is the smallest across finding-level and location rules', () => {
    expect(mergeFindings([secret({ ruleId: 'rule-z', locations: [loc('a.ts', 1, 'rule-m')] }), secret({ locations: [loc('b.ts', 1, 'rule-c')] })])[0]!.ruleId).toBe('rule-c');
    expect(mergeFindings([secret({ ruleId: 'rule-b', locations: [loc('a.ts', 1)] })])[0]!.ruleId).toBe('rule-b');
  });

  it('a location without a rule stays without one', () => {
    expect(mergeFindings([secret({ locations: [loc('a.ts', 1)] })])[0]!.locations).toEqual([loc('a.ts', 1)]);
  });
});

describe('secret merge determinism', () => {
  const prng = (seed: number) => () => {
    seed |= 0; seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const shuffle = <T>(xs: T[], rnd: () => number): T[] => {
    const out = [...xs];
    for (let i = out.length - 1; i > 0; i--) {
      const j = Math.floor(rnd() * (i + 1));
      [out[i], out[j]] = [out[j]!, out[i]!];
    }
    return out;
  };

  const sameSecret = [
    secret({ locations: [loc('a.ts', 10, 'rule-b')], sources: [{ tool: 'gitleaks', toolVersion: '1' }], severity: 'medium' }),
    secret({ locations: [loc('b.ts', 3, 'rule-a')], sources: [{ tool: 'gitleaks', toolVersion: '2' }], severity: 'high' }),
    secret({ locations: [loc('a.ts', 10, 'rule-b')], sources: [{ tool: 'gitleaks', toolVersion: '1' }] }),
    secret({ locations: [loc('c.ts', 1)], sources: [{ tool: 'other' }], ruleId: 'rule-0' }),
    secret({ locations: [loc('a.ts', 10, 'rule-a')], sources: [{ tool: 'gitleaks' }] }),
  ];

  it('every permutation of one secret\'s findings merges to the same result', () => {
    const expected = mergeFindings(sameSecret);
    expect(expected).toHaveLength(1);
    expect(expected[0]).toMatchObject({ severity: 'high', ruleId: 'rule-0' });
    const all = permutations(sameSecret);
    expect(all).toHaveLength(120);
    for (const p of all) expect(mergeFindings(p)).toEqual(expected);
  });

  const rnd0 = prng(99);
  const pick = <T>(xs: T[]): T => xs[Math.floor(rnd0() * xs.length)]!;
  const big = Array.from({ length: 60 }, (_, i) => {
    const fp = pick(['a', 'b', 'c']);
    const loose = pick([false, false, true]);
    return secret({
      repo: pick(['A', 'B']), fp, key: pick(['k1', `secret|v1:${fp.repeat(32)}`]),
      ...(loose && { identity: { kind: 'location', reason: pick(['redacted', 'no-secret']) } }),
      severity: pick(['high', 'medium', 'low']),
      locations: [loc(`f${i % 6}.ts`, pick([1, 2, undefined]), pick(['rule-a', 'rule-b', undefined]))],
      sources: [{ tool: pick(['gitleaks', 'other']), toolVersion: pick([undefined, '1']) }],
    });
  });

  it('random input orders, idempotence and staged merging all agree', () => {
    const expected = mergeFindings(big);
    expect(expected.length).toBeGreaterThan(3);
    const rnd = prng(21);
    for (let i = 0; i < 40; i++) expect(mergeFindings(shuffle(big, rnd))).toEqual(expected);
    expect(mergeFindings(expected)).toEqual(expected);
    expect(mergeFindings(shuffle(expected, rnd))).toEqual(expected);
    for (let i = 0; i < 25; i++) {
      const s = shuffle(big, rnd);
      const cut = Math.floor(rnd() * s.length);
      expect(mergeFindings([...mergeFindings(s.slice(0, cut)), ...mergeFindings(s.slice(cut))])).toEqual(expected);
    }
    const order = expected.map((f) => `${f.repo}\u0000${f.key}`);
    expect(order).toEqual([...order].sort());
  });

  it('identities are never lost and never cross-contaminated by merging', () => {
    const merged = mergeFindings(big);
    for (const f of merged) {
      expect(f.identity).toBeDefined();
      const members = big.filter((b) => b.repo === f.repo && b.key === f.key && identityOf(b) === identityOf(f));
      expect(members.length).toBeGreaterThan(0);
      for (const m of members) expect(m.identity).toEqual(f.identity);
    }
    expect(merged.reduce((n, f) => n + f.sources.length, 0)).toBeGreaterThan(0);
  });
});
