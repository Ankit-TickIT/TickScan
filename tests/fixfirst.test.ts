import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, describe, expect, it } from 'vitest';
import { osvToFindings } from '../src/adapters/osv.js';
import { fixFirstAction, fixFirstRows } from '../src/cli/format.js';
import { buildFixFirst, type FixFirstItem, type FixFirstReport } from '../src/core/fixfirst.js';
import { Finding } from '../src/core/schema.js';
import { compareSemVer, parseSemVer } from '../src/core/semver.js';
import { runCli } from './helpers/run-cli.js';
import { copyScansWithout } from './helpers/scans-without.js';

// ---------------------------------------------------------------------------------------------
// builders
// ---------------------------------------------------------------------------------------------

interface Spec {
  repo?: string;
  name?: string;
  version?: string;
  fixedIn?: string[];
  severity?: string;
  scope?: string;
  advisory?: string;
  ecosystem?: string;
  scopes?: string[]; // per-location scopes (lockfiles); defaults to [scope]
}
let counter = 0;
const f = (s: Spec = {}): Finding => {
  const { repo = 'r1', name = 'pkg', version = '1.0.0', fixedIn = [], severity = 'high', scope = 'prod', ecosystem = 'npm' } = s;
  const advisory = s.advisory ?? `GHSA-${String(++counter).padStart(4, '0')}`;
  return Finding.parse({
    id: `sca-${repo}-${name}-${version}-${advisory}`,
    key: `sca|${ecosystem}|${name}|${version}|${advisory}`,
    repo,
    category: 'sca',
    title: 't',
    severity,
    locations: (s.scopes ?? [scope]).map((sc, i) => ({ path: `lock-${i}.json`, scope: sc })),
    pkg: { ecosystem, name, version, scope },
    advisoryIds: [advisory],
    fixedIn,
    sources: [{ tool: 'osv-scanner' }],
  });
};

const all = (r: FixFirstReport): FixFirstItem[] => [...r.upgrades, ...r.unresolved];
const only = (r: FixFirstReport): FixFirstItem => {
  expect(all(r)).toHaveLength(1);
  return all(r)[0]!;
};
const permutations = <T>(xs: T[]): T[][] =>
  xs.length <= 1 ? [xs] : xs.flatMap((x, i) => permutations([...xs.slice(0, i), ...xs.slice(i + 1)]).map((p) => [x, ...p]));
const prng = (seed: number) => () => {
  seed |= 0;
  seed = (seed + 0x6d2b79f5) | 0;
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
const summary = (r: FixFirstReport) =>
  all(r).map((i) => ({ kind: i.kind, name: i.name, current: i.current, target: i.target, reason: i.reason, newerLine: i.newerLine, severity: i.severity, scope: i.scope, repos: i.repos, ids: i.findings.map((x) => x.id) }));

// ---------------------------------------------------------------------------------------------
// target selection
// ---------------------------------------------------------------------------------------------

describe('fix-first: choosing a safe target', () => {
  it('picks the smallest fix above the installed version in the same major line', () => {
    const item = only(buildFixFirst([f({ version: '3.1.2', fixedIn: ['10.2.3', '3.1.4', '4.2.5', '5.1.8', '3.0.9'] })]));
    expect(item).toMatchObject({ kind: 'upgrade', target: '3.1.4', change: 'patch' });
  });

  it('handles release-branch fixes: only the branch of the installed version counts', () => {
    const item = only(buildFixFirst([f({ version: '1.13.4', fixedIn: ['1.14.4', '1.9.16', '1.10.12', '1.11.4', '1.12.7', '1.13.5'] })]));
    expect(item.target).toBe('1.13.5');
  });

  it('compares versions numerically, never as text', () => {
    expect(only(buildFixFirst([f({ version: '1.9.0', fixedIn: ['1.10.0', '1.9.5'] })])).target).toBe('1.9.5');
    expect(only(buildFixFirst([f({ version: '1.9.0', fixedIn: ['1.10.0', '1.9.0'] })])).target).toBe('1.10.0');
    expect(only(buildFixFirst([f({ version: '2.9.9', fixedIn: ['2.10.0', '2.100.0'] })])).target).toBe('2.10.0');
  });

  it('labels a same-minor step a patch and a higher minor a minor update', () => {
    expect(only(buildFixFirst([f({ version: '1.2.3', fixedIn: ['1.2.9'] })])).change).toBe('patch');
    expect(only(buildFixFirst([f({ version: '1.2.3', fixedIn: ['1.4.0'] })])).change).toBe('minor');
  });

  it('never recommends a version that is not in the advisory data', () => {
    const fixed = ['1.2.7', '1.4.0', '2.0.0'];
    const item = only(buildFixFirst([f({ version: '1.2.3', fixedIn: fixed })]));
    expect(fixed).toContain(item.target);
  });

  it('ignores fixes that equal or precede the installed version', () => {
    expect(only(buildFixFirst([f({ version: '2.5.0', fixedIn: ['2.5.0', '2.4.9', '1.9.0'] })]))).toMatchObject({ kind: 'no-fix', reason: 'no-applicable-fix' });
    expect(only(buildFixFirst([f({ version: '2.5.0', fixedIn: ['2.5.0', '2.5.1'] })])).target).toBe('2.5.1');
  });

  it('does not recommend a major upgrade, but reports where the fix is', () => {
    const item = only(buildFixFirst([f({ version: '2.3.4', fixedIn: ['3.0.1', '4.0.0'] })]));
    expect(item).toMatchObject({ kind: 'no-fix', reason: 'newer-line-only', newerLine: '3.0.1' });
    expect(item.target).toBeUndefined();
    expect(item.change).toBeUndefined();
  });

  it('shows a stable fix from another line in preference to a prerelease', () => {
    expect(only(buildFixFirst([f({ version: '1.4.0', fixedIn: ['2.0.0-alpha.1', '2.1.0', '3.0.0-rc.1'] })])).newerLine).toBe('2.1.0');
    expect(only(buildFixFirst([f({ version: '1.4.0', fixedIn: ['2.0.0-alpha.1', '3.0.0-rc.1'] })])).newerLine).toBe('2.0.0-alpha.1');
  });

  it('reports a missing fixed version as such', () => {
    expect(only(buildFixFirst([f({ fixedIn: [] })]))).toMatchObject({ kind: 'no-fix', reason: 'no-fix-data' });
  });

  it('ignores entries that are not versions (for example commit ids), and uses the valid ones', () => {
    const sha = 'a1b2c3d4e5f6a7b8c9d0a1b2c3d4e5f6a7b8c9d0';
    expect(only(buildFixFirst([f({ version: '1.0.0', fixedIn: [sha, 'latest'] })]))).toMatchObject({ kind: 'no-fix', reason: 'no-applicable-fix' });
    expect(only(buildFixFirst([f({ version: '1.0.0', fixedIn: [sha, '1.0.4'] })])).target).toBe('1.0.4');
  });

  describe('prereleases', () => {
    it('does not move a stable installation onto a prerelease', () => {
      expect(only(buildFixFirst([f({ version: '1.4.0', fixedIn: ['1.5.0-rc.1'] })]))).toMatchObject({ kind: 'no-fix', reason: 'no-applicable-fix' });
      expect(only(buildFixFirst([f({ version: '1.4.0', fixedIn: ['1.5.0-rc.1', '1.5.0'] })])).target).toBe('1.5.0');
    });
    it('allows a prerelease installation to move to the release or a later prerelease of its line', () => {
      expect(only(buildFixFirst([f({ version: '1.4.5-lts.2', fixedIn: ['1.4.5'] })])).target).toBe('1.4.5');
      expect(only(buildFixFirst([f({ version: '2.0.0-beta.1', fixedIn: ['2.0.0-beta.3', '2.0.0-rc.1'] })])).target).toBe('2.0.0-beta.3');
    });
    it('treats prerelease ordering correctly when choosing the smallest', () => {
      expect(only(buildFixFirst([f({ version: '2.0.0-alpha', fixedIn: ['2.0.0-beta.11', '2.0.0-beta.2', '2.0.0'] })])).target).toBe('2.0.0-beta.2');
    });
  });

  describe('0.x versions', () => {
    it('stays in the same minor, because a 0.x minor bump can break callers', () => {
      expect(only(buildFixFirst([f({ version: '0.3.1', fixedIn: ['0.4.0', '0.3.5'] })])).target).toBe('0.3.5');
      expect(only(buildFixFirst([f({ version: '0.3.1', fixedIn: ['0.4.0'] })]))).toMatchObject({ kind: 'no-fix', reason: 'newer-line-only', newerLine: '0.4.0' });
      expect(only(buildFixFirst([f({ version: '0.0.5', fixedIn: ['0.0.9'] })])).target).toBe('0.0.9');
    });
  });

  describe('versions and ecosystems that cannot be ordered safely', () => {
    it.each(['v1.2.3', '1.2', 'latest', '', '1.2.3.4', '2024.01'])('does not guess for the installed version %j', (version) => {
      expect(only(buildFixFirst([f({ version, fixedIn: ['9.9.9'] })]))).toMatchObject({ kind: 'no-fix', reason: 'unparseable-version' });
    });
    it('reports an ecosystem without SemVer ordering instead of comparing it', () => {
      expect(only(buildFixFirst([f({ ecosystem: 'PyPI', version: '1.0.0', fixedIn: ['1.0.5'] })]))).toMatchObject({ kind: 'no-fix', reason: 'unsupported-ecosystem' });
      expect(only(buildFixFirst([f({ ecosystem: 'Maven', version: '1.0.0', fixedIn: ['1.0.5'] })])).target).toBeUndefined();
    });
    it('supports crates.io, which uses SemVer', () => {
      expect(only(buildFixFirst([f({ ecosystem: 'crates.io', version: '0.5.1', fixedIn: ['0.5.3'] })])).target).toBe('0.5.3');
    });
  });
});

// ---------------------------------------------------------------------------------------------
// grouping
// ---------------------------------------------------------------------------------------------

describe('fix-first: grouping findings into actions', () => {
  it('resolves several findings of one installed package with one upgrade, at the highest needed fix', () => {
    const r = buildFixFirst([
      f({ version: '1.1.0', fixedIn: ['1.2.5'], severity: 'low' }),
      f({ version: '1.1.0', fixedIn: ['1.4.0'], severity: 'critical' }),
      f({ version: '1.1.0', fixedIn: ['1.3.0'], severity: 'medium' }),
    ]);
    const item = only(r);
    expect(item).toMatchObject({ kind: 'upgrade', target: '1.4.0', severity: 'critical' });
    expect(item.findings).toHaveLength(3);
    // the target is at or above every addressed finding's own smallest fix
    for (const x of item.findings) {
      const own = x.fixedIn.map((v) => parseSemVer(v)!).sort(compareSemVer)[0]!;
      expect(compareSemVer(parseSemVer(item.target!)!, own)).toBeGreaterThanOrEqual(0);
    }
  });

  it('splits one package into an upgrade and the findings that have no compatible fix', () => {
    const r = buildFixFirst([
      f({ version: '7.5.13', fixedIn: ['7.5.24'], severity: 'critical' }),
      f({ version: '7.5.13', fixedIn: ['8.0.0'], severity: 'high' }),
      f({ version: '7.5.13', fixedIn: [], severity: 'low' }),
    ]);
    expect(r.upgrades).toHaveLength(1);
    expect(r.upgrades[0]).toMatchObject({ target: '7.5.24', severity: 'critical' });
    expect(r.upgrades[0]!.findings).toHaveLength(1);
    expect(r.unresolved.map((i) => `${i.reason}:${i.severity}`).sort()).toEqual(['newer-line-only:high', 'no-fix-data:low']);
    expect(r.totals).toEqual({ findings: 3, repos: 1, upgradeFindings: 1, unresolvedFindings: 2 });
  });

  it('keeps different installed versions of one package apart', () => {
    const r = buildFixFirst([f({ version: '1.0.0', fixedIn: ['1.0.5'] }), f({ version: '2.0.0', fixedIn: ['2.0.5'] })]);
    expect(r.upgrades.map((i) => `${i.current}->${i.target}`).sort()).toEqual(['1.0.0->1.0.5', '2.0.0->2.0.5']);
  });

  it('joins the same action in several repositories, and keeps each repository\'s findings', () => {
    const r = buildFixFirst([
      f({ repo: 'b', version: '1.0.0', fixedIn: ['1.0.5'], advisory: 'GHSA-x' }),
      f({ repo: 'a', version: '1.0.0', fixedIn: ['1.0.5'], advisory: 'GHSA-x' }),
    ]);
    const item = only(r);
    expect(item.repos).toEqual(['a', 'b']);
    expect(item.findings.map((x) => x.repo)).toEqual(['a', 'b']);
  });

  it('keeps repositories apart when they need different targets', () => {
    const r = buildFixFirst([
      f({ repo: 'a', version: '1.0.0', fixedIn: ['1.0.5'] }),
      f({ repo: 'b', version: '1.0.0', fixedIn: ['1.2.0'] }),
    ]);
    expect(r.upgrades.map((i) => `${i.target}:${i.repos}`).sort()).toEqual(['1.0.5:a', '1.2.0:b']);
  });

  it('does not mix packages with the same name from different ecosystems', () => {
    const r = buildFixFirst([f({ ecosystem: 'npm', version: '1.0.0', fixedIn: ['1.0.5'] }), f({ ecosystem: 'crates.io', version: '1.0.0', fixedIn: ['1.0.5'] })]);
    expect(r.upgrades).toHaveLength(2);
  });

  it('links every finding to exactly one item', () => {
    const input = [
      f({ version: '1.0.0', fixedIn: ['1.0.5'] }), f({ version: '1.0.0', fixedIn: [] }), f({ version: '1.0.0', fixedIn: ['2.0.0'] }),
      f({ name: 'b', version: '0.1.0', fixedIn: ['0.1.9'] }), f({ repo: 'r2', name: 'b', version: '0.1.0', fixedIn: ['0.1.9'] }),
    ];
    const r = buildFixFirst(input);
    const ids = all(r).flatMap((i) => i.findings.map((x) => x.id));
    expect(ids.sort()).toEqual(input.map((x) => x.id).sort());
    expect(r.totals.upgradeFindings + r.totals.unresolvedFindings).toBe(r.totals.findings);
  });

  it('merges duplicate findings instead of counting them twice', () => {
    const one = f({ version: '1.0.0', fixedIn: ['1.0.5'], advisory: 'GHSA-dup' });
    const r = buildFixFirst([one, one, structuredClone(one)]);
    expect(only(r).findings).toHaveLength(1);
    expect(r.totals.findings).toBe(1);
  });

  it('ignores findings that are not dependency findings, and an empty input is an empty report', () => {
    const secret = Finding.parse({ id: 's', key: 'secret|k', repo: 'r', category: 'secret', title: 't', severity: 'critical', sources: [{ tool: 'gitleaks' }] });
    const noPkg = Finding.parse({ id: 'n', key: 'n', repo: 'r', category: 'sca', title: 't', severity: 'critical', sources: [{ tool: 'osv-scanner' }] });
    expect(buildFixFirst([secret, noPkg])).toEqual({ upgrades: [], unresolved: [], totals: { findings: 0, repos: 0, upgradeFindings: 0, unresolvedFindings: 0 } });
    expect(buildFixFirst([]).upgrades).toEqual([]);
  });

  it('reports unknown severity as unknown and never as medium', () => {
    expect(only(buildFixFirst([f({ severity: 'unknown', version: '1.0.0', fixedIn: ['1.0.1'] })])).severity).toBe('unknown');
  });
});

// ---------------------------------------------------------------------------------------------
// scope
// ---------------------------------------------------------------------------------------------

describe('fix-first: scope', () => {
  it('uses the most urgent scope when repositories differ: prod over dev', () => {
    const r = buildFixFirst([f({ repo: 'a', scope: 'dev', fixedIn: ['1.0.1'], advisory: 'G-1' }), f({ repo: 'b', scope: 'prod', fixedIn: ['1.0.1'], advisory: 'G-1' })]);
    const item = only(r);
    expect(item.scope).toBe('prod');
    expect(item.findings.map((x) => `${x.repo}:${x.pkg!.scope}`)).toEqual(['a:dev', 'b:prod']);
  });

  it('treats unknown scope conservatively: above dev and optional, below prod', () => {
    const scoped = (scope: string) => only(buildFixFirst([f({ scope, fixedIn: ['1.0.1'] })])).scope;
    expect(scoped('unknown')).toBe('unknown');
    expect(only(buildFixFirst([f({ scope: 'dev', scopes: ['dev', 'unknown'], fixedIn: ['1.0.1'] })])).scope).toBe('unknown');
    expect(only(buildFixFirst([f({ scope: 'prod', scopes: ['dev', 'prod'], fixedIn: ['1.0.1'] })])).scope).toBe('prod');
  });

  it('ranks by scope when severity is equal: prod, unknown, optional, dev', () => {
    const r = buildFixFirst(['dev', 'optional', 'unknown', 'prod'].map((scope) => f({ name: `p-${scope}`, scope, fixedIn: ['1.0.1'] })));
    expect(r.upgrades.map((i) => i.scope)).toEqual(['prod', 'unknown', 'optional', 'dev']);
  });
});

// ---------------------------------------------------------------------------------------------
// priority
// ---------------------------------------------------------------------------------------------

describe('fix-first: priority', () => {
  const names = (r: FixFirstReport) => r.upgrades.map((i) => i.name);

  it('orders by severity first', () => {
    const r = buildFixFirst(['low', 'critical', 'medium', 'high', 'unknown', 'info'].map((severity) => f({ name: severity, severity, fixedIn: ['1.0.1'] })));
    expect(names(r)).toEqual(['critical', 'high', 'medium', 'low', 'info', 'unknown']);
  });

  it('prefers a higher severity over a more urgent scope, which only breaks ties', () => {
    const r = buildFixFirst([f({ name: 'dev-critical', severity: 'critical', scope: 'dev', fixedIn: ['1.0.1'] }), f({ name: 'prod-high', severity: 'high', scope: 'prod', fixedIn: ['1.0.1'] })]);
    expect(names(r)).toEqual(['dev-critical', 'prod-high']);
  });

  it('then by affected repositories, then by finding count, then by name', () => {
    const three = ['a', 'b', 'c'].map((repo) => f({ repo, name: 'wide', advisory: 'G-w', fixedIn: ['1.0.1'] }));
    const many = [1, 2, 3, 4].map(() => f({ name: 'deep', fixedIn: ['1.0.1'] }));
    const one = f({ name: 'aaa-single', fixedIn: ['1.0.1'] });
    const tie1 = f({ name: 'zzz', fixedIn: ['1.0.1'] });
    const tie2 = f({ name: 'mmm', fixedIn: ['1.0.1'] });
    expect(names(buildFixFirst([...three, ...many, one, tie1, tie2]))).toEqual(['wide', 'deep', 'aaa-single', 'mmm', 'zzz']);
  });

  it('ranks the no-compatible-fix list the same way', () => {
    const r = buildFixFirst([
      f({ name: 'm', severity: 'medium', fixedIn: [] }), f({ name: 'c', severity: 'critical', fixedIn: ['9.0.0'] }), f({ name: 'h', severity: 'high', fixedIn: [] }),
    ]);
    expect(r.unresolved.map((i) => i.name)).toEqual(['c', 'h', 'm']);
  });

  it('is deterministic for items that differ only in version or target', () => {
    const r = buildFixFirst([f({ version: '1.10.0', fixedIn: ['1.10.1'] }), f({ version: '1.9.0', fixedIn: ['1.9.1'] }), f({ version: '1.2.0', fixedIn: ['1.2.1'] })]);
    expect(r.upgrades.map((i) => i.current)).toEqual(['1.2.0', '1.9.0', '1.10.0']);
  });
});

// ---------------------------------------------------------------------------------------------
// determinism and invariants
// ---------------------------------------------------------------------------------------------

describe('fix-first: determinism', () => {
  it('gives the same report for every ordering of a small mixed input', () => {
    const input = [
      f({ repo: 'a', name: 'x', version: '1.0.0', fixedIn: ['1.0.5'], advisory: 'G-1', severity: 'critical' }),
      f({ repo: 'b', name: 'x', version: '1.0.0', fixedIn: ['1.0.5'], advisory: 'G-1', scope: 'dev' }),
      f({ repo: 'a', name: 'x', version: '1.0.0', fixedIn: ['2.0.0'], advisory: 'G-2' }),
      f({ repo: 'a', name: 'y', version: '0.3.0', fixedIn: [], advisory: 'G-3', severity: 'low' }),
      f({ repo: 'b', name: 'y', version: '0.3.0', fixedIn: ['0.3.4'], advisory: 'G-4', scope: 'unknown' }),
      f({ repo: 'a', name: 'z', version: '4.0.0', fixedIn: ['4.1.0', '4.0.9'], advisory: 'G-5' }),
    ];
    const expected = summary(buildFixFirst(input));
    const perms = permutations(input);
    expect(perms).toHaveLength(720);
    for (const p of perms) expect(summary(buildFixFirst(p))).toEqual(expected);
  });

  it('is independent of the order of fixed versions and scopes inside a finding', () => {
    const a = buildFixFirst([f({ version: '1.0.0', fixedIn: ['2.0.0', '1.0.9', '1.0.5'], scopes: ['dev', 'prod'], advisory: 'G' })]);
    const b = buildFixFirst([f({ version: '1.0.0', fixedIn: ['1.0.5', '1.0.9', '2.0.0'], scopes: ['prod', 'dev'], advisory: 'G' })]);
    expect(summary(a)).toEqual(summary(b));
  });

  const rnd0 = prng(2024);
  const pick = <T>(xs: T[]): T => xs[Math.floor(rnd0() * xs.length)]!;
  const versions = ['0.2.0', '0.2.5', '0.3.0', '1.0.0', '1.4.5-lts.2', '1.9.0', '1.10.0', '2.0.0-beta.1', '2.3.4', 'weird', '3.0.0'];
  const randomInput = Array.from({ length: 150 }, (_, i) =>
    f({
      repo: pick(['a', 'b', 'c']), name: pick(['p', 'q', 'r', 's']), version: pick(versions), advisory: `G-${i}`,
      ecosystem: pick(['npm', 'npm', 'npm', 'PyPI']), severity: pick(['critical', 'high', 'medium', 'low', 'unknown']), scope: pick(['prod', 'dev', 'optional', 'unknown']),
      fixedIn: Array.from({ length: Math.floor(rnd0() * 5) }, () => pick([...versions, '1.0.1', '1.4.5', '2.0.0', '0.2.9', '0.3.2', 'a1b2c3d4'])),
    }),
  );

  it('gives the same report for random shuffles of a large random input', () => {
    const expected = summary(buildFixFirst(randomInput));
    const rnd = prng(7);
    for (let i = 0; i < 25; i++) expect(summary(buildFixFirst(shuffle(randomInput, rnd)))).toEqual(expected);
  });

  it('upholds the safety invariants on random data', () => {
    const r = buildFixFirst(randomInput);
    const ids = all(r).flatMap((i) => i.findings.map((x) => `${x.repo}|${x.id}`));
    expect(ids.length).toBe(new Set(ids).size);
    expect(ids.length).toBe(r.totals.findings);
    for (const item of r.upgrades) {
      const target = parseSemVer(item.target!)!;
      const current = parseSemVer(item.current)!;
      expect(item.kind).toBe('upgrade');
      expect(compareSemVer(target, current)).toBeGreaterThan(0); // an upgrade, never a downgrade or no-op
      expect(target.major).toBe(current.major); // never a major upgrade
      if (current.major === 0) expect(target.minor).toBe(current.minor);
      if (current.prerelease.length === 0) expect(target.prerelease).toEqual([]); // no prerelease for a stable install
      expect(item.findings.some((x) => x.fixedIn.includes(item.target!))).toBe(true); // from advisory data
      expect(['npm', 'crates.io']).toContain(item.ecosystem);
      for (const x of item.findings) {
        // every addressed finding has a listed compatible fix at or below the target
        const ok = x.fixedIn.some((v) => {
          const sv = parseSemVer(v);
          return sv !== undefined && compareSemVer(sv, current) > 0 && sv.major === current.major && compareSemVer(sv, target) <= 0;
        });
        expect(ok).toBe(true);
      }
    }
    for (const item of r.unresolved) {
      expect(item.kind).toBe('no-fix');
      expect(item.target).toBeUndefined();
      expect(item.reason).toBeDefined();
    }
    expect(r.upgrades.length).toBeGreaterThan(5);
    expect(r.unresolved.length).toBeGreaterThan(5);
    // ranked output: severity never increases down the list
    const rank = { critical: 5, high: 4, medium: 3, low: 2, info: 1, unknown: 0 } as const;
    for (const list of [r.upgrades, r.unresolved]) {
      for (let i = 1; i < list.length; i++) expect(rank[list[i - 1]!.severity as keyof typeof rank]).toBeGreaterThanOrEqual(rank[list[i]!.severity as keyof typeof rank]);
    }
  });
});

// ---------------------------------------------------------------------------------------------
// formatting
// ---------------------------------------------------------------------------------------------

describe('fix-first: rows and wording', () => {
  const rowsOf = (...input: Finding[]) => fixFirstRows(all(buildFixFirst(input)));

  it('shows package, current and target version, severity, finding count, repositories with scope and the action', () => {
    const [row] = rowsOf(
      f({ repo: 'cpq-backend', name: 'cross-spawn', version: '7.0.6', fixedIn: ['7.1.1'], severity: 'critical', advisory: 'G-1' }),
      f({ repo: 'cpq-frontend', name: 'cross-spawn', version: '7.0.6', fixedIn: ['7.1.1'], severity: 'critical', scope: 'dev', advisory: 'G-1' }),
    );
    expect(row).toEqual({
      '#': 1, package: 'cross-spawn', current: '7.0.6', target: '7.1.1', severity: 'critical', findings: 2,
      'repositories (scope)': 'cpq-backend:prod, cpq-frontend:dev', action: 'Upgrade to 7.1.1 (minor)',
    });
  });

  it('flags a scope conflict inside one repository', () => {
    const [row] = rowsOf(f({ repo: 'r', fixedIn: ['1.0.1'], scope: 'prod', scopes: ['dev', 'prod'] }));
    expect(row!['repositories (scope)']).toBe('r:prod (conflict: dev, prod)');
  });

  it('uses "No compatible fix identified" for every kind of gap, with a dash for the target', () => {
    const cases: Array<[Spec, RegExp]> = [
      [{ fixedIn: [] }, /no fixed version listed/],
      [{ version: '2.3.4', fixedIn: ['3.0.1'] }, /newer line, from 3\.0\.1; review manually/],
      [{ version: '2.3.4', fixedIn: ['2.3.4'] }, /no newer stable fix in this line/],
      [{ version: 'junk', fixedIn: ['1.0.0'] }, /not valid semver/],
      [{ ecosystem: 'PyPI', fixedIn: ['1.0.1'] }, /unsupported for this ecosystem/],
    ];
    for (const [spec, wording] of cases) {
      const [row] = rowsOf(f(spec));
      expect(row!.action).toMatch(/^No compatible fix identified/);
      expect(row!.action).toMatch(wording);
      expect(row!.target).toBe('-');
      expect(row!.action).not.toMatch(/Upgrade/);
    }
  });

  it('never presents a fix in another line as the target', () => {
    const [row] = rowsOf(f({ version: '2.3.4', fixedIn: ['3.0.1'] }));
    expect(row!.target).toBe('-');
    expect(row!.action).not.toMatch(/^Upgrade/);
  });

  it('tags packages outside npm with their ecosystem, and numbers rows from the requested start', () => {
    const items = all(buildFixFirst([f({ ecosystem: 'crates.io', name: 'serde', version: '1.0.0', fixedIn: ['1.0.9'] })]));
    expect(fixFirstRows(items, 11)[0]).toMatchObject({ '#': 11, package: 'serde [crates.io]' });
  });

  it('sanitises control characters in names, versions and repositories', () => {
    const items = all(buildFixFirst([f({ repo: 'bad\u001b[31mrepo', name: 'n\u0007ame', version: '1.0.0', fixedIn: ['1.0.1'] })]));
    expect(JSON.stringify(fixFirstRows(items))).not.toMatch(/\u001b|\u0007/);
    const gap = all(buildFixFirst([f({ version: 'v\u001b1', fixedIn: ['1.0.0'] })]));
    expect(JSON.stringify(fixFirstRows(gap))).not.toMatch(/\u001b/);
  });

  it('fixFirstAction matches the row action', () => {
    const items = all(buildFixFirst([f({ fixedIn: ['1.0.1'] }), f({ name: 'o', fixedIn: [] })]));
    expect(items.map(fixFirstAction)).toEqual(fixFirstRows(items).map((r) => r.action));
  });
});

// ---------------------------------------------------------------------------------------------
// integration: real OSV adapter output and the CLI
// ---------------------------------------------------------------------------------------------

type Adv = { id: string; score?: string; fixed: string[] };
const osvPackage = (name: string, version: string, advisories: Adv[], groups?: string[]) => ({
  package: { name, version, ecosystem: 'npm' },
  ...(groups && { dependency_groups: groups }),
  groups: advisories.map((a) => ({ ids: [a.id], max_severity: a.score ?? '7.5' })),
  vulnerabilities: advisories.map((a) => ({
    id: a.id,
    summary: `issue ${a.id}`,
    affected: [{ package: { name, ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, ...a.fixed.map((fixed) => ({ fixed }))] }] }],
  })),
});
const osvFile = (...packages: unknown[]) => ({ results: [{ source: { path: '/repo/package-lock.json', type: 'lockfile' }, packages }] });

describe('fix-first: from OSV output', () => {
  it('uses the adapter\'s fixed versions and installed version end to end', () => {
    const findings = osvToFindings(
      osvFile(osvPackage('minimatch', '3.1.2', [{ id: 'GHSA-aaaa-aaaa-aaaa', fixed: ['10.2.3', '3.1.4', '4.2.5', '9.0.7'] }])),
      'repo',
    );
    expect(only(buildFixFirst(findings))).toMatchObject({ kind: 'upgrade', name: 'minimatch', current: '3.1.2', target: '3.1.4' });
  });

  it('takes the dev scope from the lockfile data', () => {
    const findings = osvToFindings(osvFile(osvPackage('lib', '1.0.0', [{ id: 'GHSA-bbbb-bbbb-bbbb', fixed: ['1.0.1'] }], ['dev'])), 'repo');
    expect(only(buildFixFirst(findings)).scope).toBe('dev');
  });
});

describe('tickscan report --fix-first', () => {
  const dirs: string[] = [];
  afterAll(() => dirs.forEach((d) => rmSync(d, { recursive: true, force: true })));
  const makeDir = (files: Record<string, unknown>) => {
    const dir = mkdtempSync(join(tmpdir(), 'tickscan-ff-'));
    dirs.push(dir);
    for (const [name, body] of Object.entries(files)) writeFileSync(join(dir, name), typeof body === 'string' ? body : JSON.stringify(body));
    return dir;
  };

  const scans = () =>
    makeDir({
      'osv-api.json': osvFile(
        osvPackage('cross-spawn', '7.0.6', [{ id: 'GHSA-1111-1111-1111', score: '9.8', fixed: ['7.1.1', '6.0.7'] }]),
        osvPackage('nodemailer', '7.0.3', [{ id: 'GHSA-2222-2222-2222', score: '7.5', fixed: ['8.0.4'] }]),
        osvPackage('expr-eval', '2.0.2', [{ id: 'GHSA-3333-3333-3333', score: '9.9', fixed: [] }]),
        osvPackage('tar', '7.5.13', [{ id: 'GHSA-4444-4444-4444', score: '8.1', fixed: ['7.5.24'] }, { id: 'GHSA-5555-5555-5555', score: '7.0', fixed: ['8.0.0'] }]),
      ),
      'osv-web.json': osvFile(
        osvPackage('cross-spawn', '7.0.6', [{ id: 'GHSA-1111-1111-1111', score: '9.8', fixed: ['7.1.1', '6.0.7'] }], ['dev']),
        osvPackage('lodash', '4.17.21', [{ id: 'GHSA-6666-6666-6666', score: '5.3', fixed: ['4.18.0'] }]),
      ),
    });

  it('prints the ranked upgrades, the unresolved findings and the explanation', () => {
    const r = runCli(['report', '--fix-first', scans()]);
    expect(r.status).toBe(0);
    expect(r.stderr).toBe('');
    const out = r.stdout;
    expect(out).toContain('Ingestion status: COMPLETE');
    expect(out).toContain('Fix-first (2 of 2 dependency inputs ingested): 3 upgrades resolve 4 of 7 dependency findings in 2 repositories; 3 have no compatible fix identified.');
    expect(out).toContain('Recommended upgrades, most urgent first:');
    expect(out).toContain("'Upgrade to 7.1.1 (minor)'");
    expect(out).toContain("'api:prod, web:dev'");
    expect(out).toContain("'Upgrade to 7.5.24 (patch)'");
    expect(out).toContain("'Upgrade to 4.18.0 (minor)'");
    expect(out).toContain('No compatible fix identified (nothing is recommended for these):');
    expect(out).toContain('No compatible fix identified (no fixed version listed)');
    expect(out).toContain('fixed only in a newer line, from 8.0.4; review manually');
    expect(out).toContain('fixed only in a newer line, from 8.0.0; review manually');
    expect(out).toContain('A package can appear in both lists');
    // the unrelated 6.0.7 branch fix is never offered
    expect(out).not.toContain('6.0.7');
    // order: critical first
    expect(out.indexOf("'cross-spawn'")).toBeLessThan(out.indexOf("'tar'"));
    expect(out.indexOf("'tar'")).toBeLessThan(out.indexOf("'lodash'"));
  });

  it('is byte-for-byte stable across runs and independent of how the input is split over files', () => {
    const a = scans();
    const out1 = runCli(['report', '--fix-first', a]).stdout.replaceAll(a, '<dir>');
    const out2 = runCli(['report', '--fix-first', a]).stdout.replaceAll(a, '<dir>');
    expect(out1).toBe(out2);
    // the same findings with the packages listed in the opposite order
    const reversed = makeDir({
      'osv-web.json': osvFile(
        osvPackage('lodash', '4.17.21', [{ id: 'GHSA-6666-6666-6666', score: '5.3', fixed: ['4.18.0'] }]),
        osvPackage('cross-spawn', '7.0.6', [{ id: 'GHSA-1111-1111-1111', score: '9.8', fixed: ['6.0.7', '7.1.1'] }], ['dev']),
      ),
      'osv-api.json': osvFile(
        osvPackage('tar', '7.5.13', [{ id: 'GHSA-5555-5555-5555', score: '7.0', fixed: ['8.0.0'] }, { id: 'GHSA-4444-4444-4444', score: '8.1', fixed: ['7.5.24'] }]),
        osvPackage('expr-eval', '2.0.2', [{ id: 'GHSA-3333-3333-3333', score: '9.9', fixed: [] }]),
        osvPackage('nodemailer', '7.0.3', [{ id: 'GHSA-2222-2222-2222', score: '7.5', fixed: ['8.0.4'] }]),
        osvPackage('cross-spawn', '7.0.6', [{ id: 'GHSA-1111-1111-1111', score: '9.8', fixed: ['6.0.7', '7.1.1'] }]),
      ),
    });
    const section = (s: string) => s.slice(s.indexOf('Fix-first ('));
    expect(section(runCli(['report', '--fix-first', reversed]).stdout)).toBe(section(out1));
  });

  it('reports a clean dependency scan as clean, and missing input as not clean', () => {
    const clean = runCli(['report', '--fix-first', makeDir({ 'osv-a.json': '{}' })]);
    expect(clean.status).toBe(0);
    expect(clean.stdout).toContain('no dependency findings.');
    const none = runCli(['report', '--fix-first', makeDir({ 'gitleaks-a.json': '[]' })]);
    expect(none.status).toBe(2);
    expect(none.stdout).toContain('no OSV results were ingested. This is not a clean result.');
    expect(none.stdout).not.toContain('Recommended upgrades');
  });

  it('keeps ingestion semantics: a failed input makes the run incomplete, the others are still reported', () => {
    const dir = makeDir({ 'osv-a.json': osvFile(osvPackage('lodash', '4.17.21', [{ id: 'GHSA-6666-6666-6666', fixed: ['4.18.0'] }])), 'osv-b.json': '{ not json' });
    const strict = runCli(['report', '--fix-first', dir]);
    expect(strict.status).toBe(2);
    expect(strict.stdout).toContain('INCOMPLETE');
    expect(strict.stdout).toContain('Fix-first (1 of 2 dependency inputs ingested)');
    expect(strict.stdout).toContain("'Upgrade to 4.18.0 (minor)'");
    expect(runCli(['report', '--fix-first', dir, '--allow-partial']).status).toBe(0);
  });

  it('does not need or read gitleaks input, so secrets problems cannot affect it', () => {
    const dir = makeDir({ 'osv-a.json': '{}', 'gitleaks-a.json': '{ broken' });
    const r = runCli(['report', '--fix-first', dir]);
    expect(r.status).toBe(0);
    expect(r.out).not.toContain('gitleaks');
  });

  it.each([
    [['report']],
    [['report', 'scans']],
    [['report', '--fix-first', 'a', 'b']],
    [['report', '--fix-first', '--bogus']],
    [['summarize', '--fix-first']],
    [['secrets', '--fix-first']],
    [['constructor']],
    [['toString', '--fix-first']],
    [['__proto__']],
    [['hasOwnProperty']],
  ])('usage error (%j) exits 2 and runs nothing', (args) => {
    const r = runCli(args);
    expect(r.status).toBe(2);
    expect(r.stderr).toContain('tickscan report --fix-first');
    expect(r.stdout).toBe('');
  });

  it('summarize shows the top actions with a pointer to the full report', () => {
    const many = Array.from({ length: 13 }, (_, i) => osvPackage(`pkg-${String(i).padStart(2, '0')}`, '1.0.0', [{ id: `GHSA-${String(i).padStart(4, '0')}-aaaa-aaaa`, fixed: ['1.0.1'] }]));
    const dir = makeDir({ 'osv-a.json': osvFile(...many), 'gitleaks-a.json': '[]' });
    const sum = runCli(['summarize', dir]);
    expect(sum.status).toBe(0);
    expect(sum.stdout).toContain('Fix-first (1 of 1 dependency inputs ingested): 13 upgrades resolve 13 of 13 dependency findings');
    expect(sum.stdout).toContain('+3 more (run "tickscan report --fix-first" for the full list)');
    expect(sum.stdout.match(/Upgrade to 1\.0\.1/g)).toHaveLength(10);
    const full = runCli(['report', '--fix-first', dir]);
    expect(full.stdout.match(/Upgrade to 1\.0\.1/g)).toHaveLength(13);
    expect(full.stdout).not.toContain('more (run');
    // the aggregation sections of summarize are untouched
    expect(sum.stdout).toContain('Across repos (1 of 1 dependency inputs ingested): 13 findings -> 13 unique issues');
  });
});

describe('fix-first: real corpus', () => {
  const scans = fileURLToPath(new URL('../scans', import.meta.url));
  const present = ['backend', 'frontend', 'mobile'].every((r) => existsSync(join(scans, `osv-cpq-${r}.json`)));
  const corpus = () => ['backend', 'frontend', 'mobile'].flatMap((r) => osvToFindings(JSON.parse(readFileSync(join(scans, `osv-cpq-${r}.json`), 'utf8')), `cpq-${r}`));

  it.skipIf(!present)('covers all 612 findings, once each, with safe same-line targets taken from advisory data', () => {
    const findings = corpus();
    const r = buildFixFirst(findings);
    expect(r.totals).toEqual({ findings: 612, repos: 3, upgradeFindings: 485, unresolvedFindings: 127 });
    expect(r.upgrades).toHaveLength(101);
    expect(r.unresolved).toHaveLength(41);
    const ids = all(r).flatMap((i) => i.findings.map((x) => `${x.repo}|${x.id}`));
    expect(new Set(ids).size).toBe(612);
    for (const item of r.upgrades) {
      const t = parseSemVer(item.target!)!;
      const c = parseSemVer(item.current)!;
      expect(t.major).toBe(c.major);
      expect(compareSemVer(t, c)).toBeGreaterThan(0);
      expect(item.findings.some((x) => x.fixedIn.includes(item.target!))).toBe(true);
    }
    expect(summary(buildFixFirst([...findings].reverse()))).toEqual(summary(r));
  });

  it.skipIf(!present)('fixes the cases the audit found wrong', () => {
    const r = buildFixFirst(corpus());
    const target = (name: string, current: string) => r.upgrades.find((i) => i.name === name && i.current === current)?.target;
    expect(target('minimatch', '3.1.2')).toBe('3.1.4'); // not 10.2.3, the lexically first fix
    expect(target('cross-spawn', '7.0.6')).toBe('7.1.1'); // not the 6.0.7 downgrade
    expect(target('@grpc/grpc-js', '1.13.4')).toBe('1.13.6');
    // nodemailer is split: 2 findings are fixed within 7.x, 20 only in 8.x and later
    const nodemailer = r.unresolved.find((i) => i.name === 'nodemailer');
    expect(nodemailer).toMatchObject({ reason: 'newer-line-only', newerLine: '8.0.4' });
    expect(nodemailer!.findings).toHaveLength(20);
    const nodemailerUpgrade = r.upgrades.filter((i) => i.name === 'nodemailer');
    expect(nodemailerUpgrade.map((i) => [i.target, i.findings.length])).toEqual([['7.0.11', 2]]);
    const noData = r.unresolved.find((i) => i.name === 'expr-eval');
    expect(noData).toMatchObject({ reason: 'no-fix-data', severity: 'critical' });
  });

  it.skipIf(!present)('works through the CLI without any fingerprint key, with the same totals', () => {
    const osvOnly = copyScansWithout(scans, 'trivy');
    const r = runCli(['report', '--fix-first', osvOnly], { env: { TICKSCAN_FINGERPRINT_KEY: undefined } });
    expect(r.status).toBe(0);
    expect(r.stderr).toBe('');
    expect(r.stdout).toContain('Fix-first (3 of 3 dependency inputs ingested): 101 upgrades resolve 485 of 612 dependency findings in 3 repositories; 127 have no compatible fix identified.');
    const sum = runCli(['summarize', osvOnly], { env: { TICKSCAN_FINGERPRINT_KEY: undefined } });
    rmSync(osvOnly, { recursive: true, force: true });
    expect(sum.stdout).toContain('Across repos (3 of 3 dependency inputs ingested): 612 findings -> 546 unique issues (66 duplicates, 11%)');
  });
});
