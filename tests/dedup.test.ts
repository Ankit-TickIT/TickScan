import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { osvToFindings } from '../src/adapters/osv.js';
import { loadScans } from '../src/cli/load.js';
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
