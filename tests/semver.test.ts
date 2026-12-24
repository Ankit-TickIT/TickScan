import { describe, expect, it } from 'vitest';
import { compareSemVer, compareVersionText, parseSemVer, type SemVer } from '../src/core/semver.js';

const sv = (s: string): SemVer => {
  const parsed = parseSemVer(s);
  if (!parsed) throw new Error(`not semver: ${s}`);
  return parsed;
};
const permutations = <T>(xs: T[]): T[][] =>
  xs.length <= 1 ? [xs] : xs.flatMap((x, i) => permutations([...xs.slice(0, i), ...xs.slice(i + 1)]).map((p) => [x, ...p]));

describe('parseSemVer', () => {
  it.each([
    ['1.2.3', { major: 1, minor: 2, patch: 3, prerelease: [] }],
    ['0.0.0', { major: 0, minor: 0, patch: 0, prerelease: [] }],
    ['10.20.30', { major: 10, minor: 20, patch: 30, prerelease: [] }],
    ['1.0.0-alpha.1', { major: 1, minor: 0, patch: 0, prerelease: ['alpha', 1] }],
    ['1.4.5-lts.2', { major: 1, minor: 4, patch: 5, prerelease: ['lts', 2] }],
    ['1.0.0-0.3.7', { major: 1, minor: 0, patch: 0, prerelease: [0, 3, 7] }],
    ['1.0.0-x-y-z.--', { major: 1, minor: 0, patch: 0, prerelease: ['x-y-z', '--'] }],
    ['1.0.0+build.5', { major: 1, minor: 0, patch: 0, prerelease: [] }],
    ['1.0.0-rc.1+build.5', { major: 1, minor: 0, patch: 0, prerelease: ['rc', 1] }],
    ['8.0.0-rc.6', { major: 8, minor: 0, patch: 0, prerelease: ['rc', 6] }],
  ])('accepts %s', (text, expected) => {
    expect(parseSemVer(text)).toEqual(expected);
  });

  it.each([
    '', ' ', '1', '1.2', '1.2.3.4', 'v1.2.3', '=1.2.3', '1.2.3 ', ' 1.2.3', '01.2.3', '1.02.3', '1.2.03',
    '-1.2.3', '1.2.-3', '1.2.3-', '1.2.3-01', '1.2.3-alpha..1', '1.2.3-alpha_1', '1.2.3+', '1.2.3+a..b',
    '1.x.3', 'latest', 'a1b2c3d4e5f6a7b8c9d0a1b2c3d4e5f6a7b8c9d0', '1.2.3-beta+', '99999999999999999.0.0', '1.0.0-99999999999999999',
  ])('rejects %j', (text) => {
    expect(parseSemVer(text)).toBeUndefined();
  });
});

describe('compareSemVer', () => {
  // The precedence chain from the SemVer 2.0.0 specification, section 11.
  const chain = ['1.0.0-alpha', '1.0.0-alpha.1', '1.0.0-alpha.beta', '1.0.0-beta', '1.0.0-beta.2', '1.0.0-beta.11', '1.0.0-rc.1', '1.0.0'];

  it('orders the specification example chain', () => {
    for (let i = 0; i < chain.length; i++) {
      for (let j = 0; j < chain.length; j++) {
        expect(Math.sign(compareSemVer(sv(chain[i]!), sv(chain[j]!))), `${chain[i]} vs ${chain[j]}`).toBe(Math.sign(i - j));
      }
    }
  });

  it('compares numbers numerically, not as text', () => {
    expect(compareSemVer(sv('1.9.0'), sv('1.10.0'))).toBe(-1);
    expect(compareSemVer(sv('2.0.0'), sv('10.0.0'))).toBe(-1);
    expect(compareSemVer(sv('1.0.9'), sv('1.0.10'))).toBe(-1);
    expect(compareSemVer(sv('1.0.0-beta.2'), sv('1.0.0-beta.11'))).toBe(-1);
    expect(compareSemVer(sv('1.0.0-rc.9'), sv('1.0.0-rc.10'))).toBe(-1);
  });

  it('puts a release above its prereleases and numeric identifiers below alphanumeric ones', () => {
    expect(compareSemVer(sv('1.4.5'), sv('1.4.5-lts.2'))).toBe(1);
    expect(compareSemVer(sv('1.4.5-lts.2'), sv('1.4.4'))).toBe(1);
    expect(compareSemVer(sv('1.0.0-1'), sv('1.0.0-a'))).toBe(-1);
    expect(compareSemVer(sv('1.0.0-alpha'), sv('1.0.0-alpha.0'))).toBe(-1);
  });

  it('ignores build metadata', () => {
    expect(compareSemVer(sv('1.0.0+a'), sv('1.0.0+b'))).toBe(0);
    expect(compareSemVer(sv('1.0.0-rc.1+a'), sv('1.0.0-rc.1'))).toBe(0);
  });

  it('is a total order: antisymmetric, reflexive and the same for every input arrangement', () => {
    const versions = ['0.0.1', '0.1.0', '1.0.0', '1.0.0-rc.1', '1.0.0-alpha', '1.10.0', '1.9.0', '2.0.0-0', '2.0.0'];
    const sorted = [...versions].sort((a, b) => compareSemVer(sv(a), sv(b)));
    expect(sorted).toEqual(['0.0.1', '0.1.0', '1.0.0-alpha', '1.0.0-rc.1', '1.0.0', '1.9.0', '1.10.0', '2.0.0-0', '2.0.0']);
    for (const a of versions) {
      expect(compareSemVer(sv(a), sv(a))).toBe(0);
      for (const b of versions) expect(compareSemVer(sv(a), sv(b))).toBe(-compareSemVer(sv(b), sv(a)) || 0);
    }
    for (const p of permutations(versions.slice(0, 6))) {
      expect([...p].sort((a, b) => compareSemVer(sv(a), sv(b)))).toEqual(versions.slice(0, 6).sort((a, b) => compareSemVer(sv(a), sv(b))));
    }
  });
});

describe('compareVersionText', () => {
  it('orders valid versions by precedence, then text for equal precedence', () => {
    expect(['1.10.0', '1.9.0', '1.2.0'].sort(compareVersionText)).toEqual(['1.2.0', '1.9.0', '1.10.0']);
    expect(['1.0.0+b', '1.0.0+a'].sort(compareVersionText)).toEqual(['1.0.0+a', '1.0.0+b']);
  });

  it('puts invalid versions after valid ones, in a fixed order', () => {
    const mixed = ['zzz', '2.0.0', 'abc', '1.0.0', ''];
    for (const p of permutations(mixed)) expect([...p].sort(compareVersionText)).toEqual(['1.0.0', '2.0.0', '', 'abc', 'zzz']);
  });
});
