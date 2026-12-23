import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { osvToFindings } from '../src/adapters/osv.js';
import { gitleaksToFindings } from '../src/adapters/gitleaks.js';
import { testKeyProvider } from './helpers/keys.js';
import { groupByKey, mergeFindings } from '../src/core/dedup.js';

const load = (f: string) => JSON.parse(readFileSync(new URL(`./fixtures/${f}`, import.meta.url), 'utf8'));

describe('osv adapter', () => {
  const f = osvToFindings(load('osv-sample.json'), 'repo-a');
  it('maps severity, scope, fix version and repo-relative path', () => {
    const crit = f.find((x) => x.pkg?.name === 'examplelib')!;
    expect(crit.severity).toBe('critical');
    expect(crit.pkg?.scope).toBe('prod');
    expect(crit.fixedIn).toEqual(['1.2.5']);
    expect(crit.locations[0]?.path).toBe('package-lock.json');
    expect(f.find((x) => x.pkg?.name === 'devtool')?.pkg?.scope).toBe('dev');
  });
  it('keeps unknown severity as unknown, not medium', () => {
    expect(f.find((x) => x.pkg?.name === 'noscore')?.severity).toBe('unknown');
  });
  it('uses the GHSA id as the canonical advisory in the key', () => {
    expect(f.find((x) => x.pkg?.name === 'examplelib')?.key).toBe('sca|npm|examplelib|1.2.3|GHSA-aaaa-bbbb-cccc');
  });
  it('fails loudly on a wrong shape', () => {
    expect(() => osvToFindings({ results: [{ nope: 1 }] }, 'x')).toThrow();
  });
  it('handles an empty report', () => {
    expect(osvToFindings({}, 'x')).toEqual([]);
  });
});

describe('osv severity parsing', () => {
  const withSeverity = (max_severity: unknown) => ({
    results: [
      {
        source: { path: '/repo/package-lock.json' },
        packages: [
          {
            package: { name: 'pkg', version: '1.0.0', ecosystem: 'npm' },
            groups: [{ ids: ['GHSA-xxxx-yyyy-zzzz'], ...(max_severity === undefined ? {} : { max_severity }) }],
            vulnerabilities: [{ id: 'GHSA-xxxx-yyyy-zzzz' }],
          },
        ],
      },
    ],
  });
  const severityOf = (v: unknown) => {
    const [f] = osvToFindings(withSeverity(v), 'x');
    return { severity: f?.severity, score: f?.score };
  };

  it.each([
    ['empty string', ''],
    ['whitespace', '   '],
    ['non-numeric text', 'abc'],
    ['CVSS vector string', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'],
    ['partially numeric', '9.8abc'],
    ['negative', '-1'],
    ['above 10', '10.1'],
    ['missing', undefined],
    ['null', null],
  ])('maps %s to unknown with no score', (_label, value) => {
    expect(severityOf(value)).toEqual({ severity: 'unknown', score: undefined });
  });

  it.each([
    ['9.8', 'critical', 9.8],
    [' 7.5 ', 'high', 7.5],
    [5.3, 'medium', 5.3],
    ['0.1', 'low', 0.1],
    ['0', 'info', 0],
    ['10.0', 'critical', 10],
  ])('maps valid score %j to %s', (value, severity, score) => {
    expect(severityOf(value)).toEqual({ severity, score });
  });
});

describe('gitleaks adapter', () => {
  it('never leaks secret values', () => {
    const f = gitleaksToFindings(load('gitleaks-sample.json'), 'repo-a', undefined, testKeyProvider());
    const text = JSON.stringify(f);
    expect(text).not.toContain('SHOULD_NEVER_APPEAR');
    expect(text).not.toContain('FAKE_SECRET_2');
    expect(text).not.toContain('FAKE_MATCH');
    expect(f[0]?.locations[0]?.path).toBe('src/config/mail.ts');
    expect(f[1]?.confidence).toBe('low');
  });
  it('accepts null (no leaks)', () => {
    expect(gitleaksToFindings(null, 'x')).toEqual([]);
  });
});

describe('dedup', () => {
  it('merges the same finding inside a repo and keeps both locations', () => {
    const a = osvToFindings(load('osv-sample.json'), 'repo-a');
    const dup = osvToFindings(load('osv-sample.json'), 'repo-a').map((x) => ({
      ...x, locations: [{ path: 'packages/web/package-lock.json' }],
    }));
    const merged = mergeFindings([...a, ...dup]);
    expect(merged.length).toBe(a.length);
    expect(merged.find((x) => x.pkg?.name === 'examplelib')?.locations.length).toBe(2);
  });
  it('groups the same issue across repos', () => {
    const all = [
      ...osvToFindings(load('osv-sample.json'), 'repo-a'),
      ...osvToFindings(load('osv-sample.json'), 'repo-b'),
    ];
    const g = groupByKey(mergeFindings(all));
    expect(g.get('sca|npm|examplelib|1.2.3|GHSA-aaaa-bbbb-cccc')?.length).toBe(2);
    expect(g.size).toBe(3);
  });
});
