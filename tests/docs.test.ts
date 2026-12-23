import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { runCli } from './helpers/run-cli.js';
import {
  DEFAULT_KEY_FILE_PARTS,
  FINGERPRINT_VERSION,
  KEY_ENV,
  KEY_FILE_ENV,
} from '../src/core/fingerprint.js';

const root = new URL('../', import.meta.url);
const doc = readFileSync(new URL('docs/secret-identity.md', root), 'utf8');
const source = (path: string) => readFileSync(new URL(path, root), 'utf8');

describe('docs/secret-identity.md matches the implementation', () => {
  it('exists where the CLI messages point to', () => {
    expect(existsSync(fileURLToPath(new URL('docs/secret-identity.md', root)))).toBe(true);
    expect(source('src/core/ingest.ts')).toContain('docs/secret-identity.md');
    expect(source('src/cli/keygen.ts')).toContain('docs/secret-identity.md');
  });

  it('names the real variables, default path, command and fingerprint format', () => {
    expect(doc).toContain(KEY_ENV);
    expect(doc).toContain(KEY_FILE_ENV);
    expect(doc).toContain(`~/${DEFAULT_KEY_FILE_PARTS.join('/')}`);
    expect(doc).toContain('tickscan keygen');
    expect(doc).toContain('--out');
    expect(doc).toContain(`"${FINGERPRINT_VERSION}:"`);
    expect(doc).toContain('tickscan/secret/v1');
  });

  it('lists the key sources in the order the resolver uses them', () => {
    const order = [`1. \`${KEY_ENV}\``, `2. \`${KEY_FILE_ENV}\``, `3. \`~/${DEFAULT_KEY_FILE_PARTS.join('/')}\``].map((s) => doc.indexOf(s));
    expect(order.every((i) => i >= 0)).toBe(true);
    expect(order).toEqual([...order].sort((a, b) => a - b));
  });

  it('documents every error code and the location identity key format and reasons', () => {
    for (const code of ['FINGERPRINT_KEY_MISSING', 'FINGERPRINT_KEY_INVALID']) {
      expect(doc).toContain(code);
      expect(source('src/core/ingest.ts')).toContain(code);
    }
    expect(doc).toContain('secret-loc|<ruleId>|<path>|<line>');
    expect(doc).toContain('`redacted`');
    expect(doc).toContain('`no-secret`');
    expect(doc).toContain('secret|v1:<fingerprint>');
  });

  it('states the limits that the implementation really has', () => {
    expect(doc).toMatch(/at least 32 bytes/);
    expect(doc).toContain('Never commit');
    expect(doc).toMatch(/never\s+(\*\*)?overwritten/);
    expect(doc).toMatch(/0700/);
    expect(doc).toMatch(/0600/);
    expect(doc).toMatch(/Baselines, ignores and SARIF output do not exist yet/);
  });

  it('does not contain anything that looks like a real key', () => {
    expect(doc).not.toMatch(/\b[A-Za-z0-9_-]{43}\b/);
    expect(doc).not.toMatch(/v1:[0-9a-f]{32}/);
  });
});

describe('keygen source hygiene', () => {
  const keygen = source('src/cli/keygen.ts');
  it('uses a CSPRNG and exclusive creation, and never prints', () => {
    expect(keygen).toContain("from 'node:crypto'");
    expect(keygen).toContain('randomBytes');
    expect(keygen).not.toMatch(/Math\.random/);
    expect(keygen).toContain('O_EXCL');
    expect(keygen).not.toMatch(/console\.|process\.(stdout|stderr)/);
    expect(keygen).not.toMatch(/writeFileSync|appendFileSync|copyFileSync|renameSync/);
  });
});

describe('docs/fix-first.md matches the implementation', () => {
  const fixDoc = readFileSync(new URL('docs/fix-first.md', root), 'utf8');

  it('names the real command and its flags, which the CLI usage also shows', () => {
    expect(fixDoc).toContain('tickscan report --fix-first [scansDir] [--allow-partial]');
    expect(source('src/cli/index.ts')).toContain('tickscan report --fix-first [scansDir] [--allow-partial]');
  });

  it('documents every reason code the logic can produce, in words the CLI uses', () => {
    const reasons: Record<string, string> = {
      'no-fix-data': 'no fixed version listed',
      'newer-line-only': 'fixed only in a newer line',
      'no-applicable-fix': 'no newer stable fix in this line',
      'unparseable-version': 'installed version is not valid semver',
      'unsupported-ecosystem': 'version ordering unsupported for this ecosystem',
    };
    const code = source('src/core/fixfirst.ts');
    for (const [reason, words] of Object.entries(reasons)) {
      expect(code).toContain(`'${reason}'`);
      expect(source('src/cli/format.ts')).toContain(words);
      expect(fixDoc).toContain(words);
    }
    expect(fixDoc).toContain('No compatible fix identified');
  });

  it('states the priority order and the limits the code has', () => {
    const priority = fixDoc.slice(fixDoc.indexOf('## Priority'), fixDoc.indexOf('## Example'));
    const order = ['highest severity', '**scope**', 'affected repositories', 'number of findings'].map((s) => priority.indexOf(s));
    expect(order.every((i) => i >= 0)).toBe(true);
    expect(order).toEqual([...order].sort((a, b) => a - b));
    expect(fixDoc).toContain('prod > unknown > optional > dev');
    expect(fixDoc).toMatch(/never edits a lockfile/);
    expect(fixDoc).toMatch(/Exploitability .* is \*\*not used\*\*/);
    expect(fixDoc).toContain('`npm` and `crates.io`');
    expect(source('src/core/fixfirst.ts')).toContain("new Set(['npm', 'crates.io'])");
  });

  it('shows an example that the CLI really produces', () => {
    const pkg = (name: string, version: string, advs: Array<{ id: string; score: string; fixed: string[] }>, groups?: string[]) => ({
      package: { name, version, ecosystem: 'npm' },
      ...(groups && { dependency_groups: groups }),
      groups: advs.map((a) => ({ ids: [a.id], max_severity: a.score })),
      vulnerabilities: advs.map((a) => ({ id: a.id, summary: 'x', affected: [{ package: { name, ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, ...a.fixed.map((fixed) => ({ fixed }))] }] }] })),
    });
    const file = (...packages: unknown[]) => ({ results: [{ source: { path: '/repo/package-lock.json' }, packages }] });
    const dir = mkdtempSync(join(tmpdir(), 'tickscan-docs-'));
    try {
      writeFileSync(join(dir, 'osv-api.json'), JSON.stringify(file(
        pkg('cross-spawn', '7.0.6', [{ id: 'GHSA-1111-1111-1111', score: '9.8', fixed: ['7.1.1', '6.0.7'] }]),
        pkg('nodemailer', '7.0.3', [{ id: 'GHSA-2222-2222-2222', score: '7.5', fixed: ['8.0.4'] }]),
        pkg('expr-eval', '2.0.2', [{ id: 'GHSA-3333-3333-3333', score: '9.9', fixed: [] }]),
        pkg('tar', '7.5.13', [{ id: 'GHSA-4444-4444-4444', score: '8.1', fixed: ['7.5.24'] }, { id: 'GHSA-5555-5555-5555', score: '7.0', fixed: ['8.0.0'] }]),
      )));
      writeFileSync(join(dir, 'osv-web.json'), JSON.stringify(file(
        pkg('cross-spawn', '7.0.6', [{ id: 'GHSA-1111-1111-1111', score: '9.8', fixed: ['7.1.1', '6.0.7'] }], ['dev']),
        pkg('lodash', '4.17.21', [{ id: 'GHSA-6666-6666-6666', score: '5.3', fixed: ['4.18.0'] }]),
      )));
      const out = runCli(['report', '--fix-first', dir]).stdout;
      const header = out.split('\n').find((l) => l.startsWith('Fix-first ('))!;
      expect(fixDoc).toContain(header);
      // every action string in the document's example is exactly what the CLI prints, and vice versa
      const printed = [...out.matchAll(/'((?:Upgrade to|No compatible fix identified)[^']*)'/g)].map((m) => m[1]!).sort();
      const documented = [...fixDoc.matchAll(/(Upgrade to \S+ \((?:patch|minor)\)|No compatible fix identified \([^)]*\))/g)]
        .map((m) => m[1]!)
        .filter((s) => printed.includes(s));
      expect([...new Set(documented)].sort()).toEqual([...new Set(printed)].sort());
      expect(printed).toHaveLength(6);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
