import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { inspect } from 'node:util';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { gitleaksToFindings } from '../src/adapters/gitleaks.js';
import { osvToFindings } from '../src/adapters/osv.js';
import { mergeFindings } from '../src/core/dedup.js';
import { runCli } from './helpers/run-cli.js';
import { testKeyProvider } from './helpers/keys.js';

const CANARY = 'CANARY_';
const canaryRows = JSON.parse(
  readFileSync(new URL('./fixtures/gitleaks-canary.json', import.meta.url), 'utf8'),
) as unknown[];

function errorText(fn: () => unknown): string {
  try {
    fn();
  } catch (e) {
    const err = e as Error;
    return `${err.message}\n${err.stack ?? ''}\n${inspect(err, { depth: null })}`;
  }
  return '';
}

describe('secret canaries: adapter and merge output', () => {
  const findings = gitleaksToFindings(canaryRows, 'repo-a', undefined, testKeyProvider());
  it('produces findings but no canary text', () => {
    expect(findings.length).toBe(2);
    expect(JSON.stringify(findings)).not.toContain(CANARY);
    expect(inspect(findings, { depth: null })).not.toContain(CANARY);
  });
  it('merged findings carry no canary text', () => {
    const merged = mergeFindings([...findings, ...gitleaksToFindings(canaryRows, 'repo-a', undefined, testKeyProvider())]);
    expect(merged.length).toBe(2);
    expect(JSON.stringify(merged)).not.toContain(CANARY);
  });
});

describe('secret canaries: CLI output', () => {
  let dir: string;
  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), 'tickscan-canary-'));
    writeFileSync(join(dir, 'gitleaks-repo-a.json'), JSON.stringify(canaryRows));
  });
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  // summarize expects OSV too, so a gitleaks-only directory is a partial ingestion (exit 2).
  it('summarize prints findings without canary text', () => {
    const { out, status } = runCli(['summarize', dir]);
    expect(status).toBe(2);
    expect(out).toContain('aws-access-token');
    expect(out).toContain('INCOMPLETE');
    expect(out).not.toContain(CANARY);
  });
  // secrets expects only gitleaks, so the same directory is complete.
  it('secrets prints findings without canary text', () => {
    const { out, status } = runCli(['secrets', dir]);
    expect(status).toBe(0);
    expect(out).toContain('aws-access-token');
    expect(out).not.toContain(CANARY);
  });
});

describe('secret canaries: error messages', () => {
  const corrupt: Array<[string, string]> = [
    ['not JSON at all', 'CANARY_RAW_not_json'],
    ['truncated mid-secret', '[{"RuleID":"x","File":"/repo/a","StartLine":1,"Secret":"CANARY_TRUNC_abc'],
    ['bad token after a secret', '[{"Secret":"CANARY_BAD_def"} CANARY_AFTER]'],
    ['bad token at start with long prefix', 'CANARY_PREFIX_abcdefghijklmnop "Secret":"CANARY_LONG"'],
    ['empty file', ''],
  ];

  describe('CLI loader on corrupt gitleaks input', () => {
    let dir: string;
    beforeAll(() => {
      dir = mkdtempSync(join(tmpdir(), 'tickscan-canary-err-'));
    });
    afterAll(() => rmSync(dir, { recursive: true, force: true }));

    it.each(corrupt)('%s', (_label, body) => {
      writeFileSync(join(dir, 'gitleaks-bad.json'), body);
      for (const cmd of ['summarize', 'secrets']) {
        const { out, status } = runCli([cmd, dir]);
        expect(out).not.toContain(CANARY);
        expect(out).toContain('gitleaks-bad.json');
        expect(out).toContain('INVALID_JSON');
        expect(status).toBe(2);
      }
    });

    it('wrong-shaped input with canary values and keys fails with schema paths only', () => {
      writeFileSync(
        join(dir, 'gitleaks-bad.json'),
        JSON.stringify([{ CANARY_KEY: 'CANARY_VAL', RuleID: { v: 'CANARY_RULE' }, File: 'CANARY_FILE', StartLine: 'CANARY_LINE' }]),
      );
      for (const cmd of ['summarize', 'secrets']) {
        const { out, status } = runCli([cmd, dir]);
        expect(out).not.toContain(CANARY);
        expect(out).toContain('INVALID_SHAPE');
        expect(status).toBe(2);
      }
    });

    it('unreadable input (a directory in its place) fails without leaking', () => {
      rmSync(join(dir, 'gitleaks-bad.json'), { force: true });
      mkdirSync(join(dir, 'gitleaks-bad.json'));
      const { out, status } = runCli(['secrets', dir]);
      expect(out).toContain('UNREADABLE');
      expect(out).toContain('EISDIR');
      expect(out).not.toContain(CANARY);
      expect(status).toBe(2);
      rmSync(join(dir, 'gitleaks-bad.json'), { recursive: true, force: true });
    });

    it('corrupt osv input is reported by summarize without leaking', () => {
      writeFileSync(join(dir, 'osv-bad.json'), 'CANARY_OSV_raw {');
      const { out, status } = runCli(['summarize', dir]);
      expect(out).not.toContain(CANARY);
      expect(out).toContain('osv-bad.json');
      expect(status).toBe(2);
    });

    it('secrets never reads or mentions osv input', () => {
      const { out } = runCli(['secrets', dir]);
      expect(out).not.toContain('osv-bad.json');
      expect(out).not.toContain(CANARY);
    });
  });

  describe('adapter validation errors', () => {
    const wrongShapes: Array<[string, unknown]> = [
      ['StartLine is a string holding a secret', [{ RuleID: 'x', File: '/repo/a', StartLine: 'CANARY_LINE_1', Secret: 'CANARY_S' }]],
      ['RuleID is an object holding a secret', [{ RuleID: { v: 'CANARY_RULE_2' }, File: '/repo/a', StartLine: 1 }]],
      ['File is an array holding a secret', [{ RuleID: 'x', File: ['CANARY_FILE_3'], StartLine: 1 }]],
      ['top-level is an object, not an array', { Secret: 'CANARY_TOP_4' }],
      ['row is a string', ['CANARY_ROW_5']],
    ];
    it.each(wrongShapes)('gitleaks: %s', (_label, raw) => {
      const text = errorText(() => gitleaksToFindings(raw, 'x'));
      expect(text).not.toBe('');
      expect(text).not.toContain(CANARY);
    });
    it('osv: a secret-bearing wrong shape does not leak', () => {
      const text = errorText(() => osvToFindings({ results: [{ source: { path: 'CANARY_OSV_6' } , packages: 'CANARY_OSV_7' }] }, 'x'));
      expect(text).not.toBe('');
      expect(text).not.toContain(CANARY);
    });
  });
});

describe('secret canaries: input hygiene paths', () => {
  let dir: string;
  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), 'tickscan-canary-hygiene-'));
    const rows = JSON.stringify(canaryRows);
    writeFileSync(join(dir, 'gitleaks-ok.json'), rows);
    writeFileSync(join(dir, 'gitleaks-bad id.json'), rows); // invalid repo id: must not be parsed
    writeFileSync(join(dir, 'gitleaks-.json'), rows);
    writeFileSync(join(dir, 'trivy-x.json'), 'CANARY_UNRECOGNISED'); // unrecognised: must not be opened
    writeFileSync(join(dir, 'OSV-x.json'), rows);
    writeFileSync(join(dir, 'x.sarif'), 'CANARY_SARIF');
  });
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  it.each(['summarize', 'secrets'])('%s output contains no canary and reports the hygiene problems', (cmd) => {
    const { out, status } = runCli([cmd, dir]);
    expect(out).not.toContain(CANARY);
    expect(out).toContain('INVALID_REPO_ID');
    expect(out).toContain('(empty)');
    expect(out).toContain('trivy-x.json');
    expect(status).toBe(2);
  });
});
