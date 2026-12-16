import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { inspect } from 'node:util';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { gitleaksToFindings } from '../src/adapters/gitleaks.js';
import { osvToFindings } from '../src/adapters/osv.js';
import { mergeFindings } from '../src/core/dedup.js';

const CANARY = 'CANARY_';
const CLI = fileURLToPath(new URL('../src/cli/index.ts', import.meta.url));
const ROOT = fileURLToPath(new URL('..', import.meta.url));
const canaryRows = JSON.parse(
  readFileSync(new URL('./fixtures/gitleaks-canary.json', import.meta.url), 'utf8'),
) as unknown[];

function runCli(dir: string, cmd: 'summarize' | 'secrets') {
  const r = spawnSync(process.execPath, ['--import', 'tsx', CLI, cmd, dir], {
    cwd: ROOT,
    encoding: 'utf8',
    env: { ...process.env, NO_COLOR: '1' },
  });
  return { out: `${r.stdout}\n${r.stderr}`, status: r.status };
}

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
  const findings = gitleaksToFindings(canaryRows, 'repo-a');
  it('produces findings but no canary text', () => {
    expect(findings.length).toBe(2);
    expect(JSON.stringify(findings)).not.toContain(CANARY);
    expect(inspect(findings, { depth: null })).not.toContain(CANARY);
  });
  it('merged findings carry no canary text', () => {
    const merged = mergeFindings([...findings, ...gitleaksToFindings(canaryRows, 'repo-a')]);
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

  it('summarize prints findings without canary text', () => {
    const { out, status } = runCli(dir, 'summarize');
    expect(status).toBe(0);
    expect(out).toContain('aws-access-token');
    expect(out).not.toContain(CANARY);
  });
  it('secrets prints findings without canary text', () => {
    const { out, status } = runCli(dir, 'secrets');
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
      const { out } = runCli(dir, 'summarize');
      expect(out).not.toContain(CANARY);
      expect(out).toContain('gitleaks-bad.json');
      expect(out).toContain('invalid JSON');
    });

    it('also holds for corrupt osv input', () => {
      rmSync(join(dir, 'gitleaks-bad.json'), { force: true });
      writeFileSync(join(dir, 'osv-bad.json'), 'CANARY_OSV_raw {');
      const { out } = runCli(dir, 'summarize');
      expect(out).not.toContain(CANARY);
      expect(out).toContain('osv-bad.json');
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
