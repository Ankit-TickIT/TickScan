import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { existsSync } from 'node:fs';
import { inspect } from 'node:util';
import { afterAll, describe, expect, it } from 'vitest';
import { gitleaksToFindings } from '../src/adapters/gitleaks.js';
import { secretRows } from '../src/cli/format.js';
import { loadScans } from '../src/cli/load.js';
import { mergeFindings } from '../src/core/dedup.js';
import { ingestExitCode, warningLines, type IngestWarning } from '../src/core/ingest.js';
import { INVALID_CANARY_KEY, TEST_KEY, noKeyProvider, testKeyProvider } from './helpers/keys.js';
import { runCli } from './helpers/run-cli.js';
import { copyScansWithout } from './helpers/scans-without.js';

const dirs: string[] = [];
afterAll(() => dirs.forEach((d) => rmSync(d, { recursive: true, force: true })));
const makeDir = (files: Record<string, unknown>) => {
  const dir = mkdtempSync(join(tmpdir(), 'tickscan-report-'));
  dirs.push(dir);
  for (const [name, body] of Object.entries(files)) writeFileSync(join(dir, name), typeof body === 'string' ? body : JSON.stringify(body));
  return dir;
};

type Row = { RuleID?: string; File?: string; StartLine?: number; Secret?: string | null; Description?: string };
const row = (o: Row = {}) => ({ RuleID: 'rule-a', File: '/repo/src/a.ts', StartLine: 1, Secret: 'CANARY_RAW_SECRET_one_0001', ...o });
const rows = (rs: unknown, key = testKeyProvider()) => secretRows(mergeFindings(gitleaksToFindings(rs, 'r', undefined, key)));

const KEY_HEX = Buffer.from(TEST_KEY, 'base64url').toString('hex');
const forbidden = ['CANARY_', TEST_KEY, KEY_HEX];
const clean = (text: string) => {
  for (const bad of forbidden) expect(text).not.toContain(bad);
  expect(text).not.toMatch(/v1:[0-9a-f]{32}/); // no fingerprint
  expect(text).not.toMatch(/\b[0-9a-f]{8}\b.*keyId/);
};

describe('secretRows: every location is shown', () => {
  const shared = [
    row({ RuleID: 'aws-access-token', File: '/repo/a.ts', StartLine: 3 }),
    row({ RuleID: 'generic-api-key', File: '/repo/b.ts', StartLine: 90 }),
    row({ RuleID: 'aws-access-token', File: '/repo/a.ts', StartLine: 40 }),
  ];

  it('prints one row per location with path, line and the rule of that location', () => {
    const r = rows(shared);
    expect(r.map((x) => [x.file, x.line, x.rule])).toEqual([
      ['a.ts', 3, 'aws-access-token'],
      ['a.ts', 40, 'aws-access-token'],
      ['b.ts', 90, 'generic-api-key'],
    ]);
  });

  it('marks the locations of one secret with the same group, and leaves single locations unmarked', () => {
    const r = rows([...shared, row({ Secret: 'CANARY_RAW_SECRET_two_0002', File: '/repo/z.ts', StartLine: 5 })]);
    expect(r.map((x) => x['same secret'])).toEqual(['#1', '#1', '#1', '']);
    expect(r.map((x) => x.identity)).toEqual(['content', 'content', 'content', 'content']);
  });

  it('numbers several shared secrets separately', () => {
    const r = rows([
      row({ Secret: 'CANARY_RAW_SECRET_one_0001', File: '/repo/a.ts' }),
      row({ Secret: 'CANARY_RAW_SECRET_one_0001', File: '/repo/b.ts' }),
      row({ Secret: 'CANARY_RAW_SECRET_two_0002', File: '/repo/c.ts' }),
      row({ Secret: 'CANARY_RAW_SECRET_two_0002', File: '/repo/d.ts' }),
    ]);
    expect([...new Set(r.map((x) => x['same secret']))].sort()).toEqual(['#1', '#2']);
    expect(r.filter((x) => x['same secret'] === '#1')).toHaveLength(2);
  });

  it('does not cap the number of locations of one secret', () => {
    const many = Array.from({ length: 60 }, (_, i) => row({ File: `/repo/f${i}.ts`, StartLine: i + 1 }));
    const r = rows(many);
    expect(r).toHaveLength(60);
    expect(new Set(r.map((x) => x.file)).size).toBe(60);
  });

  it('falls back to the finding rule when a location has none, and keeps rule-less rows blank', () => {
    const finding = mergeFindings(gitleaksToFindings([row()], 'r', undefined, testKeyProvider()))[0]!;
    const noLocRule = { ...finding, locations: [{ path: 'a.ts', startLine: 1 }] };
    expect(secretRows([noLocRule])[0]!.rule).toBe('rule-a');
    expect(secretRows([{ ...noLocRule, ruleId: undefined }])[0]!.rule).toBeUndefined();
  });

  it('distinguishes content, redacted and no-secret identities in the identity column', () => {
    const r = rows([
      row({ Secret: 'REDACTED', StartLine: 1, File: '/repo/a.ts' }),
      row({ Secret: '', StartLine: 2, File: '/repo/a.ts' }),
      row({ Secret: 'CANARY_RAW_SECRET_one_0001', StartLine: 3, File: '/repo/a.ts' }),
    ], noKeyProviderFor('CANARY_RAW_SECRET_one_0001'));
    expect(r.map((x) => x.identity)).toEqual(['location (redacted)', 'location (no-secret)', 'content']);
  });
});

function noKeyProviderFor(_: string) {
  return testKeyProvider();
}

describe('secretRows: order and safety', () => {
  it('orders by severity, then repo, file and numeric line (not as text)', () => {
    const lines = [106, 14, 1, 124, 5, 21];
    const r = rows(lines.map((n) => row({ RuleID: 'generic-api-key', File: '/repo/.env', StartLine: n, Secret: 'REDACTED' })), noKeyProvider());
    expect(r.map((x) => x.line)).toEqual([1, 5, 14, 21, 106, 124]);
  });

  it('lists higher severities first', () => {
    const r = rows([row({ RuleID: 'generic-api-key', StartLine: 1, Secret: 'REDACTED' }), row({ RuleID: 'aws-access-token', StartLine: 9, Secret: 'REDACTED' })], noKeyProvider());
    expect(r.map((x) => `${x.severity}:${x.line}`)).toEqual(['high:9', 'medium:1']);
  });

  it('gives the same output for any input order', () => {
    const input = [
      row({ File: '/repo/b.ts', StartLine: 2 }),
      row({ File: '/repo/a.ts', StartLine: 9, Secret: 'CANARY_RAW_SECRET_two_0002' }),
      row({ File: '/repo/a.ts', StartLine: 1, Secret: 'REDACTED' }),
      row({ File: '/repo/c.ts', StartLine: 4, RuleID: 'aws-access-token' }),
    ];
    const expected = rows(input);
    expect(rows([...input].reverse())).toEqual(expected);
    expect(rows([input[2], input[0], input[3], input[1]])).toEqual(expected);
  });

  it('never exposes a secret, key, fingerprint, id or key id', () => {
    const r = rows([row(), row({ File: '/repo/b.ts' }), row({ Secret: 'REDACTED', StartLine: 7 })]);
    clean(JSON.stringify(r));
    clean(inspect(r, { depth: null }));
    expect(Object.keys(r[0]!).sort()).toEqual(['file', 'identity', 'line', 'repo', 'rule', 'same secret', 'severity']);
  });

  it('sanitises control characters in paths and rule ids', () => {
    const r = rows([row({ File: '/repo/a\u001b[31m.ts', RuleID: 'r\u0007x', Secret: 'REDACTED' })], noKeyProvider());
    expect(JSON.stringify(r)).not.toMatch(/\u001b|\u0007/);
  });
});

describe('location-identity warnings: loader', () => {
  it('counts redacted and no-secret findings per input, as numbers only', () => {
    const dir = makeDir({
      'gitleaks-a.json': [row({ Secret: 'REDACTED' }), row({ Secret: 'abc...', StartLine: 2 }), row({ Secret: '', StartLine: 3 }), { RuleID: 'x', File: '/repo/z', StartLine: 4 }],
    });
    const w = loadScans(dir, ['gitleaks'], { keyProvider: noKeyProvider() }).warnings;
    expect(w).toEqual([{ code: 'LOCATION_IDENTITY', tool: 'gitleaks', repo: 'a', redacted: 2, noSecret: 2 }]);
  });

  it('does not warn for content identities, empty inputs, failed inputs or OSV', () => {
    const dir = makeDir({ 'gitleaks-a.json': [row()], 'gitleaks-b.json': [], 'gitleaks-c.json': '{ bad', 'osv-a.json': '{}' });
    const r = loadScans(dir, ['osv-scanner', 'gitleaks'], { keyProvider: testKeyProvider() });
    expect(r.warnings).toEqual([]);
  });

  it('is exit-neutral: it does not change the ingestion result or exit code', () => {
    const dir = makeDir({ 'gitleaks-a.json': [row({ Secret: 'REDACTED' })] });
    const r = loadScans(dir, ['gitleaks'], { keyProvider: noKeyProvider() });
    expect(r.warnings).toHaveLength(1);
    expect(ingestExitCode(r, { allowPartial: false })).toBe(0);
  });

  it('keeps unrecognised-file warnings and adds identity warnings after them', () => {
    const dir = makeDir({ 'gitleaks-a.json': [row({ Secret: 'REDACTED' })], 'snyk-x.json': '{}' });
    const w = loadScans(dir, ['gitleaks'], { keyProvider: noKeyProvider() }).warnings;
    expect(w.map((x) => x.code)).toEqual(['UNRECOGNISED_FILE', 'LOCATION_IDENTITY']);
  });
});

describe('location-identity warnings: text', () => {
  const w = (repo: string, redacted: number, noSecret: number): IngestWarning => ({ code: 'LOCATION_IDENTITY', tool: 'gitleaks', repo, redacted, noSecret });
  const text = (...ws: IngestWarning[]) => warningLines(ws, ['gitleaks-<repo>.json']).join('\n');

  it('explains redacted only', () => {
    const t = text(w('a', 3, 0));
    expect(t).toContain('3 secret finding(s) use location-based identity (3 redacted)');
    expect(t).toContain('redacted: the scanner replaced the secret value');
    expect(t).not.toContain('no-secret');
  });

  it('explains no-secret only', () => {
    const t = text(w('a', 0, 2));
    expect(t).toContain('2 secret finding(s) use location-based identity (2 no-secret)');
    expect(t).toContain('no-secret: the scanner output has no secret value');
    expect(t).not.toContain('redacted: the scanner replaced');
    expect(t).not.toMatch(/\d+ redacted/);
  });

  it('distinguishes both reasons, in the total and per input', () => {
    const t = text(w('a', 3, 1), w('b', 0, 2));
    expect(t).toContain('6 secret finding(s) use location-based identity (3 redacted, 3 no-secret)');
    expect(t).toContain('gitleaks a: 3 redacted, 1 no-secret');
    expect(t).toContain('gitleaks b: 2 no-secret');
  });

  it('states the correlation limitation and points at the documentation', () => {
    const t = text(w('a', 1, 0));
    expect(t).toContain('cannot reliably correlate the same secret across different locations');
    expect(t).toContain('changes when the code moves');
    expect(t).toContain('docs/secret-identity.md');
  });

  it('is aggregated: one summary however many inputs, with a capped per-input list', () => {
    const many = Array.from({ length: 25 }, (_, i) => w(`repo-${String(i).padStart(2, '0')}`, 2, 1));
    const lines = warningLines(many, ['x']);
    expect(lines.filter((l) => l.includes('use location-based identity'))).toHaveLength(1);
    expect(lines.join('\n')).toContain('75 secret finding(s) use location-based identity (50 redacted, 25 no-secret)');
    expect(lines.filter((l) => /gitleaks repo-\d\d:/.test(l))).toHaveLength(10);
    expect(lines).toContain('      +15 more input(s)');
    expect(lines.filter((l) => l.includes('Warnings (these do not affect the exit code)'))).toHaveLength(1);
  });

  it('prints nothing for no warnings and sanitises repo names', () => {
    expect(warningLines([], ['x'])).toEqual([]);
    expect(text(w('bad\u001b[31mrepo', 1, 0))).not.toContain('\u001b');
  });

  it('keeps unrecognised-file lines and the expected-names hint', () => {
    const t = warningLines([{ code: 'UNRECOGNISED_FILE', file: 'trivy-x.json' }, w('a', 1, 0)], ['gitleaks-<repo>.json']).join('\n');
    expect(t).toContain('unrecognised input file ignored: trivy-x.json');
    expect(t).toContain('Expected file names: gitleaks-<repo>.json');
    expect(t).toContain('1 secret finding(s) use location-based identity');
  });
});

describe('CLI reporting', () => {
  const mixed = () => makeDir({
    'osv-demo.json': '{}',
    'gitleaks-demo.json': [
      row({ RuleID: 'aws-access-token', File: '/repo/src/a.ts', StartLine: 4 }),
      row({ RuleID: 'generic-api-key', File: '/repo/src/b.ts', StartLine: 90 }),
      row({ RuleID: 'generic-api-key', File: '/repo/src/b.ts', StartLine: 90, Secret: 'CANARY_RAW_SECRET_two_0002' }),
      row({ RuleID: 'generic-api-key', File: '/repo/.env', StartLine: 9, Secret: 'REDACTED' }),
      row({ RuleID: 'generic-api-key', File: '/repo/.env', StartLine: 10, Secret: null }),
    ],
  });

  it('secrets: shows every location with its rule, identities and both warning reasons', () => {
    const r = runCli(['secrets', mixed()]);
    expect(r.status).toBe(0);
    expect(r.stderr).toBe('');
    expect(r.stdout).toContain("'src/a.ts'");
    expect(r.stdout).toContain("'src/b.ts'");
    expect(r.stdout).toContain("'aws-access-token'");
    expect(r.stdout).toContain("'location (redacted)'");
    expect(r.stdout).toContain("'location (no-secret)'");
    expect(r.stdout).toContain("'#1'");
    expect(r.stdout).toContain('2 secret finding(s) use location-based identity (1 redacted, 1 no-secret)');
    expect(r.stdout.match(/src\/b\.ts/g)).toHaveLength(2 + 0); // shared secret's second location and the separate secret
    clean(r.out);
  });

  it('summarize: communicates the same warning and counts locations', () => {
    const r = runCli(['summarize', mixed()]);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('2 secret finding(s) use location-based identity (1 redacted, 1 no-secret)');
    expect(r.stdout).toMatch(/Secrets \(1 of 1 gitleaks inputs ingested\): 4 findings at 5 locations/);
    clean(r.out);
  });

  it('shows the warning once per command, even with many inputs', () => {
    const files: Record<string, unknown> = {};
    for (let i = 0; i < 12; i++) files[`gitleaks-r${String(i).padStart(2, '0')}.json`] = [row({ Secret: 'REDACTED', StartLine: i + 1 })];
    for (const cmd of ['secrets', 'summarize']) {
      const dir = makeDir({ ...files, ...(cmd === 'summarize' && { 'osv-r00.json': '{}' }) });
      const r = runCli([cmd, dir, '--allow-partial'], { env: { TICKSCAN_FINGERPRINT_KEY: undefined } });
      expect(r.stdout.match(/use location-based identity/g), cmd).toHaveLength(1);
      expect(r.stdout).toContain('12 secret finding(s) use location-based identity (12 redacted)');
      expect(r.stdout).toContain('+2 more input(s)');
    }
  });

  it('works without any key for redacted-only input, and still warns', () => {
    const dir = makeDir({ 'gitleaks-a.json': [row({ Secret: 'REDACTED' })] });
    const r = runCli(['secrets', dir], { env: { TICKSCAN_FINGERPRINT_KEY: undefined } });
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('1 secret finding(s) use location-based identity (1 redacted)');
  });

  it('prints no warning block when every finding has a content identity', () => {
    const r = runCli(['secrets', makeDir({ 'gitleaks-a.json': [row(), row({ Secret: 'CANARY_RAW_SECRET_two_0002', StartLine: 2 })] })]);
    expect(r.status).toBe(0);
    expect(r.stdout).not.toContain('location-based identity');
    expect(r.stdout).not.toContain('Warnings');
  });

  it('exit codes and partial-ingestion behaviour are unchanged by the warning', () => {
    const dir = makeDir({ 'gitleaks-a.json': [row({ Secret: 'REDACTED' })], 'gitleaks-b.json': '{ bad' });
    const strict = runCli(['secrets', dir]);
    expect(strict.status).toBe(2);
    expect(strict.stdout).toContain('INCOMPLETE');
    expect(strict.stdout).toContain('location-based identity');
    expect(runCli(['secrets', dir, '--allow-partial']).status).toBe(0);
  });

  it('the identity and key-failure paths never print raw secrets, keys or fingerprints', () => {
    const dir = mixed();
    const runs = [
      runCli(['secrets', dir]),
      runCli(['summarize', dir]),
      runCli(['secrets', dir], { env: { TICKSCAN_FINGERPRINT_KEY: undefined } }),
      runCli(['summarize', dir], { env: { TICKSCAN_FINGERPRINT_KEY: INVALID_CANARY_KEY } }),
    ];
    for (const r of runs) {
      clean(r.out);
      expect(r.out).not.toContain('CANARY_KEY');
    }
    expect(runs.map((r) => r.status)).toEqual([0, 0, 2, 2]);
    expect(runs[3]!.stdout).toContain('FINGERPRINT_KEY_INVALID');
  });
});

describe('real redacted corpus', () => {
  const scans = fileURLToPath(new URL('../scans', import.meta.url));
  const present = ['backend', 'frontend', 'mobile'].every((r) => existsSync(join(scans, `gitleaks-cpq-${r}.json`)));

  it.skipIf(!present)('works with no key: warning with exact counts, all locations, numeric order, exit 0', () => {
    const env = { TICKSCAN_FINGERPRINT_KEY: undefined };
    const s = runCli(['secrets', scans], { env });
    expect(s.status).toBe(0);
    expect(s.stderr).toBe('');
    expect(s.stdout).toContain('30 secret finding(s) use location-based identity (30 redacted)');
    expect(s.stdout).toContain('gitleaks cpq-backend: 21 redacted');
    expect(s.stdout).toContain('gitleaks cpq-frontend: 4 redacted');
    expect(s.stdout).toContain('gitleaks cpq-mobile: 5 redacted');
    const dataRows = s.stdout
      .split('\n')
      .filter((l) => l.includes("'location (redacted)'"))
      .map((l) => l.split('│').map((c) => c.trim().replace(/^'|'$/g, '')));
    expect(dataRows).toHaveLength(30);
    // columns: '', index, repo, severity, rule, file, line, identity, same secret, ''
    const backendEnvLines = dataRows.filter((c) => c[2] === 'cpq-backend' && c[4] === 'generic-api-key' && c[5] === '.env').map((c) => Number(c[6]));
    expect(backendEnvLines.length).toBeGreaterThan(5);
    expect(backendEnvLines).toEqual([...backendEnvLines].sort((a, b) => a - b));
    const osvOnly = copyScansWithout(scans, 'trivy');
    const m = runCli(['summarize', osvOnly], { env });
    rmSync(osvOnly, { recursive: true, force: true });
    expect(m.status).toBe(0);
    expect(m.stdout).toContain('Secrets (3 of 3 gitleaks inputs ingested): 30 findings {');
    expect(m.stdout).not.toContain('findings at');
    expect(m.stdout).toContain('612 findings -> 546 unique issues');
  });
});
