import { createHmac } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { inspect } from 'node:util';
import { afterAll, describe, expect, it, vi } from 'vitest';
import { gitleaksToFindings } from '../src/adapters/gitleaks.js';
import { osvToFindings } from '../src/adapters/osv.js';
import { SCANNERS } from '../src/adapters/registry.js';
import { loadScans } from '../src/cli/load.js';
import { mergeFindings } from '../src/core/dedup.js';
import { FingerprintError, KEY_ENV, createKeyProvider, type KeyProvider } from '../src/core/fingerprint.js';
import { describeIngest, ingestExitCode, summarizeIngestion } from '../src/core/ingest.js';
import { escapeKeyPart } from '../src/core/util.js';
import { INVALID_CANARY_KEY, OTHER_TEST_KEY, TEST_KEY, noKeyProvider, testKeyProvider } from './helpers/keys.js';
import { runCli } from './helpers/run-cli.js';

const fixture = (name: string) => JSON.parse(readFileSync(new URL(`./fixtures/${name}`, import.meta.url), 'utf8')) as unknown[];
const redactedRows = fixture('gitleaks-redacted.json');
const canaryRows = fixture('gitleaks-canary.json');

const dirs: string[] = [];
afterAll(() => dirs.forEach((d) => rmSync(d, { recursive: true, force: true })));
const makeDir = (files: Record<string, unknown>) => {
  const dir = mkdtempSync(join(tmpdir(), 'tickscan-gl-'));
  dirs.push(dir);
  for (const [name, body] of Object.entries(files)) writeFileSync(join(dir, name), typeof body === 'string' ? body : JSON.stringify(body));
  return dir;
};

type Row = { RuleID?: string; File?: string; StartLine?: number; Secret?: string | null; Match?: string; Description?: string };
const row = (o: Row = {}) => ({ RuleID: 'rule-a', File: '/repo/src/a.ts', StartLine: 1, Secret: 'raw-secret-value-1', ...o });
const parse = (rows: unknown, provider: KeyProvider = testKeyProvider()) => gitleaksToFindings(rows, 'r', undefined, provider);

// Independent of src/core/fingerprint.ts: the documented construction, computed directly.
const expectedFingerprint = (secret: string, key = TEST_KEY) =>
  `v1:${createHmac('sha256', Buffer.from(key, 'base64url')).update(`tickscan/secret/v1\0${secret}`, 'utf8').digest('hex').slice(0, 32)}`;

// A provider that records how often it is asked, and what it returns.
const spyProvider = (inner: KeyProvider = testKeyProvider()) => {
  const fn = vi.fn(inner);
  return fn as unknown as KeyProvider & { mock: { calls: unknown[] } };
};

describe('content identity (usable secret)', () => {
  it('uses the canonical key secret|v1:<hmac>, the documented HMAC, and the key id', () => {
    const [f] = parse([row()]);
    const fp = expectedFingerprint('raw-secret-value-1');
    expect(f!.key).toBe(`secret|${fp}`);
    expect(f!.identity).toEqual({ kind: 'content', fingerprint: fp, keyId: testKeyProvider()().keyId });
    expect(f!.id).toMatch(/^secret-[0-9a-f]{10}$/);
  });

  it('1. the same raw secret under different rules has the same fingerprint and key', () => {
    const [a, b] = parse([row({ RuleID: 'aws-access-token', File: '/repo/a.ts' }), row({ RuleID: 'generic-api-key', File: '/repo/b.ts' })]);
    expect(a!.identity).toEqual(b!.identity);
    expect(a!.key).toBe(b!.key);
    expect(a!.ruleId).toBe('aws-access-token');
    expect(b!.ruleId).toBe('generic-api-key');
  });

  it('2. the same secret at several locations is one logical finding with every location kept', () => {
    const merged = mergeFindings(parse([
      row({ RuleID: 'aws-access-token', File: '/repo/a.ts', StartLine: 3 }),
      row({ RuleID: 'generic-api-key', File: '/repo/b.ts', StartLine: 9 }),
      row({ RuleID: 'aws-access-token', File: '/repo/a.ts', StartLine: 40 }), // moved lines
    ]));
    expect(merged).toHaveLength(1);
    expect(merged[0]!.locations).toEqual([
      { path: 'a.ts', startLine: 3, ruleId: 'aws-access-token' },
      { path: 'a.ts', startLine: 40, ruleId: 'aws-access-token' },
      { path: 'b.ts', startLine: 9, ruleId: 'generic-api-key' },
    ]);
    expect(merged[0]!.ruleId).toBe('aws-access-token'); // smallest rule, for display
  });

  it('the same secret on another line keeps the same key and id', () => {
    const [a] = parse([row({ StartLine: 3 })]);
    const [b] = parse([row({ StartLine: 300, File: '/repo/elsewhere.ts' })]);
    expect(a!.key).toBe(b!.key);
    expect(a!.id).toBe(b!.id);
  });

  it('3. different secrets at the same path, rule and line stay separate', () => {
    const merged = mergeFindings(parse([row({ Secret: 'secret-number-one' }), row({ Secret: 'secret-number-two' })]));
    expect(merged).toHaveLength(2);
    expect(new Set(merged.map((f) => f.key)).size).toBe(2);
    expect(new Set(merged.map((f) => f.id)).size).toBe(2);
  });

  it('the same secret in two repositories has the same key but a repository-specific id', () => {
    const [a] = gitleaksToFindings([row()], 'repo-one', undefined, testKeyProvider());
    const [b] = gitleaksToFindings([row()], 'repo-two', undefined, testKeyProvider());
    expect(a!.key).toBe(b!.key);
    expect(a!.id).not.toBe(b!.id);
    const [c] = gitleaksToFindings([row({ Secret: 'REDACTED' })], 'repo-one', undefined, noKeyProvider());
    const [d] = gitleaksToFindings([row({ Secret: 'REDACTED' })], 'repo-two', undefined, noKeyProvider());
    expect(c!.key).toBe(d!.key);
    expect(c!.id).not.toBe(d!.id);
  });

  it('4. different secrets give different fingerprints, deterministically', () => {
    const fps = parse([row({ Secret: 'secret-number-one' }), row({ Secret: 'secret-number-two' }), row({ Secret: 'secret-number-one' })]).map((f) => (f.identity as { fingerprint: string }).fingerprint);
    expect(fps[0]).not.toBe(fps[1]);
    expect(fps[0]).toBe(fps[2]);
    expect(fps[0]).toBe(expectedFingerprint('secret-number-one'));
  });

  it('a different key gives different fingerprints and a different key id', () => {
    const [a] = parse([row()], testKeyProvider(TEST_KEY));
    const [b] = parse([row()], testKeyProvider(OTHER_TEST_KEY));
    expect(a!.key).not.toBe(b!.key);
    expect((a!.identity as { keyId: string }).keyId).not.toBe((b!.identity as { keyId: string }).keyId);
  });

  it('12. keeps the existing Gitleaks metadata, source and location evidence', () => {
    const [aws, generic] = parse([
      row({ RuleID: 'aws-access-token', Description: 'AWS Access Key', File: '/repo/src/config/mail.ts', StartLine: 12 }),
      row({ RuleID: 'generic-api-key', Secret: 'another-raw-secret', File: '/repo/tests/data.ts', StartLine: 3 }),
    ]);
    expect(aws).toMatchObject({
      repo: 'r', category: 'secret', title: 'AWS Access Key', severity: 'high', confidence: 'medium', ruleId: 'aws-access-token',
      locations: [{ path: 'src/config/mail.ts', startLine: 12, ruleId: 'aws-access-token' }],
      sources: [{ tool: 'gitleaks' }],
    });
    expect(generic).toMatchObject({ title: 'generic-api-key', severity: 'medium', confidence: 'low', locations: [{ path: 'tests/data.ts', startLine: 3 }] });
  });

  it('passes the tool version through to the source', () => {
    expect(gitleaksToFindings([row()], 'r', '8.21.0', testKeyProvider())[0]!.sources).toEqual([{ tool: 'gitleaks', toolVersion: '8.21.0' }]);
  });

  it('treats a value that merely contains the word "redacted" as a real secret (no broad substring rule)', () => {
    const [f] = parse([row({ Secret: 'my-redacted-token-9f8e7d' })]);
    expect(f!.identity!.kind).toBe('content');
    expect(() => parse([row({ Secret: 'my-redacted-token-9f8e7d' })], noKeyProvider())).toThrow(FingerprintError);
  });
});

describe('location identity (unusable secret)', () => {
  const noKey = spyProvider(noKeyProvider());

  it.each([
    ['5. exact REDACTED', 'REDACTED', 'redacted'],
    ['6. partial redaction ending in "..."', 'FAKE-PREFIX...', 'redacted'],
    ['7. empty Secret', '', 'no-secret'],
    ['7. whitespace-only Secret', '  \t', 'no-secret'],
    ['7. null Secret', null, 'no-secret'],
    ['8. repeated-character mask', '********', 'redacted'],
    ['8. single repeated letter', 'xxxxxxxx', 'redacted'],
  ])('%s uses location identity and never asks for a key', (_label, secret, reason) => {
    const provider = spyProvider(noKeyProvider());
    const [f] = parse([row({ Secret: secret })], provider);
    expect(f!.identity).toEqual({ kind: 'location', reason });
    expect(f!.key).toBe('secret-loc|rule-a|src/a.ts|1');
    expect(provider.mock.calls).toHaveLength(0);
  });

  it('7. a missing Secret field (older Gitleaks format) is no-secret location identity', () => {
    const { Secret: _drop, ...without } = row();
    const [f] = parse([without], noKeyProvider());
    expect(f!.identity).toEqual({ kind: 'location', reason: 'no-secret' });
  });

  it('uses the escaped key format secret-loc|<rule>|<path>|<line>', () => {
    const [f] = parse([row({ Secret: 'REDACTED', RuleID: 'a|b%c', File: '/repo/we|rd/x%y.env', StartLine: 7 })], noKeyProvider());
    expect(f!.key).toBe(['secret-loc', 'a|b%c', 'we|rd/x%y.env', '7'].map(escapeKeyPart).join('|'));
    expect(f!.key).toBe('secret-loc|a%7Cb%25c|we%7Crd/x%25y.env|7');
    expect(f!.key.split('|')).toHaveLength(4);
  });

  it('is deterministic, and never hashes the literal REDACTED', () => {
    const a = parse(redactedRows, noKeyProvider());
    const b = parse(redactedRows, noKeyProvider());
    expect(a).toEqual(b);
    const hashed = [expectedFingerprint('REDACTED'), expectedFingerprint('REDACTED', OTHER_TEST_KEY)];
    expect(JSON.stringify(a)).not.toContain(hashed[0]!.slice(3));
    expect(a.every((f) => f.identity!.kind === 'location')).toBe(true);
    expect(a.every((f) => !JSON.stringify(f).includes('v1:'))).toBe(true);
  });

  it('keeps distinct locations distinct and does not merge a redacted rule at different lines', () => {
    const merged = mergeFindings(parse(redactedRows, noKeyProvider()));
    expect(merged).toHaveLength(redactedRows.length);
    expect(new Set(merged.map((f) => f.key)).size).toBe(redactedRows.length);
    expect(new Set(merged.map((f) => f.id)).size).toBe(redactedRows.length);
  });

  it('keeps the same location from merging across different rules', () => {
    const merged = mergeFindings(parse([row({ Secret: 'REDACTED', RuleID: 'rule-a' }), row({ Secret: 'REDACTED', RuleID: 'rule-b' })], noKeyProvider()));
    expect(merged).toHaveLength(2);
  });

  it('redacted and unredacted findings in one file get different identity kinds and never merge', () => {
    const merged = mergeFindings(parse([row({ Secret: 'REDACTED' }), row({ Secret: 'raw-secret-value-1' })]));
    expect(merged.map((f) => f.identity!.kind).sort()).toEqual(['content', 'location']);
  });

  it('every unusable form works without any key, in one file', () => {
    const findings = parse(redactedRows, noKey);
    expect(findings).toHaveLength(redactedRows.length);
    expect(noKey.mock.calls).toHaveLength(0);
  });
});

describe('fail closed on keys', () => {
  it('9. a usable secret without a key throws the missing-key error, with no fallback finding', () => {
    let error: unknown;
    try {
      parse([row()], noKeyProvider());
    } catch (e) {
      error = e;
    }
    expect(error).toBeInstanceOf(FingerprintError);
    expect((error as FingerprintError).code).toBe('FINGERPRINT_KEY_MISSING');
    expect((error as FingerprintError).message).toContain('tickscan keygen');
  });

  it('10. an invalid configured key throws the invalid-key error and never falls back', () => {
    for (const bad of ['', 'short', 'CANARY_KEY_not_a_key_but_long_enough_0123456789abcdef', Buffer.alloc(32, 9).toString('base64url')]) {
      const provider = testKeyProvider(bad);
      let error: unknown;
      try {
        parse([row()], provider);
      } catch (e) {
        error = e;
      }
      expect(error, bad).toBeInstanceOf(FingerprintError);
      expect((error as FingerprintError).code).toBe('FINGERPRINT_KEY_INVALID');
    }
  });

  it('one usable secret among redacted rows fails the whole parse, producing no partial findings', () => {
    expect(() => parse([row({ Secret: 'REDACTED' }), row({ Secret: 'raw-secret-value-1', StartLine: 2 })], noKeyProvider())).toThrow(FingerprintError);
  });

  it('resolves the key once per run, however many usable secrets and inputs there are', () => {
    let reads = 0;
    const env = new Proxy({ [KEY_ENV]: TEST_KEY } as NodeJS.ProcessEnv, {
      get(target, prop, receiver) {
        if (prop === KEY_ENV) reads++;
        return Reflect.get(target, prop, receiver);
      },
    });
    const dir = makeDir({
      'gitleaks-a.json': [row({ Secret: 'secret-number-one' }), row({ Secret: 'secret-number-two', StartLine: 2 })],
      'gitleaks-b.json': [row({ Secret: 'secret-number-three' })],
    });
    const report = loadScans(dir, ['gitleaks'], { keyProvider: createKeyProvider({ env, homeDir: '/nonexistent-tickscan-test-home' }) });
    expect(report.results.every((r) => r.status === 'success')).toBe(true);
    expect(reads).toBe(1);
  });

  it('a wrong-typed Secret is an INVALID_SHAPE-style schema error, not a key error', () => {
    expect(() => parse([row({ Secret: 12345 as unknown as string })], noKeyProvider())).toThrow(/invalid_type|expected string/i);
  });
});

describe('loader and registry plumbing', () => {
  it('ingestion: a usable secret with no key is a failed input with a safe, actionable detail', () => {
    const dir = makeDir({ 'gitleaks-a.json': [row()] });
    const r = loadScans(dir, ['gitleaks'], { keyProvider: noKeyProvider() });
    const res = r.results[0]!;
    expect(res).toMatchObject({ status: 'failed', findings: [], error: { code: 'FINGERPRINT_KEY_MISSING' } });
    expect(res.findingCount).toBeUndefined();
    expect(describeIngest(res)).toBe(`failed: FINGERPRINT_KEY_MISSING (set ${KEY_ENV} or TICKSCAN_FINGERPRINT_KEY_FILE, or run tickscan keygen)`);
    expect(summarizeIngestion(r)).toMatchObject({ usable: false, failed: 1 });
    expect(ingestExitCode(r, { allowPartial: true })).toBe(2);
  });

  it('ingestion: an invalid key is reported by source and reason only', () => {
    const dir = makeDir({ 'gitleaks-a.json': [row()] });
    const res = loadScans(dir, ['gitleaks'], { keyProvider: testKeyProvider('CANARY_KEY_short') }).results[0]!;
    expect(res.error).toEqual({ code: 'FINGERPRINT_KEY_INVALID', detail: `${KEY_ENV}: too-short` });
    expect(JSON.stringify(res)).not.toContain('CANARY_');
  });

  it('14. redacted-only repos succeed without a key while a repo with a usable secret fails; other statuses are unchanged', () => {
    const dir = makeDir({
      'gitleaks-redacted.json': redactedRows,
      'gitleaks-raw.json': [row()],
      'gitleaks-empty.json': [],
      'gitleaks-bad.json': '{ not json',
    });
    const r = loadScans(dir, ['gitleaks'], { keyProvider: noKeyProvider() });
    const byRepo = Object.fromEntries(r.results.map((x) => [x.repo, x]));
    expect(byRepo.redacted).toMatchObject({ status: 'success', findingCount: redactedRows.length });
    expect(byRepo.empty).toMatchObject({ status: 'success', findingCount: 0 });
    expect(byRepo.raw!.error?.code).toBe('FINGERPRINT_KEY_MISSING');
    expect(byRepo.bad!.error?.code).toBe('INVALID_JSON');
    expect(summarizeIngestion(r)).toMatchObject({ success: 2, failed: 2, usable: true, complete: false });
    expect(ingestExitCode(r, { allowPartial: false })).toBe(2);
    expect(ingestExitCode(r, { allowPartial: true })).toBe(0);
  });

  it('a missing gitleaks input is still reported as missing, not as a key problem', () => {
    const dir = makeDir({ 'osv-a.json': '{}' });
    const r = loadScans(dir, ['osv-scanner', 'gitleaks'], { keyProvider: noKeyProvider() });
    expect(r.results.map((x) => `${x.tool}:${x.status}`)).toEqual(['osv-scanner:success', 'gitleaks:missing']);
  });

  it('the key is resolved lazily: not at all for OSV-only or redacted-only runs', () => {
    const provider = spyProvider(noKeyProvider());
    loadScans(makeDir({ 'osv-a.json': '{}', 'gitleaks-a.json': redactedRows }), ['osv-scanner', 'gitleaks'], { keyProvider: provider });
    expect(provider.mock.calls).toHaveLength(0);
  });

  it('with no provider given, loadScans reads the environment and is not influenced by other calls', () => {
    const dir = makeDir({ 'gitleaks-a.json': [row()] });
    const before = process.env[KEY_ENV];
    try {
      process.env[KEY_ENV] = TEST_KEY;
      expect(loadScans(dir, ['gitleaks']).results[0]!.status).toBe('success');
      delete process.env[KEY_ENV];
      process.env.TICKSCAN_FINGERPRINT_KEY_FILE = join(dir, 'does-not-exist');
      expect(loadScans(dir, ['gitleaks']).results[0]!.error?.code).toBe('FINGERPRINT_KEY_INVALID');
    } finally {
      delete process.env.TICKSCAN_FINGERPRINT_KEY_FILE;
      if (before === undefined) delete process.env[KEY_ENV];
      else process.env[KEY_ENV] = before;
    }
  });

  it('13. the OSV parser ignores the context and its output is unchanged', () => {
    const osv = JSON.parse(readFileSync(new URL('./fixtures/osv-sample.json', import.meta.url), 'utf8'));
    const provider = spyProvider(noKeyProvider());
    const viaRegistry = SCANNERS['osv-scanner'].parse(osv, 'repo-a', { keyProvider: provider });
    expect(viaRegistry).toEqual(osvToFindings(osv, 'repo-a'));
    expect(provider.mock.calls).toHaveLength(0);
    expect(viaRegistry.map((f) => f.key)).toEqual([
      'sca|npm|examplelib|1.2.3|GHSA-aaaa-bbbb-cccc',
      'sca|npm|devtool|0.1.0|GHSA-dddd-eeee-ffff',
      'sca|npm|noscore|2.0.0|GHSA-gggg-hhhh-iiii',
    ]);
    expect(viaRegistry.every((f) => f.identity === undefined)).toBe(true);
  });
});

describe('CLI: key handling', () => {
  const secretsDir = () => makeDir({ 'gitleaks-a.json': [row()], 'osv-a.json': '{}' });

  it('a usable secret with no key: input fails, exit 2, actionable message that names keygen', () => {
    const r = runCli(['secrets', secretsDir()], { env: { TICKSCAN_FINGERPRINT_KEY: undefined } });
    expect(r.status).toBe(2);
    expect(r.stdout).toContain('FINGERPRINT_KEY_MISSING');
    expect(r.stdout).toContain(KEY_ENV);
    expect(r.stdout).toContain('NO RESULTS');
    expect(r.stdout).toContain('tickscan keygen');
    expect(r.stderr).toContain('no scanner results ingested');
  });

  it('with the key set the same input succeeds', () => {
    const r = runCli(['secrets', secretsDir()]);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('rule-a');
  });

  it('an invalid key fails the input, exit 2', () => {
    const r = runCli(['secrets', secretsDir()], { env: { TICKSCAN_FINGERPRINT_KEY: 'CANARY_KEY_too_short' } });
    expect(r.status).toBe(2);
    expect(r.stdout).toContain('FINGERPRINT_KEY_INVALID');
    expect(r.stdout).toContain(`${KEY_ENV}: too-short`);
    expect(r.out).not.toContain('CANARY_KEY');
  });

  it('a key file variable pointing at a missing file is invalid, never silently ignored', () => {
    const r = runCli(['secrets', secretsDir()], { env: { TICKSCAN_FINGERPRINT_KEY: undefined, TICKSCAN_FINGERPRINT_KEY_FILE: '/nonexistent/key' } });
    expect(r.status).toBe(2);
    expect(r.stdout).toContain('FINGERPRINT_KEY_INVALID');
    expect(r.stdout).toContain('TICKSCAN_FINGERPRINT_KEY_FILE: not-found');
  });

  it('redacted-only input works with no key at all (exit 0)', () => {
    for (const cmd of ['secrets', 'summarize']) {
      const dir = makeDir({ 'gitleaks-a.json': redactedRows, 'osv-a.json': '{}' });
      const r = runCli([cmd, dir], { env: { TICKSCAN_FINGERPRINT_KEY: undefined } });
      expect(r.status, cmd).toBe(0);
      expect(r.stderr).toBe('');
    }
  });

  it('--allow-partial changes only the exit code for a key failure next to a good input', () => {
    const dir = makeDir({ 'gitleaks-a.json': [row()], 'gitleaks-b.json': redactedRows });
    const env = { TICKSCAN_FINGERPRINT_KEY: undefined };
    expect(runCli(['secrets', dir], { env }).status).toBe(2);
    const p = runCli(['secrets', dir, '--allow-partial'], { env });
    expect(p.status).toBe(0);
    expect(p.stdout).toContain('INCOMPLETE');
    expect(p.stdout).toContain('FINGERPRINT_KEY_MISSING');
  });
});

describe('11. canary: raw secrets and key material never appear', () => {
  const KEY_HEX = Buffer.from(TEST_KEY, 'base64url').toString('hex');
  const forbidden = ['CANARY_', TEST_KEY, KEY_HEX];
  const clean = (text: string) => {
    for (const bad of forbidden) expect(text).not.toContain(bad);
  };
  const fingerprintsOf = (text: string) => text.match(/v1:[0-9a-f]{32}/g) ?? [];

  it('adapter output, keys, ids, merged output, inspect and JSON', () => {
    const findings = parse(canaryRows);
    const merged = mergeFindings(findings);
    for (const value of [findings, merged]) {
      clean(JSON.stringify(value));
      clean(inspect(value, { depth: null }));
    }
    for (const f of findings) {
      clean(f.id);
      clean(f.key);
      expect(f.key).toMatch(/^secret\|v1:[0-9a-f]{32}$/);
    }
  });

  it('errors for a missing key, an invalid key and a bad shape', () => {
    const texts: string[] = [];
    const codes: string[] = [];
    for (const provider of [noKeyProvider(), testKeyProvider(INVALID_CANARY_KEY)]) {
      try {
        parse(canaryRows, provider);
      } catch (e) {
        const err = e as FingerprintError;
        codes.push(err.code);
        texts.push(err.message, err.stack ?? '', inspect(err, { depth: null }), JSON.stringify(err));
      }
    }
    // Both error paths must really fire; otherwise this test would pass without checking anything.
    expect(codes).toEqual(['FINGERPRINT_KEY_MISSING', 'FINGERPRINT_KEY_INVALID']);
    texts.forEach(clean);
    texts.forEach((t) => expect(t).not.toContain('CANARY_KEY'));
  });

  it('loader results and diagnostics', () => {
    const dir = makeDir({ 'gitleaks-ok.json': canaryRows, 'gitleaks-nokey.json': canaryRows });
    const ok = loadScans(dir, ['gitleaks'], { keyProvider: testKeyProvider() });
    const bad = loadScans(dir, ['gitleaks'], { keyProvider: testKeyProvider(INVALID_CANARY_KEY) });
    expect(ok.results.every((r) => r.status === 'success')).toBe(true);
    expect(bad.results.map((r) => r.error?.code)).toEqual(['FINGERPRINT_KEY_INVALID', 'FINGERPRINT_KEY_INVALID']);
    for (const report of [ok, bad]) {
      clean(JSON.stringify(report));
      clean(inspect(report, { depth: null }));
      for (const r of report.results) clean(describeIngest(r));
    }
  });

  it('CLI stdout and stderr, in success and failure, and no fingerprint is printed', () => {
    const dir = makeDir({ 'gitleaks-ok.json': canaryRows, 'osv-ok.json': '{}' });
    const runs = [
      runCli(['secrets', dir]),
      runCli(['summarize', dir]),
      runCli(['secrets', dir], { env: { TICKSCAN_FINGERPRINT_KEY: undefined } }),
      runCli(['summarize', dir], { env: { TICKSCAN_FINGERPRINT_KEY: INVALID_CANARY_KEY } }),
    ];
    for (const r of runs) {
      clean(r.out);
      expect(fingerprintsOf(r.out)).toEqual([]);
    }
    expect(runs.map((r) => r.status)).toEqual([0, 0, 2, 2]);
    expect(runs[2]!.stdout).toContain('FINGERPRINT_KEY_MISSING');
    expect(runs[3]!.stdout).toContain('FINGERPRINT_KEY_INVALID');
    expect(runs[3]!.out).not.toContain('CANARY_KEY');
  });

  it('an unusable-secret canary in Secret and Match never surfaces either', () => {
    const rows = [row({ Secret: 'CANARY_SHORT...', Match: 'CANARY_MATCH_x=CANARY_SHORT...' })];
    const findings = parse(rows, noKeyProvider());
    clean(JSON.stringify(findings));
    expect(findings[0]!.identity).toEqual({ kind: 'location', reason: 'redacted' });
  });
});

describe('15. the real redacted corpus', () => {
  const scans = fileURLToPath(new URL('../scans', import.meta.url));
  const present = ['backend', 'frontend', 'mobile'].every((r) => existsSync(join(scans, `gitleaks-cpq-${r}.json`)));

  it.skipIf(!present)('stays usable without a key: 30 findings, all location identity, none merged', () => {
    const provider = spyProvider(noKeyProvider());
    const report = loadScans(scans, ['gitleaks'], { keyProvider: provider });
    expect(report.results.map((r) => `${r.repo}:${r.status}:${r.findingCount}`)).toEqual([
      'cpq-backend:success:21',
      'cpq-frontend:success:4',
      'cpq-mobile:success:5',
    ]);
    const findings = report.results.flatMap((r) => r.findings);
    expect(findings).toHaveLength(30);
    expect(findings.every((f) => f.identity?.kind === 'location' && f.identity.reason === 'redacted')).toBe(true);
    expect(findings.every((f) => f.key.startsWith('secret-loc|'))).toBe(true);
    expect(provider.mock.calls).toHaveLength(0);
    expect(mergeFindings(findings)).toHaveLength(30);
    expect(new Set(findings.map((f) => `${f.repo}|${f.key}`)).size).toBe(30);
    expect(ingestExitCode(report, { allowPartial: false })).toBe(0);
    expect(findings.every((f) => f.sources[0]!.tool === 'gitleaks' && f.locations[0]!.startLine !== undefined && f.locations[0]!.ruleId === f.ruleId)).toBe(true);
  });
});

describe('module hygiene', () => {
  it('the adapter never reads Match and never writes the secret anywhere but the HMAC', () => {
    const source = readFileSync(new URL('../src/adapters/gitleaks.ts', import.meta.url), 'utf8');
    expect(source).not.toMatch(/\.Match\b|Match:/);
    expect(source).not.toMatch(/console\.|createHash\(/);
    expect(source.match(/r\.Secret/g)).toHaveLength(1);
  });
});
