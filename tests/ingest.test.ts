import { EventEmitter } from 'node:events';
import { chmodSync, copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { loadScans } from '../src/cli/load.js';
import { guardStdioErrors } from '../src/cli/stdio.js';
import { runCli, runCliClosedStdout } from './helpers/run-cli.js';
import { testKeyProvider } from './helpers/keys.js';
import {
  describeIngest,
  diagnosticLine,
  ingestExitCode,
  summarizeIngestion,
  warningLines,
  type IngestReport,
  type IngestResult,
} from '../src/core/ingest.js';

// Spy on reads so tests can prove that unrecognised and invalid-id files are never opened.
vi.mock('node:fs', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:fs')>();
  return { ...actual, readFileSync: vi.fn(actual.readFileSync) };
});
const readPaths = () => vi.mocked(readFileSync).mock.calls.map((c) => String(c[0]));

const fixture = (name: string) => fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url));
const dirs: string[] = [];
afterAll(() => dirs.forEach((d) => rmSync(d, { recursive: true, force: true })));

function makeDir(files: Record<string, string | { fixture: string }>): string {
  const dir = mkdtempSync(join(tmpdir(), 'tickscan-ingest-'));
  dirs.push(dir);
  for (const [name, body] of Object.entries(files)) {
    if (typeof body === 'string') writeFileSync(join(dir, name), body);
    else copyFileSync(fixture(body.fixture), join(dir, name));
  }
  return dir;
}

const BOTH = ['osv-scanner', 'gitleaks'] as const;
const find = (r: IngestReport, tool: string, repo: string) =>
  r.results.find((x) => x.tool === tool && x.repo === repo)!;

describe('loadScans: per-input status', () => {
  it('success with findings', () => {
    const dir = makeDir({
      'osv-a.json': { fixture: 'osv-sample.json' },
      'gitleaks-a.json': { fixture: 'gitleaks-sample.json' },
    });
    const r = loadScans(dir, BOTH, { keyProvider: testKeyProvider() });
    expect(find(r, 'osv-scanner', 'a')).toMatchObject({ status: 'success', findingCount: 3 });
    expect(find(r, 'gitleaks', 'a')).toMatchObject({ status: 'success', findingCount: 2 });
    expect(find(r, 'gitleaks', 'a').findings.length).toBe(2);
    expect(summarizeIngestion(r).complete).toBe(true);
    expect(ingestExitCode(r, { allowPartial: false })).toBe(0);
  });

  it.each([
    ['osv {}', 'osv-a.json', '{}', 'osv-scanner'],
    ['osv empty results', 'osv-a.json', '{"results":[]}', 'osv-scanner'],
    ['osv empty packages', 'osv-a.json', '{"results":[{"source":{"path":"/repo/package-lock.json"},"packages":[]}]}', 'osv-scanner'],
    ['gitleaks null', 'gitleaks-a.json', 'null', 'gitleaks'],
    ['gitleaks []', 'gitleaks-a.json', '[]', 'gitleaks'],
  ] as const)('success with zero findings: %s', (_label, file, body, tool) => {
    const r = loadScans(makeDir({ [file]: body }), [tool]);
    const res = find(r, tool, 'a');
    expect(res.status).toBe('success');
    expect(res.findingCount).toBe(0);
    expect(res.error).toBeUndefined();
    expect(describeIngest(res)).toBe('success (0 findings)');
    expect(ingestExitCode(r, { allowPartial: false })).toBe(0);
  });

  it('missing input is reported as missing with tool and path, never as zero', () => {
    const dir = makeDir({ 'osv-a.json': '{}' });
    const res = find(loadScans(dir, BOTH), 'gitleaks', 'a');
    expect(res.status).toBe('missing');
    expect(res.error?.code).toBe('NOT_FOUND');
    expect(res.findingCount).toBeUndefined();
    expect(describeIngest(res)).toBe('missing');
    expect(diagnosticLine(res)).toContain('gitleaks a');
    expect(diagnosticLine(res)).toContain(join(dir, 'gitleaks-a.json'));
  });

  it('malformed JSON fails with the position only', () => {
    const dir = makeDir({ 'gitleaks-a.json': '[{"RuleID":"x","Secret":"CANARY_BAD_json" oops]' });
    const res = find(loadScans(dir, ['gitleaks']), 'gitleaks', 'a');
    expect(res.status).toBe('failed');
    expect(res.error?.code).toBe('INVALID_JSON');
    expect(res.error?.detail).toMatch(/^position \d+$/);
    expect(JSON.stringify(res)).not.toContain('CANARY_');
  });

  it('wrong shape fails with schema paths only', () => {
    const dir = makeDir({
      'gitleaks-a.json': JSON.stringify([{ RuleID: 'x', File: '/repo/a', StartLine: 'CANARY_LINE', Secret: 'CANARY_S' }]),
    });
    const res = find(loadScans(dir, ['gitleaks']), 'gitleaks', 'a');
    expect(res.status).toBe('failed');
    expect(res.error).toEqual({ code: 'INVALID_SHAPE', detail: '0.StartLine: invalid_type' });
  });

  it('an unreadable input (a directory in its place) fails with the errno name', () => {
    const dir = makeDir({});
    mkdirSync(join(dir, 'gitleaks-a.json'));
    const res = find(loadScans(dir, ['gitleaks']), 'gitleaks', 'a');
    expect(res.status).toBe('failed');
    expect(res.error).toEqual({ code: 'UNREADABLE', detail: 'EISDIR' });
  });

  it.skipIf(process.platform === 'win32' || process.getuid?.() === 0)(
    'an unreadable input (no permission) fails with the errno name',
    () => {
      const dir = makeDir({ 'gitleaks-a.json': '[]' });
      chmodSync(join(dir, 'gitleaks-a.json'), 0o000);
      const res = find(loadScans(dir, ['gitleaks']), 'gitleaks', 'a');
      expect(res.status).toBe('failed');
      expect(res.error).toEqual({ code: 'UNREADABLE', detail: 'EACCES' });
    },
  );
});

describe('loadScans: expected inputs depend on the command', () => {
  it('gitleaks-only expectation ignores OSV files, even corrupt ones', () => {
    const dir = makeDir({ 'gitleaks-a.json': '[]', 'osv-a.json': 'not json', 'osv-b.json': '{}' });
    const r = loadScans(dir, ['gitleaks']);
    expect(r.results.every((x) => x.tool === 'gitleaks')).toBe(true);
    expect(find(r, 'gitleaks', 'a').status).toBe('success');
    // repo b is known from its OSV file, so its missing secrets scan is not hidden
    expect(find(r, 'gitleaks', 'b').status).toBe('missing');
  });

  it('both-scanner expectation reports every repo x tool combination', () => {
    const dir = makeDir({ 'osv-a.json': '{}', 'gitleaks-b.json': '[]' });
    const r = loadScans(dir, BOTH);
    expect(r.repos).toEqual(['a', 'b']);
    expect(r.results.map((x) => `${x.tool}:${x.repo}:${x.status}`)).toEqual([
      'osv-scanner:a:success',
      'gitleaks:a:missing',
      'osv-scanner:b:missing',
      'gitleaks:b:success',
    ]);
  });
});

describe('ingestion policy', () => {
  it('one scanner missing while another succeeds keeps the results but is incomplete', () => {
    const dir = makeDir({ 'osv-a.json': { fixture: 'osv-sample.json' } });
    const r = loadScans(dir, BOTH);
    expect(find(r, 'osv-scanner', 'a').findings.length).toBe(3);
    expect(find(r, 'gitleaks', 'a').status).toBe('missing');
    expect(summarizeIngestion(r)).toMatchObject({ success: 1, missing: 1, usable: true, complete: false });
    expect(ingestExitCode(r, { allowPartial: false })).toBe(2);
    expect(ingestExitCode(r, { allowPartial: true })).toBe(0);
    expect(summarizeIngestion(r).complete).toBe(false); // allow-partial never marks it complete
  });

  it('a failed input is partial, not clean', () => {
    const dir = makeDir({ 'osv-a.json': '{}', 'gitleaks-a.json': 'oops' });
    const r = loadScans(dir, BOTH);
    expect(summarizeIngestion(r)).toMatchObject({ success: 1, failed: 1, complete: false });
    expect(ingestExitCode(r, { allowPartial: false })).toBe(2);
  });

  it('all expected scanners missing exits 2 even with --allow-partial', () => {
    const dir = makeDir({ 'osv-a.json': '{}' });
    const r = loadScans(dir, ['gitleaks']);
    expect(summarizeIngestion(r)).toMatchObject({ success: 0, missing: 1, usable: false });
    expect(ingestExitCode(r, { allowPartial: false })).toBe(2);
    expect(ingestExitCode(r, { allowPartial: true })).toBe(2);
  });

  it.each([
    ['missing directory', join(tmpdir(), 'tickscan-does-not-exist-xyz'), 'DIR_NOT_FOUND'],
    ['empty directory', undefined, 'NO_INPUTS'],
  ])('%s is a total failure', (_label, path, problem) => {
    const r = loadScans(path ?? makeDir({}), BOTH);
    expect(r.problem).toBe(problem);
    expect(r.results).toEqual([]);
    expect(ingestExitCode(r, { allowPartial: false })).toBe(2);
    expect(ingestExitCode(r, { allowPartial: true })).toBe(2);
  });

  it('a directory that is a file is unreadable', () => {
    const dir = makeDir({ 'notadir.json': '{}' });
    expect(loadScans(join(dir, 'notadir.json'), BOTH).problem).toBe('DIR_UNREADABLE');
  });

  describe('not_run', () => {
    const mk = (status: IngestResult['status']): IngestResult => ({
      tool: 'gitleaks', repo: 'a', status, inputPath: 'x', findings: [], ...(status === 'success' ? { findingCount: 0 } : {}),
    });
    const report = (...s: IngestResult['status'][]): IngestReport => ({ dir: 'd', repos: ['a'], results: s.map(mk), warnings: [] });

    it('all not_run is not successful ingestion and exits 2', () => {
      const r = report('not_run', 'not_run');
      expect(summarizeIngestion(r)).toMatchObject({ usable: false, complete: false });
      expect(ingestExitCode(r, { allowPartial: false })).toBe(2);
      expect(ingestExitCode(r, { allowPartial: true })).toBe(2);
    });
    it('not_run next to a success does not make the ingestion incomplete', () => {
      expect(summarizeIngestion(report('success', 'not_run')).complete).toBe(true);
      expect(ingestExitCode(report('success', 'not_run'), { allowPartial: false })).toBe(0);
    });
    it('is rendered distinctly', () => {
      expect(describeIngest(mk('not_run'))).toBe('not run');
    });
  });
});

describe('diagnostics never contain scanner content', () => {
  const canaryShapes: Array<[string, unknown]> = [
    ['canary in a wrong-typed field', [{ RuleID: 'x', File: '/repo/a', StartLine: 'CANARY_A' }]],
    ['canary object keys', [{ CANARY_KEY_B: 'CANARY_VAL_B', RuleID: 5, File: {}, StartLine: [] }]],
    ['canary at the root', { Secret: 'CANARY_C' }],
    ['canary in an array of rows', ['CANARY_D', 'CANARY_E']],
  ];
  it.each(canaryShapes)('INVALID_SHAPE: %s', (_label, body) => {
    const dir = makeDir({ 'gitleaks-a.json': JSON.stringify(body) });
    const r = loadScans(dir, ['gitleaks']);
    const res = find(r, 'gitleaks', 'a');
    expect(res.status).toBe('failed');
    const text = JSON.stringify(r) + diagnosticLine(res) + describeIngest(res);
    expect(text).not.toContain('CANARY_');
  });

  it('INVALID_JSON, UNREADABLE and an issue-heavy shape stay canary-free', () => {
    const many = Array.from({ length: 20 }, () => ({ RuleID: 1, File: 2, StartLine: 'CANARY_MANY' }));
    const dir = makeDir({
      'gitleaks-a.json': 'CANARY_RAW_not_json',
      'gitleaks-b.json': JSON.stringify(many),
    });
    mkdirSync(join(dir, 'gitleaks-c.json'));
    const r = loadScans(dir, ['gitleaks']);
    expect(r.results.map((x) => x.error?.code)).toEqual(['INVALID_JSON', 'INVALID_SHAPE', 'UNREADABLE']);
    expect(find(r, 'gitleaks', 'b').error?.detail).toContain('+');
    const text = r.results.map((x) => diagnosticLine(x)).join('\n') + JSON.stringify(r);
    expect(text).not.toContain('CANARY_');
  });
});

describe('CLI: ingestion report, exit codes and stderr', () => {
  const complete = () =>
    makeDir({ 'osv-a.json': { fixture: 'osv-sample.json' }, 'gitleaks-a.json': { fixture: 'gitleaks-sample.json' } });

  it('complete ingestion exits 0 with nothing on stderr', () => {
    const r = runCli(['summarize', complete()]);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('Ingestion status: COMPLETE');
    expect(r.stderr).toBe('');
  });

  it('a clean scan (success with zero findings) is shown as success, not as a gap', () => {
    const dir = makeDir({ 'osv-a.json': '{}', 'gitleaks-a.json': '[]' });
    const r = runCli(['summarize', dir]);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('success (0 findings)');
    expect(r.stdout).toContain('COMPLETE');
    expect(r.stdout).not.toContain('missing');
    const s = runCli(['secrets', dir]);
    expect(s.status).toBe(0);
    expect(s.stdout).toContain('No secrets found');
  });

  it('a missing scanner is never shown as zero findings', () => {
    const dir = makeDir({ 'osv-a.json': { fixture: 'osv-sample.json' } });
    const r = runCli(['summarize', dir]);
    expect(r.status).toBe(2);
    expect(r.stdout).toContain('Ingestion status: INCOMPLETE');
    expect(r.stdout).toContain(`gitleaks a: missing [${join(dir, 'gitleaks-a.json')}]`);
    expect(r.stdout).toContain('no gitleaks results were ingested');
    expect(r.stdout).not.toMatch(/Secrets \(.*\): 0 findings/);
    expect(r.stderr).toContain('incomplete ingestion: 1 missing (exit 2)');
  });

  it('--allow-partial changes the exit code only, and the report stays incomplete', () => {
    const dir = makeDir({ 'osv-a.json': { fixture: 'osv-sample.json' }, 'gitleaks-a.json': 'oops' });
    const r = runCli(['summarize', dir, '--allow-partial']);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('INCOMPLETE');
    expect(r.stdout).toContain('failed: INVALID_JSON');
    expect(r.stdout).toContain('--allow-partial is set');
    expect(r.stderr).toContain('incomplete ingestion: 1 failed (exit 0)');
    expect(runCli(['summarize', dir]).status).toBe(2);
  });

  it('secrets expects gitleaks only and does not report missing OSV inputs', () => {
    const dir = makeDir({ 'gitleaks-a.json': { fixture: 'gitleaks-sample.json' } });
    const r = runCli(['secrets', dir]);
    expect(r.status).toBe(0);
    expect(r.out).not.toContain('osv');
    expect(r.out).not.toContain('missing');
  });

  it('total failure exits 2 even with --allow-partial', () => {
    const dir = makeDir({ 'osv-a.json': '{}' });
    for (const flags of [[], ['--allow-partial']]) {
      const r = runCli(['secrets', dir, ...flags]);
      expect(r.status).toBe(2);
      expect(r.stdout).toContain('NO RESULTS');
      expect(r.stdout).toContain('This is not a clean scan');
      expect(r.stderr).toContain('no scanner results ingested');
    }
  });

  it.each([
    ['empty directory', () => makeDir({}), 'No scanner inputs found'],
    ['missing directory', () => join(tmpdir(), 'tickscan-nope-xyz'), 'Input directory not found'],
  ])('%s exits 2 with a clear message', (_label, mk, message) => {
    const r = runCli(['summarize', mk(), '--allow-partial']);
    expect(r.status).toBe(2);
    expect(r.stdout).toContain('NO RESULTS');
    expect(r.out).toContain(message);
  });

  it.each([
    ['no command', []],
    ['unknown command', ['bogus']],
    ['unknown flag', ['summarize', 'scans', '--nope']],
    ['extra argument', ['summarize', 'scans', 'extra']],
  ])('usage error (%s) exits 2', (_label, args) => {
    const r = runCli(args);
    expect(r.status).toBe(2);
    expect(r.stderr).toContain('Usage:');
  });
});

describe('input hygiene: unrecognised files', () => {
  beforeEach(() => {
    vi.mocked(readFileSync).mockClear();
  });
  const unrecognised = (r: IngestReport) => r.warnings.flatMap((w) => (w.code === 'UNRECOGNISED_FILE' ? [w.file] : []));

  it('warns about unrecognised .json and .sarif names only, and never opens them', () => {
    const names = ['OSV-upper.json', 'trivy-x.json', 'osv.json', 'x.sarif', 'X.JSON'];
    const dir = makeDir({ 'osv-a.json': '{}', 'gl.toml': 'x', 'notes.txt': 'x', ...Object.fromEntries(names.map((n) => [n, 'CANARY_CONTENT'])) });
    const r = loadScans(dir, ['osv-scanner']);
    expect(unrecognised(r)).toEqual(['OSV-upper.json', 'X.JSON', 'osv.json', 'trivy-x.json', 'x.sarif']);
    expect(r.warnings.every((w) => w.code === 'UNRECOGNISED_FILE')).toBe(true);
    expect(readPaths()).toEqual([join(dir, 'osv-a.json')]);
  });

  it('only considers scanners the command expects: secrets ignores osv files silently', () => {
    const dir = makeDir({ 'gitleaks-a.json': '[]', 'osv-a.json': 'CANARY', 'osv-.json': 'CANARY', 'trivy-a.json': '{}' });
    const r = loadScans(dir, ['gitleaks']);
    expect(unrecognised(r)).toEqual(['trivy-a.json']);
    expect(r.results.map((x) => x.tool)).toEqual(['gitleaks']);
    expect(readPaths()).toEqual([join(dir, 'gitleaks-a.json')]);
  });

  it('a directory with only unrecognised files is NO_INPUTS and still lists them', () => {
    const r = loadScans(makeDir({ 'trivy-x.json': '{}' }), ['osv-scanner']);
    expect(r.problem).toBe('NO_INPUTS');
    expect(unrecognised(r)).toEqual(['trivy-x.json']);
  });

  it('shows at most 10 names, then +N more', () => {
    const warnings = Array.from({ length: 13 }, (_, i) => ({ code: 'UNRECOGNISED_FILE' as const, file: `f${i}.json` }));
    const lines = warningLines(warnings, ['osv-<repo>.json']);
    expect(lines.filter((l) => l.includes('unrecognised input file ignored'))).toHaveLength(10);
    expect(lines).toContain('  - +3 more');
    expect(lines.join('\n')).not.toContain('f10.json');
    expect(warningLines([], ['x'])).toEqual([]);
  });

  it('sanitises and truncates displayed names', () => {
    const text = warningLines([{ code: 'UNRECOGNISED_FILE', file: `a\u001b[31m${'z'.repeat(300)}.json` }], ['x']).join('\n');
    expect(text).not.toContain('\u001b');
    expect(text.length).toBeLessThan(400);
  });

  it('CLI: warnings are printed and do not change the exit code', () => {
    const dir = makeDir({ 'osv-a.json': '{}', 'gitleaks-a.json': '[]', 'trivy-x.json': '{}' });
    const r = runCli(['summarize', dir]);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('Warnings (these do not affect the exit code)');
    expect(r.stdout).toContain('trivy-x.json');
    expect(r.stdout).toContain('Expected file names: osv-<repo>.json, gitleaks-<repo>.json');
    expect(r.stderr).toBe('');
    // secrets lists only its own pattern
    expect(runCli(['secrets', dir]).stdout).toContain('Expected file names: gitleaks-<repo>.json');
  });
});

describe('input hygiene: repo id validation', () => {
  beforeEach(() => {
    vi.mocked(readFileSync).mockClear();
  });

  const invalid: Array<[string, string, string]> = [
    ['empty', '', '(empty)'],
    ['dot', '.', '.'],
    ['double dot', '..', '..'],
    ['leading dash', '-lead', '-lead'],
    ['leading underscore', '_x', '_x'],
    ['space', 'a b', 'a b'],
    ['plus sign', 'a+b', 'a+b'],
    ['101 characters', 'x'.repeat(101), `${'x'.repeat(40)}...`],
  ];
  it.each(invalid)('rejects %s without reading the file', (_label, id, shown) => {
    const dir = makeDir({ 'osv-ok.json': '{}', [`osv-${id}.json`]: JSON.stringify([{ RuleID: 'CANARY_MUST_NOT_BE_READ' }]) });
    const r = loadScans(dir, ['osv-scanner']);
    const bad = r.results.find((x) => x.error?.code === 'INVALID_REPO_ID')!;
    expect(bad).toMatchObject({ tool: 'osv-scanner', repo: shown, status: 'failed', findings: [] });
    expect(bad.findingCount).toBeUndefined();
    expect(r.repos).toEqual(['ok']);
    expect(find(r, 'osv-scanner', 'ok').status).toBe('success');
    expect(readPaths()).toEqual([join(dir, 'osv-ok.json')]);
    expect(describeIngest(bad)).toBe('failed: INVALID_REPO_ID');
    expect(JSON.stringify(r)).not.toContain('CANARY_');
    // partial run: exit 2, or 0 with --allow-partial; never complete
    expect(summarizeIngestion(r).complete).toBe(false);
    expect(ingestExitCode(r, { allowPartial: false })).toBe(2);
    expect(ingestExitCode(r, { allowPartial: true })).toBe(0);
  });

  it.skipIf(process.platform === 'win32')('sanitises control characters in a rejected id', () => {
    const dir = makeDir({ 'osv-ok.json': '{}', 'osv-x\u001b[31my.json': '{}' });
    const bad = loadScans(dir, ['osv-scanner']).results.find((x) => x.error?.code === 'INVALID_REPO_ID')!;
    expect(bad.repo).toBe('x [31my');
    expect(bad.repo).not.toContain('\u001b');
  });

  it.each(['cpq-backend', 'repo.name', 'My_Repo', 'a', '9lives', 'x'.repeat(100)])('accepts valid id %s', (id) => {
    const r = loadScans(makeDir({ [`osv-${id}.json`]: '{}' }), ['osv-scanner']);
    expect(r.repos).toEqual([id]);
    expect(find(r, 'osv-scanner', id).status).toBe('success');
  });

  it('only rejects ids for scanners the command expects', () => {
    const dir = makeDir({ 'gitleaks-a.json': '[]', 'osv-.json': '{}', 'osv-a b.json': '{}' });
    const r = loadScans(dir, ['gitleaks']);
    expect(r.results.map((x) => `${x.tool}:${x.repo}:${x.status}`)).toEqual(['gitleaks:a:success']);
    expect(ingestExitCode(r, { allowPartial: false })).toBe(0);
    // the same files are failures for a command that expects OSV
    const both = loadScans(dir, ['osv-scanner']);
    expect(both.results.filter((x) => x.error?.code === 'INVALID_REPO_ID')).toHaveLength(2);
  });

  it('an invalid id on its own is a total failure, even with --allow-partial', () => {
    const r = loadScans(makeDir({ 'osv-.json': '{}' }), ['osv-scanner']);
    expect(r.problem).toBeUndefined();
    expect(summarizeIngestion(r)).toMatchObject({ success: 0, failed: 1, usable: false });
    expect(ingestExitCode(r, { allowPartial: true })).toBe(2);
  });

  it('CLI: a rejected id is shown, makes the run incomplete (exit 2), and --allow-partial keeps the warning', () => {
    const dir = makeDir({ 'osv-a.json': '{}', 'gitleaks-a.json': '[]', 'osv-.json': '{}', 'gitleaks-bad id.json': '[]' });
    const r = runCli(['summarize', dir]);
    expect(r.status).toBe(2);
    expect(r.stdout).toContain('INCOMPLETE');
    expect(r.stdout).toContain('(empty)');
    expect(r.stdout).toContain('bad id');
    expect(r.stdout).toContain('INVALID_REPO_ID');
    expect(r.stderr).toContain('2 failed (exit 2)');

    const p = runCli(['summarize', dir, '--allow-partial']);
    expect(p.status).toBe(0);
    expect(p.stdout).toContain('INCOMPLETE');
    expect(p.stdout).toContain('INVALID_REPO_ID');
    expect(p.stdout).toContain('--allow-partial is set');
    expect(p.stderr).toContain('2 failed (exit 0)');
  });
});

describe('closed stdout (EPIPE)', () => {
  const noCrash = (stderr: string) => {
    expect(stderr).not.toContain('Unhandled');
    expect(stderr).not.toContain('EPIPE');
    expect(stderr).not.toMatch(/\bat .*\(.*:\d+:\d+\)/);
  };

  it('a complete run exits 0 without a stack trace', async () => {
    const dir = makeDir({ 'osv-a.json': { fixture: 'osv-sample.json' }, 'gitleaks-a.json': { fixture: 'gitleaks-sample.json' } });
    const r = await runCliClosedStdout(['summarize', dir]);
    noCrash(r.stderr);
    expect(r.status).toBe(0);
  });

  it('keeps the policy exit code: a partial run still exits 2, never 1', async () => {
    const dir = makeDir({ 'osv-a.json': '{}' });
    const r = await runCliClosedStdout(['summarize', dir]);
    expect(r.status).toBe(2);
    expect(r.stderr).toContain('incomplete ingestion');
    noCrash(r.stderr);
  });

  it('guardStdioErrors ignores EPIPE and reports other stream errors by code only', () => {
    const stream = new EventEmitter();
    const failures: string[] = [];
    guardStdioErrors([stream], (code) => failures.push(code));
    stream.emit('error', Object.assign(new Error('CANARY_write EPIPE'), { code: 'EPIPE' }));
    expect(failures).toEqual([]);
    stream.emit('error', Object.assign(new Error('CANARY_disk'), { code: 'EIO' }));
    stream.emit('error', Object.assign(new Error('CANARY_odd'), { code: 'not a code!' }));
    stream.emit('error', new Error('CANARY_plain'));
    expect(failures).toEqual(['EIO', 'STREAM_ERROR', 'STREAM_ERROR']);
  });
});
