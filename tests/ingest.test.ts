import { chmodSync, copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, describe, expect, it } from 'vitest';
import { loadScans } from '../src/cli/load.js';
import { runCli } from './helpers/run-cli.js';
import {
  describeIngest,
  diagnosticLine,
  ingestExitCode,
  summarizeIngestion,
  type IngestReport,
  type IngestResult,
} from '../src/core/ingest.js';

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
    const r = loadScans(dir, BOTH);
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
    const report = (...s: IngestResult['status'][]): IngestReport => ({ dir: 'd', repos: ['a'], results: s.map(mk) });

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
