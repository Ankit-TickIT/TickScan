import { copyFileSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { runCli } from './helpers/run-cli.js';

const FIX = (f: string) => new URL(`./fixtures/${f}`, import.meta.url).pathname;

function makeDir(files: Record<string, { fixture: string } | string>): string {
  const dir = mkdtempSync(join(tmpdir(), 'tickscan-sast-'));
  for (const [name, v] of Object.entries(files)) {
    if (typeof v === 'string') writeFileSync(join(dir, name), v);
    else copyFileSync(FIX(v.fixture), join(dir, name));
  }
  return dir;
}

const base = (repos: string[]) =>
  Object.fromEntries(
    repos.flatMap((r) => [
      [`osv-${r}.json`, { fixture: 'osv-sample.json' }],
      [`gitleaks-${r}.json`, { fixture: 'gitleaks-sample.json' }],
    ]),
  );

// Reads one row of the "Static analysis" console.table as {column: cell}.
function sastRow(stdout: string, repo: string): Record<string, string> {
  const lines = stdout.split('\n');
  const start = lines.findIndex((l) => l.includes('Static analysis (Opengrep'));
  const header = lines.slice(start).find((l) => l.includes('quality (info)'))!;
  const cells = (l: string) => l.split('│').slice(1, -1).map((c) => c.trim().replace(/^'(.*)'$/, '$1'));
  const names = cells(header);
  const row = lines.slice(start).find((l) => cells(l)[1] === repo)!;
  return Object.fromEntries(cells(row).map((c, i) => [names[i]!, c]));
}

describe('summarize with Opengrep', () => {
  it('no Opengrep file at all: not run, not a clean result, exit 0, nothing on stderr', () => {
    const r = runCli(['summarize', makeDir(base(['a']))]);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('Ingestion status: COMPLETE');
    expect(r.stdout).toContain('not run');
    expect(r.stdout).toContain('Static analysis: no Opengrep results were ingested. This is not a clean result.');
    expect(r.stdout).not.toMatch(/Static analysis \(Opengrep/);
    expect(r.stderr).toBe('');
  });

  it('shows security counts and keeps quality out of the severity columns', () => {
    const r = runCli(['summarize', makeDir({ ...base(['a']), 'opengrep-a.sarif': { fixture: 'opengrep-sample.sarif' } })]);
    expect(r.status).toBe(0);
    const row = sastRow(r.stdout, 'a');
    expect(row.raw).toBe('3');
    expect(row.unique).toBe('3');
    expect(row['quality (info)']).toBe('1');
    expect(Number(row.high) + Number(row.medium) + Number(row.low) + Number(row.unknown)).toBe(3);
  });

  it('some repos have a report and others do not: the gap is missing, incomplete, exit 2', () => {
    const dir = makeDir({ ...base(['a', 'b']), 'opengrep-a.sarif': { fixture: 'opengrep-sample.sarif' } });
    const r = runCli(['summarize', dir]);
    expect(r.status).toBe(2);
    expect(r.stdout).toContain('INCOMPLETE');
    expect(sastRow(r.stdout, 'b').raw).toBe('missing');
    expect(r.stderr).toContain('1 missing');
    const partial = runCli(['summarize', dir, '--allow-partial']);
    expect(partial.status).toBe(0);
    expect(sastRow(partial.stdout, 'b').raw).toBe('missing');
  });

  it('an invalid Opengrep report is failed, shown as a gap, exit 2', () => {
    const r = runCli(['summarize', makeDir({ ...base(['a']), 'opengrep-a.sarif': '{ not json' })]);
    expect(r.status).toBe(2);
    expect(r.stdout).toContain('failed: INVALID_JSON');
    expect(r.stdout).toContain('Static analysis: no Opengrep results were ingested. This is not a clean result.');
  });

  it('a report with zero results is a clean success, not a gap', () => {
    const r = runCli(['summarize', makeDir({ ...base(['a']), 'opengrep-a.sarif': '{"runs":[]}' })]);
    expect(r.status).toBe(0);
    expect(sastRow(r.stdout, 'a').raw).toBe('0');
  });

  it('never prints message, snippet or uri text', () => {
    const sarif = {
      runs: [
        {
          tool: { driver: { rules: [{ id: 'rules.x.security.r', defaultConfiguration: { level: 'error' }, properties: { tags: ['CWE-89'] } }] } },
          results: [
            {
              ruleId: 'rules.x.security.r',
              message: { text: 'MESSAGE-CANARY' },
              locations: [{ physicalLocation: { artifactLocation: { uri: '/src/URI-CANARY.ts' }, region: { startLine: 1, snippet: { text: 'SNIPPET-CANARY' } } } }],
            },
          ],
        },
      ],
    };
    const r = runCli(['summarize', makeDir({ ...base(['a']), 'opengrep-a.sarif': JSON.stringify(sarif) })]);
    expect(r.status).toBe(0);
    expect(r.out).not.toContain('MESSAGE-CANARY');
    expect(r.out).not.toContain('SNIPPET-CANARY');
    expect(r.out).not.toContain('URI-CANARY');
  });

  it('other commands do not read Opengrep inputs', () => {
    const dir = makeDir({ ...base(['a']), 'opengrep-a.sarif': '{ not json' });
    expect(runCli(['secrets', dir]).status).toBe(0);
    expect(runCli(['report', '--fix-first', dir]).status).toBe(0);
  });
});

describe('command-aware repository discovery', () => {
  const dir = () =>
    makeDir({ ...base(['backend']), 'opengrep-frontend.sarif': { fixture: 'opengrep-sample.sarif' } });

  it('secrets ignores an Opengrep report for another repo', () => {
    const r = runCli(['secrets', dir()]);
    expect(r.status).toBe(0);
    expect(r.stderr).toBe('');
    expect(r.out).not.toContain('frontend');
  });

  it('report --fix-first ignores an Opengrep report for another repo', () => {
    const r = runCli(['report', '--fix-first', dir()]);
    expect(r.status).toBe(0);
    expect(r.stderr).toBe('');
    expect(r.out).not.toContain('frontend');
  });

  it('summarize still discovers the Opengrep-only repo and reports the gaps', () => {
    const r = runCli(['summarize', dir()]);
    expect(r.status).toBe(2);
    expect(r.stdout).toContain('INCOMPLETE');
    expect(sastRow(r.stdout, 'frontend').raw).toBe('3');
    expect(sastRow(r.stdout, 'backend').raw).toBe('missing');
  });
});

describe('security info column', () => {
  const rule = (id: string, level: string, tags: string[]) => ({
    id,
    defaultConfiguration: { level },
    properties: { precision: 'high', tags },
  });
  const result = (ruleId: string, line: number) => ({
    ruleId,
    fingerprints: {},
    locations: [{ physicalLocation: { artifactLocation: { uri: '/src/a.ts' }, region: { startLine: line, snippet: { text: `s${line}` } } } }],
  });

  it('counts a security finding with level none in info, and totals add up', () => {
    const sarifDoc = {
      runs: [
        {
          tool: {
            driver: {
              rules: [
                rule('rules.js.security.hi', 'error', ['CWE-89']),
                rule('rules.js.security.none', 'none', ['CWE-20']),
                rule('rules.js.best-practice.q', 'warning', []),
              ],
            },
          },
          results: [result('rules.js.security.hi', 1), result('rules.js.security.none', 2), result('rules.js.best-practice.q', 3)],
        },
      ],
    };
    const r = runCli(['summarize', makeDir({ ...base(['a']), 'opengrep-a.sarif': JSON.stringify(sarifDoc) })]);
    expect(r.status).toBe(0);
    const row = sastRow(r.stdout, 'a');
    expect(row.unique).toBe('2');
    expect(row.info).toBe('1');
    expect(row.high).toBe('1');
    expect(row['quality (info)']).toBe('1');
    expect(['high', 'medium', 'low', 'unknown', 'info'].reduce((n, k) => n + Number(row[k]), 0)).toBe(Number(row.unique));
  });

  it('existing sample: info is 0 and totals still add up', () => {
    const r = runCli(['summarize', makeDir({ ...base(['a']), 'opengrep-a.sarif': { fixture: 'opengrep-sample.sarif' } })]);
    const row = sastRow(r.stdout, 'a');
    expect(row.info).toBe('0');
    expect(row.unique).toBe('3');
  });
});

describe('skipped results without locations (CLI)', () => {
  it('summarize exits 0, counts the valid finding and warns with counts only', () => {
    const rid = 'rules.js.security.RULE-CANARY';
    const doc = {
      runs: [
        {
          tool: {
            driver: {
              rules: [{ id: rid, defaultConfiguration: { level: 'error' }, properties: { precision: 'high', tags: ['CWE-89'] } }],
            },
          },
          results: [
            {
              ruleId: rid,
              message: { text: 'MESSAGE-CANARY' },
              locations: [
                { physicalLocation: { artifactLocation: { uri: '/src/PATH-CANARY.ts' }, region: { startLine: 1, snippet: { text: 'SNIPPET-CANARY' } } } },
              ],
            },
            { ruleId: rid, message: { text: 'MESSAGE-CANARY' } },
            { ruleId: rid, message: { text: 'MESSAGE-CANARY' }, locations: [] },
          ],
        },
      ],
    };
    const r = runCli(['summarize', makeDir({ ...base(['a']), 'opengrep-a.sarif': JSON.stringify(doc) })]);
    expect(r.status).toBe(0);
    const row = sastRow(r.stdout, 'a');
    expect(row.raw).toBe('1');
    expect(row.unique).toBe('1');
    expect(r.stdout).toContain('2 scanner result(s) were skipped because they had no location');
    expect(r.stdout).toContain('opengrep a: 2');
    for (const c of ['PATH-CANARY', 'SNIPPET-CANARY', 'MESSAGE-CANARY', 'RULE-CANARY']) {
      expect(r.stdout).not.toContain(c);
      expect(r.stderr).not.toContain(c);
    }
  });
});
