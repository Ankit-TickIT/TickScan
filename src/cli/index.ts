import { groupByKey, mergeFindings } from '../core/dedup.js';
import {
  describeIngest,
  diagnosticLine,
  ingestExitCode,
  notIngestedLabel,
  problemMessage,
  safeText,
  summarizeIngestion,
  warningLines,
  type IngestReport,
  type IngestSummary,
  type ToolId,
} from '../core/ingest.js';
import { SCANNERS } from '../adapters/registry.js';
import type { Finding } from '../core/schema.js';
import { sanitize, uniq } from '../core/util.js';
import { formatScopeAttribution, secretRows } from './format.js';
import { loadScans } from './load.js';
import { guardStdioErrors } from './stdio.js';
import { generateKeyFile, keygenReport, parseKeygenArgs } from './keygen.js';

const USAGE =
  'Usage: tickscan <summarize|secrets> [scansDir] [--allow-partial]\n       tickscan keygen [--out <file>]';
const SUMMARIZE_TOOLS: readonly ToolId[] = ['osv-scanner', 'gitleaks'];
const SECRETS_TOOLS: readonly ToolId[] = ['gitleaks'];

const result = (report: IngestReport, tool: ToolId, repo: string) =>
  report.results.find((r) => r.tool === tool && r.repo === repo);
const inputsOf = (report: IngestReport, tool: ToolId) => report.results.filter((r) => r.tool === tool);
const okOf = (report: IngestReport, tool: ToolId) => inputsOf(report, tool).filter((r) => r.status === 'success');
// Valid repos first, then inputs rejected for an invalid repo id (shown under their sanitised id).
const tableRepos = (report: IngestReport) => [
  ...report.repos,
  ...new Set(report.results.filter((r) => r.error?.code === 'INVALID_REPO_ID').map((r) => r.repo)),
];

// The status block always comes first so that a gap is never mistaken for a clean result.
function printIngestion(report: IngestReport, tools: readonly ToolId[], allowPartial: boolean): IngestSummary {
  const s = summarizeIngestion(report);
  const label = s.complete ? 'COMPLETE' : s.usable ? 'INCOMPLETE' : 'NO RESULTS';
  console.log(`\nIngestion status: ${label}`);

  const problem = problemMessage(report);
  if (problem) console.log(problem);
  else {
    console.table(
      tableRepos(report).map((repo) => {
        const row: Record<string, string> = { repo: safeText(repo) };
        for (const tool of tools) {
          const r = result(report, tool, repo);
          row[tool] = r ? describeIngest(r) : 'n/a';
        }
        return row;
      }),
    );
  }

  const gaps = report.results.filter((r) => r.status !== 'success');
  if (gaps.length > 0) {
    console.log('Ingestion problems:');
    for (const r of gaps) console.log(`  - ${diagnosticLine(r)}`);
  }
  if (!s.usable) console.log('No scanner results were ingested. This is not a clean scan.');
  else if (!s.complete) {
    console.log('Results below cover only the inputs that were ingested. This is not a complete scan.');
    if (allowPartial) console.log('--allow-partial is set: the exit code is 0 although ingestion is incomplete.');
  }
  const patterns = tools.map((t) => `${SCANNERS[t].filePrefix}-<repo>.json`);
  for (const line of warningLines(report.warnings, patterns)) console.log(line);
  return s;
}

function stderrSummary(s: IngestSummary, report: IngestReport, code: number): void {
  if (s.complete) return;
  const parts = [
    s.missing && `${s.missing} missing`,
    s.failed && `${s.failed} failed`,
    s.not_run && `${s.not_run} not run`,
  ].filter(Boolean);
  const detail = problemMessage(report) ?? parts.join(', ');
  const head = s.usable ? 'incomplete ingestion' : 'no scanner results ingested';
  console.error(`tickscan: ${head}: ${detail} (exit ${code})`);
}

function summarize(report: IngestReport) {
  const raw = report.results.flatMap((r) => r.findings);
  const repos = tableRepos(report);
  const rowFor = (repo: string, tool: ToolId, count: () => number) => {
    const r = result(report, tool, repo);
    return !r ? 'n/a' : r.status === 'success' ? count() : notIngestedLabel(r);
  };
  const merged = mergeFindings(raw);
  const sca = merged.filter((f) => f.category === 'sca');
  const rawSca = raw.filter((f) => f.category === 'sca');

  console.log('\nPer repo (dependencies)');
  console.table(
    repos.map((r) => {
      const mine = sca.filter((f) => f.repo === r);
      const count = (s: string) => mine.filter((f) => f.severity === s).length;
      return {
        repo: safeText(r),
        raw: rowFor(r, 'osv-scanner', () => rawSca.filter((f) => f.repo === r).length),
        unique: rowFor(r, 'osv-scanner', () => mine.length),
        critical: rowFor(r, 'osv-scanner', () => count('critical')),
        high: rowFor(r, 'osv-scanner', () => count('high')),
        prodOnly: rowFor(r, 'osv-scanner', () => mine.filter((f) => f.pkg?.scope === 'prod').length),
        secrets: rowFor(r, 'gitleaks', () => merged.filter((f) => f.repo === r && f.category === 'secret').length),
      };
    }),
  );

  const depInputs = inputsOf(report, 'osv-scanner').length;
  const depOk = okOf(report, 'osv-scanner').length;
  if (depOk === 0) {
    console.log('Dependencies: no OSV results were ingested. This is not a clean result.');
  } else {
    const byKey = groupByKey(sca);
    console.log(
      `Across repos (${depOk} of ${depInputs} dependency inputs ingested): ${sca.length} findings -> ${byKey.size} unique issues ` +
        `(${sca.length - byKey.size} duplicates, ${Math.round(((sca.length - byKey.size) / Math.max(sca.length, 1)) * 100)}%)`,
    );
  }

  // Fix-first: critical issues grouped by package, so one upgrade closes many rows.
  const crit = new Map<string, { versions: string[]; advisories: string[]; repos: string[]; fixed: string[]; findings: Finding[] }>();
  for (const f of sca.filter((x) => x.severity === 'critical')) {
    const name = f.pkg?.name ?? '?';
    const cur = crit.get(name) ?? { versions: [], advisories: [], repos: [], fixed: [], findings: [] };
    cur.versions.push(f.pkg?.version ?? '?');
    cur.advisories.push(...f.advisoryIds.filter((i) => i.startsWith('GHSA-')));
    cur.repos.push(f.repo);
    cur.fixed.push(...f.fixedIn);
    cur.findings.push(f);
    crit.set(name, cur);
  }
  if (depOk > 0) {
    console.log(`\nFix-first: critical issues grouped by package (${depOk} of ${depInputs} dependency inputs)`);
    console.table(
      [...crit.entries()]
        .map(([name, c]) => ({
          package: sanitize(name),
          versions: uniq(c.versions).join(', '),
          advisories: uniq(c.advisories).length,
          repos: uniq(c.repos).map((x) => safeText(x)).join(', '),
          scope: formatScopeAttribution(c.findings),
          fixedIn: uniq(c.fixed).slice(0, 4).join(', '),
        }))
        .sort((a, b) => b.advisories - a.advisories),
    );
  }

  const glInputs = inputsOf(report, 'gitleaks').length;
  const glOk = okOf(report, 'gitleaks').length;
  if (glOk === 0) {
    console.log('\nSecrets: no gitleaks results were ingested. This is not a clean result.\n');
  } else {
    const secrets = merged.filter((f) => f.category === 'secret');
    const locations = secrets.reduce((n, f) => n + f.locations.length, 0);
    const rules = new Map<string, number>();
    for (const s of secrets) rules.set(s.ruleId ?? '?', (rules.get(s.ruleId ?? '?') ?? 0) + 1);
    // Several locations can belong to one finding (the same secret in several places); say so.
    const where = locations === secrets.length ? '' : ` at ${locations} locations`;
    console.log(`\nSecrets (${glOk} of ${glInputs} gitleaks inputs ingested): ${secrets.length} findings${where}`, Object.fromEntries(rules));
    console.log('Run "secrets" to list rule, file and line (no secret values).\n');
  }
}

function secrets(report: IngestReport) {
  const ok = okOf(report, 'gitleaks').length;
  if (ok === 0) return;
  const rows = secretRows(mergeFindings(report.results.flatMap((r) => r.findings)).filter((f) => f.category === 'secret'));
  if (rows.length === 0) console.log(`\nNo secrets found in the ${ok} ingested gitleaks input(s).\n`);
  else console.table(rows);
}

// Creates a fingerprint key file. It prints the path and instructions only, never the key.
function runKeygen(args: string[]): number {
  const parsed = parseKeygenArgs(args);
  if (!parsed.ok) {
    console.error(USAGE);
    return 2;
  }
  const report = keygenReport(generateKeyFile({ out: parsed.out }));
  for (const line of report.stdout) console.log(line);
  for (const line of report.stderr) console.error(line);
  return report.exitCode;
}

function main(argv: string[]): number {
  if (argv[0] === 'keygen') return runKeygen(argv.slice(1));
  const flags = argv.filter((a) => a.startsWith('--'));
  const [cmd, dir = 'scans', ...extra] = argv.filter((a) => !a.startsWith('--'));
  if ((cmd !== 'summarize' && cmd !== 'secrets') || extra.length > 0 || flags.some((f) => f !== '--allow-partial')) {
    console.error(USAGE);
    return 2;
  }
  const allowPartial = flags.includes('--allow-partial');
  const tools = cmd === 'summarize' ? SUMMARIZE_TOOLS : SECRETS_TOOLS;

  const report = loadScans(dir, tools);
  const s = printIngestion(report, tools, allowPartial);
  if (cmd === 'summarize') summarize(report);
  else secrets(report);

  const code = ingestExitCode(report, { allowPartial });
  stderrSummary(s, report, code);
  return code;
}

// Exit 2 for operational errors. The error text is not printed because it may quote scanner input.
// Output stream errors are handled here too: EPIPE (closed pipe) is ignored, other codes exit 2.
let outputFailed = false;
guardStdioErrors([process.stdout, process.stderr], (code) => {
  const first = !outputFailed;
  outputFailed = true;
  process.exitCode = 2;
  if (first) process.stderr.write(`tickscan: output error (${code})\n`); // once, so a broken stderr cannot loop
});

try {
  const code = main(process.argv.slice(2));
  if (!outputFailed) process.exitCode = code;
} catch (e) {
  console.error(`tickscan: unexpected error (${e instanceof Error ? e.name : 'unknown'})`);
  process.exitCode = 2;
}
