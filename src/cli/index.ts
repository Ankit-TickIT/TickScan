import { groupByKey, mergeFindings } from '../core/dedup.js';
import { buildFixFirst, type FixFirstItem, type FixFirstReport } from '../core/fixfirst.js';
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
import { fixFirstRows, secretRows } from './format.js';
import { loadScans } from './load.js';
import { guardStdioErrors } from './stdio.js';
import { generateKeyFile, keygenReport, parseKeygenArgs } from './keygen.js';

const USAGE =
  'Usage: tickscan <summarize|secrets> [scansDir] [--allow-partial]\n' +
  '       tickscan report --fix-first [scansDir] [--allow-partial]\n' +
  '       tickscan keygen [--out <file>]';
const SUMMARIZE_TOOLS: readonly ToolId[] = ['osv-scanner', 'gitleaks', 'opengrep', 'trivy'];
const SECRETS_TOOLS: readonly ToolId[] = ['gitleaks'];
const REPORT_TOOLS: readonly ToolId[] = ['osv-scanner', 'trivy'];

const result = (report: IngestReport, tool: ToolId, repo: string) =>
  report.results.find((r) => r.tool === tool && r.repo === repo);
const inputsOf = (report: IngestReport, tool: ToolId) => report.results.filter((r) => r.tool === tool);
const okOf = (report: IngestReport, tool: ToolId) => inputsOf(report, tool).filter((r) => r.status === 'success');
// A count for one repo and tool, or the reason there is no number (never a misleading 0).
function rowForTool(report: IngestReport, repo: string, tool: ToolId, count: () => number) {
  const r = result(report, tool, repo);
  return !r ? 'n/a' : r.status === 'success' ? count() : notIngestedLabel(r);
}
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
  const patterns = tools.map((t) => `${SCANNERS[t].filePrefix}-<repo>.${SCANNERS[t].ext ?? 'json'}`);
  for (const line of warningLines(report.warnings, patterns)) console.log(line);
  return s;
}

function stderrSummary(s: IngestSummary, report: IngestReport, code: number): void {
  if (s.complete) return;
  // not_run (an optional scanner with no input at all) does not make the ingestion incomplete, so it is not listed here.
  const parts = [s.missing && `${s.missing} missing`, s.failed && `${s.failed} failed`].filter(Boolean);
  const detail = problemMessage(report) ?? parts.join(', ');
  const head = s.usable ? 'incomplete ingestion' : 'no scanner results ingested';
  console.error(`tickscan: ${head}: ${detail} (exit ${code})`);
}

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

// Prints the ranked remediation list. Limits shorten the lists for summarize; the full report has none.
function printFixFirst(
  report: FixFirstReport,
  opts: { depOk: number; depInputs: number; upgradeLimit?: number; unresolvedLimit?: number },
): void {
  const { totals, upgrades, unresolved } = report;
  const coverage = `${opts.depOk} of ${opts.depInputs} dependency inputs ingested`;
  if (totals.findings === 0) {
    console.log(`\nFix-first (${coverage}): no dependency findings.`);
    return;
  }
  console.log(
    `\nFix-first (${coverage}): ${plural(upgrades.length, 'upgrade', 'upgrades')} resolve ${totals.upgradeFindings} of ` +
      `${totals.findings} dependency findings in ${plural(totals.repos, 'repository', 'repositories')}; ` +
      `${totals.unresolvedFindings} have no compatible fix identified.`,
  );
  const show = (items: FixFirstItem[], limit: number | undefined) => {
    const shown = limit === undefined ? items : items.slice(0, limit);
    console.table(fixFirstRows(shown));
    if (shown.length < items.length) console.log(`  +${items.length - shown.length} more (run "tickscan report --fix-first" for the full list)`);
  };
  if (upgrades.length > 0) {
    console.log('Recommended upgrades, most urgent first:');
    show(upgrades, opts.upgradeLimit);
  }
  if (unresolved.length > 0) {
    console.log('No compatible fix identified (nothing is recommended for these):');
    show(unresolved, opts.unresolvedLimit);
  }
  console.log(
    'Targets are fixed versions from scanner advisory data, in the same release line as the installed version. ' +
      'A package can appear in both lists when only some of its findings have a compatible fix.',
  );
}

// Static analysis (SAST). Only security findings count in the severity columns; quality findings
// (severity info) have their own column and never reach dependency, Fix-First or secret numbers.
function printStaticAnalysis(report: IngestReport, repos: string[], merged: Finding[], raw: Finding[]): void {
  const inputs = inputsOf(report, 'opengrep').length;
  const ok = okOf(report, 'opengrep').length;
  if (inputs === 0) return;
  if (ok === 0) {
    console.log('\nStatic analysis: no Opengrep results were ingested. This is not a clean result.');
    return;
  }
  const isSecurity = (f: Finding) => f.category === 'sast' && f.kind !== 'quality';
  console.log(`\nStatic analysis (Opengrep, ${ok} of ${inputs} inputs ingested)`);
  console.table(
    repos.map((r) => {
      const sast = merged.filter((f) => f.repo === r && f.category === 'sast');
      const sec = sast.filter(isSecurity);
      const count = (s: string) => sec.filter((f) => f.severity === s).length;
      const row = (n: () => number) => rowForTool(report, r, 'opengrep', n);
      return {
        repo: safeText(r),
        raw: row(() => raw.filter((f) => f.repo === r && isSecurity(f)).length),
        unique: row(() => sec.length),
        high: row(() => count('high')),
        medium: row(() => count('medium')),
        low: row(() => count('low')),
        unknown: row(() => count('unknown')),
        info: row(() => count('info')),
        'quality (info)': row(() => sast.length - sec.length),
      };
    }),
  );
}

function summarize(report: IngestReport) {
  const raw = report.results.flatMap((r) => r.findings);
  const repos = tableRepos(report);
  const rowFor = (repo: string, tool: ToolId, count: () => number) => rowForTool(report, repo, tool, count);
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

  // Fix-first: the top remediation actions. The full list is `tickscan report --fix-first`.
  if (depOk > 0) printFixFirst(buildFixFirst(sca), { depOk, depInputs, upgradeLimit: 10, unresolvedLimit: 5 });

  printStaticAnalysis(report, repos, merged, raw);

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

// The full ranked remediation report for dependency findings.
function fixFirstReport(report: IngestReport) {
  const depInputs = inputsOf(report, 'osv-scanner').length;
  const depOk = okOf(report, 'osv-scanner').length;
  if (depOk === 0) {
    console.log('\nFix-first: no OSV results were ingested. This is not a clean result.\n');
    return;
  }
  const sca = report.results.flatMap((r) => r.findings);
  printFixFirst(buildFixFirst(sca), { depOk, depInputs });
}

const ALLOWED_FLAGS: Record<string, readonly string[]> = {
  summarize: ['--allow-partial'],
  secrets: ['--allow-partial'],
  report: ['--allow-partial', '--fix-first'],
};

function main(argv: string[]): number {
  if (argv[0] === 'keygen') return runKeygen(argv.slice(1));
  const flags = argv.filter((a) => a.startsWith('--'));
  const [cmd, dir = 'scans', ...extra] = argv.filter((a) => !a.startsWith('--'));
  // Own properties only: a command named "constructor" or "toString" must not resolve to an inherited member.
  const allowed = cmd !== undefined && Object.hasOwn(ALLOWED_FLAGS, cmd) ? ALLOWED_FLAGS[cmd] : undefined;
  // `report` needs a report kind; --fix-first is the only one so far.
  if (!allowed || extra.length > 0 || flags.some((f) => !allowed.includes(f)) || (cmd === 'report' && !flags.includes('--fix-first'))) {
    console.error(USAGE);
    return 2;
  }
  const allowPartial = flags.includes('--allow-partial');
  const tools = cmd === 'summarize' ? SUMMARIZE_TOOLS : cmd === 'secrets' ? SECRETS_TOOLS : REPORT_TOOLS;

  const report = loadScans(dir, tools);
  const s = printIngestion(report, tools, allowPartial);
  if (cmd === 'summarize') summarize(report);
  else if (cmd === 'secrets') secrets(report);
  else fixFirstReport(report);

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
