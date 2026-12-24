import type { Finding } from './schema.js';
import { sanitize } from './util.js';

export const TOOL_IDS = ['osv-scanner', 'gitleaks', 'opengrep', 'trivy'] as const;
export type ToolId = (typeof TOOL_IDS)[number];

// Ingestion status is independent of how many findings were produced:
// success with 0 findings is a real clean result, missing and failed are not.
export type IngestStatus = 'success' | 'missing' | 'failed' | 'not_run';

export type IngestErrorCode =
  | 'NOT_FOUND'
  | 'UNREADABLE'
  | 'INVALID_JSON'
  | 'INVALID_SHAPE'
  | 'ADAPTER_ERROR'
  | 'INVALID_REPO_ID'
  | 'FINGERPRINT_KEY_MISSING'
  | 'FINGERPRINT_KEY_INVALID';

// Problems with the input directory itself, before any scanner file is considered.
export type IngestProblem = 'DIR_NOT_FOUND' | 'DIR_UNREADABLE' | 'NO_INPUTS';

// Warnings never affect the exit code. UNRECOGNISED_FILE only names a file (it is never opened).
// LOCATION_IDENTITY carries counts only: how many secret findings of one input could not get a
// content identity, split by reason. It never carries a value, a key or a fingerprint.
// FINDINGS_SKIPPED is a count of scanner results dropped because they carried no location. Counts only.
// LINE_IDENTITY is a count of SAST findings identified by line number because the scanner gave no snippet.
export type IngestWarning =
  | { code: 'UNRECOGNISED_FILE'; file: string }
  | { code: 'LOCATION_IDENTITY'; tool: ToolId; repo: string; redacted: number; noSecret: number }
  | { code: 'LINE_IDENTITY'; tool: ToolId; repo: string; count: number }
  | { code: 'FINDINGS_SKIPPED'; tool: ToolId; repo: string; noLocation: number }
  | { code: 'SKIPPED_CLASS'; tool: ToolId; repo: string; class: string; count: number }
  | { code: 'SKIPPED_ECOSYSTEM'; tool: ToolId; repo: string; type: string; count: number }
  | { code: 'AMBIGUOUS_ALIAS'; repo: string; count: number };

export interface IngestResult {
  tool: ToolId;
  repo: string;
  status: IngestStatus;
  inputPath: string;
  toolVersion?: string; // scanner JSON rarely carries a version, so this is usually unknown
  findingCount?: number; // success only
  skippedNoLocation?: number; // success only: results dropped for lack of a location
  // success only: Trivy results skipped as unsupported, counted by allow-listed label (never by content)
  skippedClasses?: Record<string, number>;
  skippedEcosystems?: Record<string, number>;
  // detail is built only from fixed codes, errno names, positions and schema paths.
  // Never put parser messages or scanner values in it.
  error?: { code: IngestErrorCode; detail?: string };
  findings: Finding[]; // empty unless status is success
}

export interface IngestReport {
  dir: string;
  repos: string[]; // valid repo ids only; inputs with invalid ids appear in results as failed
  results: IngestResult[];
  warnings: IngestWarning[];
  problem?: IngestProblem;
}

export interface IngestSummary {
  success: number;
  missing: number;
  failed: number;
  not_run: number;
  usable: boolean; // at least one input was ingested
  complete: boolean; // usable, and nothing is missing or failed
}

export const safeText = (s: string, max = 200): string => {
  const clean = sanitize(s);
  return clean.length > max ? `${clean.slice(0, max)}...` : clean;
};

// Repo ids come from file names and end up in paths and reports, so they are allow-listed.
export const REPO_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;
export const isValidRepoId = (id: string): boolean => REPO_ID.test(id);

// Display form of a rejected repo id: sanitised and truncated, never the raw string.
export const displayInvalidRepoId = (raw: string): string => (raw === '' ? '(empty)' : safeText(raw, 40));

export const MAX_WARNING_FILES = 10;
export const MAX_WARNING_REPOS = 10;

const countText = (redacted: number, noSecret: number): string =>
  [redacted > 0 && `${redacted} redacted`, noSecret > 0 && `${noSecret} no-secret`].filter(Boolean).join(', ');

// One aggregated block for every input that used location-based identity, however many inputs
// and findings there are. Counts only; reasons are explained once.
function locationIdentityLines(warnings: readonly Extract<IngestWarning, { code: 'LOCATION_IDENTITY' }>[]): string[] {
  if (warnings.length === 0) return [];
  const redacted = warnings.reduce((n, w) => n + w.redacted, 0);
  const noSecret = warnings.reduce((n, w) => n + w.noSecret, 0);
  const total = redacted + noSecret;
  const lines = [`  - ${total} secret finding(s) use location-based identity (${countText(redacted, noSecret)}):`];
  if (redacted > 0) lines.push('      redacted: the scanner replaced the secret value (for example gitleaks --redact).');
  if (noSecret > 0) lines.push('      no-secret: the scanner output has no secret value (older format or empty).');
  lines.push('      Location-based identity cannot reliably correlate the same secret across different locations,');
  lines.push('      and it changes when the code moves. Content identity needs the unredacted value and a');
  lines.push('      fingerprint key (see docs/secret-identity.md).');
  for (const w of warnings.slice(0, MAX_WARNING_REPOS)) {
    lines.push(`      ${w.tool} ${safeText(w.repo, 60)}: ${countText(w.redacted, w.noSecret)}`);
  }
  const more = warnings.length - MAX_WARNING_REPOS;
  if (more > 0) lines.push(`      +${more} more input(s)`);
  return lines;
}

export function warningLines(warnings: readonly IngestWarning[], expectedPatterns: readonly string[]): string[] {
  if (warnings.length === 0) return [];
  const files = warnings.filter((w): w is Extract<IngestWarning, { code: 'UNRECOGNISED_FILE' }> => w.code === 'UNRECOGNISED_FILE');
  const identities = warnings.filter((w): w is Extract<IngestWarning, { code: 'LOCATION_IDENTITY' }> => w.code === 'LOCATION_IDENTITY');
  const lines = ['Warnings (these do not affect the exit code):'];
  for (const w of files.slice(0, MAX_WARNING_FILES)) {
    lines.push(`  - unrecognised input file ignored: ${safeText(w.file, 120)}`);
  }
  const more = files.length - MAX_WARNING_FILES;
  if (more > 0) lines.push(`  - +${more} more`);
  if (files.length > 0) lines.push(`  Expected file names: ${expectedPatterns.join(', ')}`);
  lines.push(...locationIdentityLines(identities));
  const lineIds = warnings.filter((w): w is Extract<IngestWarning, { code: 'LINE_IDENTITY' }> => w.code === 'LINE_IDENTITY');
  if (lineIds.length > 0) {
    const total = lineIds.reduce((n, w) => n + w.count, 0);
    lines.push(`  - ${total} static-analysis finding(s) are identified by line number because the scanner gave no snippet;`);
    lines.push('      their identity changes when the code moves.');
    for (const w of lineIds.slice(0, MAX_WARNING_REPOS)) lines.push(`      ${w.tool} ${safeText(w.repo, 60)}: ${w.count}`);
    const more = lineIds.length - MAX_WARNING_REPOS;
    if (more > 0) lines.push(`      +${more} more input(s)`);
  }
  const skipped = warnings.filter((w): w is Extract<IngestWarning, { code: 'FINDINGS_SKIPPED' }> => w.code === 'FINDINGS_SKIPPED');
  if (skipped.length > 0) {
    const total = skipped.reduce((n, w) => n + w.noLocation, 0);
    lines.push(`  - ${total} scanner result(s) were skipped because they had no location; they are not in any count:`);
    for (const w of skipped.slice(0, MAX_WARNING_REPOS)) lines.push(`      ${w.tool} ${safeText(w.repo, 60)}: ${w.noLocation}`);
    const more = skipped.length - MAX_WARNING_REPOS;
    if (more > 0) lines.push(`      +${more} more input(s)`);
  }
  const classes = warnings.filter((w): w is Extract<IngestWarning, { code: 'SKIPPED_CLASS' }> => w.code === 'SKIPPED_CLASS');
  const types = warnings.filter((w): w is Extract<IngestWarning, { code: 'SKIPPED_ECOSYSTEM' }> => w.code === 'SKIPPED_ECOSYSTEM');
  const skippedLines = (items: { tool: ToolId; repo: string; label: string; count: number }[], what: string) => {
    if (items.length === 0) return;
    const total = items.reduce((n, w) => n + w.count, 0);
    lines.push(`  - ${total} Trivy result(s) were skipped (${what}; only npm dependency vulnerabilities are supported):`);
    for (const w of items.slice(0, MAX_WARNING_REPOS)) lines.push(`      ${w.tool} ${safeText(w.repo, 60)} ${w.label}: ${w.count}`);
    const more = items.length - MAX_WARNING_REPOS;
    if (more > 0) lines.push(`      +${more} more`);
  };
  skippedLines(classes.map((w) => ({ ...w, label: w.class })), 'unsupported result class');
  skippedLines(types.map((w) => ({ ...w, label: w.type })), 'unsupported ecosystem');
  const ambiguous = warnings.filter((w): w is Extract<IngestWarning, { code: 'AMBIGUOUS_ALIAS' }> => w.code === 'AMBIGUOUS_ALIAS');
  if (ambiguous.length > 0) {
    const total = ambiguous.reduce((n, w) => n + w.count, 0);
    lines.push(`  - ${total} advisory group(s) were not merged across scanners because the aliases were ambiguous:`);
    for (const w of ambiguous.slice(0, MAX_WARNING_REPOS)) lines.push(`      ${safeText(w.repo, 60)}: ${w.count}`);
    const more = ambiguous.length - MAX_WARNING_REPOS;
    if (more > 0) lines.push(`      +${more} more`);
  }
  return lines;
}

export function summarizeIngestion(report: IngestReport): IngestSummary {
  const count = (s: IngestStatus) => report.results.filter((r) => r.status === s).length;
  const success = count('success');
  const missing = count('missing');
  const failed = count('failed');
  const usable = !report.problem && success > 0;
  return {
    success,
    missing,
    failed,
    not_run: count('not_run'),
    usable,
    complete: usable && missing === 0 && failed === 0,
  };
}

// 0 = complete, 2 = partial or total failure. 1 is reserved for severity-gate failures.
// --allow-partial only downgrades a partial failure; it never applies when nothing was ingested.
export function ingestExitCode(report: IngestReport, opts: { allowPartial: boolean }): 0 | 2 {
  const s = summarizeIngestion(report);
  if (!s.usable) return 2;
  if (s.complete) return 0;
  return opts.allowPartial ? 0 : 2;
}

export function describeIngest(r: IngestResult): string {
  switch (r.status) {
    case 'success':
      return `success (${r.findingCount ?? r.findings.length} findings)`;
    case 'missing':
      return 'missing';
    case 'not_run':
      return 'not run';
    case 'failed': {
      const code = r.error?.code ?? 'UNKNOWN';
      return r.error?.detail ? `failed: ${code} (${safeText(r.error.detail)})` : `failed: ${code}`;
    }
  }
}

// Short label for per-repo tables where a number must not be shown for a gap.
export function notIngestedLabel(r: IngestResult): string {
  return r.status === 'not_run' ? 'not run' : r.status;
}

export function diagnosticLine(r: IngestResult): string {
  return `${r.tool} ${safeText(r.repo)}: ${describeIngest(r)} [${safeText(r.inputPath)}]`;
}

export function problemMessage(report: IngestReport): string | undefined {
  const dir = safeText(report.dir);
  switch (report.problem) {
    case 'DIR_NOT_FOUND':
      return `Input directory not found: ${dir}`;
    case 'DIR_UNREADABLE':
      return `Input directory cannot be read: ${dir}`;
    case 'NO_INPUTS':
      return `No scanner inputs found in ${dir}`;
    default:
      return undefined;
  }
}
