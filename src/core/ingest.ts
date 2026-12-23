import type { Finding } from './schema.js';
import { sanitize } from './util.js';

export const TOOL_IDS = ['osv-scanner', 'gitleaks'] as const;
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

// Warnings never affect the exit code. They only name files; file contents are never read.
export interface IngestWarning {
  code: 'UNRECOGNISED_FILE';
  file: string;
}

export interface IngestResult {
  tool: ToolId;
  repo: string;
  status: IngestStatus;
  inputPath: string;
  toolVersion?: string; // scanner JSON rarely carries a version, so this is usually unknown
  findingCount?: number; // success only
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

export function warningLines(warnings: readonly IngestWarning[], expectedPatterns: readonly string[]): string[] {
  if (warnings.length === 0) return [];
  const lines = ['Warnings (these do not affect the exit code):'];
  for (const w of warnings.slice(0, MAX_WARNING_FILES)) {
    lines.push(`  - unrecognised input file ignored: ${safeText(w.file, 120)}`);
  }
  const more = warnings.length - MAX_WARNING_FILES;
  if (more > 0) lines.push(`  - +${more} more`);
  lines.push(`  Expected file names: ${expectedPatterns.join(', ')}`);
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
