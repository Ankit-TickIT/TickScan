import type { KeyProvider } from '../core/fingerprint.js';
import type { Finding } from '../core/schema.js';
import type { ToolId } from '../core/ingest.js';
import { gitleaksToFindings } from './gitleaks.js';
import { osvToFindings } from './osv.js';
import { opengrepToFindings, type OpengrepStats } from './opengrep.js';
import { trivyToFindings, type TrivyStats } from './trivy.js';

// Per-run services handed to adapters. Adapters take what they need from it; nothing is global.
export interface ParseContext {
  keyProvider: KeyProvider; // lazy: resolves the fingerprint key only when a usable secret is found
  stats?: OpengrepStats & TrivyStats; // per-input counts of results an adapter had to skip
}

// Explicit list of supported scanners. Add a scanner by adding one entry here.
export interface ScannerSource {
  tool: ToolId; // same id the adapter writes to Finding.sources[].tool
  filePrefix: string; // input files are <filePrefix>-<repo>.<ext>
  ext?: 'sarif'; // default is json
  // Optional scanners report `not_run` (not `missing`) for every repo when no input file for them exists at all.
  // If some repos have a file and others do not, the gaps are `missing` as usual.
  optional?: boolean;
  parse: (raw: unknown, repo: string, ctx: ParseContext) => Finding[];
}

export const SCANNERS: Record<ToolId, ScannerSource> = {
  'osv-scanner': { tool: 'osv-scanner', filePrefix: 'osv', parse: (raw, repo) => osvToFindings(raw, repo) },
  gitleaks: {
    tool: 'gitleaks',
    filePrefix: 'gitleaks',
    parse: (raw, repo, ctx) => gitleaksToFindings(raw, repo, undefined, ctx.keyProvider),
  },
  opengrep: { tool: 'opengrep', filePrefix: 'opengrep', ext: 'sarif', optional: true, parse: (raw, repo, ctx) => opengrepToFindings(raw, repo, undefined, ctx.stats) },
  trivy: { tool: 'trivy', filePrefix: 'trivy', optional: true, parse: (raw, repo, ctx) => trivyToFindings(raw, repo, ctx.stats) },
};
