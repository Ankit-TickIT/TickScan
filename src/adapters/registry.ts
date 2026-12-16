import type { Finding } from '../core/schema.js';
import type { ToolId } from '../core/ingest.js';
import { gitleaksToFindings } from './gitleaks.js';
import { osvToFindings } from './osv.js';

// Explicit list of supported scanners. Add a scanner by adding one entry here.
export interface ScannerSource {
  tool: ToolId; // same id the adapter writes to Finding.sources[].tool
  filePrefix: string; // input files are <filePrefix>-<repo>.json
  parse: (raw: unknown, repo: string) => Finding[];
}

export const SCANNERS: Record<ToolId, ScannerSource> = {
  'osv-scanner': { tool: 'osv-scanner', filePrefix: 'osv', parse: (raw, repo) => osvToFindings(raw, repo) },
  gitleaks: { tool: 'gitleaks', filePrefix: 'gitleaks', parse: (raw, repo) => gitleaksToFindings(raw, repo) },
};
