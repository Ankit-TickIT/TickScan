import { createHash } from 'node:crypto';
import type { Severity } from './schema.js';

export const hash = (s: string, n = 12): string =>
  createHash('sha256').update(s).digest('hex').slice(0, n);

export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 5, high: 4, medium: 3, low: 2, info: 1, unknown: 0,
};

// CVSS v3 bands
export function severityFromScore(score: number): Severity {
  if (score >= 9) return 'critical';
  if (score >= 7) return 'high';
  if (score >= 4) return 'medium';
  if (score > 0) return 'low';
  return 'info';
}

// Strict CVSS base score parser. Anything that is not a plain number in 0-10
// (empty, text, vector strings, null, out of range) is undefined, never 0.
export function parseScore(value: unknown): number | undefined {
  let n: number;
  if (typeof value === 'number') n = value;
  else if (typeof value === 'string' && /^\s*\d+(\.\d+)?\s*$/.test(value)) n = Number(value);
  else return undefined;
  return Number.isFinite(n) && n >= 0 && n <= 10 ? n : undefined;
}

// Treat GHSA / CVE / other IDs of one advisory as one advisory.
export function canonicalAdvisory(ids: string[]): string {
  return (
    ids.find((i) => i.startsWith('GHSA-')) ??
    ids.find((i) => i.startsWith('CVE-')) ??
    [...ids].sort()[0] ??
    'unknown'
  );
}

// Scanners run in Docker see the repo at /repo. Store repo-relative POSIX paths.
export function toRelPath(p: string, root = '/repo'): string {
  const norm = p.replace(/\\/g, '/');
  if (norm === root) return '.';
  return norm.startsWith(root + '/') ? norm.slice(root.length + 1) : norm.replace(/^\/+/, '');
}

export const uniq = <T>(xs: T[]): T[] => [...new Set(xs)];

// Strip control characters before printing scanner-provided text.
export const sanitize = (s: string): string => s.replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ');

// JSON.parse error messages quote the start of the input, and scanner files such as
// Gitleaks output carry raw secrets. Only the numeric error position is safe to report.
export function jsonErrorPosition(e: unknown): string | undefined {
  return /position (\d+)/.exec((e as Error).message)?.[1];
}

export function parseJsonSafe(text: string, label: string): unknown {
  try {
    return JSON.parse(text);
  } catch (e) {
    const pos = jsonErrorPosition(e);
    throw new Error(`Cannot parse ${sanitize(label)}: invalid JSON${pos ? ` at position ${pos}` : ''}`);
  }
}
