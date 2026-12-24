import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ZodError } from 'zod';
import { SCANNERS, type ParseContext, type ScannerSource } from '../adapters/registry.js';
import { FingerprintError, createKeyProvider, keyErrorDetail, type KeyProvider } from '../core/fingerprint.js';
import {
  displayInvalidRepoId,
  isValidRepoId,
  safeText,
  type IngestReport,
  type IngestResult,
  type IngestWarning,
  type ToolId,
} from '../core/ingest.js';
import { mergeByAlias, mergeByKey } from '../core/dedup.js';
import type { Finding } from '../core/schema.js';
import { byCodeUnit, jsonErrorPosition } from '../core/util.js';

const MAX_ISSUES = 5;

// Repos are inferred from the scanner files that exist (<prefix>-<repo>.json), so a repo
// with no files at all cannot be discovered until configuration lists the targets.
// The id group is deliberately permissive here; it is validated separately so that an
// invalid id is reported instead of silently skipped.
const INPUT_FILE = new RegExp(
  `^(${Object.values(SCANNERS).map((s) => s.filePrefix).join('|')})-(.*)\\.(json|sarif)$`,
);
const SCANNER_LIKE = /\.(json|sarif)$/i;

function errnoName(e: unknown): string {
  const code = (e as NodeJS.ErrnoException | undefined)?.code;
  return typeof code === 'string' && /^[A-Z0-9_]{1,20}$/.test(code) ? code : 'READ_ERROR';
}

// Schema paths and issue codes only. Zod messages and input values are never used.
function shapeDetail(e: ZodError): string {
  const shown = e.issues.slice(0, MAX_ISSUES).map((i) => {
    const path = i.path.map((p) => safeText(String(p), 40)).join('.') || '(root)';
    return `${path}: ${safeText(i.code, 40)}`;
  });
  const more = e.issues.length - shown.length;
  return shown.join('; ') + (more > 0 ? `; +${more} more` : '');
}

// Counts only: how many findings of this input had to use location-based identity, by reason.
function locationIdentityWarning(r: IngestResult): IngestWarning | undefined {
  if (r.status !== 'success') return undefined;
  let redacted = 0;
  let noSecret = 0;
  for (const f of r.findings) {
    if (f.identity?.kind !== 'location') continue;
    if (f.identity.reason === 'redacted') redacted++;
    else noSecret++;
  }
  return redacted + noSecret === 0 ? undefined : { code: 'LOCATION_IDENTITY', tool: r.tool, repo: r.repo, redacted, noSecret };
}

// Key parts are escaped, so a raw '|' only ever separates parts.
const LINE_KEY = /^sast\|[^|]*\|[^|]*\|line:\d+\|\d+$/;

function lineIdentityWarning(r: IngestResult): IngestWarning | undefined {
  if (r.status !== 'success') return undefined;
  const count = r.findings.filter((f) => LINE_KEY.test(f.key)).length;
  return count === 0 ? undefined : { code: 'LINE_IDENTITY', tool: r.tool, repo: r.repo, count };
}

function skippedWarning(r: IngestResult): IngestWarning | undefined {
  if (r.status !== 'success' || !r.skippedNoLocation) return undefined;
  return { code: 'FINDINGS_SKIPPED', tool: r.tool, repo: r.repo, noLocation: r.skippedNoLocation };
}

function skippedResultWarnings(r: IngestResult): IngestWarning[] {
  if (r.status !== 'success') return [];
  const out: IngestWarning[] = [];
  for (const [cls, count] of Object.entries(r.skippedClasses ?? {}).sort(([a], [b]) => byCodeUnit(a, b))) {
    out.push({ code: 'SKIPPED_CLASS', tool: r.tool, repo: r.repo, class: cls, count });
  }
  for (const [type, count] of Object.entries(r.skippedEcosystems ?? {}).sort(([a], [b]) => byCodeUnit(a, b))) {
    out.push({ code: 'SKIPPED_ECOSYSTEM', tool: r.tool, repo: r.repo, type, count });
  }
  return out;
}

// Counts of advisory groups that could not be merged across scanners, per repo. Counts only.
function ambiguousAliasWarnings(results: readonly IngestResult[]): IngestWarning[] {
  const byRepo = new Map<string, Finding[]>();
  for (const r of results) {
    if (r.status === 'success') byRepo.set(r.repo, [...(byRepo.get(r.repo) ?? []), ...r.findings.filter((f) => f.category === 'sca')]);
  }
  const out: IngestWarning[] = [];
  for (const repo of [...byRepo.keys()].sort(byCodeUnit)) {
    const { ambiguous } = mergeByAlias(mergeByKey(byRepo.get(repo)!));
    if (ambiguous > 0) out.push({ code: 'AMBIGUOUS_ALIAS', repo, count: ambiguous });
  }
  return out;
}

function ingestOne(dir: string, scanner: ScannerSource, repo: string, ctx: ParseContext): IngestResult {
  const inputPath = join(dir, `${scanner.filePrefix}-${repo}.${scanner.ext ?? 'json'}`);
  const base = { tool: scanner.tool, repo, inputPath, findings: [] };

  let text: string;
  try {
    text = readFileSync(inputPath, 'utf8');
  } catch (e) {
    const code = errnoName(e);
    if (code === 'ENOENT') return { ...base, status: 'missing', error: { code: 'NOT_FOUND' } };
    return { ...base, status: 'failed', error: { code: 'UNREADABLE', detail: code } };
  }

  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch (e) {
    const pos = jsonErrorPosition(e);
    return {
      ...base,
      status: 'failed',
      error: { code: 'INVALID_JSON', detail: pos ? `position ${pos}` : undefined },
    };
  }

  try {
    const stats = { noLocation: 0, skippedClasses: {} as Record<string, number>, skippedEcosystems: {} as Record<string, number> };
    const findings = scanner.parse(raw, repo, { ...ctx, stats });
    return {
      ...base,
      status: 'success',
      findingCount: findings.length,
      findings,
      ...(stats.noLocation > 0 && { skippedNoLocation: stats.noLocation }),
      ...(Object.keys(stats.skippedClasses).length > 0 && { skippedClasses: stats.skippedClasses }),
      ...(Object.keys(stats.skippedEcosystems).length > 0 && { skippedEcosystems: stats.skippedEcosystems }),
    };
  } catch (e) {
    if (e instanceof FingerprintError) {
      // A usable secret was found but identity cannot be derived. Fail the whole input rather than
      // fall back to a weaker identity. Only fixed text, the key source and a reason code are reported.
      if (e.code === 'FINGERPRINT_KEY_MISSING' || e.code === 'FINGERPRINT_KEY_INVALID') {
        return { ...base, status: 'failed', error: { code: e.code, detail: keyErrorDetail(e) } };
      }
      return { ...base, status: 'failed', error: { code: 'ADAPTER_ERROR' } };
    }
    if (e instanceof ZodError) {
      return { ...base, status: 'failed', error: { code: 'INVALID_SHAPE', detail: shapeDetail(e) } };
    }
    return { ...base, status: 'failed', error: { code: 'ADAPTER_ERROR' } };
  }
}

// `tools` is the set of scanners the calling command expects. Only those inputs are read,
// so a command never reports (or fails on) scanners it does not need.
// Directory entries are only ever inspected by name here; unrecognised and invalid-id
// files are never opened.
// `opts.keyProvider` supplies the fingerprint key (lazy, so it is only used when an input holds a
// usable secret). It defaults to a provider reading the environment, created once per call.
export function loadScans(
  dir: string,
  tools: readonly ToolId[],
  opts: { keyProvider?: KeyProvider } = {},
): IngestReport {
  const ctx: ParseContext = { keyProvider: opts.keyProvider ?? createKeyProvider() };
  let names: string[];
  try {
    names = readdirSync(dir).sort();
  } catch (e) {
    const missing = errnoName(e) === 'ENOENT';
    return {
      dir,
      repos: [],
      results: [],
      warnings: [],
      problem: missing ? 'DIR_NOT_FOUND' : 'DIR_UNREADABLE',
    };
  }

  const validRepos = new Set<string>();
  const seenTools = new Set<ToolId>();
  const rejected: IngestResult[] = [];
  const warnings: IngestWarning[] = [];
  for (const name of names) {
    const m = INPUT_FILE.exec(name);
    const scanner = m ? Object.values(SCANNERS).find((s) => s.filePrefix === m[1]) : undefined;
    if (!m || !scanner || m[3] !== (scanner.ext ?? 'json')) {
      if (SCANNER_LIKE.test(name)) warnings.push({ code: 'UNRECOGNISED_FILE', file: name });
      continue;
    }
    // Optional scanners the command does not consume must not create repositories (and so false gaps).
    if (scanner.optional && !tools.includes(scanner.tool)) continue;
    seenTools.add(scanner.tool);
    const id = m[2] ?? '';
    if (isValidRepoId(id)) {
      validRepos.add(id);
      continue;
    }
    // Files of scanners this command does not expect are ignored, like any other command-irrelevant input.
    if (tools.includes(scanner.tool)) {
      rejected.push({
        tool: scanner.tool,
        repo: displayInvalidRepoId(id),
        status: 'failed',
        inputPath: join(dir, name),
        error: { code: 'INVALID_REPO_ID' },
        findings: [],
      });
    }
  }

  const repos = [...validRepos].sort();
  if (repos.length === 0 && rejected.length === 0) {
    return { dir, repos, results: [], warnings, problem: 'NO_INPUTS' };
  }

  const results: IngestResult[] = [];
  for (const repo of repos) {
    for (const tool of tools) {
      const scanner = SCANNERS[tool];
      if (scanner.optional && !seenTools.has(tool)) {
        const inputPath = join(dir, `${scanner.filePrefix}-${repo}.${scanner.ext ?? 'json'}`);
        results.push({ tool, repo, inputPath, status: 'not_run', findings: [] });
      } else results.push(ingestOne(dir, scanner, repo, ctx));
    }
  }
  results.push(...rejected);
  for (const r of results) {
    const w = locationIdentityWarning(r) ?? lineIdentityWarning(r);
    if (w) warnings.push(w);
    const sk = skippedWarning(r);
    if (sk) warnings.push(sk);
    warnings.push(...skippedResultWarnings(r));
  }
  warnings.push(...ambiguousAliasWarnings(results));
  return { dir, repos, results, warnings };
}
