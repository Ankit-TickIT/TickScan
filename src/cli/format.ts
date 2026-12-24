import { locationScopes, reconcileScope } from '../core/dedup.js';
import type { FixFirstItem, NoFixReason } from '../core/fixfirst.js';
import { safeText } from '../core/ingest.js';
import type { Finding, Scope } from '../core/schema.js';
import { SEVERITY_RANK, byCodeUnit, sanitize, uniq } from '../core/util.js';

export interface FixFirstRow {
  '#': number;
  package: string;
  current: string;
  target: string;
  severity: string;
  findings: number;
  'repositories (scope)': string;
  action: string;
}

const NO_FIX_TEXT: Record<NoFixReason, string> = {
  'no-fix-data': 'No compatible fix identified (no fixed version listed)',
  'newer-line-only': 'No compatible fix identified (fixed only in a newer line',
  'no-applicable-fix': 'No compatible fix identified (no newer stable fix in this line)',
  'unparseable-version': 'No compatible fix identified (installed version is not valid semver)',
  'unsupported-ecosystem': 'No compatible fix identified (version ordering unsupported for this ecosystem)',
};

// What the developer should do, in words. A target is only ever a version taken from advisory data.
export function fixFirstAction(item: FixFirstItem): string {
  if (item.kind === 'upgrade') return `Upgrade to ${safeText(item.target ?? '', 60)} (${item.change === 'patch' ? 'patch' : 'minor'})`;
  const base = NO_FIX_TEXT[item.reason ?? 'no-fix-data'];
  if (item.reason !== 'newer-line-only') return base;
  // A fix in another line is information only; the wording keeps it from reading as a recommendation.
  return `${base}${item.newerLine === undefined ? '' : `, from ${safeText(item.newerLine, 60)}`}; review manually)`;
}

// One row per remediation item, in the order given (already ranked). `start` numbers the rows.
export function fixFirstRows(items: readonly FixFirstItem[], start = 1): FixFirstRow[] {
  return items.map((item, i) => ({
    '#': start + i,
    package: item.ecosystem === 'npm' ? safeText(item.name, 80) : `${safeText(item.name, 80)} [${safeText(item.ecosystem, 20)}]`,
    current: safeText(item.current, 60),
    target: item.target === undefined ? '-' : safeText(item.target, 60),
    severity: item.severity,
    findings: item.findings.length,
    'repositories (scope)': formatScopeAttribution(item.findings),
    action: fixFirstAction(item),
  }));
}

export interface SecretRow {
  repo: string;
  severity: string;
  rule: string | undefined;
  file: string;
  line: number | undefined;
  identity: string;
  'same secret': string;
}

// One row per location, so a secret found in several places is never reduced to its first
// location. Locations of one finding stay together. Findings that have several locations are
// numbered ("#1") in the "same secret" column; single-location findings leave it empty.
// Rule comes from the location (several rules can match one secret), then from the finding.
// Nothing here can show a secret value, a key or a fingerprint: only identity kind and reason.
export function secretRows(findings: readonly Finding[]): SecretRow[] {
  // Severity first, then repo, file and line (numerically), then key and id as final tie-breakers,
  // so the order is readable and does not depend on how findings were merged or keyed.
  const first = (f: Finding) => f.locations[0];
  const ordered = [...findings].sort(
    (a, b) =>
      SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
      byCodeUnit(a.repo, b.repo) ||
      byCodeUnit(first(a)?.path ?? '', first(b)?.path ?? '') ||
      (first(a)?.startLine ?? 0) - (first(b)?.startLine ?? 0) ||
      byCodeUnit(a.key, b.key) ||
      byCodeUnit(a.id, b.id),
  );
  let group = 0;
  return ordered.flatMap((f) => {
    const label = f.locations.length > 1 ? `#${++group}` : '';
    const identity = !f.identity ? '-' : f.identity.kind === 'content' ? 'content' : `location (${f.identity.reason})`;
    return f.locations.map((l) => {
      const rule = l.ruleId ?? f.ruleId;
      return {
        repo: safeText(f.repo),
        severity: f.severity,
        rule: rule === undefined ? undefined : safeText(rule),
        file: sanitize(l.path),
        line: l.startLine,
        identity,
        'same secret': label,
      };
    });
  });
}

// Repository-to-scope attribution for the Fix-First view, e.g. "cpq-backend:prod, cpq-frontend:dev".
// A scope belongs to a repository, so scopes are never pooled across repositories.
// If the lockfile locations of one repository disagree, the reconciled scope is shown
// (same precedence as merging) together with every scope involved.
export function formatScopeAttribution(findings: readonly Finding[]): string {
  const byRepo = new Map<string, Scope[]>();
  for (const f of findings) {
    if (!f.pkg) continue;
    byRepo.set(f.repo, [...(byRepo.get(f.repo) ?? []), ...locationScopes(f)]);
  }
  return [...byRepo.entries()]
    .sort(([a], [b]) => byCodeUnit(a, b))
    .map(([repo, found]) => {
      const scopes = uniq(found).sort(byCodeUnit);
      const label = `${safeText(repo)}:${reconcileScope(scopes)}`;
      return scopes.length > 1 ? `${label} (conflict: ${scopes.join(', ')})` : label;
    })
    .join(', ');
}
