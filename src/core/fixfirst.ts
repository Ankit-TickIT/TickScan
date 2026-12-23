import { SCOPE_PRECEDENCE, locationScopes, mergeFindings, reconcileScope } from './dedup.js';
import type { Finding, Scope, Severity } from './schema.js';
import { compareSemVer, compareVersionText, parseSemVer, type SemVer } from './semver.js';
import { SEVERITY_RANK, byCodeUnit, uniq } from './util.js';

// Fix-first remediation: turns aggregated dependency findings into upgrade actions.
//
// A recommendation is only ever a version that the scanner's advisory data lists as fixed, and
// only when it is a safe step from the installed version:
//   - it is newer than the installed version,
//   - it is in the same release line (same major; for 0.x also the same minor, because a 0.x minor
//     bump can break callers),
//   - it is a stable release unless the installed version is itself a prerelease.
// The smallest such version is chosen per finding. For one installed package the target is the
// highest of those, so a single upgrade resolves every finding that has a compatible fix.
// Findings without a compatible fix are reported as such, never given an invented version, and a
// fix that exists only in a newer release line is shown for information but not recommended.
//
// Only fixed versions are used. Advisory "introduced" bounds are not part of the ingested findings,
// so the logic assumes a listed fix stays fixed in later versions of the same line.

// Version ordering is trustworthy only for SemVer ecosystems. Others are reported, not guessed.
const SEMVER_ECOSYSTEMS: ReadonlySet<string> = new Set(['npm', 'crates.io']);

export type NoFixReason =
  | 'no-fix-data'
  | 'newer-line-only'
  | 'no-applicable-fix'
  | 'unparseable-version'
  | 'unsupported-ecosystem';

export interface FixFirstItem {
  kind: 'upgrade' | 'no-fix';
  ecosystem: string;
  name: string;
  current: string;
  target?: string; // upgrade only: a version taken verbatim from advisory data
  change?: 'patch' | 'minor'; // upgrade only: how far target is from current within the line
  reason?: NoFixReason; // no-fix only
  newerLine?: string; // no-fix only, newer-line-only: smallest listed fix in another line (information)
  severity: Severity; // highest severity among the findings in this item
  scope: Scope; // reconciled across the item's findings: prod > unknown > optional > dev
  repos: string[]; // sorted
  findings: Finding[]; // the merged findings this item covers, sorted; each finding is in exactly one item
}

export interface FixFirstReport {
  upgrades: FixFirstItem[]; // ranked, most urgent first
  unresolved: FixFirstItem[]; // ranked; findings with no compatible fix identified
  totals: { findings: number; repos: number; upgradeFindings: number; unresolvedFindings: number };
}

type Fix = { text: string; sv: SemVer };
type Verdict = { fix: Fix } | { reason: NoFixReason; newerLine?: string };
type ItemBase = Pick<FixFirstItem, 'kind' | 'ecosystem' | 'name' | 'current' | 'target' | 'change' | 'reason'>;

const sortVersions = (xs: Fix[]): Fix[] => [...xs].sort((a, b) => compareSemVer(a.sv, b.sv) || byCodeUnit(a.text, b.text));
const sameLine = (v: SemVer, f: SemVer): boolean => f.major === v.major && (v.major !== 0 || f.minor === v.minor);

function assess(f: Finding): Verdict {
  const pkg = f.pkg!;
  if (!SEMVER_ECOSYSTEMS.has(pkg.ecosystem)) return { reason: 'unsupported-ecosystem' };
  const installed = parseSemVer(pkg.version);
  if (!installed) return { reason: 'unparseable-version' };
  if (f.fixedIn.length === 0) return { reason: 'no-fix-data' };

  // Non-SemVer entries (for example commit ids from GIT ranges) are ignored, not interpreted.
  const fixes: Fix[] = f.fixedIn.flatMap((text) => {
    const sv = parseSemVer(text);
    return sv ? [{ text, sv }] : [];
  });
  if (fixes.length === 0) return { reason: 'no-applicable-fix' };

  const newer = fixes.filter((x) => compareSemVer(x.sv, installed) > 0);
  const compatible = newer.filter((x) => sameLine(installed, x.sv) && !(x.sv.prerelease.length > 0 && installed.prerelease.length === 0));
  if (compatible.length > 0) return { fix: sortVersions(compatible)[0]! };

  const elsewhere = sortVersions(newer.filter((x) => !sameLine(installed, x.sv)));
  if (elsewhere.length > 0) {
    const stable = elsewhere.find((x) => x.sv.prerelease.length === 0);
    return { reason: 'newer-line-only', newerLine: (stable ?? elsewhere[0]!).text };
  }
  return { reason: 'no-applicable-fix' };
}

const findingOrder = (a: Finding, b: Finding): number => byCodeUnit(a.repo, b.repo) || byCodeUnit(a.id, b.id) || byCodeUnit(a.key, b.key);

function finish(base: ItemBase, findings: Finding[], newerLines: string[]): FixFirstItem {
  const sorted = [...findings].sort(findingOrder);
  const severity = sorted.reduce<Severity>((best, f) => (SEVERITY_RANK[f.severity] > SEVERITY_RANK[best] ? f.severity : best), sorted[0]!.severity);
  const newerLine = [...newerLines].sort(compareVersionText)[0];
  return {
    ...base,
    ...(newerLine !== undefined && { newerLine }),
    severity,
    scope: reconcileScope(sorted.flatMap(locationScopes)),
    repos: uniq(sorted.map((f) => f.repo)).sort(byCodeUnit),
    findings: sorted,
  };
}

// Most urgent first: highest severity, then the scope most likely to matter (prod, then unknown,
// then optional, then dev), then how many repositories are affected, then how many findings.
// Name, version and target make the order total, so ties never depend on input order.
const byPriority = (a: FixFirstItem, b: FixFirstItem): number =>
  SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
  SCOPE_PRECEDENCE[b.scope] - SCOPE_PRECEDENCE[a.scope] ||
  b.repos.length - a.repos.length ||
  b.findings.length - a.findings.length ||
  byCodeUnit(a.name, b.name) ||
  byCodeUnit(a.ecosystem, b.ecosystem) ||
  compareVersionText(a.current, b.current) ||
  compareVersionText(a.target ?? '', b.target ?? '') ||
  byCodeUnit(a.reason ?? '', b.reason ?? '');

export function buildFixFirst(findings: readonly Finding[]): FixFirstReport {
  // Merging is idempotent, so already merged input is unchanged and unmerged input cannot be double counted.
  const sca = mergeFindings(findings.filter((f) => f.category === 'sca' && f.pkg !== undefined));

  // One installed package in one repository: its findings share the installed version, so one
  // upgrade can resolve them together.
  const installed = new Map<string, Finding[]>();
  for (const f of sca) {
    const k = JSON.stringify([f.repo, f.pkg!.ecosystem, f.pkg!.name, f.pkg!.version]);
    installed.set(k, [...(installed.get(k) ?? []), f]);
  }

  // The same action in several repositories is one item.
  const items = new Map<string, { base: ItemBase; findings: Finding[]; newerLines: string[] }>();
  const add = (key: string, base: ItemBase, fs: Finding[], newerLines: string[] = []) => {
    const cur = items.get(key) ?? { base, findings: [], newerLines: [] };
    cur.findings.push(...fs);
    cur.newerLines.push(...newerLines);
    items.set(key, cur);
  };

  for (const group of installed.values()) {
    const { ecosystem, name, version } = group[0]!.pkg!;
    const fixable: { f: Finding; fix: Fix }[] = [];
    const unresolved = new Map<NoFixReason, { fs: Finding[]; newer: string[] }>();
    for (const f of group) {
      const v = assess(f);
      if ('fix' in v) {
        fixable.push({ f, fix: v.fix });
        continue;
      }
      const cur = unresolved.get(v.reason) ?? { fs: [], newer: [] };
      cur.fs.push(f);
      if (v.newerLine !== undefined) cur.newer.push(v.newerLine);
      unresolved.set(v.reason, cur);
    }

    if (fixable.length > 0) {
      const target = sortVersions(fixable.map((x) => x.fix)).at(-1)!;
      const from = parseSemVer(version)!;
      const change = from.major === target.sv.major && from.minor === target.sv.minor ? 'patch' : 'minor';
      add(JSON.stringify(['upgrade', ecosystem, name, version, target.text]), { kind: 'upgrade', ecosystem, name, current: version, target: target.text, change }, fixable.map((x) => x.f));
    }
    for (const [reason, { fs, newer }] of unresolved) {
      add(JSON.stringify(['no-fix', ecosystem, name, version, reason]), { kind: 'no-fix', ecosystem, name, current: version, reason }, fs, newer);
    }
  }

  const built = [...items.values()].map((i) => finish(i.base, i.findings, i.newerLines));
  const upgrades = built.filter((i) => i.kind === 'upgrade').sort(byPriority);
  const unresolved = built.filter((i) => i.kind === 'no-fix').sort(byPriority);
  const count = (xs: FixFirstItem[]) => xs.reduce((n, i) => n + i.findings.length, 0);
  return {
    upgrades,
    unresolved,
    totals: {
      findings: sca.length,
      repos: new Set(sca.map((f) => f.repo)).size,
      upgradeFindings: count(upgrades),
      unresolvedFindings: count(unresolved),
    },
  };
}
