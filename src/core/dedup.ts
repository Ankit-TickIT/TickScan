import type { Finding, Scope } from './schema.js';
import { SEVERITY_RANK, byCodeUnit, hash, uniq } from './util.js';

type Location = Finding['locations'][number];
type Source = Finding['sources'][number];

const CONFIDENCE_RANK = { low: 1, medium: 2, high: 3 } as const;
// A positively established prod wins. unknown outranks optional and dev because it could be prod.
export const SCOPE_PRECEDENCE: Record<Scope, number> = { prod: 3, unknown: 2, optional: 1, dev: 0 };

// What a finding is, as opposed to where it was seen: findings may only merge when this matches.
// The key is expected to encode it already; this is the guard against a key collision.
// Non-secret findings use exactly the original form. A secret that carries an identity adds its
// kind and fingerprint (or reason), so different secrets and content-vs-location identities never merge.
export const identityOf = (f: Finding): string => {
  const base = [f.category, f.pkg ? [f.pkg.ecosystem, f.pkg.name, f.pkg.version] : null];
  if (f.category !== 'secret' || !f.identity) return JSON.stringify(base);
  const id = f.identity;
  return JSON.stringify([...base, id.kind === 'content' ? ['content', id.fingerprint, id.keyId] : ['location', id.reason]]);
};
export const identityHash = (f: Finding): string => hash(identityOf(f), 8);

// Scope evidence is per location. A location without scope is unknown, never assumed prod.
// A package finding with no locations at all can only offer its own pkg.scope.
export function locationScopes(f: Finding): Scope[] {
  if (!f.pkg) return [];
  const scopes = f.locations.length === 0 ? [f.pkg.scope] : f.locations.map((l) => l.scope ?? 'unknown');
  return uniq(scopes).sort(byCodeUnit);
}
export const hasScopeConflict = (f: Finding): boolean => locationScopes(f).length > 1;

export function reconcileScope(scopes: readonly Scope[]): Scope {
  return scopes.reduce<Scope>((best, s) => (SCOPE_PRECEDENCE[s] > SCOPE_PRECEDENCE[best] ? s : best), scopes[0] ?? 'unknown');
}

const optionalCompare = (a: string | number | undefined, b: string | number | undefined): number =>
  a === b ? 0 : a === undefined ? -1 : b === undefined ? 1 : a < b ? -1 : 1;

function distinctLocations(list: Finding[]): Location[] {
  const seen = new Map<string, Location>();
  for (const l of list.flatMap((f) => f.locations)) {
    const k = JSON.stringify([l.path, l.startLine ?? null, l.scope ?? null, l.ruleId ?? null]);
    if (!seen.has(k)) {
      seen.set(k, {
        path: l.path,
        ...(l.startLine !== undefined && { startLine: l.startLine }),
        ...(l.scope && { scope: l.scope }),
        ...(l.ruleId !== undefined && { ruleId: l.ruleId }),
      });
    }
  }
  return [...seen.values()].sort(
    (a, b) =>
      byCodeUnit(a.path, b.path) ||
      optionalCompare(a.startLine, b.startLine) ||
      optionalCompare(a.scope, b.scope) ||
      optionalCompare(a.ruleId, b.ruleId),
  );
}

function distinctSources(list: Finding[]): Source[] {
  const seen = new Map<string, Source>();
  for (const s of list.flatMap((f) => f.sources)) {
    const k = JSON.stringify([s.tool, s.toolVersion ?? null, s.rawId ?? null]);
    if (!seen.has(k)) {
      seen.set(k, {
        tool: s.tool,
        ...(s.toolVersion !== undefined && { toolVersion: s.toolVersion }),
        ...(s.rawId !== undefined && { rawId: s.rawId }),
      });
    }
  }
  return [...seen.values()].sort(
    (a, b) => byCodeUnit(a.tool, b.tool) || optionalCompare(a.toolVersion, b.toolVersion) || optionalCompare(a.rawId, b.rawId),
  );
}

// Merge findings that are known to share repo, key and identity. Every rule is a min, max or
// sorted union over the whole set, so the result does not depend on input order and merging
// an already merged result changes nothing.
function mergeGroup(list: Finding[], collidedWith: string | undefined): Finding {
  const severity = list.reduce((best, f) => (SEVERITY_RANK[f.severity] > SEVERITY_RANK[best] ? f.severity : best), list[0]!.severity);
  const winners = list.filter((f) => f.severity === severity);
  const scores = winners.map((f) => f.score).filter((s): s is number => s !== undefined);
  const confidences = list.map((f) => f.confidence).filter((c): c is NonNullable<Finding['confidence']> => c !== undefined);
  const ruleIds = uniq([
    ...list.map((f) => f.ruleId).filter((r): r is string => r !== undefined),
    ...list.flatMap((f) => f.locations.map((l) => l.ruleId)).filter((r): r is string => r !== undefined),
  ]).sort(byCodeUnit);
  const suffix = collidedWith === undefined ? undefined : `~${collidedWith}`;
  const baseId = list.map((f) => (suffix && f.id.endsWith(suffix) ? f.id.slice(0, -suffix.length) : f.id)).sort(byCodeUnit)[0]!;
  const first = list[0]!;

  const merged: Finding = {
    id: suffix ? `${baseId}${suffix}` : baseId,
    key: first.key,
    repo: first.repo,
    category: first.category,
    title: winners.map((f) => f.title).sort(byCodeUnit)[0]!,
    severity,
    locations: distinctLocations(list),
    advisoryIds: uniq(list.flatMap((f) => f.advisoryIds)).sort(byCodeUnit),
    fixedIn: uniq(list.flatMap((f) => f.fixedIn)).sort(byCodeUnit),
    sources: distinctSources(list),
  };
  if (scores.length > 0) merged.score = Math.max(...scores);
  if (confidences.length > 0) merged.confidence = confidences.reduce((a, b) => (CONFIDENCE_RANK[b] > CONFIDENCE_RANK[a] ? b : a));
  if (ruleIds[0] !== undefined) merged.ruleId = ruleIds[0];
  const cwe = uniq(list.flatMap((f) => f.cwe ?? [])).sort(byCodeUnit);
  if (list.some((f) => f.cwe !== undefined)) merged.cwe = cwe;
  const kinds = list.map((f) => f.kind).filter((k): k is NonNullable<Finding['kind']> => k !== undefined);
  if (kinds.length > 0) merged.kind = kinds.includes('security') ? 'security' : 'quality';
  // Members of a group share one identity (it is part of the partition), so the first is representative.
  if (first.identity) merged.identity = structuredClone(first.identity);
  if (first.pkg) {
    const { ecosystem, name, version } = first.pkg;
    merged.pkg = { ecosystem, name, version, scope: reconcileScope(list.flatMap(locationScopes)) };
  }
  return merged;
}

// Partition by repo, then key, then identity. Findings that share a repo and key but differ in
// identity are never merged; they keep a stable secondary identity (an id suffix derived from the
// identity itself, so it does not depend on input order). Output is sorted for determinism.
export function mergeFindings(list: Finding[]): Finding[] {
  const tree = new Map<string, Map<string, Map<string, Finding[]>>>();
  for (const f of list) {
    const keys = tree.get(f.repo) ?? new Map();
    const identities = keys.get(f.key) ?? new Map();
    const members = identities.get(identityHash(f)) ?? [];
    members.push(f);
    identities.set(identityHash(f), members);
    keys.set(f.key, identities);
    tree.set(f.repo, keys);
  }
  const out: Finding[] = [];
  for (const repo of [...tree.keys()].sort(byCodeUnit)) {
    const keys = tree.get(repo)!;
    for (const key of [...keys.keys()].sort(byCodeUnit)) {
      const identities = keys.get(key)!;
      const collided = identities.size > 1;
      for (const ih of [...identities.keys()].sort(byCodeUnit)) {
        out.push(mergeGroup(identities.get(ih)!, collided ? ih : undefined));
      }
    }
  }
  return out;
}

// Across repos: the same package, version and advisory is one issue to fix. Findings stay
// per repository, so each keeps its own scope. A key shared by different identities is never
// regrouped: those groups get a stable identity suffix on the map key.
export function groupByKey(list: Finding[]): Map<string, Finding[]> {
  const byKey = new Map<string, Map<string, Finding[]>>();
  for (const f of list) {
    const identities = byKey.get(f.key) ?? new Map<string, Finding[]>();
    const ih = identityHash(f);
    identities.set(ih, [...(identities.get(ih) ?? []), f]);
    byKey.set(f.key, identities);
  }
  const out = new Map<string, Finding[]>();
  for (const key of [...byKey.keys()].sort(byCodeUnit)) {
    const identities = byKey.get(key)!;
    for (const ih of [...identities.keys()].sort(byCodeUnit)) {
      const members = identities.get(ih)!.sort((a, b) => byCodeUnit(a.repo, b.repo) || byCodeUnit(a.id, b.id));
      out.set(identities.size > 1 ? `${key}#identity:${ih}` : key, members);
    }
  }
  return out;
}
