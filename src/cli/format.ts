import { locationScopes, reconcileScope } from '../core/dedup.js';
import { safeText } from '../core/ingest.js';
import type { Finding, Scope } from '../core/schema.js';
import { byCodeUnit, uniq } from '../core/util.js';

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
