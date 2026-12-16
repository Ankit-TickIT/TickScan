import { z } from 'zod';
import { Finding, type Scope } from '../core/schema.js';
import { canonicalAdvisory, hash, severityFromScore, toRelPath, uniq } from '../core/util.js';

// Only the fields we need. Unknown fields are ignored. Wrong shape fails loudly.
const OsvOutput = z.object({
  results: z
    .array(
      z.object({
        source: z.object({ path: z.string() }),
        packages: z
          .array(
            z.object({
              package: z.object({ name: z.string(), version: z.string(), ecosystem: z.string() }),
              dependency_groups: z.array(z.string()).optional(),
              groups: z
                .array(
                  z.object({
                    ids: z.array(z.string()),
                    max_severity: z.union([z.string(), z.number()]).optional(),
                  }),
                )
                .optional(),
              vulnerabilities: z
                .array(
                  z.object({
                    id: z.string(),
                    summary: z.string().optional(),
                    affected: z.array(z.any()).optional(),
                  }),
                )
                .optional(),
            }),
          )
          .default([]),
      }),
    )
    .default([]),
});

function scopeOf(groups: string[] | undefined): Scope {
  // npm lockfile semantics: no flag means production (also when needed by both dev and prod).
  if (!groups || groups.length === 0) return 'prod';
  if (groups.includes('dev')) return 'dev';
  if (groups.includes('optional')) return 'optional';
  return 'unknown';
}

function fixedVersions(vulns: { affected?: any[] }[], name: string): string[] {
  const out: string[] = [];
  for (const v of vulns) {
    for (const a of v.affected ?? []) {
      if (a?.package?.name !== name) continue;
      for (const r of a.ranges ?? []) {
        for (const e of r.events ?? []) if (typeof e?.fixed === 'string') out.push(e.fixed);
      }
    }
  }
  return uniq(out).sort();
}

export function osvToFindings(raw: unknown, repo: string, toolVersion?: string): Finding[] {
  const parsed = OsvOutput.parse(raw);
  const findings: Finding[] = [];
  for (const res of parsed.results) {
    const lockfile = toRelPath(res.source.path);
    for (const p of res.packages) {
      const { name, version, ecosystem } = p.package;
      for (const g of p.groups ?? []) {
        const vulns = (p.vulnerabilities ?? []).filter((v) => g.ids.includes(v.id));
        const score = g.max_severity === undefined ? NaN : Number(g.max_severity);
        const key = `sca|${ecosystem}|${name}|${version}|${canonicalAdvisory(g.ids)}`;
        findings.push(
          Finding.parse({
            id: `sca-${hash(`${repo}|${key}`, 10)}`,
            key,
            repo,
            category: 'sca',
            title: vulns.find((v) => v.summary)?.summary ?? g.ids[0] ?? 'vulnerability',
            severity: Number.isFinite(score) ? severityFromScore(score) : 'unknown',
            score: Number.isFinite(score) ? score : undefined,
            locations: [{ path: lockfile }],
            pkg: { ecosystem, name, version, scope: scopeOf(p.dependency_groups) },
            advisoryIds: g.ids,
            fixedIn: fixedVersions(vulns, name),
            sources: [{ tool: 'osv-scanner', toolVersion }],
          }),
        );
      }
    }
  }
  return findings;
}
