import { z } from 'zod';
import { Finding, type Severity } from '../core/schema.js';
import { byCodeUnit, escapeKeyPart, hash, toRelPath, uniq } from '../core/util.js';

// SARIF 2.1.0 as written by Opengrep. Only the fields we need; the rest is ignored.
// Severity lives on the rule (defaultConfiguration.level), not on the result.
const Sarif = z.object({
  runs: z
    .array(
      z.object({
        tool: z.object({
          driver: z.object({
            semanticVersion: z.string().optional(),
            rules: z
              .array(
                z.object({
                  id: z.string(),
                  shortDescription: z.object({ text: z.string().optional() }).optional(),
                  defaultConfiguration: z.object({ level: z.string().optional() }).optional(),
                  properties: z
                    .object({ precision: z.string().optional(), tags: z.array(z.string()).optional() })
                    .optional(),
                }),
              )
              .default([]),
          }),
        }),
        results: z
          .array(
            z.object({
              ruleId: z.string(),
              level: z.string().optional(),
              fingerprints: z.record(z.string(), z.string()).optional(),
              locations: z
                .array(
                  z.object({
                    physicalLocation: z.object({
                      artifactLocation: z.object({ uri: z.string() }),
                      region: z.object({
                        startLine: z.number().int(),
                        snippet: z.object({ text: z.string().optional() }).optional(),
                      }),
                    }),
                  }),
                )
                .default([]),
            }),
          )
          .default([]),
      }),
    )
    .default([]),
});

const LEVEL: Record<string, Severity> = { error: 'high', warning: 'medium', note: 'low', none: 'info' };
const PRECISION: Record<string, 'high' | 'medium' | 'low'> = {
  'very-high': 'high', high: 'high', medium: 'medium', low: 'low',
};

const normSnippet = (s: string): string => s.replace(/\s+/g, ' ').trim();

// Counts of results that could not be turned into findings. Counts only, never content.
export interface OpengrepStats {
  noLocation: number;
}

// Only the first location of a result is used (a result is one finding at one place); extra
// locations are intentionally ignored. Results with no location at all cannot be represented:
// they are skipped and counted in `stats.noLocation` so the caller can warn.
export function opengrepToFindings(raw: unknown, repo: string, mountRoot = '/src', stats?: OpengrepStats): Finding[] {
  const parsed = Sarif.parse(raw);
  const out: Finding[] = [];
  for (const run of parsed.runs) {
    const toolVersion = run.tool.driver.semanticVersion;
    const rules = new Map(run.tool.driver.rules.map((r) => [r.id, r]));
    const seen = new Map<string, number>(); // same rule + file + snippet: keep each occurrence distinct

    const rows = run.results
      .flatMap((res) => {
        const loc = res.locations[0]?.physicalLocation;
        if (!loc && stats) stats.noLocation++;
        return loc ? [{ res, loc }] : [];
      })
      .map(({ res, loc }) => ({
        res,
        path: toRelPath(loc.artifactLocation.uri.replace(/^file:\/\//, ''), mountRoot),
        line: loc.region.startLine,
        snippet: loc.region.snippet?.text,
        rawId: res.fingerprints?.['matchBasedId/v1'] ?? '',
      }))
      // Total order so that occurrence suffixes do not depend on SARIF result order. rawId is only a
      // tie-breaker and is never part of the key. Findings equal on every field here are
      // indistinguishable in the report, so their relative order cannot matter either.
      .sort(
        (a, b) =>
          byCodeUnit(a.path, b.path) ||
          a.line - b.line ||
          byCodeUnit(a.res.ruleId, b.res.ruleId) ||
          byCodeUnit(a.rawId, b.rawId) ||
          byCodeUnit(normSnippet(a.snippet ?? ''), normSnippet(b.snippet ?? '')) ||
          byCodeUnit(a.res.level ?? '', b.res.level ?? ''),
      );

    for (const { res, path, line, snippet } of rows) {
      const rule = rules.get(res.ruleId);
      const ruleId = res.ruleId.replace(/^rules\./, '');
      const tags = rule?.properties?.tags ?? [];
      const cwe = uniq(tags.map((t) => /CWE-\d+/i.exec(t)?.[0]?.toUpperCase()).filter((x): x is string => !!x));
      const isSecurity = cwe.length > 0 || tags.some((t) => /^OWASP/i.test(t)) || ruleId.includes('.security.');
      const level = res.level ?? rule?.defaultConfiguration?.level;
      const base = level ? (LEVEL[level] ?? 'unknown') : 'unknown';

      // Content hash, not line number, so the key survives code moving. The snippet itself is never stored.
      // Without a snippet the line number is the only identity left; it is visible in the key
      // (`line:<n>`) so that ingestion can count and warn about these findings.
      const normalised = snippet ? normSnippet(snippet) : '';
      const snip = normalised ? hash(normalised, 10) : `line:${line}`;
      const group = [ruleId, path, snip].map(escapeKeyPart).join('|');
      const n = seen.get(group) ?? 0;
      seen.set(group, n + 1);
      const key = `sast|${group}|${n}`;

      out.push(
        Finding.parse({
          id: `sast-${hash(`${repo}|${key}`, 10)}`,
          key,
          repo,
          category: 'sast',
          title: rule?.shortDescription?.text ?? ruleId.split('.').pop() ?? ruleId,
          severity: isSecurity ? base : 'info',
          confidence: PRECISION[rule?.properties?.precision ?? ''],
          locations: [{ path, startLine: line }],
          ruleId,
          cwe,
          kind: isSecurity ? 'security' : 'quality',
          sources: [{ tool: 'opengrep', toolVersion, rawId: res.fingerprints?.['matchBasedId/v1']?.slice(0, 16) }],
        }),
      );
    }
  }
  return out;
}
