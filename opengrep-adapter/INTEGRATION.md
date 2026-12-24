# Opengrep adapter: how to wire it into the existing tickscan code

New files only (nothing of yours is overwritten):
- src/adapters/opengrep.ts
- tests/opengrep.test.ts
- tests/fixtures/opengrep-sample.sarif  (synthetic data, not TickIT code)

The adapter expects the same `Finding` shape as the earlier OSV/Gitleaks adapters.
If your current schema differs, adapt the adapter to it. Do not change the dedup key logic.

## 1. Schema additions (src/core/schema.ts), if not present
  cwe: z.array(z.string()).default([]),
  kind: z.enum(['security', 'quality']).optional(),
  sources: ...  // add rawId: z.string().optional() to the source object

## 2. Loader: read scans/opengrep-<repo>.sarif
  const og = /^opengrep-(.+)\.sarif$/.exec(file);
  if (og?.[1]) raw.push(...opengrepToFindings(readJson(join(dir, file)), og[1]));

## 3. SAST dedup key (already inside the adapter)
  sast | ruleId | repo-relative path | hash(normalised snippet) | occurrence index
- Content hash, not line number, so the key survives code moving.
- The snippet text is never stored.
- Same rule, same file, same snippet on different lines stay separate (occurrence index).

## 4. Check
  npm test
  npm run dev -- summarize scans
