# M5 design: Opengrep review, Trivy ingestion, alias merge, scope

Status: approved. D1 needs no change (fixture tracked); D2 and D3 to D9 as recommended; D4 uses
`scopeBasis`, keeps the `prodOnly` label and adds the footnote. New output lines and columns are allowed;
existing counts, rankings and exit codes must not change. Implemented so far: steps 1 and 2 of
section 8 (M5a gaps, `summarize` with Opengrep). Everything else is still design.
Evidence: the code at `m5a-opengrep` (HEAD `927f5c4`, working tree clean, M5a committed) and count-only
analysis of the real scan files. No message, snippet or uri value from a report was printed or read.
Anything not settled by that evidence is marked **OPEN**.

## 1. Current architecture findings

- **Adapters** are pure functions `(raw, repo, ctx) => Finding[]`, registered in `SCANNERS`
  ([registry.ts](../src/adapters/registry.ts)). `load.ts` discovers inputs by file name
  `^(prefix)-(.*)\.(json|sarif)$`, validates the repo id, then parses. Zod `INVALID_SHAPE` and other
  failures become a failed `IngestResult`; error text never quotes input.
- **Ingest status** is `success | missing | failed | not_run`. `not_run` already counts as complete;
  `missing`/`failed` give exit 2 unless `--allow-partial`.
- **Finding** ([schema.ts](../src/core/schema.ts)): one `severity`, optional `score`/`confidence`,
  `locations[]`, optional `pkg` (with `scope`), `advisoryIds`, `fixedIn`, `cwe`, `kind`, `ruleId`,
  `sources[{tool, toolVersion, rawId}]`.
- **Merge** ([dedup.ts](../src/core/dedup.ts)): partition by repo, then `key`, then identity
  (`category` + `pkg`, plus secret identity). Severity is the max, fixed versions and advisory ids are
  sorted unions, scope is reconciled (prod > unknown > optional > dev).
  `mergeGroup` rebuilds the finding field by field.
- **Fix-First** ([fixfirst.ts](../src/core/fixfirst.ts)) keeps only `category === 'sca' && pkg`, so SAST
  findings cannot reach it. It ranks by severity, then scope precedence, then repo count.
- **`summarize`** reads `osv-scanner` and `gitleaks` only. `report --fix-first` reads OSV only.
- **Tests** are fixtures-first: synthetic JSON under `tests/fixtures/`, CLI tests via
  `tests/helpers/run-cli.ts`.

Repository observations to resolve (not changed here):

1. **Resolved.** The Opengrep fixture was ignored by git (`*.sarif`); it is now tracked
   (`b9d9823`), so no `.gitignore` change is needed.
2. **Resolved.** `opengrep-adapter/` was a duplicate; it was removed from git (`00770de`) and stays on
   disk, untracked, and untouched.
3. `INTEGRATION.md` and the adapter default `mountRoot = '/src'`, but OSV uses `/repo`. The fixture uses
   `/src/src/...`. In the real reports no stored path is absolute (0 of 636), so `/src` is consistent with
   how the scans were produced. The mount path is documented nowhere else. See G9.

## 2. M5a as built, and gaps

### As built

[opengrep.ts](../src/adapters/opengrep.ts) parses SARIF with Zod (unknown fields stripped), one finding per result.

| Concern | Behavior |
| --- | --- |
| Severity | `result.level`, else the rule's `defaultConfiguration.level`: error=high, warning=medium, note=low, none=info, anything else or none=unknown. Never `critical`. |
| Confidence | rule `properties.precision` (`very-high`/`high`=high, medium, low). Absent gives none. |
| Security vs quality | security if any `CWE-n` tag, an `OWASP*` tag, or a `.security.` rule id; otherwise quality. `cwe` is the deduplicated CWE list. |
| Quality severity | forced to `info` (unless level is unknown, then `unknown`). |
| Path | `file://` stripped, then `toRelPath(uri, '/src')`. |
| Key | `sast\|ruleId\|path\|hash(normalised snippet)\|n`; `n` numbers equal (rule, path, snippet) groups in path/line order. Fallback when the snippet is missing: `hash("line:<n>")`. |
| Stored | rule id with the `rules.` prefix stripped, title from `shortDescription`, `rawId` = first 16 chars of `matchBasedId/v1`. Snippet and `message` are never stored. |
| Wiring | registry entry `opengrep`, `.sarif` loading, `TOOL_IDS`, schema fields. Not in `summarize`. |

Real reports (counts only): 489 / 123 / 24 findings, all keys unique, 0 empty snippets, 0 line-fallback
keys, 0 absolute paths. All 636 are `security` (so no quality findings occur in this data). Severity is
high 7/4/0, medium 114/32/22, low 368/87/2, and confidence is `high` everywhere.

### Gaps and proposed fixes

| # | Gap | Evidence | Fix |
| --- | --- | --- | --- |
| G1 | **`mergeFindings` drops `cwe`, `kind` and `sources[].rawId`.** `mergeGroup` rebuilds findings without them, and `distinctSources` keeps only tool and version. After merge, 0 of 636 findings keep `cwe` or `kind`. `summarize` merges everything, so any "security only" filter would see no `kind`. | Ran `mergeFindings` on the real output. | Additive: `mergeGroup` carries `cwe` (sorted union), `kind` (`security` wins over `quality`), and `distinctSources` keeps `rawId` in its key. Do this before any SAST reporting. Must not change merged output for existing categories (fields absent give no change). |
| G2 | Dedup uses `localeCompare` for path ordering. It is locale-dependent, so `n` can differ between machines. | `opengrep.ts` sort. | Use `byCodeUnit` on path (already in `util.ts`). |
| G3 | Missing snippet falls back to the line number, so identity is no longer move-stable, and occurrences index `n` shift when an earlier twin disappears. | Key construction. | Keep (nothing better is available), but mark such findings so they can be counted: prefix the hash input `line:` (already) and add a count-only ingest warning `LINE_IDENTITY` like `LOCATION_IDENTITY`. **OPEN**: whether `matchBasedId/v1` would be a better identity (it is present on all results). Its inputs (path, code, index) are not documented in the evidence here, so I do not rely on it. |
| G4 | Quality with unknown level stays `unknown`, not `info`. | Code. | Quality is always `info`. Real data has no quality findings, so no output change. |
| G5 | Security heuristic is tag-based. An OWASP tag or `.security.` id with no CWE is `security` with an empty `cwe`. 0 such cases in the real data. | Counts. | Keep; add a test. Documented behavior. |
| G6 | `key` is repo-independent but contains the path. `groupByKey` (cross-repo) would treat the same relative path and snippet in two repos as one issue. `summarize` only groups `sca`, so no current impact. | `dedup.ts`. | Do not run `groupByKey` on SAST. Document it. If cross-repo SAST grouping is ever wanted, it needs its own definition. |
| G7 | Only `locations[0]` is read. | Adapter. | Keep (Opengrep emits one location per result in the real files: 636 results, 636 usable). Add a test for multiple locations being ignored deterministically. |
| G8 | `message` is not declared in the schema, so Zod strips it. Snippet text is read only to be hashed. | Adapter and test `never stores the code snippet`. | Keep. Add a leak test that also covers `message`, `uri` text in titles and warnings, and CLI output. |
| G9 | `mountRoot` is a hardcoded default. A different mount would leave a leading prefix in every path. | Code. | Strip `/src` only. **OPEN**: how the Docker run mounts the repo (the Dockerfile has no mount). Confirm and document next to the Dockerfile reference. |
| G10 | The fixture is ignored by git (see section 1). | `git ls-files`. | `.gitignore` exception. |

### Dedup/merge for SAST

- Merge never joins SAST with SCA or secrets: the partition is `repo → key → identity`, keys start with
  `sast|`, and `identityOf` begins with `category`. No change needed.
- Findings with the same key (same rule, path, snippet hash, index) merge to one, with unioned locations,
  max severity and max confidence. After G1, `cwe`, `kind` and `rawId` are kept.

### How `summarize` shows Opengrep

- New section "Static analysis (Opengrep)" after dependencies. Per repo: `raw`, `unique`, `high`, `medium`,
  `low`, `unknown`, `info` (security findings with severity info, e.g. SARIF level `none`), and `quality (info)`.
  `unique = high + medium + low + unknown + info`. Counts come from findings with `kind === 'security'`; quality findings are
  shown only in their own `quality` column and are never added to severity columns, Fix-First or secret counts.
- Status table gets an `opengrep` column. A repo whose report is missing or failed shows `missing`/`failed`,
  never `0`.
- **Missing-report rule (approved, D2; implemented).** Adding `opengrep` to `SUMMARIZE_TOOLS` naively would make
  every directory without `opengrep-*.sarif` exit 2, which breaks existing CLI and ingest tests (they build
  directories with OSV and Gitleaks only). Recommended:
  - **No Opengrep file for any repo**: status `not_run` for each repo (complete, exit unaffected), with the
    line "Static analysis: no Opengrep results were ingested. This is not a clean result."
  - **Some repos have a file, others do not**: `missing` for the others, so the run is INCOMPLETE and exits 2
    unless `--allow-partial`. This matches OSV and Gitleaks.
  - **Failed or invalid report**: `failed`, exit 2, like the other tools.

## 3. M5b design: Trivy, dependency vulnerabilities only

**Implemented as built (differs from the text below where noted):** only `Type: npm` is supported (`yarn`/`pnpm`
are skipped as unsupported ecosystems); there is no reserved `dev-` prefix, so `trivy-dev-<repo>.json` is
repository `dev-<repo>` like every other scanner; the alias pass refuses a component in which one scanner
would contribute two distinct advisory keys (`AMBIGUOUS_ALIAS`, counts only) and otherwise uses union-find;
`sources[].severity` is stamped on every dependency finding when merging and the highest per source is kept.

New adapter `src/adapters/trivy.ts`, registry entry `trivy` (`filePrefix: 'trivy'`, json), `TOOL_IDS` gains
`trivy`.

### Input file names

`trivy-<repo>.json`. A file `trivy-dev-<repo>.json` must not become repo `dev-<repo>`.
- Registry entries gain an optional `reservedRepoPrefixes: ['dev-']` (Trivy only). `load.ts` treats a
  matching name as `UNRECOGNISED_FILE` (named in a warning, never opened) and does not register a repo.
- Consequence: a real repository whose id starts with `dev-` cannot be ingested from Trivy. Accepted and
  documented. **OPEN**: whether `trivy-dev-*` should become a supported input later. It may be a Trivy run that
  includes dev dependencies, which would give real dev scope by difference, but that is unconfirmed.
- `.log` files are already ignored (not `.json`/`.sarif`).

### Parsing and mapping

Observed shape (real files): top-level `Trivy.Version`, `SchemaVersion: 2`, `Results[]` each with `Class`,
`Type`, `Target`, `Vulnerabilities[]`. All real results are `Class: lang-pkgs`, `Type: npm`, one `Target`
(the lockfile name). Zod strips unknown fields, so `Secrets` and `Misconfigurations` text is never read.

| Trivy | Finding |
| --- | --- |
| `Results[].Class === 'lang-pkgs'` only | other classes skipped (see warnings) |
| `Type` | `pkg.ecosystem` through a table. M5b supports `npm`, `yarn`, `pnpm` → `npm`. Any other `lang-pkgs` type is skipped with a warning (counted, never guessed). **OPEN**: add other ecosystems later (names would need per-ecosystem normalisation). |
| `PkgName`, `InstalledVersion` | `pkg.name`, `pkg.version`, verbatim. `PkgIdentifier.PURL`/`UID` ignored. |
| `Target` | `locations[0].path` via `toRelPath(…, '/repo')` (it is a lockfile path, not source) |
| `VulnerabilityID` + `VendorIDs` | `advisoryIds` = sorted unique union (trimmed, empties dropped). Observed: `VulnerabilityID` is a CVE for 261/123/148 entries and a GHSA for 25/5/2; `VendorIDs` is always GHSA, and is absent when the primary id is already a GHSA. Every entry has at least one GHSA (0 without). |
| canonical id | `canonicalAdvisory(advisoryIds)`: GHSA, then CVE, then others (same rule as OSV). |
| `key` | `sca\|npm\|name\|version\|canonical` (identical formula to OSV), so a GHSA-shared advisory gets the **same key** as the OSV finding. |
| `Severity` | `CRITICAL/HIGH/MEDIUM/LOW` lower-cased; `UNKNOWN`, absent or any other value → `unknown`. `INFO`/`NONE` → `info`. |
| `score` | not set in M5b (Trivy's per-source CVSS would be mixed with OSV's band-derived score). **OPEN** |
| `FixedVersion` | split on `,`, trimmed, empties dropped, deduplicated, sorted. Real data: 143/79/80 entries are comma-separated, 578/314/303 tokens, all valid SemVer. Absent (4/2/0) → `[]`. |
| `Title` | `title`, else the canonical id. `Description` is never stored. |
| `Status` | not mapped. Real: `fixed` or `affected` only, consistent with `FixedVersion` presence. |
| source | `{ tool: 'trivy', toolVersion: Trivy.Version, rawId: VulnerabilityID when it differs from the canonical id }` |
| scope | `unknown` (see section 5). Location scope `unknown`. |

Missing optional fields never fail: `VendorIDs`, `FixedVersion`, `CweIDs`, `CVSS`, `Title`, `Severity`,
`PublishedDate` may be absent. Required for a finding: `VulnerabilityID`, `PkgName`, `InstalledVersion`;
absence is `INVALID_SHAPE` (loud, not silently skipped). `Results` or `Vulnerabilities` null/absent is an
empty clean result. An entry with no usable id fails loudly, like OSV.

### Warnings (new, additive)

`IngestWarning` gains `SKIPPED_CLASS` (counts only): `{ tool, repo, class, count }`, where `class` is
allow-listed (`lang-pkgs` is not skipped; `config`, `secret`, `license`, `os-pkgs`, `other`). Text:
"Trivy <repo>: <n> result(s) of class <class> skipped (only lang-pkgs vulnerabilities are supported)". Also
`SKIPPED_ECOSYSTEM` for unsupported `lang-pkgs` types. Warnings do not change the exit code.
Mechanism: `ParseContext` gets an optional `warn(w)`; `load.ts` collects them.

## 4. Alias merge design (OSV + Trivy)

### Phase 0 and follow-up measurements (real data, backend / frontend / mobile)

| | backend | frontend | mobile |
| --- | --- | --- | --- |
| OSV advisories (findings) | 295 | 165 | 152 |
| Trivy entries | 286 | 128 | 150 |
| matched | 278 | 126 | 150 |
| OSV-only | 17 | 39 | 2 |
| Trivy-only | 8 | 2 | 0 |
| Trivy entries sharing ids with more than one OSV finding | 0 | 0 | 0 |
| OSV groups with more than one id | 0 | 0 | 0 |
| duplicate (name, version, id) within Trivy | 0 | 0 | 0 |

Why OSV-only is large: dev-labelled (12/36/0) are absent from Trivy for all 48 dev advisories. Trivy
appears to skip dev dependencies; this is inferred from the data, not from Trivy documentation. The remaining
OSV-only (5/3/2) and the Trivy-only (8/2/0) are **unexplained**. **OPEN**: cause (versions, ranges, database
differences); they are reported as OSV-only/Trivy-only, never forced to merge.

### Severity: Trivy vs the OSV adapter's derived severity (matched pairs)

Trivy's `SeveritySource` is `ghsa` for every entry, i.e. the GHSA label. The OSV adapter bands the numeric
`max_severity` score instead.

| OSV derived vs Trivy | backend | frontend | mobile |
| --- | --- | --- | --- |
| same | 269 | 119 | 149 |
| high vs medium | 5 | 2 | 1 |
| medium vs low | 1 | 1 | 0 |
| unknown vs low | 3 | 3 | 0 |
| unknown vs high | 0 | 1 | 0 |

Totals: 17 of 554 matched pairs differ. In the 10 known-vs-known cases the OSV band is exactly one band
higher than the GHSA label, and Trivy is never higher. The 7 `unknown` cases are OSV groups with no usable
score where Trivy supplies a label. I did not verify the cause of the one-band differences per case (likely
score-band thresholds vs the GHSA label). **OPEN**: which source is authoritative. Design below keeps both.

### Matching rule

Same `repo`, `pkg.ecosystem`, `pkg.name`, `pkg.version`, and at least one shared advisory id after
normalisation (trim; ids compared case-sensitively as written, since both tools emit upper-case prefixes).

1. **Fast path (needs no new code).** Because Trivy's canonical id is also GHSA-first, the keys are
   already equal for every matched pair in the real data, and `mergeFindings` joins them by repo + key.
2. **Alias pass (new, `mergeByAlias` in core, run before `mergeFindings`).** For findings of the same
   (repo, ecosystem, name, version) that have different keys, join if their `advisoryIds` intersect. The
   survivor keeps the lexically smallest key by the canonical rule (GHSA, CVE, other, then code unit).
   This covers a Trivy entry that has only a CVE while OSV has the GHSA with that CVE as alias.
3. **Union-find is not needed now.** Within one package version there are no multi-id OSV groups and no
   Trivy entry matches two OSV findings. A pairwise join is enough. To keep behaviour safe anyway:
   if a finding would join **more than one** distinct canonical advisory (ambiguous bridge), it is **not**
   merged; it stays separate and a count-only warning `AMBIGUOUS_ALIAS` is emitted. If that count is ever
   non-zero on real data, switch to connected components. **OPEN**: confirm this conservative choice.
4. Requires the OSV adapter to expose aliases. Today `advisoryIds` holds only `groups[].ids`, so CVE aliases
   in `groups[].aliases` (present for 290/160/150 vulnerabilities) are lost. Proposed fix: OSV
   `advisoryIds` = unique sorted union of `ids` and `aliases`. This changes the `advisoryIds` of OSV findings
   and so is not byte-identical at the Finding-object level (keys, ids, severities and CLI output are
   unchanged). **OPEN, needs approval**: accept that, or add a separate additive `aliases` field instead.

### Merged result

- **Canonical id / key**: from `canonicalAdvisory` over the union (GHSA first). `id` is the existing
  `sca-<hash>` of the surviving key, so ids stay stable for OSV-only runs.
- **Aliases**: `advisoryIds` is the sorted union of every id from every source (nothing dropped).
- **Sources**: one entry per (tool, version, rawId), sorted. A merged finding shows `osv-scanner` and `trivy`.
- **Severity**: highest by rank. Per-source values are kept in a new optional `sources[].severity`
  (and `score` when the source has one), stamped by the merge pass so single-source output is untouched.
  `unknown` never outranks a real value.
- **Fixed versions**: sorted union. Real data: of the matched pairs, 550 have identical sets, 2 have Trivy
  as a strict subset, and 2 have OSV empty while Trivy has versions (backend); frontend and mobile are
  identical. The union only adds information; Fix-First still takes the smallest compatible fix per finding.
- **Title**: existing rule (title of the highest-severity source, then code-unit order), so it is
  deterministic.
- **Locations**: same lockfile path. OSV gives scope `prod`/`dev`, Trivy gives `unknown`. Currently
  `distinctLocations` would keep both, and Fix-First would print `prod (conflict: prod, unknown)` for every
  matched finding. Required change: within `distinctLocations`, a location without a known scope is dropped
  when another location with the same path, line and rule has a known scope. Existing tests use scoped
  locations on different paths, so they should be unaffected; verify by running them unchanged.
- **Determinism**: all steps are min/max/sorted unions over the whole group; input order and
  re-merging do not change the result (same property as `mergeGroup`).
- **Ambiguous/conflicting**: different severities are not conflicts (highest wins, both kept); different
  package versions never match; ambiguous alias bridges are not merged (warning).
- **When Trivy is absent**: nothing changes. Output for OSV-only and Gitleaks-only runs stays as today.

## 5. Scope and Fix-First decisions

### The problem

OSV `dependency_groups` is `["dev"]` or **absent** (never `optional`). Absent maps to `prod` in
`scopeOf`. Real data: absent on 73/31/32 packages. Absent means "no dev flag in the lockfile", which is
npm's convention for production, but it is also what a lockfile without dev flags would look like. I could
not confirm it for mobile (0 dev packages, `@babel/core` present) without the lockfile or `package.json`,
which I am not allowed to read. **OPEN**: check mobile's `devDependencies` yourself.

The "prodOnly" figure of 283 of 295 for backend is arithmetically correct: 12 vulnerabilities sit on
packages flagged dev, 283 do not. Frontend would be 129 of 165, mobile 152 of 152. It is a count of
"not flagged dev", not of "confirmed production".

### Proposal (smallest additive)

1. Add optional `scopeBasis: 'declared' | 'assumed'` to `locations[]` (and not to the existing enum).
   Only the OSV adapter sets it, and only to `assumed` when `dependency_groups` is absent. `dev` is always
   `declared`.
2. **Existing strings stay**: `formatScopeAttribution` keeps printing `repo:prod`, so the existing
   Fix-First output and tests are unchanged. The qualifier is shown separately: `summarize` and
   Fix-First print one footnote when any `assumed` scope exists:
   "Scope: N of M dependency findings have no dependency_groups flag in the lockfile; 'prod' is assumed, not
   confirmed." **Approved:** the `prodOnly` label is kept; only the footnote is added.
3. Mobile is not presented as confirmed production: its findings are 100% `assumed`, and the footnote
   names the repos where every finding is assumed.
4. If `scopeBasis` is added to OSV locations, serialized OSV findings gain a field (not byte-identical at
   the Finding level). Alternative with no OSV change: derive "assumed" in the report layer as
   `scope === 'prod' && source includes only osv-scanner`. It is weaker (cannot tell declared prod from
   assumed), so the field is used. **Approved (D4).**

### Trivy-only and SAST in Fix-First

- Trivy-only findings: `scope: 'unknown'`. Precedence is prod > unknown > optional > dev, so they rank
  below confirmed/assumed prod and above dev at equal severity. I do not infer `prod` from "Trivy skips
  dev dependencies" (unconfirmed). **OPEN**: whether to treat that as evidence once the Trivy command line
  is documented.
- Merged OSV+Trivy: OSV's scope wins (reconcile gives prod over unknown), as above.
- SAST: already filtered out by `category === 'sca' && pkg`; no crash path. Add a test with SAST and
  secret findings in the input.
- Impact of the ranking: Trivy-only findings (8/2/0) newly appear in the list; the 7 OSV `unknown`-severity
  findings get Trivy's label, which moves them up. All other ordering is unchanged. These changes occur
  only when Trivy input is present.

## 6. Schema changes (all additive and optional)

| Field | Change |
| --- | --- |
| `Finding.sources[].severity` | optional `Severity`; per-source value, set by the merge pass |
| `Finding.sources[].score` | optional `number`; only if a source has one |
| `Finding.locations[].scopeBasis` | optional `'declared' \| 'assumed'` |
| `TOOL_IDS` | add `trivy` |
| `ScannerSource` | optional `reservedRepoPrefixes` |
| `ParseContext` | optional `warn` |
| `IngestWarning` | new codes `SKIPPED_CLASS`, `SKIPPED_ECOSYSTEM`, `AMBIGUOUS_ALIAS`, `LINE_IDENTITY` |
| OSV `advisoryIds` | now includes `groups[].aliases` (**needs approval**, see section 4) |

`Category` and `Scope` enums are not changed. `mergeGroup` is extended to carry `cwe`, `kind`, `rawId`,
and per-source `severity`/`score`.

## 7. Synthetic test plan

All fixtures are synthetic (invented package names, rule ids, paths and `GHSA-xxxx-…` ids). No real
message, snippet, path or company text is copied. New tests are added in new files or appended
without editing existing cases. The SARIF fixture needs the `.gitignore` exception.

- **Merge carry-through (G1)**: `cwe`, `kind`, `rawId` survive `mergeFindings`; `security` beats `quality`.
- **Opengrep**: code-unit path order (G2); quality always `info` (G4); security by OWASP tag only (G5); two
  locations (G7); missing snippet gives a `LINE_IDENTITY` count; leak test over findings, warnings and CLI
  output for `message`, snippet and uri.
- **summarize + Opengrep**: no files → `not_run`, exit 0, not-clean line; some missing → incomplete, exit 2,
  `--allow-partial` → 0; quality excluded from severity columns; SAST never reaches Fix-First.
- **Trivy adapter**: GHSA-primary and CVE-primary entries; comma-separated `FixedVersion`; absent
  `FixedVersion`/`VendorIDs`/`Title`/`Severity`; `UNKNOWN`; non-`lang-pkgs` classes skipped with a count
  warning (no values in output); unsupported `Type` warning; null `Results`/`Vulnerabilities`; wrong shape
  fails loudly; `Secrets` text in input never appears in output.
- **File names**: `trivy-dev-x.json` is `UNRECOGNISED_FILE`, not repo `dev-x`; `trivy-x.json` ingests;
  `.log` ignored.
- **Alias merge**: same GHSA; Trivy CVE-only joining an OSV GHSA through aliases; different versions never
  merge; ambiguous bridge not merged and counted; order independence (shuffled input) and idempotence;
  per-source severity retained; highest wins; `unknown` does not outrank; fixed union; ids and sources union;
  no `prod (conflict: prod, unknown)` after merge.
- **Scope**: assumed vs declared; footnote text; mobile-style all-assumed; Trivy-only `unknown` ranks between
  prod and dev; existing `repo:prod` strings unchanged.
- **Compatibility**: all 531 existing tests unchanged and passing; OSV-only and Gitleaks-only CLI output
  unchanged when no Trivy/Opengrep inputs exist (golden comparison on the existing fixtures).

## 8. Implementation sequence

1. **M5a gaps** (own commit, done): G1 merge carry-through, G2, G4, G3 warning, leak and edge tests.
   G3 was implemented by writing `line:<n>` into the key when the snippet is missing or blank, so
   `load.ts` can count those findings and print a `LINE_IDENTITY` warning without any new plumbing.
2. **M5a summarize** (own commit, done): `opengrep` in `summarize` with the `not_run`/missing rule; SAST
   section. Implemented with a registry flag `optional` (load.ts reports `not_run` when no input file of
   that tool exists for any repo). The stderr summary no longer lists `not_run`, because it does not make
   ingestion incomplete (existing tests assert the exact stderr text). The SAST table columns are
   `raw, unique, high, medium, low, unknown, quality (info)`; `unknown` was added so a security finding
   without a level is never hidden.
3. **Plumbing**: `ParseContext.warn`, new warning codes, `reservedRepoPrefixes`, `TOOL_IDS` + registry.
4. **Trivy adapter** + tests + synthetic fixture.
5. **Merge changes**: location scope collapse, `sources[].severity`, `mergeByAlias`, OSV aliases.
6. **Scope**: `scopeBasis`, footnote; wire `trivy` into `summarize` and `report --fix-first`.
7. **Docs**: update `docs/fix-first.md` (Trivy input, scope footnote); add `docs/` notes for SAST and Trivy.

Each step keeps the full test suite green and `tsc` clean before the next.

## 9. Risks and open decisions

Decisions (all approved; D4 as amended):

- **D1** Resolved: the SARIF fixture is tracked, no `.gitignore` change.
- **D2** Missing-Opengrep rule: `not_run` when no file exists for any repo, otherwise `missing`.
- **D3** OSV `advisoryIds` including aliases (changes OSV Finding objects, not keys, ids or CLI output).
- **D4** `scopeBasis` on locations; keep the `prodOnly` label; add the footnote.
- **D5** Authoritative severity when OSV band and Trivy label differ (design keeps both, shows the highest).
- **D6** Trivy-only scope stays `unknown` (no inference from "Trivy skips dev").
- **D7** Ambiguous alias bridges: not merged and counted (vs connected components).
- **D8** Treat `trivy-dev-*` as unsupported for now (reserved prefix `dev-`).
- **D9** Supported Trivy ecosystems: npm only in M5b.

Unknown from the evidence (not guessed):

- Cause of the remaining OSV-only (5/3/2) and Trivy-only (8/2/0) advisories.
- Whether mobile really has no dev dependencies.
- Opengrep mount path convention (`/src`) and whether `matchBasedId/v1` is a better identity.
- The exact Trivy command line (dev-dependency handling).
- What `opengrep-adapter/` should become.

Risks: relabelling or footnotes could change existing CLI output (mitigated by golden tests); merging more
fields in `mergeGroup` must not alter non-SAST output; the location-scope collapse touches a shared function.

## 10. Acceptance criteria

1. `npm test`: all existing 531 tests unchanged and passing, plus new tests; `tsc --noEmit` clean.
2. On the real data, using counts only: Opengrep 489/123/24 findings with unique keys; after merge
   `cwe` and `kind` present on all of them; OSV+Trivy per repo shows matched 278/126/150, OSV-only 17/39/2,
   Trivy-only 8/2/0, with no finding lost and none merged across versions.
3. No message, snippet, uri, Trivy secret text, or description appears in findings, warnings, stdout, stderr
   or logs (leak tests).
4. A missing, partial or failed Opengrep/Trivy input is never shown as a clean result and follows the
   exit-code rules in section 2.
5. OSV-only and Gitleaks-only runs produce identical CLI output to today.
6. The merged OSV+Trivy finding keeps all ids, both sources, both severities, and the fixed-version union,
   in deterministic order, and shows no `unknown` scope conflict.
7. Mobile and other all-assumed repos carry the "assumed prod" footnote.
8. SAST and Trivy-only findings never crash Fix-First and rank as specified.
9. `trivy-dev-<repo>.json` is never read as repo `dev-<repo>`.
