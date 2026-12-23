# Fix-first remediation

`tickscan report --fix-first` turns dependency findings into a short, ranked list of upgrades.
It answers: *which package should I upgrade, to which version, and what does that resolve?*

```
tickscan report --fix-first [scansDir] [--allow-partial]
```

It reads the OSV-Scanner files in `scansDir` (default `scans/`, files named `osv-<repo>.json`), uses
the usual ingestion rules (see below) and prints the report. `tickscan summarize` shows the first
10 upgrades and 5 findings without a fix from the same report, with a pointer to the full list.

TickScan only **recommends**. It never edits a lockfile or changes a dependency.

## How a target version is chosen

A recommended version is always a version that the advisory data lists as **fixed**. TickScan never
makes one up and never rounds one. For one finding, a listed fix is a candidate only when it is:

1. **newer** than the installed version,
2. in the **same release line**: the same major version (for `0.x` versions also the same minor
   version, because a `0.x` minor bump can break callers), and
3. a **stable release**, unless the installed version is itself a prerelease.

The smallest candidate is that finding's fix. Versions are compared as Semantic Versions, so `1.9.0`
is lower than `1.10.0`.

Advisories often list one fix per release branch. Only the branch that matches the installed
version is used:

| Installed | Fixes listed in the advisory | Recommended |
| --- | --- | --- |
| `minimatch 3.1.2` | `3.1.4`, `4.2.5`, `5.1.8`, `9.0.7`, `10.2.3` | `3.1.4` |
| `@grpc/grpc-js 1.13.4` | `1.9.16`, `1.10.12`, `1.11.4`, `1.12.7`, `1.13.5`, `1.14.4` | `1.13.5` |
| `cross-spawn 7.0.6` | `6.0.7`, `7.1.1` | `7.1.1` |

When one installed package has several findings, **one upgrade resolves them together**: the
target is the highest of the per-finding fixes, so every finding that has a compatible fix is covered.

## When no compatible fix is identified

The report says **No compatible fix identified** and recommends nothing. The reason is shown:

| Reason | Meaning |
| --- | --- |
| no fixed version listed | the scanner data has no fixed version for the finding |
| fixed only in a newer line | fixes exist, but only in a higher major line (or a higher minor for `0.x`). The smallest one is shown for information, with "review manually". It is **not** recommended, because it may be a breaking change |
| no newer stable fix in this line | every listed fix is the installed version, older, or only a prerelease |
| installed version is not valid semver | the installed version cannot be ordered safely, for example `v1.2` or a date version |
| version ordering unsupported for this ecosystem | only `npm` and `crates.io` (both SemVer) are ordered; other ecosystems are reported, not guessed |

Entries in the fixed list that are not versions (for example commit ids from `GIT` ranges) are ignored.

A package can appear in **both** lists. For example `tar 7.5.13` may have 7 findings fixed by `7.5.24`
and 18 findings that are only fixed in `8.x`. Each finding is in exactly one row.

## Grouping

A row is one action: a package at an installed version, upgraded to a target (or left without one).
It lists every affected repository. The same package, installed version and target in several
repositories is one row. Repositories that need different targets are separate rows.

Each row shows the package, current and target version, the highest severity among its findings,
the number of findings, the repositories with their scope, and the recommended action.

The scope column is attributed per repository, for example `cpq-backend:prod, cpq-frontend:dev`.
If lockfiles inside one repository disagree, the reconciled scope is shown with the conflict:
`cpq-mobile:prod (conflict: dev, prod)`. Scope precedence is `prod > unknown > optional > dev`, and a
missing scope is `unknown`, never assumed to be production.

## Priority

Rows are ranked, most urgent first, by:

1. **highest severity** (critical, high, medium, low, info, unknown),
2. **scope** (prod, then unknown, then optional, then dev),
3. **number of affected repositories**,
4. **number of findings**,
5. package name, installed version and target, so that the order is always the same.

Severity comes from the advisory's CVSS score. A critical finding in a development dependency is
listed before a high finding in production: scope only separates findings of the same severity.

Exploitability (for example EPSS or known-exploited status) is **not used**: it is not part of the
scanner data TickScan ingests, and it is not invented.

## Example

Two repositories, `api` and `web`, from OSV-Scanner files:

```
Fix-first (2 of 2 dependency inputs ingested): 3 upgrades resolve 4 of 7 dependency findings in 2 repositories; 3 have no compatible fix identified.
Recommended upgrades, most urgent first:
 #  package       current   target    severity   findings  repositories (scope)  action
 1  cross-spawn   7.0.6     7.1.1     critical   2         api:prod, web:dev     Upgrade to 7.1.1 (minor)
 2  tar           7.5.13    7.5.24    high       1         api:prod              Upgrade to 7.5.24 (patch)
 3  lodash        4.17.21   4.18.0    medium     1         web:prod              Upgrade to 4.18.0 (minor)
No compatible fix identified (nothing is recommended for these):
 #  package       current   target    severity   findings  repositories (scope)  action
 1  expr-eval     2.0.2     -         critical   1         api:prod              No compatible fix identified (no fixed version listed)
 2  nodemailer    7.0.3     -         high       1         api:prod              No compatible fix identified (fixed only in a newer line, from 8.0.4; review manually)
 3  tar           7.5.13    -         high       1         api:prod              No compatible fix identified (fixed only in a newer line, from 8.0.0; review manually)
Targets are fixed versions from scanner advisory data, in the same release line as the installed version. A package can appear in both lists when only some of its findings have a compatible fix.
```

(The terminal output is drawn as tables; the columns are the same.) Things to notice:

- `cross-spawn` lists `6.0.7` as a fix, but that is a different release branch, so `7.1.1` is chosen.
- `tar` appears twice: one finding is fixed by an upgrade, and one is fixed only in `8.0.0`, which is
  not recommended automatically.
- `expr-eval` is critical but has no fixed version, so nothing is recommended.

## Ingestion, warnings and exit codes

`report --fix-first` expects OSV input only. It never reads Gitleaks files, so secrets problems cannot
affect it. The ingestion status is printed first, exactly as for the other commands.

- A missing or invalid OSV input is reported, not treated as clean. The findings that were ingested
  are still ranked, and the header says how many inputs they come from (`1 of 2 dependency inputs`).
- Exit code `0` when ingestion is complete, `2` when it is partial or failed. `--allow-partial` turns a
  partial failure into `0` without hiding the warning. Exit code `1` is reserved for a future severity gate.
- A run with no OSV input at all prints that it is not a clean result and exits `2`.
- The output does not depend on file order or on the order of findings inside the files.

## Limitations

- Only **fixed** versions are used. The advisory's "introduced" bounds are not part of the ingested
  findings, so TickScan assumes that a version at or above a listed fix, in the same line, stays fixed.
- A finding's fixed versions are the union over the advisory identifiers grouped with it. If aliases
  of one advisory list different fixes, the smallest compatible one is used, which could be too low
  if the aliases genuinely disagree.
- The target is a version of the vulnerable package itself. For a transitive dependency the fix may
  require updating the package that depends on it; TickScan does not resolve the dependency graph,
  peer ranges or engine constraints, and does not check that the target is installable.
- `0.x` packages stay inside one minor line, which can report "no compatible fix" for a `0.x` package
  whose fix is in the next minor.
- Version ordering is supported for `npm` and `crates.io` only.
- Priority uses severity, scope and counts only; there is no exploitability data.
- Scope values come from the scanner's dependency metadata and are shown as they are (`prod`, `dev`,
  `optional`, `unknown`).
