# Secret identity in TickScan

This document describes how TickScan decides that two secret findings are "the same secret", how
the fingerprint key is created and managed, and what the limits are. It describes the behaviour
that is implemented today. Baselines, ignores and SARIF output do not exist yet; where they matter
this document says so.

## Why secret identity is needed

A scanner reports where it saw a secret: a file and a line. That is not enough to track a secret:

- A line number changes whenever code above it changes, so a finding looks "new" after an
  unrelated edit.
- The same secret is often copied into several files, or several repositories. It is one thing to
  rotate, but a scanner reports many findings.
- Two different secrets can sit on the same line. They must never be merged.

TickScan therefore gives each secret finding an **identity**: a stable key that depends on the
secret itself where possible, and keeps every place the secret was seen as evidence.

## Content identity: keyed HMAC of the secret

When the scanner output contains the real secret value, the identity is a fingerprint:

```
fingerprint = "v1:" + hex( first 16 bytes of HMAC-SHA256(key, "tickscan/secret/v1\0" + secret) )
```

- `v1` is the fingerprint version. It is 128 bits (32 hex characters).
- The **rule id is not part of the input**. The same secret found by two rules (or two scanners)
  has one identity, and all rules are kept as evidence on the locations.
- The line number and file path are **not** part of the input. The same secret on another line, or
  in another file, keeps its identity.
- The finding key is `secret|v1:<fingerprint>`. All locations of the same secret within one
  repository merge into one finding, and each location keeps its path, line and rule.
- Different secrets, even on the same file, line and rule, have different fingerprints and are never
  merged.
- The finding also records a short **key id** (8 hex characters, derived from the key with HMAC and
  a fixed label). It identifies which key produced a fingerprint and does not reveal the key.

The raw secret is read inside the Gitleaks adapter only to compute the fingerprint. It is not
stored in the finding, an id, a key, a log line, an error, or any output. Fingerprints and key ids
are not printed by the CLI either.

### Why a keyed HMAC and not plain SHA-256

Many secrets are short, structured or guessable (API tokens with a known prefix, passwords,
connection strings). A plain hash of such a value can be checked offline against a list of
candidates by anyone who obtains the hash. With HMAC, the same guessing needs the key. TickScan
never falls back to a plain hash: if a usable secret is present and no valid key is available, the
input fails (see below).

## Location identity: when the value cannot be used

Some scanner output has no usable secret value. In that case there is nothing to fingerprint and
TickScan uses a **location identity**:

```
key = secret-loc|<ruleId>|<path>|<line>      (each part percent-escaped for "|" and "%")
```

A value is unusable, and gets location identity, when it is:

| Reason | Value |
| --- | --- |
| `no-secret` | missing (older Gitleaks formats), `null`, empty, or only whitespace |
| `redacted` | exactly `REDACTED` (Gitleaks `--redact` at 100%) |
| `redacted` | ending in `...` (Gitleaks partial `--redact`, which writes a prefix of the real secret followed by `...`) |
| `redacted` | one character repeated, for example `********` |

This follows the behaviour of Gitleaks `report/finding.go` (`Redact` and `maskSecret`), which is the
same in v8.18.4, v8.21.0 and current master. A value that merely contains the word "redacted" is a
real value and gets a content identity.

These values are never hashed. Hashing the literal `REDACTED` would give every redacted finding the
same fingerprint and merge unrelated secrets into one.

Location-based findings need **no key**, so redacted-only scan files work with no configuration.

### Limitations of location identity

- It cannot reliably correlate the same secret across different locations: two copies of one
  secret in two files are two findings.
- It changes when the code moves (the line or path is part of the key).
- It is only as stable as the location.

TickScan prints a warning whenever findings use location identity (see "Reporting").

## The fingerprint key

### Format

- base64url text (`A-Z a-z 0-9 - _`, no padding) that decodes to **at least 32 bytes**.
- The encoding must be canonical, the key must contain at least 16 distinct byte values, and it must
  not be longer than 1024 characters. Surrounding whitespace (such as a trailing newline) is ignored.
- A key file must be at most 4096 bytes.

### Where TickScan looks for it

In this order, and the first source that is **set** is used:

1. `TICKSCAN_FINGERPRINT_KEY`: the key itself, in the environment.
2. `TICKSCAN_FINGERPRINT_KEY_FILE`: the path of a key file.
3. `~/.tickscan/fingerprint.key`: the default key file.

A source that is configured but unusable (empty, malformed, too short, unreadable, wrong owner, wrong
permissions, missing file for variable 2) is an **error**. TickScan does not continue to the next
source, because that would silently change secret identities. Only a missing default file moves on to
"no key configured". TickScan never generates a key by itself.

Key files must be regular files (symbolic links are followed and the target is checked). On
POSIX systems the file must be owned by the current user and must not be readable or writable by
group or others (for example mode `0600` or `0400`). On Windows these checks are not performed.

The key is resolved lazily, once per run, and only when an input contains a usable secret.

### Creating a key: `tickscan keygen`

```
tickscan keygen                 # creates ~/.tickscan/fingerprint.key
tickscan keygen --out <file>    # creates a key at another path
```

- The key is 32 random bytes from Node's `crypto.randomBytes`, encoded as base64url.
- The directory is created with mode `0700` and the file with mode `0600` on POSIX.
- The file is created exclusively (`O_EXCL`, no symbolic links followed). **An existing file is never
  overwritten**: the command stops, changes nothing and exits with code 2. To replace a key, move or
  delete the old file yourself, or choose another path with `--out`.
- The new file is read back with the same resolver that ingestion uses. If that check fails, the
  file is removed and the command fails.
- The key is **never printed**. The command shows the file path, and for a non-default path the
  `export TICKSCAN_FINGERPRINT_KEY_FILE='<path>'` line to use. It also tells you when
  `TICKSCAN_FINGERPRINT_KEY` (or, for the default path, `TICKSCAN_FINGERPRINT_KEY_FILE`) is set and
  therefore takes precedence over the new file.
- Exit codes: 0 on success, 2 on any failure (existing file, invalid path, permission error, I/O
  error, usage error).

### Sharing one key across a team

Fingerprints are only comparable when they come from the **same key**. A key generated by each
person gives different fingerprints for the same secret, so findings (and, later, baselines) do not
line up between people or CI.

- Generate one key per team with `tickscan keygen`, on a trusted machine.
- Store it in your team secret manager (not in the repository, chat, tickets or documentation).
- Provide it to developers and CI through `TICKSCAN_FINGERPRINT_KEY` or a key file, for example one
  mounted by the CI secret store and referenced by `TICKSCAN_FINGERPRINT_KEY_FILE`.
- Use one key for the team, not one per repository, so the same secret found in two repositories
  has one fingerprint.

### Rotation and what a changed key does

A different key gives a different fingerprint for every secret and a different key id. Therefore:

- Rotating the key changes every content-identity key and id. Nothing is "new" in the sense of a new
  secret, but every identity is different.
- Within a single run the key does not matter. The effect appears when identities are compared
  across runs or machines. Baselines and ignores are not implemented yet; when they are, they are
  expected to store the key id so that a key change can be reported as a key change, and a baseline
  would have to be accepted again after rotation.
- Rotating the key is separate from rotating the secrets themselves.

### When the key is missing or invalid

Only inputs that contain at least one usable secret need a key.

| Situation | Result |
| --- | --- |
| No source configured, input has a usable secret | that input fails with `FINGERPRINT_KEY_MISSING` |
| A configured source is unusable | that input fails with `FINGERPRINT_KEY_INVALID`, naming the source and a reason code (for example `TICKSCAN_FINGERPRINT_KEY: too-short`) |
| No key, input has only redacted or missing secrets | works normally, with location identity |

A failed input produces no findings (not even location-based ones for its other rows) and is
reported as `failed`. Normal ingestion rules apply: the run is incomplete and exits with 2, or with
0 when `--allow-partial` is given and another input succeeded. There is no fallback to a plain hash
and no fallback to location identity. Messages contain only fixed text, the key source and a reason
code, never key material or scanner content.

## Reporting

- `tickscan secrets` prints one row per **location**: repo, severity, rule, file, line, identity
  (`content`, `location (redacted)` or `location (no-secret)`) and a `same secret` marker (`#1`, `#2`
  ...) shared by all locations of one secret. Every location is shown.
- `tickscan summarize` shows the number of secret findings, and the number of locations when it
  differs.
- Both commands print one aggregated warning block when any finding uses location identity, with
  counts by reason (`redacted`, `no-secret`) and per input. Warnings never change the exit code.
- Raw secrets, keys and fingerprints are never printed.

## Security considerations

- **Never commit a fingerprint key**, and do not put it in `tickscan.yaml`, baselines or logs.
- **Never commit raw secret scan files.** Gitleaks output produced without `--redact` contains the
  secret value in `Secret` and `Match`, in plaintext. TickScan reads only the fields it needs and
  never copies those values, but the file itself remains on disk. The repository ignores `scans/`;
  keep such files out of version control, give them restrictive permissions and delete them when you
  no longer need them. Controlled handling of raw scanner output is planned together with scanner
  orchestration and is not part of this feature.
- A shared key is a team secret. Anyone who has the key and a candidate value can check whether
  that value is in your findings. Anyone without the key cannot.
- JavaScript cannot reliably erase strings from memory, so the raw value exists in memory while an
  input is parsed.
- Redaction detection is specific to Gitleaks' documented behaviour plus a repeated-character rule.
  Output from another tool that masks values differently could be treated as a real value.
- Fingerprints are truncated to 128 bits. This is far beyond brute-force range and is a deliberate
  trade-off for short identifiers.
