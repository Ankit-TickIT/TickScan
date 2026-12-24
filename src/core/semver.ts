// Strict Semantic Versioning 2.0.0 parsing and precedence. Used only where version ordering is
// trustworthy (npm and crates.io use SemVer). Anything that does not parse strictly is rejected
// instead of being guessed at, so an unusual version can never produce a made-up recommendation.

export interface SemVer {
  major: number;
  minor: number;
  patch: number;
  prerelease: (string | number)[];
}

const NUMERIC = '0|[1-9]\\d*';
const IDENT = '(?:0|[1-9]\\d*|\\d*[A-Za-z-][0-9A-Za-z-]*)';
const SEMVER = new RegExp(
  `^(${NUMERIC})\\.(${NUMERIC})\\.(${NUMERIC})(?:-(${IDENT}(?:\\.${IDENT})*))?(?:\\+[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*)?$`,
);
const MAX_SAFE_DIGITS = 15;

export function parseSemVer(text: string): SemVer | undefined {
  const m = SEMVER.exec(text);
  if (!m) return undefined;
  const [major, minor, patch] = [m[1]!, m[2]!, m[3]!];
  if ([major, minor, patch].some((n) => n.length > MAX_SAFE_DIGITS)) return undefined;
  const prerelease = m[4] === undefined ? [] : m[4].split('.').map((id) => (/^\d+$/.test(id) ? Number(id) : id));
  if (prerelease.some((id) => typeof id === 'number' && !Number.isSafeInteger(id))) return undefined;
  return { major: Number(major), minor: Number(minor), patch: Number(patch), prerelease };
}

const comparePrerelease = (a: SemVer['prerelease'], b: SemVer['prerelease']): number => {
  // A version without a prerelease is higher than the same version with one.
  if (a.length === 0 || b.length === 0) return a.length === 0 ? (b.length === 0 ? 0 : 1) : -1;
  for (let i = 0; i < Math.min(a.length, b.length); i++) {
    const x = a[i]!;
    const y = b[i]!;
    if (x === y) continue;
    if (typeof x === 'number' && typeof y === 'number') return x < y ? -1 : 1;
    if (typeof x === 'number') return -1; // numeric identifiers sort below alphanumeric ones
    if (typeof y === 'number') return 1;
    return x < y ? -1 : 1;
  }
  return a.length === b.length ? 0 : a.length < b.length ? -1 : 1;
};

// Build metadata is ignored, as the specification requires.
export function compareSemVer(a: SemVer, b: SemVer): number {
  return (
    Math.sign(a.major - b.major) || Math.sign(a.minor - b.minor) || Math.sign(a.patch - b.patch) || comparePrerelease(a.prerelease, b.prerelease)
  );
}

// Strings that are not valid SemVer sort after valid ones and among themselves by code unit, so a
// list that mixes both still has one deterministic order.
export function compareVersionText(a: string, b: string): number {
  const x = parseSemVer(a);
  const y = parseSemVer(b);
  if (x && y) return compareSemVer(x, y) || (a < b ? -1 : a > b ? 1 : 0);
  if (x) return -1;
  if (y) return 1;
  return a < b ? -1 : a > b ? 1 : 0;
}
