import { createHmac } from 'node:crypto';
import { closeSync, constants, fstatSync, openSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { inspect } from 'node:util';

// Secret identity: a keyed, versioned, truncated HMAC-SHA256 of the secret value.
// This module never logs, prints or returns key material or secret values. Errors carry
// fixed codes and reasons only. The rule id is deliberately not an input, so the same secret
// found by two rules (or two engines) has one identity.

export const FINGERPRINT_VERSION = 'v1';
export const FINGERPRINT_PATTERN = /^v1:[0-9a-f]{32}$/;
export const KEY_ID_PATTERN = /^[0-9a-f]{8}$/;
export const KEY_ENV = 'TICKSCAN_FINGERPRINT_KEY';
export const KEY_FILE_ENV = 'TICKSCAN_FINGERPRINT_KEY_FILE';
export const DEFAULT_KEY_FILE_PARTS = ['.tickscan', 'fingerprint.key'] as const;

const MIN_KEY_BYTES = 32;
const MIN_DISTINCT_BYTES = 16;
const MAX_KEY_CHARS = 1024;
const MAX_KEY_FILE_BYTES = 4096;
const MESSAGE_PREFIX = 'tickscan/secret/v1\0';
const KEY_ID_MESSAGE = 'tickscan/keyid/v1';
const FINGERPRINT_BYTES = 16; // 128 bits

// ---------------------------------------------------------------------------------------------
// Which secret values can be fingerprinted
// ---------------------------------------------------------------------------------------------

export type UnusableReason = 'redacted' | 'no-secret';
export type SecretUsability = { usable: true } | { usable: false; reason: UnusableReason };

// Evidence (Gitleaks report/finding.go, identical in v8.18.4, v8.21.0 and master):
//   --redact at 100% writes exactly "REDACTED".
//   --redact at 1-99% writes a PREFIX of the real secret followed by "..." (maskSecret).
// A prefix of a secret is not stable identity and the file still holds part of the secret, so
// both forms are unusable. A value that merely contains the word "redacted" is a real value.
// A value made of one repeated character carries no identifying content (for example a mask like
// "****"); treating it as unusable only ever degrades to location identity, never to a merge.
export function isUsableSecret(value: string | null | undefined): SecretUsability {
  if (value === null || value === undefined || value.trim() === '') return { usable: false, reason: 'no-secret' };
  if (value.trim() === 'REDACTED') return { usable: false, reason: 'redacted' };
  if (value.endsWith('...')) return { usable: false, reason: 'redacted' };
  if (new Set(value).size === 1) return { usable: false, reason: 'redacted' };
  return { usable: true };
}

// ---------------------------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------------------------

export type KeySource = 'env' | 'env-file' | 'default-file';
export type KeyProblem =
  | 'empty'
  | 'bad-encoding'
  | 'too-long'
  | 'too-short'
  | 'low-variety'
  | 'not-found'
  | 'unreadable'
  | 'not-a-regular-file'
  | 'too-large'
  | 'wrong-owner'
  | 'permissions-too-open';

export type FingerprintErrorCode = 'FINGERPRINT_KEY_MISSING' | 'FINGERPRINT_KEY_INVALID' | 'UNUSABLE_SECRET';

const SOURCE_LABEL: Record<KeySource, string> = {
  env: KEY_ENV,
  'env-file': KEY_FILE_ENV,
  'default-file': `~/${DEFAULT_KEY_FILE_PARTS.join('/')}`,
};

// The message is built only from fixed text, the source label and a reason code. It cannot
// contain key bytes, key text or a secret value.
export class FingerprintError extends Error {
  readonly code: FingerprintErrorCode;
  readonly source?: KeySource;
  readonly problem?: KeyProblem;
  constructor(code: FingerprintErrorCode, source?: KeySource, problem?: KeyProblem) {
    super(
      code === 'FINGERPRINT_KEY_MISSING'
        ? `${code}: no fingerprint key is configured. Set ${KEY_ENV} or ${KEY_FILE_ENV} to a ` +
            `base64url key of at least ${MIN_KEY_BYTES} bytes, or run "tickscan keygen" to create ` +
            `${SOURCE_LABEL['default-file']}.`
        : code === 'UNUSABLE_SECRET'
          ? `${code}: the value cannot be fingerprinted`
          : `${code}: ${source ? SOURCE_LABEL[source] : 'key'} is not usable (${problem ?? 'invalid'})`,
    );
    this.name = 'FingerprintError';
    this.code = code;
    this.source = source;
    this.problem = problem;
  }
}

// Short, fixed-text description for ingestion diagnostics: where the key comes from and why it
// was rejected, never the key itself.
export function keyErrorDetail(e: FingerprintError): string {
  if (e.code === 'FINGERPRINT_KEY_MISSING') return `set ${KEY_ENV} or ${KEY_FILE_ENV}, or run tickscan keygen`;
  return `${e.source ? SOURCE_LABEL[e.source] : 'key'}: ${e.problem ?? 'invalid'}`;
}

// ---------------------------------------------------------------------------------------------
// The key
// ---------------------------------------------------------------------------------------------

// Key bytes live in a private field and are never exposed. JSON, String() and util.inspect
// show a placeholder, so an accidental log line or serialised object cannot reveal the key.
export class FingerprintKey {
  readonly #bytes: Buffer;
  readonly keyId: string;
  readonly source: KeySource;

  constructor(bytes: Buffer, source: KeySource) {
    this.#bytes = Buffer.from(bytes);
    this.source = source;
    this.keyId = createHmac('sha256', this.#bytes).update(KEY_ID_MESSAGE, 'utf8').digest('hex').slice(0, 8);
  }

  fingerprint(secret: string): string {
    if (!isUsableSecret(secret).usable) throw new FingerprintError('UNUSABLE_SECRET');
    const mac = createHmac('sha256', this.#bytes).update(MESSAGE_PREFIX, 'utf8').update(secret, 'utf8').digest();
    return `${FINGERPRINT_VERSION}:${mac.subarray(0, FINGERPRINT_BYTES).toString('hex')}`;
  }

  toJSON(): string {
    return '[FingerprintKey]';
  }
  toString(): string {
    return '[FingerprintKey]';
  }
  [inspect.custom](): string {
    return '[FingerprintKey]';
  }
}

// Accepts the canonical base64url form only (no padding, no other alphabet, no stray bits).
// Surrounding whitespace such as a trailing newline from a file is ignored.
export function parseKey(text: string, source: KeySource): FingerprintKey {
  const trimmed = text.trim();
  if (trimmed === '') throw new FingerprintError('FINGERPRINT_KEY_INVALID', source, 'empty');
  if (trimmed.length > MAX_KEY_CHARS) throw new FingerprintError('FINGERPRINT_KEY_INVALID', source, 'too-long');
  if (!/^[A-Za-z0-9_-]+$/.test(trimmed)) throw new FingerprintError('FINGERPRINT_KEY_INVALID', source, 'bad-encoding');
  const bytes = Buffer.from(trimmed, 'base64url');
  if (bytes.length < MIN_KEY_BYTES) throw new FingerprintError('FINGERPRINT_KEY_INVALID', source, 'too-short');
  if (bytes.toString('base64url') !== trimmed) throw new FingerprintError('FINGERPRINT_KEY_INVALID', source, 'bad-encoding');
  if (new Set(bytes).size < MIN_DISTINCT_BYTES) throw new FingerprintError('FINGERPRINT_KEY_INVALID', source, 'low-variety');
  return new FingerprintKey(bytes, source);
}

// ---------------------------------------------------------------------------------------------
// Key files and resolution
// ---------------------------------------------------------------------------------------------

export interface ResolveOptions {
  env?: NodeJS.ProcessEnv;
  homeDir?: string;
  expectedUid?: number; // test seam; defaults to the current user
}

type FileRead = { found: true; text: string } | { found: false };

// Reads through one open descriptor and checks that same descriptor, so the file that was checked
// is the file that is read. Symlinks are followed on purpose (secret mounts use them); the target
// is what gets checked. Ownership and mode are enforced on POSIX only.
function readKeyFile(path: string, source: KeySource, expectedUid: number | undefined): FileRead {
  if (path.trim() === '') throw new FingerprintError('FINGERPRINT_KEY_INVALID', source, 'empty');
  let fd: number;
  try {
    fd = openSync(path, constants.O_RDONLY);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === 'ENOENT') return { found: false };
    throw new FingerprintError('FINGERPRINT_KEY_INVALID', source, 'unreadable');
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) throw new FingerprintError('FINGERPRINT_KEY_INVALID', source, 'not-a-regular-file');
    if (st.size > MAX_KEY_FILE_BYTES) throw new FingerprintError('FINGERPRINT_KEY_INVALID', source, 'too-large');
    if (process.platform !== 'win32') {
      const uid = expectedUid ?? process.getuid?.();
      if (uid !== undefined && st.uid !== uid) throw new FingerprintError('FINGERPRINT_KEY_INVALID', source, 'wrong-owner');
      if ((st.mode & 0o077) !== 0) throw new FingerprintError('FINGERPRINT_KEY_INVALID', source, 'permissions-too-open');
    }
    return { found: true, text: readFileSync(fd, 'utf8') };
  } catch (e) {
    if (e instanceof FingerprintError) throw e;
    throw new FingerprintError('FINGERPRINT_KEY_INVALID', source, 'unreadable');
  } finally {
    closeSync(fd);
  }
}

export function defaultKeyFile(homeDir: string = homedir()): string {
  return join(homeDir, ...DEFAULT_KEY_FILE_PARTS);
}

// Order: TICKSCAN_FINGERPRINT_KEY, then TICKSCAN_FINGERPRINT_KEY_FILE, then ~/.tickscan/fingerprint.key.
// A source that is configured but unusable is an error. It never falls through to the next source,
// because that would silently change secret identity. Only an absent default file moves on to
// "missing". Nothing is ever generated here: keys are created outside this module.
export function resolveKey(opts: ResolveOptions = {}): FingerprintKey {
  const env = opts.env ?? process.env;

  const direct = env[KEY_ENV];
  if (direct !== undefined) return parseKey(direct, 'env');

  const file = env[KEY_FILE_ENV];
  if (file !== undefined) {
    const read = readKeyFile(file, 'env-file', opts.expectedUid);
    if (!read.found) throw new FingerprintError('FINGERPRINT_KEY_INVALID', 'env-file', 'not-found');
    return parseKey(read.text, 'env-file');
  }

  const fallback = readKeyFile(defaultKeyFile(opts.homeDir), 'default-file', opts.expectedUid);
  if (!fallback.found) throw new FingerprintError('FINGERPRINT_KEY_MISSING');
  return parseKey(fallback.text, 'default-file');
}

export type KeyProvider = () => FingerprintKey;

// Resolves on first use and remembers the outcome, so inputs without usable secrets never need a key
// and a run resolves the key once.
export function createKeyProvider(opts: ResolveOptions = {}): KeyProvider {
  let outcome: { key: FingerprintKey } | { error: FingerprintError } | undefined;
  return () => {
    if (!outcome) {
      try {
        outcome = { key: resolveKey(opts) };
      } catch (e) {
        if (!(e instanceof FingerprintError)) throw e;
        outcome = { error: e };
      }
    }
    if ('error' in outcome) throw outcome.error;
    return outcome.key;
  };
}
