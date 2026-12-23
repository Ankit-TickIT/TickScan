import { randomBytes } from 'node:crypto';
import {
  closeSync,
  constants,
  existsSync,
  fchmodSync,
  fsyncSync,
  mkdirSync,
  openSync,
  unlinkSync,
  writeSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { dirname, resolve } from 'node:path';
import { KEY_ENV, KEY_FILE_ENV, defaultKeyFile, parseKey, resolveKey } from '../core/fingerprint.js';
import { safeText } from '../core/ingest.js';

// `tickscan keygen`: create a fingerprint key file. This module never prints anything and never
// returns or logs the key: it returns where the file is, or a fixed error code (with an errno name
// at most). The caller turns that into messages.

const KEY_BYTES = 32;
const MAX_ATTEMPTS = 5;
const CONTROL_CHARS = /[\u0000-\u001f\u007f-\u009f]/;

export type KeygenErrorCode =
  | 'KEY_EXISTS'
  | 'INVALID_PATH'
  | 'PERMISSION_DENIED'
  | 'IO_ERROR'
  | 'KEY_GENERATION_FAILED'
  | 'VERIFY_FAILED';

export type KeygenResult =
  | { ok: true; path: string; isDefault: boolean; overriddenBy: string[] }
  | { ok: false; code: KeygenErrorCode; path: string; detail?: string };

export interface KeygenOptions {
  out?: string; // key file path; defaults to ~/.tickscan/fingerprint.key
  homeDir?: string;
  env?: NodeJS.ProcessEnv;
  random?: (size: number) => Buffer; // test seam; defaults to crypto.randomBytes
}

const errnoName = (e: unknown): string => {
  const code = (e as NodeJS.ErrnoException | undefined)?.code;
  return typeof code === 'string' && /^[A-Z0-9_]{1,20}$/.test(code) ? code : 'IO_ERROR';
};

const classify = (e: unknown): { code: KeygenErrorCode; detail: string } => {
  const name = errnoName(e);
  if (['ENOTDIR', 'ENOENT', 'EISDIR', 'ENAMETOOLONG', 'ELOOP', 'EINVAL'].includes(name) || (e as { code?: string }).code === 'ERR_INVALID_ARG_VALUE') {
    return { code: 'INVALID_PATH', detail: name };
  }
  if (['EACCES', 'EPERM', 'EROFS'].includes(name)) return { code: 'PERMISSION_DENIED', detail: name };
  return { code: 'IO_ERROR', detail: name };
};

// Random bytes are validated with the same rules the resolver applies, so a key that keygen
// creates is always accepted later. A rejected draw (practically impossible) is simply redrawn.
function newKeyText(random: (size: number) => Buffer): string | undefined {
  for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
    const text = random(KEY_BYTES).toString('base64url');
    try {
      parseKey(text, 'env-file');
      return text;
    } catch {
      // draw again
    }
  }
  return undefined;
}

// Creates the key file exclusively: O_EXCL makes an existing file, directory or symlink (even a
// dangling one) fail instead of being overwritten or followed, and the key is written only into the
// file this call created. Mode is 0600 and a directory created here is 0700 (POSIX).
export function generateKeyFile(opts: KeygenOptions = {}): KeygenResult {
  const env = opts.env ?? process.env;
  const homeDir = opts.homeDir ?? homedir();
  const requested = opts.out;
  const display = (p: string) => safeText(p, 300);

  if (requested !== undefined) {
    if (requested.trim() === '' || CONTROL_CHARS.test(requested) || /[\\/]$/.test(requested)) {
      return { ok: false, code: 'INVALID_PATH', path: display(requested) };
    }
  }
  const path = requested === undefined ? defaultKeyFile(homeDir) : resolve(requested);
  const isDefault = path === defaultKeyFile(homeDir);
  const fail = (code: KeygenErrorCode, detail?: string): KeygenResult => ({ ok: false, code, path: display(path), ...(detail && { detail }) });

  const text = newKeyText(opts.random ?? randomBytes);
  if (text === undefined) return fail('KEY_GENERATION_FAILED');

  const dir = dirname(path);
  try {
    if (!existsSync(dir)) mkdirSync(dir, { recursive: true, mode: 0o700 });
  } catch (e) {
    const c = classify(e);
    // A parent that exists as a file shows up here as EEXIST or ENOTDIR: that is a bad path.
    return fail(c.detail === 'EEXIST' ? 'INVALID_PATH' : c.code, c.detail);
  }

  let fd: number;
  try {
    fd = openSync(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), 0o600);
  } catch (e) {
    if (errnoName(e) === 'EEXIST') return fail('KEY_EXISTS');
    const c = classify(e);
    return fail(c.code, c.detail);
  }

  try {
    if (process.platform !== 'win32') fchmodSync(fd, 0o600);
    writeSync(fd, `${text}\n`);
    fsyncSync(fd);
  } catch (e) {
    closeSync(fd);
    removeQuietly(path); // we created it, so a half-written key must not be left behind
    return fail('IO_ERROR', errnoName(e));
  }
  closeSync(fd);

  // Prove the file works with the real resolver (permissions, owner, encoding, strength).
  try {
    resolveKey({ env: { [KEY_FILE_ENV]: path }, homeDir });
  } catch {
    removeQuietly(path);
    return fail('VERIFY_FAILED');
  }

  const overriddenBy = [KEY_ENV, ...(isDefault ? [KEY_FILE_ENV] : [])].filter((name) => env[name] !== undefined);
  return { ok: true, path: display(path), isDefault, overriddenBy };
}

function removeQuietly(path: string): void {
  try {
    unlinkSync(path);
  } catch {
    // nothing more can be done; the caller reports the failure
  }
}

// ---------------------------------------------------------------------------------------------
// Arguments and messages
// ---------------------------------------------------------------------------------------------

export type KeygenArgs = { ok: true; out?: string } | { ok: false };

// Accepts: keygen, keygen --out <file>, keygen --out=<file>. Anything else is a usage error.
export function parseKeygenArgs(args: readonly string[]): KeygenArgs {
  let out: string | undefined;
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (out !== undefined) return { ok: false };
    if (a === '--out') {
      const value = args[++i];
      if (value === undefined || value.startsWith('--')) return { ok: false };
      out = value;
    } else if (a.startsWith('--out=')) {
      out = a.slice('--out='.length);
    } else {
      return { ok: false };
    }
  }
  return { ok: true, ...(out !== undefined && { out }) };
}

const shellQuote = (s: string): string => `'${s.replace(/'/g, `'\\''`)}'`;

export interface KeygenReport {
  stdout: string[];
  stderr: string[];
  exitCode: 0 | 2;
}

// Fixed text plus the path. The key is never part of a message.
export function keygenReport(result: KeygenResult): KeygenReport {
  if (result.ok) {
    const lines = [`Created fingerprint key file: ${result.path}`, 'The key itself is not displayed. Keep it private and never commit it.'];
    if (result.isDefault) {
      lines.push(`tickscan finds this file automatically unless ${KEY_ENV} or ${KEY_FILE_ENV} is set.`);
    } else {
      lines.push('To use it, set:', `  export ${KEY_FILE_ENV}=${shellQuote(result.path)}`);
    }
    for (const name of result.overriddenBy) {
      lines.push(`Note: ${name} is set in your environment and takes precedence over this file.`);
    }
    lines.push(
      'To share baselines between people or CI, give everyone the same key through your team secret manager',
      '(see docs/secret-identity.md). Changing a key changes every secret fingerprint.',
    );
    return { stdout: lines, stderr: [], exitCode: 0 };
  }
  const where = result.path;
  const reason: Record<KeygenErrorCode, string[]> = {
    KEY_EXISTS: [
      `tickscan keygen: refusing to overwrite an existing file: ${where}`,
      '  Nothing was changed. Choose another location with --out <file>, or move or delete the existing',
      '  file yourself if you really intend to replace it. Replacing a key changes every secret fingerprint',
      '  (see docs/secret-identity.md).',
    ],
    INVALID_PATH: [`tickscan keygen: cannot create a key file at this path: ${where}`, '  Use --out <file> with a normal file path (not a directory, and no control characters).'],
    PERMISSION_DENIED: [`tickscan keygen: permission denied for: ${where}`, '  Choose a location you can write to with --out <file>.'],
    IO_ERROR: [`tickscan keygen: could not write the key file: ${where}${result.detail ? ` (${result.detail})` : ''}`, '  No partial file was left behind.'],
    KEY_GENERATION_FAILED: ['tickscan keygen: could not generate a usable key. Nothing was written.'],
    VERIFY_FAILED: [`tickscan keygen: the new key file did not pass verification and was removed: ${where}`],
  };
  return { stdout: [], stderr: reason[result.code], exitCode: 2 };
}
