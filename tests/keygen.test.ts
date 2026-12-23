import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it, vi } from 'vitest';
import { generateKeyFile, keygenReport, parseKeygenArgs, type KeygenResult } from '../src/cli/keygen.js';
import { KEY_ENV, KEY_FILE_ENV, defaultKeyFile, parseKey, resolveKey } from '../src/core/fingerprint.js';
import { runCli } from './helpers/run-cli.js';

const dirs: string[] = [];
afterAll(() => {
  for (const d of dirs) {
    try {
      chmodSync(d, 0o700);
    } catch {
      // already gone
    }
    rmSync(d, { recursive: true, force: true });
  }
});
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'tickscan-keygen-'));
  dirs.push(d);
  return d;
};
const posix = process.platform !== 'win32';
const isRoot = posix && process.getuid?.() === 0;
const mode = (p: string) => statSync(p).mode & 0o777;
const readKey = (p: string) => readFileSync(p, 'utf8');
const ok = (r: KeygenResult) => {
  if (!r.ok) throw new Error(`keygen failed: ${r.code}`);
  return r;
};
// Every string the module could have shown for a result.
const shown = (r: KeygenResult) => {
  const rep = keygenReport(r);
  return `${JSON.stringify(r)}\n${rep.stdout.join('\n')}\n${rep.stderr.join('\n')}`;
};

describe('generateKeyFile: a valid, compatible key', () => {
  it('writes 32 random bytes as base64url, readable by the existing resolver', () => {
    const home = tmp();
    const r = ok(generateKeyFile({ homeDir: home, env: {} }));
    const path = defaultKeyFile(home);
    expect(r).toMatchObject({ path, isDefault: true, overriddenBy: [] });
    const text = readKey(path);
    expect(text).toMatch(/^[A-Za-z0-9_-]{43}\n$/);
    expect(Buffer.from(text.trim(), 'base64url')).toHaveLength(32);
    const key = parseKey(text, 'env-file');
    expect(key.keyId).toMatch(/^[0-9a-f]{8}$/);
    // the real default lookup finds it, and so does the explicit file variable
    expect(resolveKey({ env: {}, homeDir: home })).toMatchObject({ source: 'default-file', keyId: key.keyId });
    expect(resolveKey({ env: { [KEY_FILE_ENV]: path }, homeDir: tmp() }).keyId).toBe(key.keyId);
    expect(resolveKey({ env: { [KEY_ENV]: text.trim() }, homeDir: tmp() }).keyId).toBe(key.keyId);
  });

  it('uses 32 bytes from the random source and different keys on different runs', () => {
    const random = vi.fn((n: number) => Buffer.from(Array.from({ length: n }, (_, i) => (i * 5 + random.mock.calls.length) % 256)));
    const a = tmp();
    ok(generateKeyFile({ homeDir: a, random }));
    expect(random).toHaveBeenCalledWith(32);
    const b = tmp();
    const c = tmp();
    ok(generateKeyFile({ homeDir: b }));
    ok(generateKeyFile({ homeDir: c }));
    expect(readKey(defaultKeyFile(b))).not.toBe(readKey(defaultKeyFile(c)));
  });

  it('redraws a key the resolver would reject, and gives up cleanly without writing anything', () => {
    const lowVariety = () => Buffer.alloc(32, 7);
    let calls = 0;
    const flaky = (n: number) => (++calls < 3 ? lowVariety() : Buffer.from(Array.from({ length: n }, (_, i) => i * 3)));
    const home = tmp();
    ok(generateKeyFile({ homeDir: home, random: flaky }));
    expect(calls).toBe(3);
    expect(() => resolveKey({ env: {}, homeDir: home })).not.toThrow();

    const bad = tmp();
    const r = generateKeyFile({ homeDir: bad, random: lowVariety });
    expect(r).toMatchObject({ ok: false, code: 'KEY_GENERATION_FAILED' });
    expect(existsSync(join(bad, '.tickscan'))).toBe(false);
  });
});

describe('generateKeyFile: permissions (POSIX)', () => {
  it.skipIf(!posix)('creates the directory with 0700 and the file with 0600', () => {
    const home = tmp();
    ok(generateKeyFile({ homeDir: home }));
    expect(mode(join(home, '.tickscan'))).toBe(0o700);
    expect(mode(defaultKeyFile(home))).toBe(0o600);
  });

  it.skipIf(!posix)('applies 0700 to directories created for a custom path, and 0600 to the file', () => {
    const base = tmp();
    const out = join(base, 'a', 'b', 'my.key');
    ok(generateKeyFile({ out, homeDir: tmp() }));
    expect(mode(join(base, 'a'))).toBe(0o700);
    expect(mode(join(base, 'a', 'b'))).toBe(0o700);
    expect(mode(out)).toBe(0o600);
  });

  it.skipIf(!posix)('keeps 0600 even under a permissive umask, and does not change an existing directory', () => {
    const home = tmp();
    mkdirSync(join(home, '.tickscan'), { mode: 0o755 });
    chmodSync(join(home, '.tickscan'), 0o755);
    const old = process.umask(0o000);
    try {
      ok(generateKeyFile({ homeDir: home }));
    } finally {
      process.umask(old);
    }
    expect(mode(defaultKeyFile(home))).toBe(0o600);
    expect(mode(join(home, '.tickscan'))).toBe(0o755); // not ours to change
  });
});

describe('generateKeyFile: never overwrites', () => {
  const snapshot = (p: string) => ({ bytes: readFileSync(p), mtime: statSync(p).mtimeMs, mode: mode(p) });

  it('refuses when the key file exists, and leaves it byte-identical', () => {
    const home = tmp();
    ok(generateKeyFile({ homeDir: home }));
    const path = defaultKeyFile(home);
    utimesSync(path, new Date(2020, 0, 1), new Date(2020, 0, 1));
    const before = snapshot(path);
    const r = generateKeyFile({ homeDir: home });
    expect(r).toMatchObject({ ok: false, code: 'KEY_EXISTS', path });
    expect(snapshot(path)).toEqual(before);
    expect(readdirSync(join(home, '.tickscan'))).toEqual(['fingerprint.key']);
  });

  it('refuses when anything is at the path: an empty file, someone else\'s content, a directory', () => {
    const base = tmp();
    const empty = join(base, 'empty.key');
    writeFileSync(empty, '');
    const other = join(base, 'other.key');
    writeFileSync(other, 'not a key at all');
    const dir = join(base, 'dir.key');
    mkdirSync(dir);
    for (const out of [empty, other, dir]) expect(generateKeyFile({ out, homeDir: tmp() })).toMatchObject({ ok: false, code: 'KEY_EXISTS' });
    expect(readFileSync(empty, 'utf8')).toBe('');
    expect(readFileSync(other, 'utf8')).toBe('not a key at all');
    expect(statSync(dir).isDirectory()).toBe(true);
  });

  it.skipIf(!posix)('does not follow a symbolic link, dangling or not', () => {
    const base = tmp();
    const target = join(base, 'target.key');
    writeFileSync(target, 'precious');
    symlinkSync(target, join(base, 'link-to-file'));
    symlinkSync(join(base, 'does-not-exist'), join(base, 'dangling'));
    expect(generateKeyFile({ out: join(base, 'link-to-file'), homeDir: tmp() })).toMatchObject({ ok: false, code: 'KEY_EXISTS' });
    expect(generateKeyFile({ out: join(base, 'dangling'), homeDir: tmp() })).toMatchObject({ ok: false, code: 'KEY_EXISTS' });
    expect(readFileSync(target, 'utf8')).toBe('precious');
    expect(existsSync(join(base, 'does-not-exist'))).toBe(false);
  });

  it('tells the user how to proceed without showing any key', () => {
    const home = tmp();
    ok(generateKeyFile({ homeDir: home }));
    const r = generateKeyFile({ homeDir: home });
    const rep = keygenReport(r);
    expect(rep.exitCode).toBe(2);
    expect(rep.stdout).toEqual([]);
    const text = rep.stderr.join('\n');
    expect(text).toContain('refusing to overwrite');
    expect(text).toContain('Nothing was changed');
    expect(text).toContain('--out <file>');
    expect(text).toContain(defaultKeyFile(home));
    expect(text).not.toContain(readKey(defaultKeyFile(home)).trim());
  });
});

describe('generateKeyFile: invalid paths and permission errors', () => {
  it.each([
    ['empty', ''],
    ['whitespace', '   '],
    ['a control character', 'key\u001b[31m.key'],
    ['a newline', 'key\n.key'],
    ['a NUL byte', 'key\u0000.key'],
    ['a trailing slash', `${tmpdir()}/some-dir/`],
  ])('rejects a path with %s without creating anything', (_label, out) => {
    const r = generateKeyFile({ out, homeDir: tmp() });
    expect(r).toMatchObject({ ok: false, code: 'INVALID_PATH' });
    expect(shown(r)).not.toMatch(/\u001b|\u0000/);
  });

  it('rejects a parent that is a file, and a name that is too long', () => {
    const base = tmp();
    const file = join(base, 'a-file');
    writeFileSync(file, 'x');
    expect(generateKeyFile({ out: join(file, 'child.key'), homeDir: tmp() })).toMatchObject({ ok: false, code: 'INVALID_PATH' });
    expect(generateKeyFile({ out: join(file, 'deeper', 'child.key'), homeDir: tmp() })).toMatchObject({ ok: false, code: 'INVALID_PATH' });
    expect(generateKeyFile({ out: join(base, 'x'.repeat(300)), homeDir: tmp() })).toMatchObject({ ok: false, code: 'INVALID_PATH' });
    expect(readFileSync(file, 'utf8')).toBe('x');
    expect(readdirSync(base)).toEqual(['a-file']);
  });

  it.skipIf(!posix || isRoot)('reports permission errors safely and leaves nothing behind', () => {
    const base = tmp();
    const locked = join(base, 'locked');
    mkdirSync(locked);
    chmodSync(locked, 0o500);
    const direct = generateKeyFile({ out: join(locked, 'fingerprint.key'), homeDir: tmp() });
    const nested = generateKeyFile({ out: join(locked, 'new-dir', 'fingerprint.key'), homeDir: tmp() });
    chmodSync(locked, 0o700);
    expect(direct).toMatchObject({ ok: false, code: 'PERMISSION_DENIED', detail: 'EACCES' });
    expect(nested).toMatchObject({ ok: false, code: 'PERMISSION_DENIED' });
    expect(readdirSync(locked)).toEqual([]);
    const rep = keygenReport(direct);
    expect(rep.exitCode).toBe(2);
    expect(rep.stderr.join('\n')).toContain('permission denied');
  });

  it('shows a sanitised, bounded path in errors', () => {
    const r = generateKeyFile({ out: `${'a'.repeat(400)}\u001b`, homeDir: tmp() });
    expect(r.ok).toBe(false);
    expect(shown(r).length).toBeLessThan(2000);
    expect(shown(r)).not.toContain('\u001b');
  });
});

describe('generateKeyFile: environment notes', () => {
  it('names the variables that take precedence, never their values', () => {
    const secretish = 'CANARY_ENV_VALUE_should_not_be_shown';
    const base = tmp();
    const def = ok(generateKeyFile({ homeDir: base, env: { [KEY_ENV]: secretish, [KEY_FILE_ENV]: secretish } }));
    expect(def.overriddenBy).toEqual([KEY_ENV, KEY_FILE_ENV]);
    const custom = ok(generateKeyFile({ out: join(tmp(), 'k'), homeDir: tmp(), env: { [KEY_ENV]: secretish, [KEY_FILE_ENV]: secretish } }));
    expect(custom.overriddenBy).toEqual([KEY_ENV]);
    const text = keygenReport(def).stdout.join('\n');
    expect(text).toContain(`Note: ${KEY_ENV} is set`);
    expect(text).toContain(`Note: ${KEY_FILE_ENV} is set`);
    expect(text).not.toContain('CANARY_');
  });
});

describe('arguments and messages', () => {
  it.each([
    [[], undefined],
    [['--out', '/x/k'], '/x/k'],
    [['--out=/x/k'], '/x/k'],
    [['--out='], ''],
  ])('accepts %j', (args, out) => {
    const parsed = parseKeygenArgs(args);
    expect(parsed).toEqual(out === undefined ? { ok: true } : { ok: true, out });
  });

  it.each([
    [['--out']],
    [['--out', '--other']],
    [['--out', 'a', 'b']],
    [['--out', 'a', '--out', 'b']],
    [['--force']],
    [['positional']],
    [['--out=a', 'b']],
  ])('rejects %j as a usage error', (args) => {
    expect(parseKeygenArgs(args)).toEqual({ ok: false });
  });

  it('on success shows the path and setup, quotes the path for the shell, and never the key', () => {
    const base = tmp();
    const out = join(base, "it's here", 'my.key');
    const r = ok(generateKeyFile({ out, homeDir: tmp(), env: {} }));
    const rep = keygenReport(r);
    expect(rep.exitCode).toBe(0);
    expect(rep.stderr).toEqual([]);
    const text = rep.stdout.join('\n');
    expect(text).toContain(`Created fingerprint key file: ${out}`);
    expect(text).toContain(`export ${KEY_FILE_ENV}='${out.replace(/'/g, `'\\''`)}'`);
    expect(text).toContain('never commit');
    expect(text).toContain('docs/secret-identity.md');
    expect(text).not.toContain(readKey(out).trim());
  });

  it('for the default path it says the file is found automatically instead of asking for an export', () => {
    const home = tmp();
    const text = keygenReport(ok(generateKeyFile({ homeDir: home, env: {} }))).stdout.join('\n');
    expect(text).toContain('finds this file automatically');
    expect(text).not.toContain('export ');
  });

  it('key material never appears in any result or message, success or failure', () => {
    const home = tmp();
    const created = ok(generateKeyFile({ homeDir: home }));
    const key = readKey(defaultKeyFile(home)).trim();
    const results: KeygenResult[] = [created, generateKeyFile({ homeDir: home }), generateKeyFile({ out: '', homeDir: home })];
    for (const r of results) {
      const text = shown(r);
      expect(text).not.toContain(key);
      expect(text).not.toContain(Buffer.from(key, 'base64url').toString('hex'));
    }
  });
});

describe('tickscan keygen (CLI, temporary HOME)', () => {
  const env = (home: string, extra: Record<string, string | undefined> = {}) => ({ HOME: home, USERPROFILE: home, TICKSCAN_FINGERPRINT_KEY: undefined, ...extra });
  const rawInput = () => {
    const d = tmp();
    writeFileSync(join(d, 'gitleaks-a.json'), JSON.stringify([{ RuleID: 'r', File: '/repo/a.ts', StartLine: 1, Secret: 'CANARY_RAW_SECRET_cli_0001' }]));
    return d;
  };

  it('creates the default key, prints no key, and refuses the second run', () => {
    const home = tmp();
    const first = runCli(['keygen'], { env: env(home) });
    expect(first.status).toBe(0);
    const path = join(home, '.tickscan', 'fingerprint.key');
    expect(first.stdout).toContain(`Created fingerprint key file: ${path}`);
    expect(first.stderr).toBe('');
    const key = readKey(path).trim();
    expect(key).toMatch(/^[A-Za-z0-9_-]{43}$/);
    if (posix) {
      expect(mode(path)).toBe(0o600);
      expect(mode(join(home, '.tickscan'))).toBe(0o700);
    }
    expect(first.out).not.toContain(key);

    const second = runCli(['keygen'], { env: env(home) });
    expect(second.status).toBe(2);
    expect(second.stderr).toContain('refusing to overwrite');
    expect(second.out).not.toContain(key);
    expect(readKey(path).trim()).toBe(key);
  });

  it('the generated default key is what ingestion actually uses; another HOME has none', () => {
    const home = tmp();
    expect(runCli(['keygen'], { env: env(home) }).status).toBe(0);
    const input = rawInput();
    const used = runCli(['secrets', input], { env: env(home) });
    expect(used.status).toBe(0);
    expect(used.stdout).toContain("'content'");
    expect(used.out).not.toContain('CANARY_');
    expect(used.out).not.toContain(readKey(join(home, '.tickscan', 'fingerprint.key')).trim());

    const other = runCli(['secrets', input], { env: env(tmp()) });
    expect(other.status).toBe(2);
    expect(other.stdout).toContain('FINGERPRINT_KEY_MISSING');
    expect(other.stdout).toContain('tickscan keygen');
  });

  it('--out creates a key that works through TICKSCAN_FINGERPRINT_KEY_FILE', () => {
    const home = tmp();
    const out = join(tmp(), 'team', 'shared.key');
    const made = runCli(['keygen', '--out', out], { env: env(home) });
    expect(made.status).toBe(0);
    expect(made.stdout).toContain(`export ${KEY_FILE_ENV}='${out}'`);
    expect(existsSync(join(home, '.tickscan'))).toBe(false);
    const ok2 = runCli(['secrets', rawInput()], { env: env(home, { [KEY_FILE_ENV]: out }) });
    expect(ok2.status).toBe(0);
    expect(ok2.stdout).toContain("'content'");
    expect(made.out).not.toContain(readKey(out).trim());
  });

  it('notes an environment variable that would override the new key', () => {
    const r = runCli(['keygen'], { env: env(tmp(), { [KEY_ENV]: 'x' }) });
    expect(r.status).toBe(0);
    expect(r.stdout).toContain(`Note: ${KEY_ENV} is set`);
  });

  it('usage and path errors exit 2 and write nothing', () => {
    const home = tmp();
    for (const args of [['keygen', '--out'], ['keygen', 'extra'], ['keygen', '--force'], ['keygen', '--out', '']]) {
      const r = runCli(args, { env: env(home) });
      expect(r.status, args.join(' ')).toBe(2);
      expect(r.stdout).toBe('');
    }
    expect(runCli(['keygen', '--out'], { env: env(home) }).stderr).toContain('Usage:');
    expect(existsSync(join(home, '.tickscan'))).toBe(false);
  });

  it('does not disturb the other commands', () => {
    const usage = runCli(['bogus']);
    expect(usage.status).toBe(2);
    expect(usage.stderr).toContain('tickscan keygen [--out <file>]');
    expect(runCli(['secrets', tmp()]).status).toBe(2); // empty directory: no inputs
  });
});
