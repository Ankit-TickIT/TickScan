import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { inspect } from 'node:util';
import { afterAll, describe, expect, it } from 'vitest';
import {
  FINGERPRINT_PATTERN,
  FingerprintError,
  KEY_ENV,
  KEY_FILE_ENV,
  KEY_ID_PATTERN,
  createKeyProvider,
  defaultKeyFile,
  isUsableSecret,
  parseKey,
  resolveKey,
} from '../src/core/fingerprint.js';

// Key = bytes 0x00..0x1f. Expected values were computed independently with
// `openssl dgst -sha256 -mac HMAC -macopt hexkey:...` and with Python's hmac module (both agree).
const KEY_BYTES = Buffer.from(Array.from({ length: 32 }, (_, i) => i));
const KEY = KEY_BYTES.toString('base64url');
const KEY_B = Buffer.from(Array.from({ length: 32 }, (_, i) => 255 - i)).toString('base64url');
const KNOWN = {
  keyId: '40c65248',
  ascii: ['known-answer-secret-1', 'v1:6811aa250b1545c11866021bb8f5c388'],
  unicode: ['pässwörd-日本語-🔑', 'v1:8295e71b2903205426774977571cf74c'],
  long: ['0123456789abcdef'.repeat(32), 'v1:d092ebd2c05014334dfc4c18be68c1ad'],
} as const;

const dirs: string[] = [];
afterAll(() => dirs.forEach((d) => rmSync(d, { recursive: true, force: true })));
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'tickscan-fp-'));
  dirs.push(d);
  return d;
};
const keyFile = (text: string, mode = 0o600) => {
  const p = join(tmp(), 'key');
  writeFileSync(p, text);
  chmodSync(p, mode);
  return p;
};
const posix = process.platform !== 'win32';

function errorOf(fn: () => unknown): FingerprintError {
  try {
    fn();
  } catch (e) {
    expect(e).toBeInstanceOf(FingerprintError);
    return e as FingerprintError;
  }
  throw new Error('expected an error');
}
const everything = (e: Error) => `${e.message}\n${e.stack}\n${inspect(e, { depth: null })}\n${JSON.stringify(e)}`;

describe('fingerprint: known answers and determinism', () => {
  const key = parseKey(KEY, 'env');

  it.each(Object.entries(KNOWN).filter(([k]) => k !== 'keyId'))('matches the independent HMAC vector: %s', (_n, pair) => {
    const [secret, expected] = pair as readonly [string, string];
    expect(key.fingerprint(secret)).toBe(expected);
  });

  it('derives the documented key id', () => {
    expect(key.keyId).toBe(KNOWN.keyId);
    expect(key.keyId).toMatch(KEY_ID_PATTERN);
  });

  it('is deterministic across instances and calls, with the documented format', () => {
    const a = parseKey(KEY, 'env').fingerprint('s3cret-value');
    const b = parseKey(`${KEY}\n`, 'env-file').fingerprint('s3cret-value');
    expect(a).toBe(b);
    expect(a).toMatch(FINGERPRINT_PATTERN);
    expect(a).toHaveLength(3 + 32);
  });

  it('differs for another secret or another key', () => {
    const other = parseKey(KEY_B, 'env');
    expect(key.fingerprint('s3cret-value')).not.toBe(key.fingerprint('s3cret-valuf'));
    expect(key.fingerprint('s3cret-value')).not.toBe(other.fingerprint('s3cret-value'));
    expect(key.keyId).not.toBe(other.keyId);
  });

  it('takes only the secret: the rule id cannot influence the fingerprint', () => {
    expect(key.fingerprint.length).toBe(1);
  });

  it('is not a plain hash of the secret', async () => {
    const { createHash } = await import('node:crypto');
    const plain = createHash('sha256').update('known-answer-secret-1').digest('hex').slice(0, 32);
    expect(key.fingerprint('known-answer-secret-1')).not.toContain(plain);
  });

  it('refuses to fingerprint an unusable value', () => {
    for (const bad of ['REDACTED', '', '   ', 'abc...', '****']) {
      expect(errorOf(() => key.fingerprint(bad)).code).toBe('UNUSABLE_SECRET');
    }
  });
});

describe('FingerprintKey never exposes key material', () => {
  const key = parseKey(KEY, 'env');
  it('shows a placeholder through JSON, String, template strings and inspect', () => {
    const shown = [JSON.stringify(key), JSON.stringify({ key }), String(key), `${key}`, inspect(key, { depth: null }), inspect({ nested: { key } }, { depth: null })].join('\n');
    expect(shown).not.toContain(KEY);
    expect(shown).not.toContain(KEY_BYTES.toString('hex'));
    expect(shown).toContain('[FingerprintKey]');
  });
  it('has no readable key field', () => {
    expect(Object.keys(key).sort()).toEqual(['keyId', 'source']);
    expect(Object.getOwnPropertyNames(key).join()).not.toMatch(/bytes|key$/i);
  });
});

describe('parseKey validation', () => {
  it('accepts exactly 32 bytes, longer keys and a trailing newline', () => {
    expect(() => parseKey(KEY, 'env')).not.toThrow();
    expect(() => parseKey(`  ${KEY}\r\n`, 'env')).not.toThrow();
    expect(() => parseKey(Buffer.from(Array.from({ length: 64 }, (_, i) => i * 3)).toString('base64url'), 'env')).not.toThrow();
  });

  const canary = 'CANARY_KEY_';
  const bad: Array<[string, string, string]> = [
    ['empty', '', 'empty'],
    ['whitespace only', ' \n\t', 'empty'],
    ['31 bytes', Buffer.from(Array.from({ length: 31 }, (_, i) => i)).toString('base64url'), 'too-short'],
    ['short text with a canary', `${canary}short`, 'too-short'],
    ['standard base64 alphabet', `${KEY.slice(0, 20)}+/${KEY.slice(22)}`, 'bad-encoding'],
    ['padding', `${KEY}=`, 'bad-encoding'],
    ['spaces inside', `${KEY.slice(0, 10)} ${KEY.slice(11)}`, 'bad-encoding'],
    ['non-ascii', `${canary}ключ${'a'.repeat(40)}`, 'bad-encoding'],
    ['non-canonical trailing bits', `${KEY.slice(0, -1)}B`, 'bad-encoding'],
    ['16 bytes written as hex text', Buffer.from(Array.from({ length: 16 }, (_, i) => i)).toString('hex'), 'too-short'],
    ['all identical bytes', Buffer.alloc(32, 7).toString('base64url'), 'low-variety'],
    ['few distinct bytes', Buffer.from(Array.from({ length: 64 }, (_, i) => i % 4)).toString('base64url'), 'low-variety'],
    ['too long', 'A'.repeat(2000), 'too-long'],
  ];
  it.each(bad)('rejects %s without echoing it', (_label, text, problem) => {
    const e = errorOf(() => parseKey(text, 'env'));
    expect(e.code).toBe('FINGERPRINT_KEY_INVALID');
    expect(e.problem).toBe(problem);
    expect(e.source).toBe('env');
    const all = everything(e);
    expect(all).not.toContain(canary);
    expect(all).not.toContain(text.trim() || '\u0000never');
    expect(e.message).toContain(KEY_ENV);
  });
});

describe('isUsableSecret', () => {
  it.each([
    ['a real value', 'FAKE-usable-value-1234'],
    ['a value with spaces', 'correct horse battery'],
    ['lowercase redacted', 'redacted'],
    ['the word redacted inside a real value', 'my-redacted-token-9f8e7d'],
    ['REDACTED as a part of a longer value', 'REDACTED_9f8e7d6c'],
    ['two dots', 'abc..'],
    ['dots inside', 'ab...cd'],
    ['unicode', 'пароль-密码-🔑'],
    ['two distinct characters', 'abababab'],
  ])('usable: %s', (_label, value) => {
    expect(isUsableSecret(value)).toEqual({ usable: true });
  });

  it.each([
    ['missing', undefined, 'no-secret'],
    ['null', null, 'no-secret'],
    ['empty', '', 'no-secret'],
    ['whitespace', ' \t\n', 'no-secret'],
    ['REDACTED', 'REDACTED', 'redacted'],
    ['REDACTED with whitespace', ' REDACTED\n', 'redacted'],
    ['partial redaction, prefix and dots', 'FAKE-EXAMPLE...', 'redacted'],
    ['partial redaction, only dots', '...', 'redacted'],
    ['mask of stars', '********', 'redacted'],
    ['single repeated character', 'xxxxxxxx', 'redacted'],
    ['one character', 'a', 'redacted'],
  ] as const)('unusable: %s', (_label, value, reason) => {
    expect(isUsableSecret(value)).toEqual({ usable: false, reason });
  });

  // Mirrors Gitleaks report/finding.go Redact and maskSecret (same code in v8.18.4, v8.21.0 and master).
  const gitleaksRedact = (secret: string, percent: number): string => {
    if (percent >= 100) return 'REDACTED';
    const n = Math.round(secret.length * ((100 - Math.min(percent, 100)) / 100));
    return `${secret.slice(0, n)}...`;
  };

  it('treats every Gitleaks --redact output (1-100%) as unusable, for any secret length', () => {
    const secrets = ['k', 'ab', 'abcdefgh', 'FAKE-EXAMPLE-TOKEN-0123456789', 'x9'.repeat(60), 'pässwörd-🔑'];
    for (const secret of secrets) {
      for (let percent = 1; percent <= 100; percent++) {
        expect(isUsableSecret(gitleaksRedact(secret, percent)).usable, `${secret.length} chars @${percent}%`).toBe(false);
      }
    }
  });

  it('treats unredacted output (--redact=0 or absent) as usable', () => {
    for (const secret of ['abcdefgh', 'FAKE-EXAMPLE-TOKEN-0123456789', 'x9'.repeat(60)]) {
      expect(isUsableSecret(secret)).toEqual({ usable: true });
    }
  });
});

describe('resolveKey: sources, precedence and failure', () => {
  const home = () => {
    const h = tmp();
    mkdirSync(join(h, '.tickscan'));
    return h;
  };
  const writeDefault = (h: string, text: string, mode = 0o600) => {
    const p = defaultKeyFile(h);
    writeFileSync(p, text);
    chmodSync(p, mode);
    return p;
  };

  it('uses the environment variable first, then the file variable, then the default file', () => {
    const h = home();
    writeDefault(h, KEY_B);
    const file = keyFile(`${KEY}\n`);
    const direct = Buffer.from(Array.from({ length: 32 }, (_, i) => i * 2)).toString('base64url');

    const all = resolveKey({ env: { [KEY_ENV]: direct, [KEY_FILE_ENV]: file }, homeDir: h });
    expect(all.source).toBe('env');
    expect(all.keyId).toBe(parseKey(direct, 'env').keyId);

    const fileOnly = resolveKey({ env: { [KEY_FILE_ENV]: file }, homeDir: h });
    expect(fileOnly.source).toBe('env-file');
    expect(fileOnly.keyId).toBe(KNOWN.keyId);

    const fallback = resolveKey({ env: {}, homeDir: h });
    expect(fallback.source).toBe('default-file');
    expect(fallback.keyId).toBe(parseKey(KEY_B, 'env').keyId);
  });

  it('fails closed when nothing is configured, and never invents a key', () => {
    const e = errorOf(() => resolveKey({ env: {}, homeDir: tmp() }));
    expect(e.code).toBe('FINGERPRINT_KEY_MISSING');
    expect(e.message).toContain(KEY_ENV);
    expect(e.message).toContain(KEY_FILE_ENV);
    expect(e.message).toContain('base64url');
    expect(e.message).not.toContain('keygen'); // that command does not exist yet
    const h = tmp();
    expect(() => resolveKey({ env: {}, homeDir: h })).toThrow();
    expect(() => readFileSync(defaultKeyFile(h))).toThrow(); // resolving did not create a file
    expect(() => readFileSync(join(h, '.tickscan'))).toThrow();
  });

  it('a configured but invalid source never falls through to the next one', () => {
    const h = home();
    writeDefault(h, KEY);
    const goodFile = keyFile(KEY);
    for (const env of [
      { [KEY_ENV]: 'not-a-key', [KEY_FILE_ENV]: goodFile },
      { [KEY_ENV]: '', [KEY_FILE_ENV]: goodFile },
      { [KEY_ENV]: '   ' },
    ]) {
      const e = errorOf(() => resolveKey({ env, homeDir: h }));
      expect(e.code).toBe('FINGERPRINT_KEY_INVALID');
      expect(e.source).toBe('env');
    }
    const e2 = errorOf(() => resolveKey({ env: { [KEY_FILE_ENV]: join(tmp(), 'missing') }, homeDir: h }));
    expect(e2).toMatchObject({ code: 'FINGERPRINT_KEY_INVALID', source: 'env-file', problem: 'not-found' });
    const e3 = errorOf(() => resolveKey({ env: { [KEY_FILE_ENV]: keyFile('garbage') }, homeDir: h }));
    expect(e3).toMatchObject({ code: 'FINGERPRINT_KEY_INVALID', source: 'env-file', problem: 'too-short' });
    expect(errorOf(() => resolveKey({ env: { [KEY_FILE_ENV]: '' }, homeDir: h })).problem).toBe('empty');
  });

  it('an unusable default file is an error, not "missing"', () => {
    const h = home();
    writeDefault(h, 'short');
    expect(errorOf(() => resolveKey({ env: {}, homeDir: h }))).toMatchObject({ code: 'FINGERPRINT_KEY_INVALID', source: 'default-file', problem: 'too-short' });
  });

  it('reads the default key file from the home directory', () => {
    expect(defaultKeyFile('/home/u')).toBe('/home/u/.tickscan/fingerprint.key');
  });

  it.skipIf(!posix)('rejects key files that are readable by group or others', () => {
    for (const mode of [0o640, 0o604, 0o644, 0o660, 0o666, 0o604]) {
      const e = errorOf(() => resolveKey({ env: { [KEY_FILE_ENV]: keyFile(KEY, mode) } }));
      expect(e).toMatchObject({ code: 'FINGERPRINT_KEY_INVALID', problem: 'permissions-too-open' });
    }
    expect(resolveKey({ env: { [KEY_FILE_ENV]: keyFile(KEY, 0o400) } }).keyId).toBe(KNOWN.keyId);
    expect(resolveKey({ env: { [KEY_FILE_ENV]: keyFile(KEY, 0o600) } }).keyId).toBe(KNOWN.keyId);
  });

  it.skipIf(!posix)('rejects a key file owned by another user', () => {
    const uid = process.getuid!();
    const e = errorOf(() => resolveKey({ env: { [KEY_FILE_ENV]: keyFile(KEY) }, expectedUid: uid + 1 }));
    expect(e.problem).toBe('wrong-owner');
  });

  it('rejects directories and oversized files', () => {
    expect(errorOf(() => resolveKey({ env: { [KEY_FILE_ENV]: tmp() } })).problem).toBe('not-a-regular-file');
    expect(errorOf(() => resolveKey({ env: { [KEY_FILE_ENV]: keyFile('A'.repeat(5000)) } })).problem).toBe('too-large');
  });

  it.skipIf(!posix)('follows a symlink but checks the file it points to', () => {
    const dir = tmp();
    const good = keyFile(KEY, 0o600);
    const loose = keyFile(KEY, 0o644);
    symlinkSync(good, join(dir, 'good-link'));
    symlinkSync(loose, join(dir, 'loose-link'));
    expect(resolveKey({ env: { [KEY_FILE_ENV]: join(dir, 'good-link') } }).keyId).toBe(KNOWN.keyId);
    expect(errorOf(() => resolveKey({ env: { [KEY_FILE_ENV]: join(dir, 'loose-link') } })).problem).toBe('permissions-too-open');
  });

  it('no error from any path contains key text, secret text or the key file contents', () => {
    const secretish = 'CANARY_KEY_FILE_CONTENT_0123456789';
    const e = errorOf(() => resolveKey({ env: { [KEY_FILE_ENV]: keyFile(secretish) } }));
    expect(everything(e)).not.toContain(secretish);
    const e2 = errorOf(() => resolveKey({ env: { [KEY_ENV]: secretish } }));
    expect(everything(e2)).not.toContain(secretish);
  });
});

describe('createKeyProvider', () => {
  it('resolves lazily, once, and never when it is not called', () => {
    let reads = 0;
    const env = new Proxy({ [KEY_ENV]: KEY } as NodeJS.ProcessEnv, {
      get(t, p, r) {
        if (p === KEY_ENV) reads++;
        return Reflect.get(t, p, r);
      },
    });
    const provider = createKeyProvider({ env });
    expect(reads).toBe(0);
    const k1 = provider();
    const k2 = provider();
    expect(k1).toBe(k2);
    expect(reads).toBe(1);
  });

  it('remembers a failure and raises the same typed error each time', () => {
    const provider = createKeyProvider({ env: {}, homeDir: tmp() });
    const a = errorOf(provider);
    const b = errorOf(provider);
    expect(a.code).toBe('FINGERPRINT_KEY_MISSING');
    expect(b).toBe(a);
  });

  it('does not swallow unexpected errors as key errors', () => {
    const env = new Proxy({} as NodeJS.ProcessEnv, {
      get() {
        throw new TypeError('boom');
      },
    });
    expect(() => createKeyProvider({ env })()).toThrow(TypeError);
  });
});

describe('module hygiene', () => {
  const source = readFileSync(new URL('../src/core/fingerprint.ts', import.meta.url), 'utf8');
  it('does not log, print or write anything', () => {
    expect(source).not.toMatch(/console\.|process\.(stdout|stderr)|\.write\(|writeFileSync|appendFileSync|mkdirSync/);
  });
  it('uses HMAC and never a bare hash of the secret', () => {
    expect(source).toContain("createHmac('sha256'");
    expect(source).not.toMatch(/createHash\(/);
  });
  it('never generates keys', () => {
    expect(source).not.toMatch(/randomBytes|generateKey|randomUUID/);
  });
});
