import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  DEFAULT_KEY_FILE_PARTS,
  FINGERPRINT_VERSION,
  KEY_ENV,
  KEY_FILE_ENV,
} from '../src/core/fingerprint.js';

const root = new URL('../', import.meta.url);
const doc = readFileSync(new URL('docs/secret-identity.md', root), 'utf8');
const source = (path: string) => readFileSync(new URL(path, root), 'utf8');

describe('docs/secret-identity.md matches the implementation', () => {
  it('exists where the CLI messages point to', () => {
    expect(existsSync(fileURLToPath(new URL('docs/secret-identity.md', root)))).toBe(true);
    expect(source('src/core/ingest.ts')).toContain('docs/secret-identity.md');
    expect(source('src/cli/keygen.ts')).toContain('docs/secret-identity.md');
  });

  it('names the real variables, default path, command and fingerprint format', () => {
    expect(doc).toContain(KEY_ENV);
    expect(doc).toContain(KEY_FILE_ENV);
    expect(doc).toContain(`~/${DEFAULT_KEY_FILE_PARTS.join('/')}`);
    expect(doc).toContain('tickscan keygen');
    expect(doc).toContain('--out');
    expect(doc).toContain(`"${FINGERPRINT_VERSION}:"`);
    expect(doc).toContain('tickscan/secret/v1');
  });

  it('lists the key sources in the order the resolver uses them', () => {
    const order = [`1. \`${KEY_ENV}\``, `2. \`${KEY_FILE_ENV}\``, `3. \`~/${DEFAULT_KEY_FILE_PARTS.join('/')}\``].map((s) => doc.indexOf(s));
    expect(order.every((i) => i >= 0)).toBe(true);
    expect(order).toEqual([...order].sort((a, b) => a - b));
  });

  it('documents every error code and the location identity key format and reasons', () => {
    for (const code of ['FINGERPRINT_KEY_MISSING', 'FINGERPRINT_KEY_INVALID']) {
      expect(doc).toContain(code);
      expect(source('src/core/ingest.ts')).toContain(code);
    }
    expect(doc).toContain('secret-loc|<ruleId>|<path>|<line>');
    expect(doc).toContain('`redacted`');
    expect(doc).toContain('`no-secret`');
    expect(doc).toContain('secret|v1:<fingerprint>');
  });

  it('states the limits that the implementation really has', () => {
    expect(doc).toMatch(/at least 32 bytes/);
    expect(doc).toContain('Never commit');
    expect(doc).toMatch(/never\s+(\*\*)?overwritten/);
    expect(doc).toMatch(/0700/);
    expect(doc).toMatch(/0600/);
    expect(doc).toMatch(/Baselines, ignores and SARIF output do not exist yet/);
  });

  it('does not contain anything that looks like a real key', () => {
    expect(doc).not.toMatch(/\b[A-Za-z0-9_-]{43}\b/);
    expect(doc).not.toMatch(/v1:[0-9a-f]{32}/);
  });
});

describe('keygen source hygiene', () => {
  const keygen = source('src/cli/keygen.ts');
  it('uses a CSPRNG and exclusive creation, and never prints', () => {
    expect(keygen).toContain("from 'node:crypto'");
    expect(keygen).toContain('randomBytes');
    expect(keygen).not.toMatch(/Math\.random/);
    expect(keygen).toContain('O_EXCL');
    expect(keygen).not.toMatch(/console\.|process\.(stdout|stderr)/);
    expect(keygen).not.toMatch(/writeFileSync|appendFileSync|copyFileSync|renameSync/);
  });
});
