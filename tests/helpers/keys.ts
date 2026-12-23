import { KEY_ENV, createKeyProvider, type KeyProvider } from '../../src/core/fingerprint.js';

// Deterministic keys for tests. They are public test values, never real keys.
export const TEST_KEY = Buffer.from(Array.from({ length: 32 }, (_, i) => (i * 7 + 3) % 256)).toString('base64url');
export const OTHER_TEST_KEY = Buffer.from(Array.from({ length: 32 }, (_, i) => (i * 11 + 5) % 256)).toString('base64url');

// A provider that cannot see the developer's environment or home directory.
export const testKeyProvider = (key: string = TEST_KEY): KeyProvider =>
  createKeyProvider({ env: { [KEY_ENV]: key }, homeDir: '/nonexistent-tickscan-test-home' });

export const noKeyProvider = (): KeyProvider => createKeyProvider({ env: {}, homeDir: '/nonexistent-tickscan-test-home' });
