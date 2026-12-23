import { KEY_ENV, createKeyProvider, type KeyProvider } from '../../src/core/fingerprint.js';

// Deterministic keys for tests. They are public test values, never real keys.
export const TEST_KEY = Buffer.from(Array.from({ length: 32 }, (_, i) => (i * 7 + 3) % 256)).toString('base64url');
export const OTHER_TEST_KEY = Buffer.from(Array.from({ length: 32 }, (_, i) => (i * 11 + 5) % 256)).toString('base64url');

// Genuinely invalid (it contains characters outside the base64url alphabet). A look-alike such as
// "CANARY_KEY_..._0123456789" is a valid key, because letters, digits and "_" are all base64url.
export const INVALID_CANARY_KEY = 'CANARY_KEY_not+base64url/with*symbols_0123456789';

// A provider that cannot see the developer's environment or home directory.
export const testKeyProvider = (key: string = TEST_KEY): KeyProvider =>
  createKeyProvider({ env: { [KEY_ENV]: key }, homeDir: '/nonexistent-tickscan-test-home' });

export const noKeyProvider = (): KeyProvider => createKeyProvider({ env: {}, homeDir: '/nonexistent-tickscan-test-home' });
