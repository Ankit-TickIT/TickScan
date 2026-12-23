import { spawn, spawnSync } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TEST_KEY } from './keys.js';

const CLI = fileURLToPath(new URL('../../src/cli/index.ts', import.meta.url));
const ROOT = fileURLToPath(new URL('../..', import.meta.url));

// An empty home directory, so ~/.tickscan/fingerprint.key on the developer's machine is never read.
const EMPTY_HOME = mkdtempSync(join(tmpdir(), 'tickscan-test-home-'));

// Environment for the CLI under test. Any real TICKSCAN_FINGERPRINT_KEY* from the developer's
// environment is removed and replaced by a deterministic test key. Pass `env` to override:
// a string sets a variable, `undefined` removes it (for example, to test a missing key).
export function cliEnv(overrides: Record<string, string | undefined> = {}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env, NO_COLOR: '1', HOME: EMPTY_HOME, USERPROFILE: EMPTY_HOME };
  for (const name of Object.keys(env)) if (name.startsWith('TICKSCAN_FINGERPRINT_KEY')) delete env[name];
  env.TICKSCAN_FINGERPRINT_KEY = TEST_KEY;
  for (const [name, value] of Object.entries(overrides)) {
    if (value === undefined) delete env[name];
    else env[name] = value;
  }
  return env;
}

export function runCli(args: string[], opts: { env?: Record<string, string | undefined> } = {}) {
  const r = spawnSync(process.execPath, ['--import', 'tsx', CLI, ...args], {
    cwd: ROOT,
    encoding: 'utf8',
    env: cliEnv(opts.env),
  });
  return { stdout: r.stdout, stderr: r.stderr, out: `${r.stdout}\n${r.stderr}`, status: r.status };
}

// Closes the read end of stdout before the CLI writes, so its first write fails with EPIPE.
export function runCliClosedStdout(args: string[]): Promise<{ stderr: string; status: number | null }> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['--import', 'tsx', CLI, ...args], {
      cwd: ROOT,
      stdio: ['ignore', 'pipe', 'pipe'],
      env: cliEnv(),
    });
    let stderr = '';
    child.stderr.setEncoding('utf8').on('data', (d: string) => (stderr += d));
    child.stdout.destroy();
    child.on('error', reject);
    child.on('close', (status) => resolve({ stderr, status }));
  });
}
