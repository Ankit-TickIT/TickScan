import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_TIMEOUT_MS, ScanConfigError, resolveAllScannerConfigs, resolveScannerConfig } from '../src/scan/config.js';
import { createExecutor, type ChildLike, type SpawnFn } from '../src/scan/executor.js';
import type { ExecResult, ExecSpec, Executor } from '../src/scan/types.js';

// A fake child process: nothing is ever spawned.
class FakeChild extends EventEmitter {
  stdout = new PassThrough();
  stderr = new PassThrough();
  kills: string[] = [];
  constructor(private readonly dieOn: readonly string[] = ['SIGTERM', 'SIGKILL']) {
    super();
  }
  kill(signal: NodeJS.Signals = 'SIGTERM'): boolean {
    this.kills.push(signal);
    if (this.dieOn.includes(signal)) queueMicrotask(() => this.emit('close', null, signal));
    return true;
  }
  exit(code: number): void {
    this.emit('close', code, null);
  }
}

const spec = (over: Partial<ExecSpec> = {}): ExecSpec => ({
  command: 'tool',
  args: ['--flag', 'a b'],
  timeoutMs: 1000,
  maxOutputBytes: 1024,
  ...over,
});

function fakeSpawn(child: FakeChild) {
  const calls: { command: string; args: readonly string[]; options: Parameters<SpawnFn>[2] }[] = [];
  const fn: SpawnFn = (command, args, options) => {
    calls.push({ command, args, options });
    return child as unknown as ChildLike;
  };
  return { fn, calls };
}

afterEach(() => vi.useRealTimers());

describe('executor', () => {
  it('captures output and reports a successful exit', async () => {
    const child = new FakeChild();
    const { fn, calls } = fakeSpawn(child);
    const p = createExecutor(fn)(spec({ cwd: '/work' }));
    child.stdout.write('hello ');
    child.stdout.write('world');
    child.stderr.write('warn');
    await new Promise((r) => setImmediate(r));
    child.exit(0);
    const r = await p;
    expect(r).toMatchObject({ status: 'exited', exitCode: 0, signal: null, stdout: 'hello world', stderr: 'warn', stdoutTruncated: false, stderrTruncated: false });
    expect(calls[0]).toMatchObject({ command: 'tool', args: ['--flag', 'a b'] });
    expect(calls[0]?.options).toMatchObject({ shell: false, cwd: '/work', windowsHide: true });
  });

  it('reports a non-zero exit code', async () => {
    const child = new FakeChild();
    const p = createExecutor(fakeSpawn(child).fn)(spec());
    child.exit(3);
    expect(await p).toMatchObject({ status: 'exited', exitCode: 3 });
  });

  it('reports a missing executable (ENOENT) without throwing', async () => {
    const child = new FakeChild();
    const p = createExecutor(fakeSpawn(child).fn)(spec());
    child.emit('error', Object.assign(new Error('spawn tool ENOENT /secret/path'), { code: 'ENOENT' }));
    const r = await p;
    expect(r).toMatchObject({ status: 'not_found', errorCode: 'ENOENT', exitCode: null });
    expect(JSON.stringify(r)).not.toContain('/secret/path');
  });

  it('handles a synchronous spawn failure and other error codes', async () => {
    const throwing: SpawnFn = () => {
      throw Object.assign(new Error('x'), { code: 'ENOENT' });
    };
    expect(await createExecutor(throwing)(spec())).toMatchObject({ status: 'not_found' });
    const child = new FakeChild();
    const p = createExecutor(fakeSpawn(child).fn)(spec());
    child.emit('error', Object.assign(new Error('x'), { code: 'EACCES' }));
    expect(await p).toMatchObject({ status: 'spawn_error', errorCode: 'EACCES' });
  });

  it('reports a signal exit', async () => {
    const child = new FakeChild();
    const p = createExecutor(fakeSpawn(child).fn)(spec());
    child.emit('close', null, 'SIGSEGV');
    expect(await p).toMatchObject({ status: 'exited', exitCode: null, signal: 'SIGSEGV' });
  });

  it('truncates output past the limit per stream and keeps draining', async () => {
    const child = new FakeChild();
    const p = createExecutor(fakeSpawn(child).fn)(spec({ maxOutputBytes: 5 }));
    child.stdout.write('abcdefgh');
    child.stdout.write('more');
    child.stderr.write('xyz');
    await new Promise((r) => setImmediate(r));
    child.exit(0);
    expect(await p).toMatchObject({ stdout: 'abcde', stdoutTruncated: true, stderr: 'xyz', stderrTruncated: false });
  });

  it('terminates a process on timeout with SIGTERM', async () => {
    vi.useFakeTimers();
    const child = new FakeChild(['SIGTERM']);
    const p = createExecutor(fakeSpawn(child).fn)(spec({ timeoutMs: 100 }));
    await vi.advanceTimersByTimeAsync(100);
    const r = await p;
    expect(r).toMatchObject({ status: 'timeout', signal: 'SIGTERM' });
    expect(child.kills).toEqual(['SIGTERM']);
  });

  it('escalates to SIGKILL and still resolves when SIGTERM is ignored', async () => {
    vi.useFakeTimers();
    const child = new FakeChild([]); // never closes
    const p = createExecutor(fakeSpawn(child).fn)(spec({ timeoutMs: 100, killGraceMs: 50 }));
    await vi.advanceTimersByTimeAsync(100);
    expect(child.kills).toEqual(['SIGTERM']);
    await vi.advanceTimersByTimeAsync(50);
    expect(await p).toMatchObject({ status: 'timeout' });
    expect(child.kills).toEqual(['SIGTERM', 'SIGKILL']);
  });

  it('does not time out a process that finished in time', async () => {
    vi.useFakeTimers();
    const child = new FakeChild();
    const p = createExecutor(fakeSpawn(child).fn)(spec({ timeoutMs: 100 }));
    child.exit(0);
    await vi.advanceTimersByTimeAsync(500);
    expect(await p).toMatchObject({ status: 'exited', exitCode: 0 });
    expect(child.kills).toEqual([]);
  });
});

describe('injected fake executor', () => {
  it('can stand in for the executor without any process', async () => {
    const seen: ExecSpec[] = [];
    const fake: Executor = async (s) => {
      seen.push(s);
      return { status: 'exited', exitCode: 0, signal: null, stdout: 'ok', stderr: '', stdoutTruncated: false, stderrTruncated: false, durationMs: 1 } satisfies ExecResult;
    };
    expect(await fake(spec())).toMatchObject({ stdout: 'ok' });
    expect(seen).toHaveLength(1);
  });
});

describe('scanner config', () => {
  it('has defaults and no image names', () => {
    const all = resolveAllScannerConfigs({});
    expect(all.opengrep).toMatchObject({ runtime: 'docker', executable: 'docker', timeoutMs: DEFAULT_TIMEOUT_MS, maxOutputBytes: DEFAULT_MAX_OUTPUT_BYTES });
    expect(all['osv-scanner']).toMatchObject({ runtime: 'native', executable: 'osv-scanner' });
    for (const c of Object.values(all)) expect(c.image).toBeUndefined();
  });

  it('applies per-scanner overrides', () => {
    const env = {
      TICKSCAN_TRIVY_IMAGE: 'local/trivy:x',
      TICKSCAN_TRIVY_TIMEOUT_MS: '1234',
      TICKSCAN_OPENGREP_RULES: '/rules',
      TICKSCAN_GITLEAKS_RUNTIME: 'docker',
      TICKSCAN_OSV_EXECUTABLE: '/opt/osv',
    };
    expect(resolveScannerConfig('trivy', env)).toMatchObject({ image: 'local/trivy:x', timeoutMs: 1234 });
    expect(resolveScannerConfig('opengrep', env).rulesDir).toBe('/rules');
    expect(resolveScannerConfig('gitleaks', env)).toMatchObject({ runtime: 'docker', executable: 'docker' });
    expect(resolveScannerConfig('osv-scanner', env).executable).toBe('/opt/osv');
    expect(resolveScannerConfig('trivy', env).timeoutMs).not.toBe(resolveScannerConfig('gitleaks', env).timeoutMs);
  });

  it('rejects invalid values naming the variable only', () => {
    for (const bad of ['0', '-5', '1.5', 'abc', '99999999999999999']) {
      expect(() => resolveScannerConfig('trivy', { TICKSCAN_TRIVY_TIMEOUT_MS: bad })).toThrow(ScanConfigError);
    }
    try {
      resolveScannerConfig('trivy', { TICKSCAN_TRIVY_RUNTIME: 'sekret' });
    } catch (e) {
      expect((e as Error).message).toContain('TICKSCAN_TRIVY_RUNTIME');
      expect((e as Error).message).not.toContain('sekret');
    }
  });
});
