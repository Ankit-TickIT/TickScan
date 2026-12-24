import { spawn } from 'node:child_process';
import type { Readable } from 'node:stream';
import type { ExecResult, ExecSpec, Executor } from './types.js';

export const DEFAULT_KILL_GRACE_MS = 5000;

// The part of a child process the executor uses, so tests can supply a fake without any real process.
export interface ChildLike {
  stdout: Readable | null;
  stderr: Readable | null;
  kill(signal?: NodeJS.Signals): boolean;
  on(event: 'error', cb: (e: Error) => void): unknown;
  on(event: 'close', cb: (code: number | null, signal: NodeJS.Signals | null) => void): unknown;
}

export type SpawnFn = (
  command: string,
  args: readonly string[],
  options: { cwd?: string; env?: NodeJS.ProcessEnv; shell: false; stdio: ['ignore', 'pipe', 'pipe']; windowsHide: true },
) => ChildLike;

const realSpawn: SpawnFn = (command, args, options) => spawn(command, [...args], options);

const safeErrno = (e: unknown): string => {
  const code = (e as NodeJS.ErrnoException | undefined)?.code;
  return typeof code === 'string' && /^[A-Z0-9_]{1,20}$/.test(code) ? code : 'SPAWN_ERROR';
};

// Keeps at most `limit` bytes. Bytes past the limit are dropped but the stream is still drained,
// so a noisy scanner can neither block on a full pipe nor exhaust memory.
class Capture {
  private chunks: Buffer[] = [];
  private size = 0;
  truncated = false;
  constructor(private readonly limit: number) {}
  push(chunk: Buffer | string): void {
    const buf = typeof chunk === 'string' ? Buffer.from(chunk) : chunk;
    const room = this.limit - this.size;
    if (buf.length > room) this.truncated = true;
    if (room <= 0) return;
    const part = buf.length > room ? buf.subarray(0, room) : buf;
    this.chunks.push(part);
    this.size += part.length;
  }
  text(): string {
    return Buffer.concat(this.chunks).toString('utf8');
  }
}

// Runs one command with shell:false and an argument array (no quoting, no shell expansion).
// It always resolves; failures are reported in `status`. Spawn errors keep the errno name only.
// Timeout: SIGTERM, then SIGKILL after the grace period. On Windows kill() is always forceful and may not
// reach grandchildren (for example a container started by `docker run`); callers must clean those up.
export function createExecutor(spawnFn: SpawnFn = realSpawn): Executor {
  return (spec: ExecSpec) =>
    new Promise<ExecResult>((resolve) => {
      const started = Date.now();
      const out = new Capture(spec.maxOutputBytes);
      const err = new Capture(spec.maxOutputBytes);
      let settled = false;
      let timedOut = false;
      let timer: NodeJS.Timeout | undefined;
      let forceTimer: NodeJS.Timeout | undefined;

      const finish = (r: Partial<ExecResult> & Pick<ExecResult, 'status'>) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        clearTimeout(forceTimer);
        resolve({
          exitCode: null,
          signal: null,
          stdout: out.text(),
          stderr: err.text(),
          stdoutTruncated: out.truncated,
          stderrTruncated: err.truncated,
          durationMs: Date.now() - started,
          ...r,
        });
      };

      let child: ChildLike;
      try {
        child = spawnFn(spec.command, spec.args, {
          cwd: spec.cwd,
          env: spec.env ?? process.env,
          shell: false,
          stdio: ['ignore', 'pipe', 'pipe'],
          windowsHide: true,
        });
      } catch (e) {
        const code = safeErrno(e);
        finish({ status: code === 'ENOENT' ? 'not_found' : 'spawn_error', errorCode: code });
        return;
      }

      child.stdout?.on('data', (c: Buffer | string) => out.push(c));
      child.stderr?.on('data', (c: Buffer | string) => err.push(c));
      // A closed or broken pipe must not crash the process; the result is decided by 'close' or 'error'.
      child.stdout?.on('error', () => undefined);
      child.stderr?.on('error', () => undefined);

      child.on('error', (e) => {
        const code = safeErrno(e);
        finish({ status: code === 'ENOENT' ? 'not_found' : 'spawn_error', errorCode: code });
      });
      child.on('close', (exitCode, signal) => {
        if (timedOut) finish({ status: 'timeout', exitCode, signal });
        else finish({ status: 'exited', exitCode, signal });
      });

      timer = setTimeout(() => {
        timedOut = true;
        try {
          child.kill('SIGTERM');
        } catch {
          // the process may already be gone
        }
        forceTimer = setTimeout(() => {
          try {
            child.kill('SIGKILL');
          } catch {
            // ignored
          }
          // Do not wait for a process that ignores SIGKILL: report the timeout now.
          finish({ status: 'timeout' });
        }, spec.killGraceMs ?? DEFAULT_KILL_GRACE_MS);
      }, spec.timeoutMs);
    });
}

export const executor: Executor = createExecutor();
