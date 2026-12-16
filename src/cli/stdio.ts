import type { EventEmitter } from 'node:events';

// A closed output pipe (for example `tickscan summarize | head`) emits EPIPE on stdout.
// Without a listener Node throws it as an unhandled 'error' event with a stack trace.
// EPIPE is ignored on purpose so the policy exit code is kept; any other stream error
// is reported by its code name only and must not change a clean exit into a success.
export function guardStdioErrors(streams: readonly EventEmitter[], fail: (code: string) => void): void {
  for (const stream of streams) {
    stream.on('error', (e: unknown) => {
      const code = (e as NodeJS.ErrnoException | undefined)?.code;
      if (code === 'EPIPE') return;
      fail(typeof code === 'string' && /^[A-Z0-9_]{1,20}$/.test(code) ? code : 'STREAM_ERROR');
    });
  }
}
