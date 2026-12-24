import type { ToolId } from '../core/ingest.js';

// Orchestration types only. Nothing here parses scanner output; parsing stays in the adapters.

export type ScannerRuntime = 'native' | 'docker';

// Per-scanner settings. Image names, executables and the rules directory are never hardcoded to a machine.
export interface ScannerConfig {
  tool: ToolId;
  runtime: ScannerRuntime;
  executable: string; // native binary, or the container CLI (default `docker`) when runtime is docker
  image?: string; // required by the planner when runtime is docker; no default (images are never pulled)
  rulesDir?: string; // Opengrep rules directory (host path)
  timeoutMs: number;
  maxOutputBytes: number; // per stream
}

// What the generic executor needs. Scanner-specific argv is built by the planner, not here.
export interface ExecSpec {
  command: string;
  args: readonly string[]; // always an argument array; the executor never uses a shell
  cwd?: string;
  env?: NodeJS.ProcessEnv; // defaults to the current environment
  timeoutMs: number;
  maxOutputBytes: number;
  killGraceMs?: number; // time between the polite kill and the forced kill
}

export type ExecStatus =
  | 'exited' // the process ended on its own (see exitCode / signal)
  | 'timeout' // killed because timeoutMs elapsed
  | 'not_found' // the executable does not exist (ENOENT)
  | 'spawn_error'; // could not start for another reason; errorCode holds the errno name

export interface ExecResult {
  status: ExecStatus;
  exitCode: number | null;
  signal: string | null;
  stdout: string;
  stderr: string;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
  durationMs: number;
  errorCode?: string;
}

// The injection point: tests and the runner use this type, never child_process directly.
export type Executor = (spec: ExecSpec) => Promise<ExecResult>;

export interface ScanJob {
  tool: ToolId;
  repo: string;
  spec: ExecSpec;
  outputPath: string; // where the scanner output file is expected, named by the registry's prefix and ext
  acceptedExitCodes: readonly number[]; // some scanners exit non-zero when they find something
}

export type UnavailableReason = 'NO_RUNTIME' | 'NO_IMAGE' | 'NO_INPUT';

// `attempted` is explicit so a failed optional scanner is never reported as not_run.
export type ScanOutcome =
  | { tool: ToolId; repo: string; attempted: true; status: 'ok'; durationMs: number }
  | { tool: ToolId; repo: string; attempted: boolean; status: 'unavailable'; reason: UnavailableReason }
  | { tool: ToolId; repo: string; attempted: true; status: 'timeout'; durationMs: number }
  | {
      tool: ToolId;
      repo: string;
      attempted: true;
      status: 'failed';
      exitCode: number | null;
      signal: string | null;
      reason?: 'NO_OUTPUT' | 'SPAWN_ERROR';
      durationMs: number;
    };

// Filled in by discovery (a later stage). Paths are host paths.
export interface ProjectInputs {
  root: string;
  repo: string;
  manifests: string[]; // repo-relative POSIX paths
  isGitRepo: boolean;
  sourceDirs: string[];
  truncated?: boolean; // the bounded manifest search hit its depth or entry limit
}

export interface ScanRunReport {
  outcomes: ScanOutcome[];
  attempted: ToolId[];
}
