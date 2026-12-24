import { TOOL_IDS, type ToolId } from '../core/ingest.js';
import type { ScannerConfig, ScannerRuntime } from './types.js';

export const DEFAULT_TIMEOUT_MS = 10 * 60 * 1000;
export const DEFAULT_MAX_OUTPUT_BYTES = 10 * 1024 * 1024;

export class ScanConfigError extends Error {
  constructor(readonly variable: string) {
    super(`invalid scanner configuration: ${variable}`);
    this.name = 'ScanConfigError';
  }
}

const ENV_PREFIX: Record<ToolId, string> = {
  'osv-scanner': 'TICKSCAN_OSV',
  gitleaks: 'TICKSCAN_GITLEAKS',
  opengrep: 'TICKSCAN_OPENGREP',
  trivy: 'TICKSCAN_TRIVY',
};

// Starting points only; every field can be overridden. Image names are deliberately absent.
const DEFAULTS: Record<ToolId, { runtime: ScannerRuntime; executable: string }> = {
  'osv-scanner': { runtime: 'native', executable: 'osv-scanner' },
  gitleaks: { runtime: 'native', executable: 'gitleaks' },
  opengrep: { runtime: 'docker', executable: 'docker' },
  trivy: { runtime: 'docker', executable: 'docker' },
};

const NATIVE_EXECUTABLE: Record<ToolId, string> = {
  'osv-scanner': 'osv-scanner',
  gitleaks: 'gitleaks',
  opengrep: 'opengrep',
  trivy: 'trivy',
};

function positiveInt(name: string, raw: string): number {
  if (!/^[0-9]{1,12}$/.test(raw)) throw new ScanConfigError(name);
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n <= 0) throw new ScanConfigError(name);
  return n;
}

const text = (env: NodeJS.ProcessEnv, name: string): string | undefined => {
  const v = env[name];
  return v === undefined || v.trim() === '' ? undefined : v;
};

// Variables, per scanner (OSV | GITLEAKS | OPENGREP | TRIVY):
//   TICKSCAN_<X>_RUNTIME = native | docker, _EXECUTABLE, _IMAGE, _TIMEOUT_MS, _MAX_OUTPUT_BYTES
//   TICKSCAN_OPENGREP_RULES = rules directory
// Error messages name the variable only, never its value.
export function resolveScannerConfig(tool: ToolId, env: NodeJS.ProcessEnv = process.env): ScannerConfig {
  const p = ENV_PREFIX[tool];

  const runtimeRaw = text(env, `${p}_RUNTIME`);
  if (runtimeRaw !== undefined && runtimeRaw !== 'native' && runtimeRaw !== 'docker') {
    throw new ScanConfigError(`${p}_RUNTIME`);
  }
  const runtime = (runtimeRaw as ScannerRuntime | undefined) ?? DEFAULTS[tool].runtime;

  const timeoutRaw = text(env, `${p}_TIMEOUT_MS`);
  const maxRaw = text(env, `${p}_MAX_OUTPUT_BYTES`);
  const image = text(env, `${p}_IMAGE`);
  const rulesDir = tool === 'opengrep' ? text(env, 'TICKSCAN_OPENGREP_RULES') : undefined;
  // With no explicit executable, docker runtimes use `docker` and native runtimes the scanner's own binary.
  const executable = text(env, `${p}_EXECUTABLE`) ?? (runtime === 'docker' ? 'docker' : NATIVE_EXECUTABLE[tool]);

  return {
    tool,
    runtime,
    executable,
    ...(image !== undefined && { image }),
    ...(rulesDir !== undefined && { rulesDir }),
    timeoutMs: timeoutRaw === undefined ? DEFAULT_TIMEOUT_MS : positiveInt(`${p}_TIMEOUT_MS`, timeoutRaw),
    maxOutputBytes: maxRaw === undefined ? DEFAULT_MAX_OUTPUT_BYTES : positiveInt(`${p}_MAX_OUTPUT_BYTES`, maxRaw),
  };
}

export function resolveAllScannerConfigs(env: NodeJS.ProcessEnv = process.env): Record<ToolId, ScannerConfig> {
  return Object.fromEntries(TOOL_IDS.map((t) => [t, resolveScannerConfig(t, env)])) as Record<ToolId, ScannerConfig>;
}
