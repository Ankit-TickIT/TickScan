import { join } from 'node:path';
import { SCANNERS } from '../adapters/registry.js';
import { TOOL_IDS, type ToolId } from '../core/ingest.js';
import { byCodeUnit } from '../core/util.js';
import type { PlanSkip, PlannedScan, ProjectInputs, ScanPlan, ScannerConfig } from './types.js';

// Lockfiles among the manifest names discovery recognises. OSV and Trivy need one; package.json alone is not enough.
export const LOCKFILE_NAMES: ReadonlySet<string> = new Set(['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml']);

export interface PlanOptions {
  inputs: ProjectInputs;
  configs: Partial<Record<ToolId, ScannerConfig>>;
  outputDir: string; // where each scanner's output file is expected
  enabled?: readonly ToolId[]; // default: every scanner
}

const baseName = (p: string): string => p.slice(p.lastIndexOf('/') + 1);
const sortedUnique = (xs: readonly string[]): string[] => [...new Set(xs)].sort(byCodeUnit);

// Pure: no filesystem, process, Docker or network access, and the arguments are never modified.
// Scanners are always considered in TOOL_IDS order, so the result does not depend on input ordering.
export function planScans(opts: PlanOptions): ScanPlan {
  const { inputs, configs, outputDir } = opts;
  const enabled = new Set(opts.enabled ?? TOOL_IDS);
  const lockfiles = sortedUnique(inputs.manifests.filter((m) => LOCKFILE_NAMES.has(baseName(m))));
  const sourceDirs = sortedUnique(inputs.sourceDirs);

  const scans: PlannedScan[] = [];
  const skipped: PlanSkip[] = [];

  for (const tool of TOOL_IDS) {
    const skip = (reason: PlanSkip['reason']) => skipped.push({ tool, repo: inputs.repo, reason });
    if (!enabled.has(tool)) {
      skip('DISABLED');
      continue;
    }
    const cfg = configs[tool];
    if (!cfg) {
      skip('NO_CONFIG');
      continue;
    }
    if (cfg.runtime === 'docker' && !cfg.image) {
      skip('NO_IMAGE');
      continue;
    }
    if (cfg.executable.trim() === '') {
      skip('NO_RUNTIME');
      continue;
    }

    let scanInputs: PlannedScan['inputs'];
    if (tool === 'osv-scanner' || tool === 'trivy') {
      if (lockfiles.length === 0) {
        skip('NO_INPUT');
        continue;
      }
      scanInputs = { manifests: lockfiles };
    } else if (tool === 'opengrep') {
      if (sourceDirs.length === 0) {
        skip('NO_INPUT');
        continue;
      }
      if (!cfg.rulesDir) {
        skip('NO_RULES');
        continue;
      }
      scanInputs = { sourceDirs, rulesDir: cfg.rulesDir };
    } else {
      // Gitleaks scans the project contents; with a .git present it can also cover history.
      scanInputs = { gitHistory: inputs.isGitRepo };
    }

    const reg = SCANNERS[tool];
    scans.push({
      tool,
      repo: inputs.repo,
      root: inputs.root,
      runtime: cfg.runtime,
      executable: cfg.executable,
      ...(cfg.runtime === 'docker' && cfg.image ? { image: cfg.image } : {}),
      inputs: scanInputs,
      outputPath: join(outputDir, `${reg.filePrefix}-${inputs.repo}.${reg.ext ?? 'json'}`),
      timeoutMs: cfg.timeoutMs,
      maxOutputBytes: cfg.maxOutputBytes,
    });
  }
  return { scans, skipped };
}
