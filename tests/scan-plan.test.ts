import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { resolveAllScannerConfigs } from '../src/scan/config.js';
import { planScans } from '../src/scan/plan.js';
import type { ProjectInputs, ScannerConfig } from '../src/scan/types.js';
import type { ToolId } from '../src/core/ingest.js';

const OUT = join('/out', 'run');
const full: ProjectInputs = {
  root: '/work/proj',
  repo: 'proj',
  manifests: ['web/package-lock.json', 'package.json', 'package-lock.json', 'yarn.lock'],
  isGitRepo: true,
  sourceDirs: ['src', 'app'],
};
const env = {
  TICKSCAN_OSV_EXECUTABLE: '/opt/osv',
  TICKSCAN_GITLEAKS_EXECUTABLE: '/opt/gl',
  TICKSCAN_OPENGREP_IMAGE: 'local/og:1',
  TICKSCAN_OPENGREP_RULES: '/rules',
  TICKSCAN_TRIVY_IMAGE: 'local/trivy:1',
  TICKSCAN_TRIVY_TIMEOUT_MS: '4321',
};
const configs = resolveAllScannerConfigs(env);
const plan = (over: Partial<Parameters<typeof planScans>[0]> = {}) => planScans({ inputs: full, configs, outputDir: OUT, ...over });
const tools = (p: ReturnType<typeof plan>) => p.scans.map((s) => s.tool);
const skips = (p: ReturnType<typeof plan>) => Object.fromEntries(p.skipped.map((s) => [s.tool, s.reason]));

describe('planScans', () => {
  it('plans all scanners in fixed order with their inputs', () => {
    const p = plan();
    expect(tools(p)).toEqual(['osv-scanner', 'gitleaks', 'opengrep', 'trivy']);
    expect(p.skipped).toEqual([]);
    const by = Object.fromEntries(p.scans.map((s) => [s.tool, s]));
    expect(by['osv-scanner']?.inputs).toEqual({ manifests: ['package-lock.json', 'web/package-lock.json', 'yarn.lock'] });
    expect(by.trivy?.inputs.manifests).toEqual(['package-lock.json', 'web/package-lock.json', 'yarn.lock']);
    expect(by.gitleaks?.inputs).toEqual({ gitHistory: true });
    expect(by.opengrep?.inputs).toEqual({ sourceDirs: ['app', 'src'], rulesDir: '/rules' });
    expect(by['osv-scanner']).toMatchObject({ repo: 'proj', root: '/work/proj' });
  });

  it('names output files by the registry prefix and extension', () => {
    const by = Object.fromEntries(plan().scans.map((s) => [s.tool, s.outputPath]));
    expect(by['osv-scanner']).toBe(join(OUT, 'osv-proj.json'));
    expect(by.gitleaks).toBe(join(OUT, 'gitleaks-proj.json'));
    expect(by.opengrep).toBe(join(OUT, 'opengrep-proj.sarif'));
    expect(by.trivy).toBe(join(OUT, 'trivy-proj.json'));
  });

  it('propagates runtime, executable, image, timeout and limits from configuration', () => {
    const by = Object.fromEntries(plan().scans.map((s) => [s.tool, s]));
    expect(by['osv-scanner']).toMatchObject({ runtime: 'native', executable: '/opt/osv' });
    expect(by['osv-scanner']?.image).toBeUndefined();
    expect(by.trivy).toMatchObject({ runtime: 'docker', executable: 'docker', image: 'local/trivy:1', timeoutMs: 4321 });
    expect(by.opengrep?.image).toBe('local/og:1');
    expect(by.gitleaks?.maxOutputBytes).toBe(configs.gitleaks.maxOutputBytes);
  });

  it.each([
    ['osv-scanner', ['osv-scanner']],
    ['gitleaks', ['gitleaks']],
    ['opengrep', ['opengrep']],
    ['trivy', ['trivy']],
  ] as const)('plans %s on its own and marks the others DISABLED', (tool, expected) => {
    const p = plan({ enabled: [tool] });
    expect(tools(p)).toEqual(expected);
    expect(p.skipped).toHaveLength(3);
    expect(p.skipped.every((s) => s.reason === 'DISABLED')).toBe(true);
  });

  it('plans nothing when every scanner is disabled', () => {
    const p = plan({ enabled: [] });
    expect(p.scans).toEqual([]);
    expect(p.skipped).toHaveLength(4);
  });

  it('reports a missing scanner configuration as NO_CONFIG, never silently', () => {
    const partial: Partial<Record<ToolId, ScannerConfig>> = { ...configs };
    delete partial.gitleaks;
    const p = plan({ configs: partial });
    expect(tools(p)).toEqual(['osv-scanner', 'opengrep', 'trivy']);
    expect(skips(p)).toEqual({ gitleaks: 'NO_CONFIG' });
  });

  it('reports a docker scanner without a configured image as NO_IMAGE (no default image)', () => {
    const p = plan({ configs: resolveAllScannerConfigs({ TICKSCAN_OPENGREP_RULES: '/r' }) });
    expect(skips(p)).toMatchObject({ opengrep: 'NO_IMAGE', trivy: 'NO_IMAGE' });
    expect(tools(p)).toEqual(['osv-scanner', 'gitleaks']);
  });

  it('reports a blank executable as NO_RUNTIME', () => {
    const p = plan({ configs: { ...configs, gitleaks: { ...configs.gitleaks, executable: '  ' } } });
    expect(skips(p)).toEqual({ gitleaks: 'NO_RUNTIME' });
  });

  it('reports Opengrep without a rules directory as NO_RULES', () => {
    const p = plan({ configs: resolveAllScannerConfigs({ ...env, TICKSCAN_OPENGREP_RULES: '' }) });
    expect(skips(p)).toEqual({ opengrep: 'NO_RULES' });
  });

  it('handles an empty project: only Gitleaks is planned', () => {
    const p = plan({ inputs: { root: '/work/e', repo: 'e', manifests: [], isGitRepo: false, sourceDirs: [] } });
    expect(tools(p)).toEqual(['gitleaks']);
    expect(p.scans[0]?.inputs).toEqual({ gitHistory: false });
    expect(skips(p)).toEqual({ 'osv-scanner': 'NO_INPUT', opengrep: 'NO_INPUT', trivy: 'NO_INPUT' });
  });

  it('does not treat package.json alone as a dependency input', () => {
    const p = plan({ inputs: { ...full, manifests: ['package.json'], sourceDirs: [] } });
    expect(skips(p)).toEqual({ 'osv-scanner': 'NO_INPUT', opengrep: 'NO_INPUT', trivy: 'NO_INPUT' });
  });

  it('is deterministic regardless of input ordering and duplicates', () => {
    const a = plan();
    const b = plan({ inputs: { ...full, manifests: [...full.manifests].reverse().concat('yarn.lock'), sourceDirs: ['src', 'app', 'src'] } });
    expect(b).toEqual(a);
    expect(JSON.stringify(plan())).toBe(JSON.stringify(plan()));
  });

  it('does not mutate its inputs', () => {
    const inputs: ProjectInputs = { ...full, manifests: [...full.manifests], sourceDirs: [...full.sourceDirs] };
    const cfgs = resolveAllScannerConfigs(env);
    const before = JSON.stringify({ inputs, cfgs });
    const frozen = Object.freeze({ ...inputs, manifests: Object.freeze(inputs.manifests) as string[], sourceDirs: Object.freeze(inputs.sourceDirs) as string[] });
    planScans({ inputs: frozen, configs: cfgs, outputDir: OUT, enabled: Object.freeze(['trivy' as const]) });
    expect(JSON.stringify({ inputs, cfgs })).toBe(before);
  });

  it('contains no environment values and only fixed reason codes', () => {
    const secret = 'S3CR3T-VALUE';
    const p = plan({ configs: resolveAllScannerConfigs({ ...env, TICKSCAN_GITLEAKS_RUNTIME: 'native', UNRELATED_TOKEN: secret }) });
    const json = JSON.stringify(p);
    expect(json).not.toContain(secret);
    expect(json).not.toContain('"env"');
    for (const s of plan({ enabled: [] }).skipped) expect(s.reason).toBe('DISABLED');
  });
});
