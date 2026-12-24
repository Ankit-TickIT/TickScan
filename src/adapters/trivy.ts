import { z } from 'zod';
import { Finding, type Severity } from '../core/schema.js';
import { byCodeUnit, canonicalAdvisory, escapeKeyPart, hash, toRelPath, uniq } from '../core/util.js';

// Dependency vulnerabilities only (Class lang-pkgs, Type npm). Only the fields we need are read.
// Metadata, Description, References and every other result payload are never parsed or stored.
const Report = z.object({
  Trivy: z.object({ Version: z.string().optional() }).nullish(),
  Results: z
    .array(
      z.object({
        Class: z.string().nullish(),
        Type: z.string().nullish(),
        Target: z.string().nullish(),
        // Left unparsed here so that unsupported results are never inspected.
        Vulnerabilities: z.unknown().optional(),
      }),
    )
    .nullish(),
});

const Vulnerability = z.object({
  VulnerabilityID: z.string().trim().min(1),
  VendorIDs: z.array(z.string()).nullish(),
  PkgName: z.string().trim().min(1),
  InstalledVersion: z.string().trim().min(1),
  FixedVersion: z.string().nullish(),
  Severity: z.string().nullish(),
  Title: z.string().nullish(),
});

export interface TrivyStats {
  skippedClasses: Record<string, number>;
  skippedEcosystems: Record<string, number>;
}

// Labels shown in warnings come from these lists only; anything else is reported as 'other'.
const KNOWN_CLASSES = new Set(['os-pkgs', 'config', 'secret', 'license', 'license-file', 'custom']);
const KNOWN_TYPES = new Set([
  'yarn', 'pnpm', 'node-pkg', 'bun', 'pip', 'pipenv', 'poetry', 'uv', 'python-pkg', 'gomod', 'gobinary', 'cargo', 'rust-binary',
  'composer', 'bundler', 'gemspec', 'pom', 'gradle', 'sbt', 'jar', 'nuget', 'dotnet-core', 'conan', 'cocoapods', 'swift', 'pub', 'mix', 'conda-pkg',
]);
const SUPPORTED_CLASS = 'lang-pkgs';
const SUPPORTED_TYPE = 'npm';

const SEVERITY: Record<string, Severity> = {
  CRITICAL: 'critical', HIGH: 'high', MEDIUM: 'medium', LOW: 'low', INFO: 'info', NONE: 'info',
};

const bump = (m: Record<string, number>, label: string) => {
  m[label] = (m[label] ?? 0) + 1;
};

function fail(path: (string | number)[], message: string): never {
  throw new z.ZodError([{ code: 'custom', path, message, input: undefined }]);
}

export function trivyToFindings(raw: unknown, repo: string, stats?: TrivyStats): Finding[] {
  const parsed = Report.parse(raw);
  const toolVersion = parsed.Trivy?.Version;
  const findings: Finding[] = [];
  (parsed.Results ?? []).forEach((res, ri) => {
    if (res.Class !== SUPPORTED_CLASS) {
      if (stats) bump(stats.skippedClasses, res.Class && KNOWN_CLASSES.has(res.Class) ? res.Class : 'other');
      return;
    }
    if (res.Type !== SUPPORTED_TYPE) {
      if (stats) bump(stats.skippedEcosystems, res.Type && KNOWN_TYPES.has(res.Type) ? res.Type : 'other');
      return;
    }
    const target = res.Target?.trim();
    const path = target ? toRelPath(target) : undefined;
    const list = z.array(z.unknown()).nullish().parse(res.Vulnerabilities) ?? [];
    list.forEach((item, vi) => {
      const parsedVuln = Vulnerability.safeParse(item);
      if (!parsedVuln.success) {
        throw new z.ZodError(
          parsedVuln.error.issues.map((i) => ({ ...i, path: ['Results', ri, 'Vulnerabilities', vi, ...i.path] })),
        );
      }
      const v = parsedVuln.data;
      const advisoryIds = uniq([v.VulnerabilityID, ...(v.VendorIDs ?? [])].map((i) => i.trim()).filter((i) => i !== '')).sort(byCodeUnit);
      const advisory = canonicalAdvisory(advisoryIds);
      if (advisory === undefined) fail(['Results', ri, 'Vulnerabilities', vi, 'VulnerabilityID'], 'no usable advisory id');
      const key = ['sca', 'npm', v.PkgName, v.InstalledVersion, advisory].map(escapeKeyPart).join('|');
      const primary = v.VulnerabilityID.trim();
      findings.push(
        Finding.parse({
          id: `sca-${hash(`${repo}|${key}`, 10)}`,
          key,
          repo,
          category: 'sca',
          title: v.Title?.trim() || advisory,
          severity: SEVERITY[(v.Severity ?? '').trim().toUpperCase()] ?? 'unknown',
          locations: path ? [{ path, scope: 'unknown' }] : [],
          pkg: { ecosystem: 'npm', name: v.PkgName, version: v.InstalledVersion, scope: 'unknown' },
          advisoryIds,
          fixedIn: uniq((v.FixedVersion ?? '').split(',').map((x) => x.trim()).filter((x) => x !== '')).sort(byCodeUnit),
          sources: [{ tool: 'trivy', toolVersion, ...(primary !== advisory && { rawId: primary }) }],
        }),
      );
    });
  });
  return findings;
}
