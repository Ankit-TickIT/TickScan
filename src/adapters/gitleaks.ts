import { z } from 'zod';
import { Finding } from '../core/schema.js';
import { hash, toRelPath } from '../core/util.js';

// zod strips unknown keys by default, so Match and Secret are dropped here on purpose.
// Secret values must never reach a Finding, a log or a report.
const GitleaksOutput = z.array(
  z.object({
    RuleID: z.string(),
    Description: z.string().optional(),
    File: z.string(),
    StartLine: z.number().int(),
  }),
);

export function gitleaksToFindings(raw: unknown, repo: string, toolVersion?: string): Finding[] {
  // Gitleaks writes null when nothing is found.
  const rows = GitleaksOutput.parse(raw ?? []);
  return rows.map((r) => {
    const path = toRelPath(r.File);
    const noisy = r.RuleID === 'generic-api-key'; // known high false-positive rule
    const key = `secret|${r.RuleID}|${path}|${r.StartLine}`;
    return Finding.parse({
      id: `secret-${hash(`${repo}|${key}`, 10)}`,
      key,
      repo,
      category: 'secret',
      title: r.Description ?? r.RuleID,
      severity: noisy ? 'medium' : 'high',
      confidence: noisy ? 'low' : 'medium',
      locations: [{ path, startLine: r.StartLine }],
      ruleId: r.RuleID,
      sources: [{ tool: 'gitleaks', toolVersion }],
    });
  });
}
