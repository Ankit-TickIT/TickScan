import { z } from 'zod';

// 'unknown' is kept on purpose: a missing score must not be shown as medium.
export const Severity = z.enum(['critical', 'high', 'medium', 'low', 'info', 'unknown']);
export type Severity = z.infer<typeof Severity>;

export const Category = z.enum(['sast', 'sca', 'secret', 'iac', 'container']);
export const Scope = z.enum(['prod', 'dev', 'optional', 'unknown']);
export type Scope = z.infer<typeof Scope>;

export const Finding = z.object({
  id: z.string(), // stable per repo + key
  key: z.string(), // repo-independent merge key (used for dedup and cross-repo grouping)
  repo: z.string(),
  category: Category,
  title: z.string(),
  severity: Severity,
  score: z.number().optional(),
  confidence: z.enum(['high', 'medium', 'low']).optional(),
  locations: z
    .array(z.object({ path: z.string(), startLine: z.number().int().optional(), scope: Scope.optional() }))
    .default([]),
  pkg: z
    .object({ ecosystem: z.string(), name: z.string(), version: z.string(), scope: Scope })
    .optional(),
  advisoryIds: z.array(z.string()).default([]),
  ruleId: z.string().optional(),
  fixedIn: z.array(z.string()).default([]),
  sources: z.array(z.object({ tool: z.string(), toolVersion: z.string().optional() })).min(1),
});
export type Finding = z.infer<typeof Finding>;
