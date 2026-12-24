import { z } from 'zod';
import { FINGERPRINT_PATTERN, KEY_ID_PATTERN } from './fingerprint.js';

// 'unknown' is kept on purpose: a missing score must not be shown as medium.
export const Severity = z.enum(['critical', 'high', 'medium', 'low', 'info', 'unknown']);
export type Severity = z.infer<typeof Severity>;

export const Category = z.enum(['sast', 'sca', 'secret', 'iac', 'container']);
export const Scope = z.enum(['prod', 'dev', 'optional', 'unknown']);
export type Scope = z.infer<typeof Scope>;

// How a finding is identified. 'content' is a keyed HMAC fingerprint of the secret value (see
// fingerprint.ts), stable when the secret moves. 'location' is used when the value cannot be
// fingerprinted (redacted or absent); it is tied to rule, path and line and may change when code moves.
// No field here ever holds a secret value or key material.
export const Identity = z.discriminatedUnion('kind', [
  z.object({
    kind: z.literal('content'),
    fingerprint: z.string().regex(FINGERPRINT_PATTERN),
    keyId: z.string().regex(KEY_ID_PATTERN),
  }),
  z.object({ kind: z.literal('location'), reason: z.enum(['redacted', 'no-secret']) }),
]);
export type Identity = z.infer<typeof Identity>;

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
    .array(
      z.object({
        path: z.string(),
        startLine: z.number().int().optional(),
        scope: Scope.optional(),
        // The rule that matched at this location. One merged secret can come from several rules.
        ruleId: z.string().optional(),
      }),
    )
    .default([]),
  pkg: z
    .object({ ecosystem: z.string(), name: z.string(), version: z.string(), scope: Scope })
    .optional(),
  advisoryIds: z.array(z.string()).default([]),
  cwe: z.array(z.string()).optional(),
  kind: z.enum(['security', 'quality']).optional(),
  ruleId: z.string().optional(), // display rule; when several rules matched, the lexically smallest
  identity: Identity.optional(),
  fixedIn: z.array(z.string()).default([]),
  // severity is the severity this source reported; it is only stamped when findings from several tools merge.
  sources: z
    .array(z.object({ tool: z.string(), toolVersion: z.string().optional(), rawId: z.string().optional(), severity: Severity.optional() }))
    .min(1),
});
export type Finding = z.infer<typeof Finding>;
