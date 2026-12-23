import { z } from 'zod';
import { createKeyProvider, isUsableSecret, type KeyProvider } from '../core/fingerprint.js';
import { Finding, type Identity } from '../core/schema.js';
import { escapeKeyPart, hash, toRelPath } from '../core/util.js';

// Only the fields we need; other keys (Match, Message, Email, ...) are stripped by zod and never read.
// Secret is read for one purpose: to derive an identity. It is optional because older Gitleaks
// formats and some configurations omit it. The value must never reach a Finding, a key, an id,
// an error, a log or a report.
const GitleaksOutput = z.array(
  z.object({
    RuleID: z.string(),
    Description: z.string().optional(),
    File: z.string(),
    StartLine: z.number().int(),
    Secret: z.string().nullish(),
  }),
);

// Identity and key for one row.
//   usable secret  -> content identity: key "secret|v1:<hmac>", rule id NOT part of the hmac.
//                     Needs a fingerprint key; a missing or invalid key throws (fail closed).
//   unusable value -> location identity: key "secret-loc|<rule>|<path>|<line>", no key needed.
// The raw value only lives inside this function call.
function identify(
  secret: string | null | undefined,
  ruleId: string,
  path: string,
  line: number,
  keys: KeyProvider,
): { key: string; identity: Identity } {
  const usable = isUsableSecret(secret);
  if (!usable.usable) {
    return {
      key: ['secret-loc', ruleId, path, String(line)].map(escapeKeyPart).join('|'),
      identity: { kind: 'location', reason: usable.reason },
    };
  }
  const k = keys();
  const fingerprint = k.fingerprint(secret as string);
  return { key: `secret|${fingerprint}`, identity: { kind: 'content', fingerprint, keyId: k.keyId } };
}

// keyProvider is lazy: it is only called for a row with a usable secret, so redacted-only input
// works with no key configured. When omitted, a provider reading the process environment is created
// for this call; nothing is cached globally.
export function gitleaksToFindings(
  raw: unknown,
  repo: string,
  toolVersion?: string,
  keyProvider: KeyProvider = createKeyProvider(),
): Finding[] {
  // Gitleaks writes null when nothing is found.
  const rows = GitleaksOutput.parse(raw ?? []);
  return rows.map((r) => {
    const path = toRelPath(r.File);
    const noisy = r.RuleID === 'generic-api-key'; // known high false-positive rule
    const { key, identity } = identify(r.Secret, r.RuleID, path, r.StartLine, keyProvider);
    return Finding.parse({
      id: `secret-${hash(`${repo}|${key}`, 10)}`,
      key,
      repo,
      category: 'secret',
      title: r.Description ?? r.RuleID,
      severity: noisy ? 'medium' : 'high',
      confidence: noisy ? 'low' : 'medium',
      locations: [{ path, startLine: r.StartLine, ruleId: r.RuleID }],
      ruleId: r.RuleID,
      identity,
      sources: [{ tool: 'gitleaks', toolVersion }],
    });
  });
}
