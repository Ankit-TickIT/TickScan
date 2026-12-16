import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { osvToFindings } from '../adapters/osv.js';
import { gitleaksToFindings } from '../adapters/gitleaks.js';
import { groupByKey, mergeFindings } from '../core/dedup.js';
import type { Finding } from '../core/schema.js';
import { SEVERITY_RANK, parseJsonSafe, sanitize, uniq } from '../core/util.js';

function readJson(path: string): unknown {
  let text: string;
  try {
    text = readFileSync(path, 'utf8');
  } catch (e) {
    throw new Error(`Cannot read ${sanitize(path)}: ${(e as NodeJS.ErrnoException).code ?? 'read error'}`);
  }
  return parseJsonSafe(text, path);
}

// Expects scans/osv-<repo>.json and scans/gitleaks-<repo>.json
function load(dir: string) {
  const raw: Finding[] = [];
  const repos = new Set<string>();
  for (const file of readdirSync(dir).sort()) {
    const osv = /^osv-(.+)\.json$/.exec(file);
    const gl = /^gitleaks-(.+)\.json$/.exec(file);
    if (osv?.[1]) {
      repos.add(osv[1]);
      raw.push(...osvToFindings(readJson(join(dir, file)), osv[1]));
    } else if (gl?.[1]) {
      repos.add(gl[1]);
      raw.push(...gitleaksToFindings(readJson(join(dir, file)), gl[1]));
    }
  }
  return { raw, repos: [...repos].sort() };
}

function summarize(dir: string) {
  const { raw, repos } = load(dir);
  const merged = mergeFindings(raw);
  const sca = merged.filter((f) => f.category === 'sca');
  const rawSca = raw.filter((f) => f.category === 'sca');

  console.log('\nPer repo (dependencies)');
  console.table(
    repos.map((r) => {
      const mine = sca.filter((f) => f.repo === r);
      const count = (s: string) => mine.filter((f) => f.severity === s).length;
      return {
        repo: r,
        raw: rawSca.filter((f) => f.repo === r).length,
        unique: mine.length,
        critical: count('critical'),
        high: count('high'),
        prodOnly: mine.filter((f) => f.pkg?.scope === 'prod').length,
        secrets: merged.filter((f) => f.repo === r && f.category === 'secret').length,
      };
    }),
  );

  const byKey = groupByKey(sca);
  console.log(
    `Across repos: ${sca.length} findings -> ${byKey.size} unique issues ` +
      `(${sca.length - byKey.size} duplicates, ${Math.round(((sca.length - byKey.size) / Math.max(sca.length, 1)) * 100)}%)`,
  );

  // Fix-first: critical issues grouped by package, so one upgrade closes many rows.
  const crit = new Map<string, { versions: string[]; advisories: string[]; repos: string[]; fixed: string[]; scopes: string[] }>();
  for (const f of sca.filter((x) => x.severity === 'critical')) {
    const name = f.pkg?.name ?? '?';
    const cur = crit.get(name) ?? { versions: [], advisories: [], repos: [], fixed: [], scopes: [] };
    cur.versions.push(f.pkg?.version ?? '?');
    cur.advisories.push(...f.advisoryIds.filter((i) => i.startsWith('GHSA-')));
    cur.repos.push(f.repo);
    cur.fixed.push(...f.fixedIn);
    cur.scopes.push(f.pkg?.scope ?? '?');
    crit.set(name, cur);
  }
  console.log('\nFix-first: critical issues grouped by package');
  console.table(
    [...crit.entries()]
      .map(([name, c]) => ({
        package: sanitize(name),
        versions: uniq(c.versions).join(', '),
        advisories: uniq(c.advisories).length,
        repos: uniq(c.repos).join(', '),
        scope: uniq(c.scopes).join(', '),
        fixedIn: uniq(c.fixed).slice(0, 4).join(', '),
      }))
      .sort((a, b) => b.advisories - a.advisories),
  );

  const secrets = merged.filter((f) => f.category === 'secret');
  const rules = new Map<string, number>();
  for (const s of secrets) rules.set(s.ruleId ?? '?', (rules.get(s.ruleId ?? '?') ?? 0) + 1);
  console.log(`\nSecrets: ${secrets.length} findings`, Object.fromEntries(rules));
  console.log('Run "secrets" to list rule, file and line (no secret values).\n');
}

function secrets(dir: string) {
  const { raw } = load(dir);
  const rows = mergeFindings(raw)
    .filter((f) => f.category === 'secret')
    .sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity])
    .map((f) => ({
      repo: f.repo,
      severity: f.severity,
      rule: f.ruleId,
      file: sanitize(f.locations[0]?.path ?? ''),
      line: f.locations[0]?.startLine,
    }));
  console.table(rows);
}

const [cmd, dir = 'scans'] = process.argv.slice(2);
if (cmd === 'summarize') summarize(dir);
else if (cmd === 'secrets') secrets(dir);
else console.log('Usage: npm run dev -- <summarize|secrets> [scansDir]');
