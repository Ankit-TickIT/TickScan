import type { Finding } from './schema.js';
import { SEVERITY_RANK, uniq } from './util.js';

const uniqBy = <T>(xs: T[], f: (x: T) => string): T[] => [...new Map(xs.map((x) => [f(x), x])).values()];

// Within one repo: same key means same finding. Keep every source and location, highest severity.
export function mergeFindings(list: Finding[]): Finding[] {
  const map = new Map<string, Finding>();
  for (const f of list) {
    const k = `${f.repo}|${f.key}`;
    const cur = map.get(k);
    if (!cur) {
      map.set(k, structuredClone(f));
      continue;
    }
    cur.locations = uniqBy([...cur.locations, ...f.locations], (l) => `${l.path}:${l.startLine ?? ''}`);
    cur.sources = uniqBy([...cur.sources, ...f.sources], (s) => s.tool);
    cur.advisoryIds = uniq([...cur.advisoryIds, ...f.advisoryIds]);
    cur.fixedIn = uniq([...cur.fixedIn, ...f.fixedIn]).sort();
    if (SEVERITY_RANK[f.severity] > SEVERITY_RANK[cur.severity]) {
      cur.severity = f.severity;
      cur.score = f.score;
    }
  }
  return [...map.values()];
}

// Across repos: the same package, version and advisory is one issue to fix.
export function groupByKey(list: Finding[]): Map<string, Finding[]> {
  const m = new Map<string, Finding[]>();
  for (const f of list) m.set(f.key, [...(m.get(f.key) ?? []), f]);
  return m;
}
