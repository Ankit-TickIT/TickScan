import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { opengrepToFindings } from '../src/adapters/opengrep.js';

const load = (f: string) => JSON.parse(readFileSync(new URL(`./fixtures/${f}`, import.meta.url), 'utf8'));

describe('opengrep adapter', () => {
  const f = opengrepToFindings(load('opengrep-sample.sarif'), 'repo-a');
  it('reads severity from the rule, not the result', () => {
    expect(f.find((x) => x.ruleId?.endsWith('sequelize-raw-query'))?.severity).toBe('medium');
    expect(f.find((x) => x.ruleId?.endsWith('sequelize-raw-query'))?.confidence).toBe('high');
  });
  it('extracts CWE and marks security vs quality', () => {
    const raw = f.find((x) => x.ruleId?.endsWith('sequelize-raw-query'))!;
    expect(raw.cwe).toEqual(['CWE-89']);
    expect(raw.kind).toBe('security');
    const q = f.find((x) => x.ruleId?.endsWith('react-props-spreading'))!;
    expect(q.kind).toBe('quality');
    expect(q.severity).toBe('info');
  });
  it('stores repo-relative paths and drops the mount prefix', () => {
    expect(f[0]?.locations[0]?.path).toBe('src/App.tsx');
  });
  it('keeps identical snippets on different lines as separate occurrences', () => {
    const fmt = f.filter((x) => x.ruleId?.endsWith('unsafe-formatstring'));
    expect(fmt.length).toBe(2);
    expect(new Set(fmt.map((x) => x.key)).size).toBe(2); // whitespace-normalised snippet equal, occurrence index differs
    expect(fmt.map((x) => x.key).some((k) => k.endsWith('|0'))).toBe(true);
  });
  it('never stores the code snippet', () => {
    expect(JSON.stringify(f)).not.toContain('sequelize.query');
    expect(JSON.stringify(f)).not.toContain('console.log');
  });
  it('is stable when a finding moves to another line', () => {
    const moved = JSON.parse(JSON.stringify(load('opengrep-sample.sarif')));
    moved.runs[0].results[0].locations[0].physicalLocation.region.startLine = 99;
    const g = opengrepToFindings(moved, 'repo-a');
    const k = (xs: typeof f) => xs.find((x) => x.ruleId?.endsWith('sequelize-raw-query'))!.key;
    expect(k(g)).toBe(k(f));
  });
  it('handles an empty report and fails loudly on a wrong shape', () => {
    expect(opengrepToFindings({ runs: [] }, 'x')).toEqual([]);
    expect(() => opengrepToFindings({ runs: [{ nope: 1 }] }, 'x')).toThrow();
  });
});
