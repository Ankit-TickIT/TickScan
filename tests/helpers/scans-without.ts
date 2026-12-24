import { copyFileSync, mkdtempSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// A copy of a scans directory without the inputs of one scanner, for tests that pin
// single-scanner totals independent of whichever other reports sit next to them.
export function copyScansWithout(src: string, filePrefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), 'tickscan-scans-'));
  for (const name of readdirSync(src)) {
    if (!name.startsWith(`${filePrefix}-`)) copyFileSync(join(src, name), join(dir, name));
  }
  return dir;
}
