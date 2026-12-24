import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, isAbsolute, join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { isValidRepoId } from '../src/core/ingest.js';
import { DiscoveryError, MAX_ENTRIES, discoverProject, repoIdFromRoot, resolveProjectRoot, toPosix } from '../src/scan/discover.js';

const made: string[] = [];
afterAll(() => {
  for (const d of made) rmSync(d, { recursive: true, force: true });
});

function tmp(name = 'proj'): string {
  const base = mkdtempSync(join(tmpdir(), 'tickscan-discover-'));
  made.push(base);
  const dir = join(base, name);
  mkdirSync(dir);
  return dir;
}
const file = (root: string, rel: string, body = '{}') => {
  mkdirSync(join(root, ...rel.split('/').slice(0, -1)), { recursive: true });
  writeFileSync(join(root, ...rel.split('/')), body);
};
const dir = (root: string, rel: string) => mkdirSync(join(root, ...rel.split('/')), { recursive: true });
// Symlinks can need privileges on Windows, so those tests skip when they cannot be created.
function link(target: string, path: string): boolean {
  try {
    symlinkSync(target, path);
    return true;
  } catch {
    return false;
  }
}
const codeOf = async (p: string) => {
  try {
    await discoverProject(p);
  } catch (e) {
    return e instanceof DiscoveryError ? e.code : 'OTHER';
  }
  return 'NONE';
};

describe('project root validation', () => {
  it('returns a canonical absolute root', async () => {
    const root = tmp();
    const p = await discoverProject(root);
    expect(isAbsolute(p.root)).toBe(true);
    expect(p.root).toBe(realpathSync(root));
  });

  it('resolves a relative path and a path with .. segments', async () => {
    const root = tmp();
    dir(root, 'sub');
    expect(await resolveProjectRoot(join(root, 'sub', '..'))).toBe(realpathSync(root));
  });

  it('rejects empty, missing and file paths with safe errors', async () => {
    const root = tmp();
    file(root, 'a.txt', 'x');
    expect(await codeOf('')).toBe('PATH_EMPTY');
    expect(await codeOf('   ')).toBe('PATH_EMPTY');
    expect(await codeOf('bad\0path')).toBe('PATH_INVALID');
    expect(await codeOf(join(root, 'missing'))).toBe('NOT_FOUND');
    expect(await codeOf(join(root, 'a.txt'))).toBe('NOT_A_DIRECTORY');
    const err = await discoverProject(join(root, 'missing')).catch((e: Error) => e);
    expect((err as Error).message).not.toContain(root);
  });

  it('follows a symlinked root to its real directory', async () => {
    const root = tmp();
    const l = join(tmp('holder'), 'link');
    if (!link(root, l)) return;
    expect((await discoverProject(l)).root).toBe(realpathSync(root));
  });
});

describe('manifests', () => {
  it('returns an empty result for an empty project', async () => {
    const p = await discoverProject(tmp());
    expect(p).toMatchObject({ manifests: [], sourceDirs: [], isGitRepo: false });
    expect(p.truncated).toBeUndefined();
  });

  it('finds several manifests, sorted, with POSIX relative paths', async () => {
    const root = tmp();
    for (const f of ['package.json', 'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'web/package-lock.json', 'web/app/package.json']) file(root, f);
    file(root, 'README.md', 'x');
    const p = await discoverProject(root);
    expect(p.manifests).toEqual(['package-lock.json', 'package.json', 'pnpm-lock.yaml', 'web/app/package.json', 'web/package-lock.json', 'yarn.lock']);
    for (const m of p.manifests) expect(m).not.toContain('\\');
  });

  it('finds a nested package-lock.json', async () => {
    const root = tmp();
    file(root, 'services/api/package-lock.json');
    expect((await discoverProject(root)).manifests).toEqual(['services/api/package-lock.json']);
  });

  it('does not look inside excluded directories', async () => {
    const root = tmp();
    for (const d of ['node_modules', '.git', 'dist', 'build', 'coverage', '.tickscan']) file(root, `${d}/package.json`);
    file(root, 'src/package.json');
    expect((await discoverProject(root)).manifests).toEqual(['src/package.json']);
  });

  it('does not follow symlinks and ignores symlinked manifests', async () => {
    const outside = tmp('outside');
    file(outside, 'package-lock.json');
    const root = tmp();
    file(root, 'real/package.json');
    const l1 = link(outside, join(root, 'escape'));
    const l2 = link(join(outside, 'package-lock.json'), join(root, 'package-lock.json'));
    if (!l1 && !l2) return;
    expect((await discoverProject(root)).manifests).toEqual(['real/package.json']);
  });

  it('stops at the depth limit and reports truncation', async () => {
    const root = tmp();
    file(root, 'a/b/c/d/e/f/g/package.json');
    file(root, 'package.json');
    const p = await discoverProject(root);
    expect(p.manifests).toEqual(['package.json']);
    expect(p.truncated).toBe(true);
  });

  it('stops at the entry limit', async () => {
    const root = tmp();
    dir(root, 'many');
    for (let i = 0; i < MAX_ENTRIES + 5; i++) writeFileSync(join(root, 'many', `f${i}`), '');
    expect((await discoverProject(root)).truncated).toBe(true);
  }, 60000);
});

describe('git detection', () => {
  it('detects a .git directory', async () => {
    const root = tmp();
    dir(root, '.git');
    expect((await discoverProject(root)).isGitRepo).toBe(true);
  });

  it('detects a worktree .git file', async () => {
    const root = tmp();
    file(root, '.git', 'gitdir: /somewhere/else\n');
    expect((await discoverProject(root)).isGitRepo).toBe(true);
  });

  it('does not look in parent directories', async () => {
    const parent = tmp('parent');
    dir(parent, '.git');
    dir(parent, 'child');
    expect((await discoverProject(join(parent, 'child'))).isGitRepo).toBe(false);
  });

  it('ignores a symlinked .git', async () => {
    const other = tmp('other');
    dir(other, 'g');
    const root = tmp();
    if (!link(join(other, 'g'), join(root, '.git'))) return;
    expect((await discoverProject(root)).isGitRepo).toBe(false);
  });
});

describe('source directories', () => {
  it('finds the common names at the top level, sorted and unique', async () => {
    const root = tmp();
    for (const d of ['src', 'lib', 'app', 'packages', 'docs', 'test']) dir(root, d);
    expect((await discoverProject(root)).sourceDirs).toEqual(['app', 'lib', 'packages', 'src']);
  });

  it('does not report nested or non-directory candidates', async () => {
    const root = tmp();
    dir(root, 'x/src');
    file(root, 'lib', 'not a directory');
    expect((await discoverProject(root)).sourceDirs).toEqual([]);
  });

  it('ignores symlinked source directories', async () => {
    const outside = tmp('outside');
    const root = tmp();
    dir(root, 'lib');
    if (!link(outside, join(root, 'src'))) return;
    expect((await discoverProject(root)).sourceDirs).toEqual(['lib']);
  });
});

describe('path helpers', () => {
  it('normalises Windows separators', () => {
    expect(toPosix('a\\b\\package.json')).toBe('a/b/package.json');
    expect(toPosix('a/b')).toBe('a/b');
  });

  it('derives a valid repo id from the directory name', () => {
    expect(repoIdFromRoot('/x/my app')).toBe('my-app');
    expect(repoIdFromRoot('/x/.hidden')).toBe('hidden');
    expect(repoIdFromRoot('/x/cpq-backend')).toBe('cpq-backend');
    expect(repoIdFromRoot('/x/' + 'a'.repeat(300))).toHaveLength(100);
    expect(repoIdFromRoot('/x/___')).toBe('project');
    for (const n of ['my app', '.hidden', '___', 'ok']) expect(isValidRepoId(repoIdFromRoot(`/x/${n}`))).toBe(true);
  });

  it('uses only the final directory name', async () => {
    const root = tmp('my project');
    expect((await discoverProject(root)).repo).toBe('my-project');
    expect(basename(root)).toBe('my project');
  });
});
