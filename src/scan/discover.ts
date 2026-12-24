import type { Dirent } from 'node:fs';
import { readdir, realpath, stat } from 'node:fs/promises';
import { basename, resolve } from 'node:path';
import { isValidRepoId } from '../core/ingest.js';
import { byCodeUnit } from '../core/util.js';
import type { ProjectInputs } from './types.js';

// Manifest file names TickScan recognises. Add an ecosystem by adding names here.
export const MANIFEST_FILE_NAMES: ReadonlySet<string> = new Set(['package.json', 'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml']);
// Candidate source directories, checked directly under the root only (no deep search).
export const SOURCE_DIR_NAMES: ReadonlySet<string> = new Set(['src', 'app', 'lib', 'packages']);
export const EXCLUDED_DIRS: ReadonlySet<string> = new Set(['node_modules', '.git', 'dist', 'build', 'coverage', '.tickscan']);

export const MAX_MANIFEST_DEPTH = 5; // directories below the root that are searched
export const MAX_ENTRIES = 20000; // directory entries examined by the manifest search

export type DiscoveryErrorCode = 'PATH_EMPTY' | 'PATH_INVALID' | 'NOT_FOUND' | 'NOT_A_DIRECTORY' | 'UNREADABLE';

// Messages are fixed text. The offending path is never included.
const MESSAGES: Record<DiscoveryErrorCode, string> = {
  PATH_EMPTY: 'no project path was given',
  PATH_INVALID: 'the project path is not valid',
  NOT_FOUND: 'the project path does not exist',
  NOT_A_DIRECTORY: 'the project path is not a directory',
  UNREADABLE: 'the project directory could not be read',
};

export class DiscoveryError extends Error {
  constructor(readonly code: DiscoveryErrorCode) {
    super(MESSAGES[code]);
    this.name = 'DiscoveryError';
  }
}

export const toPosix = (p: string): string => p.replace(/\\/g, '/');

// A repo id compatible with the loader's file naming (isValidRepoId), derived from the directory name.
export function repoIdFromRoot(root: string): string {
  const cleaned = basename(root)
    .replace(/[^A-Za-z0-9._-]+/g, '-')
    .replace(/^[^A-Za-z0-9]+/, '')
    .slice(0, 100);
  return isValidRepoId(cleaned) ? cleaned : 'project';
}

// Resolves to an absolute, symlink-free path. There is deliberately no default: the caller supplies the target.
export async function resolveProjectRoot(input: string): Promise<string> {
  if (typeof input !== 'string' || input.trim() === '') throw new DiscoveryError('PATH_EMPTY');
  if (input.includes('\0')) throw new DiscoveryError('PATH_INVALID');
  let canonical: string;
  try {
    canonical = await realpath(resolve(input));
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    throw new DiscoveryError(code === 'ENOENT' ? 'NOT_FOUND' : code === 'ENOTDIR' ? 'NOT_A_DIRECTORY' : 'UNREADABLE');
  }
  try {
    if (!(await stat(canonical)).isDirectory()) throw new DiscoveryError('NOT_A_DIRECTORY');
  } catch (e) {
    if (e instanceof DiscoveryError) throw e;
    throw new DiscoveryError('UNREADABLE');
  }
  return canonical;
}

async function readEntries(dir: string): Promise<Dirent[] | undefined> {
  try {
    return await readdir(dir, { withFileTypes: true });
  } catch {
    return undefined;
  }
}

// Breadth-first, bounded search for manifests. Symlinks (files and directories) are never followed
// or reported, so the search cannot leave the root. An unreadable subdirectory is skipped.
async function findManifests(root: string): Promise<{ manifests: string[]; truncated: boolean }> {
  const manifests: string[] = [];
  let examined = 0;
  let truncated = false;
  let level: string[] = ['']; // directories relative to root, POSIX
  for (let depth = 0; level.length > 0; depth++) {
    const next: string[] = [];
    for (const rel of level) {
      const entries = await readEntries(rel === '' ? root : resolve(root, rel));
      if (!entries) continue;
      for (const e of entries) {
        if (++examined > MAX_ENTRIES) return { manifests, truncated: true };
        if (e.isSymbolicLink()) continue;
        const relPath = rel === '' ? e.name : `${rel}/${e.name}`;
        if (e.isFile() && MANIFEST_FILE_NAMES.has(e.name)) manifests.push(relPath);
        else if (e.isDirectory() && !EXCLUDED_DIRS.has(e.name)) {
          if (depth < MAX_MANIFEST_DEPTH) next.push(relPath);
          else truncated = true;
        }
      }
    }
    level = next;
  }
  return { manifests: manifests.sort(byCodeUnit), truncated };
}

// Discovers what can be scanned in one explicit project directory. Reads names only (no file contents),
// runs no commands, and never looks at a parent directory.
export async function discoverProject(input: string): Promise<ProjectInputs> {
  const root = await resolveProjectRoot(input);
  const top = await readEntries(root);
  if (!top) throw new DiscoveryError('UNREADABLE');

  // `.git` is a directory in a normal checkout and a file in a worktree or submodule.
  const isGitRepo = top.some((e) => e.name === '.git' && !e.isSymbolicLink() && (e.isDirectory() || e.isFile()));
  const sourceDirs = [
    ...new Set(
      top
        .filter((e) => e.isDirectory() && !e.isSymbolicLink() && SOURCE_DIR_NAMES.has(e.name) && !EXCLUDED_DIRS.has(e.name))
        .map((e) => e.name),
    ),
  ].sort(byCodeUnit);
  const { manifests, truncated } = await findManifests(root);

  return { root, repo: repoIdFromRoot(root), manifests, isGitRepo, sourceDirs, ...(truncated && { truncated }) };
}
