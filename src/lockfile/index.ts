import { readdir, stat } from 'node:fs/promises';
import { basename, dirname, join } from 'node:path';

import { InputError } from '../errors.ts';
import { readBunLockfile } from './bun.ts';
import type { LockfileData } from './collect.ts';
import { readNpmLockfile } from './npm.ts';
import { readPnpmLockfile } from './pnpm.ts';
import { readYarnLockfile } from './yarn.ts';

export interface ParsedLockfile extends LockfileData {
  warnings: string[];
}

/** Lockfiles found by `scan` without an argument, in npm's order of precedence. */
const KNOWN = ['npm-shrinkwrap.json', 'package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock', 'bun.lockb'];

/** Pick the parser by file name; any other `*.json` is read as an npm lockfile. */
export function parseLockfile(path: string, text: string): ParsedLockfile {
  const name = basename(path);
  rejectUnreadable(path);
  if (name.endsWith('.yaml') || name.endsWith('.yml')) {
    if (!/^lockfileVersion:/m.test(text)) throw new InputError(`${name} is not a pnpm lockfile`);
    return hashed(readPnpmLockfile(text));
  }
  if (name === 'yarn.lock' || (name.endsWith('.lock') && /^(# yarn lockfile v1|__metadata:)/m.test(text))) {
    const lock = readYarnLockfile(text);
    // Yarn 2+ keeps checksums of its own, and Yarn 1 may have the hash in the URL.
    const { warnings } = /^__metadata:/m.test(text) ? { warnings: [] } : hashed(lock);
    return {
      ...lock,
      warnings: ['yarn.lock does not record dev dependencies: every package is treated as production', ...warnings],
    };
  }
  if (name === 'bun.lock' || name.endsWith('.lock')) return hashed(readBunLockfile(text));
  if (name.endsWith('.json')) return hashed(readNpmLockfile(text));
  throw new InputError(
    `unknown lockfile type: ${name} (expected package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, yarn.lock or bun.lock)`,
  );
}

/**
 * With a warning when no package has an integrity hash, as nothing then ties the names to their
 * contents, and one for packages that a patch changes: the scan reads what the registry has.
 */
function hashed(lock: LockfileData): ParsedLockfile {
  const entries = lock.entries.filter((e) => e.source === 'registry' && !e.bundled);
  const bare = entries.length > 0 && entries.every((e) => e.integrity === undefined && !/#[0-9a-f]{40}$/.test(e.resolved ?? ''));
  const warnings: string[] = [];
  if (bare) {
    warnings.push('no package in the lockfile has an integrity hash, so nothing notices when a registry serves other contents; reinstall to record them');
  }
  const patched = lock.patched ?? [];
  if (patched.length > 0) {
    warnings.push(`${patched.length} package(s) are changed by a patch of the project, which was not checked, review the files: ${patched.join(', ')}`);
  }
  return { ...lock, warnings };
}

/** Fail early, before reading the file, on a lockfile format deepwatch cannot parse. */
export function rejectUnreadable(path: string): void {
  if (basename(path) === 'package.json') {
    throw new InputError(
      'package.json is not a lockfile: pass the lockfile next to it (package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, yarn.lock or bun.lock), or the folder',
    );
  }
  if (basename(path) === 'bun.lockb') {
    throw new InputError(
      'bun.lockb is binary; deepwatch reads the text lockfile. Run `bun install --save-text-lockfile --frozen-lockfile --lockfile-only` to write bun.lock, then scan that',
    );
  }
}

/** The lockfile a path names: the file itself, or the one in the folder. */
export async function lockfileAt(path: string): Promise<string> {
  // A path that does not exist is left to the reader, whose error names it.
  const info = await stat(path).catch(() => undefined);
  if (info?.isDirectory()) return findLockfile(path);
  if (info && basename(path) === 'package-lock.json') {
    const shrinkwrap = join(dirname(path), 'npm-shrinkwrap.json');
    if (await stat(shrinkwrap).catch(() => undefined)) {
      throw new InputError(`npm installs from ${shrinkwrap}, not from the package-lock.json next to it: scan that file, or delete it`);
    }
  }
  return path;
}

/**
 * The lockfile in `dir` when none was named. npm-shrinkwrap.json wins over
 * package-lock.json, as in npm; lockfiles of two package managers are ambiguous.
 */
export async function findLockfile(dir: string): Promise<string> {
  let files: Set<string>;
  try {
    files = new Set(await readdir(dir));
  } catch (err) {
    throw new InputError(`cannot list ${dir}: ${(err as Error).message}`);
  }
  const found = KNOWN.filter((f) => files.has(f));
  const chosen = found.filter((f) => !(f === 'package-lock.json' && files.has('npm-shrinkwrap.json')));
  const managers = new Set(chosen.map((f) => (f.startsWith('bun.') ? 'bun' : f)));
  if (chosen.length === 0) {
    throw new InputError(`no lockfile in ${dir} (looked for ${KNOWN.join(', ')}); pass its path`);
  }
  if (managers.size > 1) {
    throw new InputError(`several lockfiles in ${dir}: ${chosen.join(', ')}; pass the one your CI installs from`);
  }
  // bun.lock wins over a leftover bun.lockb: Bun itself prefers the text file.
  return join(dir, chosen.includes('bun.lock') ? 'bun.lock' : (chosen[0] as string));
}
