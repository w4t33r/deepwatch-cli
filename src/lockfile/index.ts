import { basename, dirname, join } from 'node:path';

import { InputError } from '../errors.ts';
import { isOnDisk, readdir, readFile, stat } from '../files.ts';
import { readBunLockfile } from './bun.ts';
import type { LockfileData } from './collect.ts';
import { readNpmLockfile } from './npm.ts';
import { readPnpmLockfile } from './pnpm.ts';
import { readYarnLockfile } from './yarn.ts';

/** The package manager that owns a lockfile: `yarn1` is Yarn 1, `yarn` a later one. */
export type Installer = 'npm' | 'pnpm' | 'yarn1' | 'yarn' | 'bun';

export interface ParsedLockfile extends LockfileData {
  installer: Installer;
  warnings: string[];
}

const NPM_LOCKFILES = ['npm-shrinkwrap.json', 'package-lock.json'];

/** Lockfiles found by `scan` without an argument. */
const KNOWN = [...NPM_LOCKFILES, 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock', 'bun.lockb'];

/** Pick the parser by file name; any other `*.json` is read as an npm lockfile. */
export function parseLockfile(path: string, text: string): ParsedLockfile {
  const name = basename(path);
  rejectUnreadable(path);
  if (name.endsWith('.yaml') || name.endsWith('.yml')) {
    if (!/^(?:lockfileVersion|[ \t{]*"lockfileVersion"[ \t]*):/m.test(text)) throw new InputError(`${name} is not a pnpm lockfile`);
    return hashed(readPnpmLockfile(text), 'pnpm');
  }
  if (name === 'yarn.lock' || (name.endsWith('.lock') && /^(# yarn lockfile v1|__metadata:)/m.test(text))) {
    const lock = readYarnLockfile(text);
    // Yarn 2+ keeps checksums of its own, and Yarn 1 may have the hash in the URL.
    const modern = /^__metadata:/m.test(text);
    const { warnings } = modern ? { warnings: [] } : hashed(lock, 'yarn1');
    return {
      ...lock,
      installer: modern ? 'yarn' : 'yarn1',
      warnings: ['yarn.lock does not record dev dependencies: every package is treated as production', ...warnings],
    };
  }
  if (name === 'bun.lock' || name.endsWith('.lock')) return hashed(readBunLockfile(text), 'bun');
  if (name.endsWith('.json')) return hashed(readNpmLockfile(text), 'npm');
  throw new InputError(
    `unknown lockfile type: ${name} (expected package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, yarn.lock or bun.lock)`,
  );
}

/**
 * With a warning when no package has an integrity hash, as nothing then ties the names to their
 * contents, and one for packages that a patch changes: the scan reads what the registry has.
 */
function hashed(lock: LockfileData, installer: Installer): ParsedLockfile {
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
  return { ...lock, installer, warnings };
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
  // In any case: Windows and macOS open the same file by either name.
  if (info && NPM_LOCKFILES.includes(basename(path).toLowerCase())) await rejectTwoNpmLockfiles(dirname(path));
  return path;
}

/**
 * With both files there, npm 11 installs from npm-shrinkwrap.json and npm 12 from package-lock.json,
 * `npm ci` too. Nothing says which npm it will be, so both must be the same, byte for byte.
 */
async function rejectTwoNpmLockfiles(dir: string): Promise<void> {
  const [shrinkwrap, lock] = await Promise.all(NPM_LOCKFILES.map((name) => bytesOf(join(dir, name))));
  if (shrinkwrap && lock && !shrinkwrap.equals(lock)) {
    throw new InputError(
      `${NPM_LOCKFILES.join(' and ')} in ${dir} differ: npm 11 and older install from the first, npm 12 from the second. Delete the one you do not use`,
    );
  }
}

/** Opened by its name, as npm does, and not looked up in a list: that would miss another case. */
async function bytesOf(path: string): Promise<Buffer | undefined> {
  try {
    // Asked first: reading a pipe would wait for ever.
    if ((await stat(path)).isFile()) return await readFile(path);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return undefined;
    throw new InputError(`cannot read ${path}, which npm may install from: ${(err as Error).message}`);
  }
  throw new InputError(`${path} is not a file, and npm may install from it: delete it`);
}

/**
 * The lockfile in `dir` when none was named. Two of npm must be the same file twice;
 * lockfiles of two package managers are ambiguous.
 */
export async function findLockfile(dir: string): Promise<string> {
  let files: Set<string>;
  try {
    files = new Set(await readdir(dir));
  } catch (err) {
    throw new InputError(`cannot list ${dir}: ${(err as Error).message}`);
  }
  // Windows and macOS open a file by its name in any case, and so does the package manager.
  const lower = new Set([...files].map((f) => f.toLowerCase()));
  for (const f of KNOWN) if (!files.has(f) && lower.has(f) && (await stat(join(dir, f)).catch(() => undefined))) files.add(f);
  const found = KNOWN.filter((f) => files.has(f));
  const chosen = found.filter((f) => !(f === 'package-lock.json' && files.has('npm-shrinkwrap.json')));
  const pass = (one: string) => (isOnDisk() ? `pass ${one}` : `clone the repository and pass ${one}`);
  const managers = new Set(chosen.map((f) => (f.startsWith('bun.') ? 'bun' : f)));
  if (chosen.length === 0) {
    throw new InputError(`no lockfile in ${dir} (looked for ${KNOWN.join(', ')}); ${pass('its path')}`);
  }
  if (managers.size > 1) {
    throw new InputError(`several lockfiles in ${dir}: ${chosen.join(', ')}; ${pass('the one your CI installs from')}`);
  }
  if (NPM_LOCKFILES.includes(chosen[0] as string)) await rejectTwoNpmLockfiles(dir);
  // bun.lock wins over a leftover bun.lockb: Bun itself prefers the text file.
  return join(dir, chosen.includes('bun.lock') ? 'bun.lock' : (chosen[0] as string));
}
