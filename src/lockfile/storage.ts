import { basename, dirname, isAbsolute, join, parse, posix, relative, resolve } from 'node:path';

import { isOnDisk, readdir, realpath, stat } from '../files.ts';
import { withoutEnd } from '../text.ts';
import type { Env } from '../types.ts';
import type { Installer } from './index.ts';

/**
 * Settings that name the folder of a cache or store. The installer takes packages from there
 * before it asks a registry. If the folder is in the project, whoever can change the lockfile
 * can put other contents into it, and nothing of what the registry has says so.
 */
export interface FolderSetting {
  /** For a message. */
  file: string;
  setting: string;
  /** With its variables filled in. It may hold a name or a token: never print it. */
  value: string;
  /** The folder of the file, from which some installers take a relative path. */
  from: string;
}

/** By installer, in lower case and without hyphens and underscores. */
const FOLDERS: Record<Installer, ReadonlySet<string>> = {
  npm: new Set(['cache']),
  pnpm: new Set(['storedir', 'cachedir', 'globalvirtualstoredir']),
  // Yarn 1 looks in .npmrc for what .yarnrc does not set.
  yarn1: new Set(['cachefolder', 'preferredcachefolder', 'offlinecachefolder', 'yarnofflinemirror']),
  yarn: new Set(['cachefolder', 'globalfolder']),
  bun: new Set(['cache', 'buninstallcachedir', 'buninstall']),
};

/** Whether a setting names a folder that this installer takes packages from. */
export function namesFolder(installer: Installer, setting: string): boolean {
  return FOLDERS[installer].has(setting.replace(/^--(?:[^.\s]+\.)?/, '').toLowerCase().replace(/[-_]/g, ''));
}

/** Whether a setting of pnpm makes it read another lockfile than the pnpm-lock.yaml of the project. */
export function namesLockfile(setting: string): boolean {
  // pnpm 10 takes this inner name of its own from pnpm-workspace.yaml.
  if (setting === 'workspaceDir') return true;
  return /^(?:lockfiledir|gitbranchlockfile|mergegitbranchlockfiles)$/.test(setting.toLowerCase().replace(/[-_]/g, ''));
}

/** Settings of npm and pnpm that, turned off, leave the scanned lockfile or a part of the project out. */
const LOCKFILE_SWITCHES: ReadonlySet<string> = new Set([
  'package-lock', 'packageLock', 'shrinkwrap', 'lockfile', 'shared-workspace-lockfile', 'sharedWorkspaceLockfile', 'useLockfile',
]);

export function switchesLockfile(setting: string): boolean {
  return LOCKFILE_SWITCHES.has(setting);
}

/** What an install does with the lockfile because of the settings of one file, for a warning. */
export function lockfileWarnings(installer: Installer, settings: readonly FolderSetting[], hasWorkspace: boolean): string[] {
  const off = (s: FolderSetting) => (installer === 'npm' ? /^(?:false|null|undefined)$/ : /^(?:false|null|no|off)$/i).test(s.value);
  return settings.filter(off).flatMap(({ file, setting }) => {
    const sets = `${file} turns ${setting} off`;
    if (installer === 'npm') {
      if (setting !== 'package-lock' && setting !== 'shrinkwrap') return [];
      return [`${sets}: \`npm install\` then takes other versions than the lockfile has, which deepwatch did not check. Install with \`npm ci\``];
    }
    if (installer !== 'pnpm' || setting === 'shrinkwrap') return [];
    if (/workspace/i.test(setting)) {
      return hasWorkspace ? [`${sets}: each package of the workspace has a lockfile of its own, scan those too`] : [];
    }
    // `lockfile` is the newer name, and pnpm looks at it first. `useLockfile`, a name of its own, wins over both.
    if (setting !== 'lockfile' && setting !== 'useLockfile' && settings.some((s) => s.file === file && s.setting === 'lockfile' && s.value === 'true')) return [];
    return [
      `${sets}: \`pnpm install\` then takes other versions than the lockfile has, which deepwatch did not check. ` +
        'Take the setting out, and install with `pnpm install --frozen-lockfile`',
    ];
  });
}

/** Whether a pattern is quick to compare: the list may be hostile, and some patterns take Node minutes. */
export function isSimple(pattern: string): boolean {
  return pattern.length <= 200 && !/[()[\]\\]|\.\.|(?:\{.*){3}|(?:\*\*.*){3}|\*[^/]*\*[^/]*\*/s.test(pattern);
}

/**
 * Whether a root's list of workspaces has the folder `path` below it; undefined when the list
 * cannot be read. Each installer has its own rule, seen in real installs.
 */
export function listsFolder(installer: Installer, list: unknown, path: string): boolean | undefined {
  if (!Array.isArray(list) || !list.every((p) => typeof p === 'string' && isSimple(p))) return undefined;
  // Yarn 1 compares a pattern as it is written, so `./app` and `app/` are no folder for it.
  const plain = (p: string) => {
    if (installer === 'yarn1') return p;
    const below = p.replace(/^(?:\.\/+)+/, '');
    return withoutEnd(below, '/') || below.slice(0, 1);
  };
  let isListed = false;
  for (const pattern of list as string[]) {
    const isExcluded = pattern.startsWith('!');
    if (!posix.matchesGlob(path, plain(isExcluded ? pattern.slice(1) : pattern))) continue;
    // For npm and Bun the last pattern that fits decides, for the others an exclusion always does.
    if (isExcluded && installer !== 'npm' && installer !== 'bun') return false;
    isListed = !isExcluded;
  }
  return isListed;
}

/** Whether the value of a folder setting means that there is none. Not for npm, which takes any text for a path. */
export function isNoFolder(installer: Installer, value: string): boolean {
  return installer !== 'npm' && /^(?:|false|null|undefined)$/i.test(value);
}

/** The folders of a checkout, for `inProject`. */
export interface Project {
  root: string;
  /** The top of the checkout and other folders that belong to it. */
  tops: readonly string[];
  home: string;
}

/**
 * Whether a folder is one of the project's, or in one: relative or not, by a way out of the
 * project and back, or through a link. `full` if there is something in it, `empty` if not or if
 * it does not exist, undefined for a folder outside. One that only exists in another checkout,
 * at the absolute path that it has there, cannot be told.
 */
export async function inProject(s: Pick<FolderSetting, 'value' | 'from'>, project: Project): Promise<'full' | 'empty' | undefined> {
  const { root, home } = project;
  // What holds the home folder holds the user's own caches as well.
  const tops = [...new Set(project.tops)].filter((top) => top === root || !isWithin(top, home));
  const real = await Promise.all(tops.map(realPath));
  let found: 'empty' | undefined;
  for (const from of new Set([s.from, root])) {
    const paths = [resolve(from, s.value)];
    // npm, pnpm and Bun take `~` for the home folder, Yarn for a folder of that name.
    if (/^~(?:[\\/]|$)/.test(s.value)) {
      if (!(await exists(join(from, '~')))) paths.pop();
      paths.push(join(home, s.value.slice(1)));
    }
    for (const path of paths) {
      if (isOnDisk() ? isOnOtherComputer(path, root) : isUsersOwn(path, home)) continue;
      const target = await realPath(path);
      if (!tops.some((top) => isWithin(top, path)) && !real.some((top) => isWithin(top, target))) continue;
      if (await holdsFiles(path)) return 'full';
      found = 'empty';
    }
  }
  return found;
}

/** Where package managers keep their own caches in the home folder. Tools keep clones in others (`~/.jenkins/workspace`). */
const USER_STORES = ['.npm', '.pnpm-store', '.pnpm-cache', '.yarn', '.bun', '.cache', '.local/share/pnpm'];

/**
 * Whether a folder is one of the user's own caches, for a repository that is not on this disk.
 * Any other place outside of it is refused: a clone could be there.
 */
function isUsersOwn(path: string, home: string): boolean {
  return USER_STORES.some((store) => isWithin(join(home, store), path));
}

/** Files that only keep an empty folder in a repository. */
const KEEPERS: ReadonlySet<string> = new Set(['.gitkeep', '.gitignore']);

/** What cannot be listed for another reason than that it is not there may hold anything. */
async function holdsFiles(path: string): Promise<boolean> {
  try {
    return (await readdir(path, { withFileTypes: true })).some((e) => !e.isFile() || !KEEPERS.has(e.name));
  } catch (err) {
    return (err as NodeJS.ErrnoException).code !== 'ENOENT';
  }
}

/**
 * Whether Windows would open a path on the network (`\\host\share`) and the project itself is not there.
 * Settings of the project must not lead to one: looking there logs in to that host with the user's name.
 */
export function isOnOtherComputer(path: string, root: string, parsed = parse): boolean {
  const top = (p: string) => parsed(p).root.toLowerCase();
  return /^[\\/]{2}/.test(top(path)) && top(path) !== top(root);
}

/** Whether a path is a folder or in it. */
function isWithin(folder: string, path: string): boolean {
  const rel = relative(folder, path);
  return !isAbsolute(rel) && !/^\.\.(?:[\\/]|$)/.test(rel);
}

/** With the links followed, as far as the path exists. */
async function realPath(path: string): Promise<string> {
  try {
    return await realpath(path);
  } catch {
    const parent = dirname(path);
    return parent === path ? path : join(await realPath(parent), basename(path));
  }
}

async function exists(path: string): Promise<boolean> {
  return stat(path).then(() => true, () => false);
}

const COREPACK_KEYS = 'COREPACK_INTEGRITY_KEYS';

export interface CorepackProblem {
  setting: string;
  /** What it does, for a message. */
  does: string;
  /** Whether another package manager could run than the one the project names. */
  fatal: boolean;
}

/** What a `.corepack.env` changes about the package manager that corepack downloads and runs. */
export async function corepackProblems(
  vars: Env,
  from: string,
  project: Project,
  isTrusted: (registry: string) => boolean,
): Promise<CorepackProblem[]> {
  const out: CorepackProblem[] = [];
  const add = (setting: string, does: string, fatal = true) => out.push({ setting, does, fatal });
  const registry = vars['COREPACK_NPM_REGISTRY'];
  if (registry && !isTrusted(registry)) add('COREPACK_NPM_REGISTRY', 'corepack downloads the package manager from there');
  if (vars[COREPACK_KEYS] !== undefined) add(COREPACK_KEYS, "corepack does not check the package manager's signature by npm's keys");
  const url = vars['COREPACK_ENABLE_UNSAFE_CUSTOM_URLS'];
  if (url !== undefined && url !== '0') add('COREPACK_ENABLE_UNSAFE_CUSTOM_URLS', 'the package manager may come from any URL');
  const home = vars['COREPACK_HOME'];
  const place = home === undefined ? undefined : await inProject({ value: home, from }, project);
  if (place !== undefined) add('COREPACK_HOME', 'the package manager is taken from a folder of the project', place === 'full');
  for (const name of ['COREPACK_ENABLE_PROJECT_SPEC', 'COREPACK_ENABLE_STRICT']) {
    if (vars[name] === '0') add(name, 'another package manager may run than package.json names', false);
  }
  return out;
}
