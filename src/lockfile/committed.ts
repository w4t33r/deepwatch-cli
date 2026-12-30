import { dirname, isAbsolute, join, relative, resolve } from 'node:path';

import { lstat, readFile, realpath, stat, tracked } from '../files.ts';
import { mapLimit } from '../pool.ts';
import { clean } from '../text.ts';
import type { ParsedLockfile } from './index.ts';
import { readIndex } from './git-index.ts';

/** Room for more than a million files. */
const MAX_INDEX = 200 * 1024 * 1024;
const NAME = 'node_modules';
/** Folders looked in at most: a lockfile can name thousands, each below hundreds of others. */
const MAX_PLACES = 20_000;
/** Longer than any package name, scope included. */
const MAX_NAME = 500;

/** A `node_modules` that Node would look in. */
interface Place {
  /** The folder it is in, as the project names it. */
  folder: string;
  /** Whether that is the project or one of its folders, not one above them or behind a link. */
  own: boolean;
  packages: Set<string>;
}

/** The folders on the way to the places, by folded name, from the top of the checkout. */
interface Step {
  next: Map<string, Step>;
  place?: Place;
  /** The folder of the lockfile. */
  isRoot?: boolean;
}

/**
 * Warnings about a `node_modules` that is in the repository. Whoever can change the lockfile can
 * change it, and installs keep some or all of its files. An installed one is not in git's list
 * of tracked files, so a scan after an install says nothing. Looked for next to the lockfile, in
 * the project's folders (`workspaces` are those of package.json: Yarn 1 lists none), and above
 * each of them up to the top of the checkout, where Node looks as well.
 */
export async function committedModules(
  lockfile: string,
  lock: Pick<ParsedLockfile, 'installer' | 'folders'>,
  workspaces: readonly string[] = [],
): Promise<string[]> {
  const given = dirname(resolve(lockfile));
  const root = await realpath(given).catch(() => given);
  const git = await gitFolder(root);
  const top = git?.top ?? root;

  const places = new Map<string, Place>();
  const steps: Step = { next: new Map() };
  const add = (folder: string, own: boolean, real = folder) => {
    const place = places.get(folder) ?? { folder, own, packages: new Set() };
    places.set(folder, place);
    for (const path of new Set([folder, real])) {
      const step = stepTo(steps, top, path);
      if (step !== undefined) step.place ??= place;
    }
  };
  const named = new Set([root, ...[...lock.folders, ...workspaces].filter((f) => !isAbsolute(f)).map((f) => join(root, f))]);
  const folders = [...named].slice(0, MAX_PLACES);
  let isCut = named.size > folders.length;
  const above = new Set<string>();
  // A folder may be a link to another one of the repository: git lists the files there.
  const reals = await mapLimit(folders, 16, (folder) => realpath(folder).catch(() => folder));
  for (const [i, folder] of folders.entries()) {
    const real = reals[i] as string;
    add(folder, real === folder, real);
    if (!isInside(top, real)) continue;
    for (let up = real; up !== top && !above.has(dirname(up)); ) {
      if (folders.length + above.size >= MAX_PLACES) {
        isCut = true;
        break;
      }
      above.add((up = dirname(up)));
    }
  }
  for (const folder of above) if (!places.has(folder)) add(folder, false);
  const start = stepTo(steps, top, root);
  if (start !== undefined) start.isRoot = true;

  const shown = ({ folder }: Place) => relative(root, join(folder, NAME)).replaceAll('\\', '/');
  const cut = isCut
    ? [`the project has too many folders to look for a ${NAME} of the repository in all of them. If there is one: deepwatch does not check the files in it, and an install may keep them`]
    : [];
  const unknown = async () => {
    const there = [];
    const isFolder = rememberFolders(top);
    for (const place of places.values()) {
      if ((await isFolder(place.folder)) && (await isThere(join(place.folder, NAME)))) there.push(shown(place));
    }
    if (there.length === 0) return cut;
    return [...cut, `cannot tell whether ${list(there)} came with the repository, because git's list of files is missing, has nothing of this project, or has a form that is not read here. If it did: deepwatch does not check the files in it, and an install may keep them`];
  };
  if (git === undefined) return unknown();

  const found = new Set<Place>();
  const fold = rememberNames();
  let known = false;
  let whole = true;
  try {
    const visit = ({ path }: { path: string }) => {
      let step: Step | undefined = steps;
      // Only as far as a place can be: a path may have thousands of parts.
      for (let at = 0; step !== undefined && at < path.length; ) {
        known ||= step.isRoot === true;
        const end = path.indexOf('/', at);
        const part = fold(path.slice(at, end === -1 ? undefined : end));
        at = end === -1 ? path.length : end + 1;
        if (part === NAME && step.place !== undefined) {
          found.add(step.place);
          const [scope = '', name = ''] = path.slice(at, at + MAX_NAME).split('/', 2);
          if (scope !== '' && !scope.startsWith('.')) step.place.packages.add(scope.startsWith('@') ? `${scope}/${name}` : scope);
        }
        step = step.next.get(part);
      }
    };
    const files = tracked();
    if (files !== undefined) for (const path of files) visit({ path });
    else whole = !readIndex(await readSmall(join(git.folder, 'index')), visit).sparse && known;
  } catch {
    whole = false;
  }
  if (found.size === 0) return whole ? cut : unknown();

  // In the order of the places, whatever the order of the list.
  const listed = [...places.values()].filter((p) => found.has(p)).map((p) => `${shown(p)}${p.packages.size > 0 ? ` (${p.packages.size} package${p.packages.size === 1 ? '' : 's'})` : ''}`);
  // Measured: npm ci empties the folder of the project and of its workspaces, not one above.
  const replaced = lock.installer === 'npm' && [...found].every((p) => p.own);
  return [
    ...cut,
    `${list(listed)} ${listed.length === 1 ? 'is' : 'are'} in the repository: deepwatch checked the versions at the registry, not these files, and an install may keep them. ` +
      `Take ${listed.length === 1 ? 'the folder' : 'the folders'} out of git${replaced ? ', or install with npm ci, which replaces them' : ''}`,
  ];
}

/** The step of a folder, made where it is missing; undefined for one outside of `top`. */
function stepTo(steps: Step, top: string, folder: string): Step | undefined {
  if (!isInside(top, folder)) return undefined;
  let step = steps;
  for (const part of relative(top, folder).split(/[\\/]/).filter((p) => p !== '')) {
    const name = looseName(part);
    let next = step.next.get(name);
    if (next === undefined) step.next.set(name, (next = { next: new Map() }));
    step = next;
  }
  return step;
}

function isInside(top: string, folder: string): boolean {
  const path = relative(top, folder);
  return !isAbsolute(path) && !/^\.\.(?:[\\/]|$)/.test(path);
}

/** The top of the checkout and its git folder, which a worktree and a submodule have elsewhere. */
async function gitFolder(root: string): Promise<{ top: string; folder: string } | undefined> {
  for (let top = root; ; top = dirname(top)) {
    const path = join(top, '.git');
    const is = await stat(path).catch(() => undefined);
    if (is?.isDirectory()) return { top, folder: path };
    if (is !== undefined) {
      const to = is.isFile() && is.size < 10_000 ? /^gitdir: ([^\r\n]+)\r?\n?$/.exec(await readFile(path, 'utf8').catch(() => ''))?.[1] : undefined;
      // One that says nothing: the index is then missing, not the checkout.
      return { top, folder: to === undefined ? path : resolve(top, to) };
    }
    if (dirname(top) === top) return undefined;
  }
}

async function readSmall(path: string): Promise<Buffer> {
  const is = await stat(path);
  if (!is.isFile() || is.size > MAX_INDEX) throw new Error('too large');
  return readFile(path);
}

async function isThere(path: string): Promise<boolean> {
  return lstat(path).then(() => true, () => false);
}

/** Whether a folder is there: nothing is asked about what is below a missing one. */
function rememberFolders(top: string): (folder: string) => Promise<boolean> {
  const known = new Map<string, boolean>();
  return async (folder) => {
    const below = [];
    let at = folder;
    for (; at !== top && isInside(top, at) && !known.has(at); at = dirname(at)) below.push(at);
    let is = known.get(at) ?? true;
    for (const path of below.reverse()) known.set(path, (is &&= await isThere(path)));
    return is;
  };
}

/**
 * The name of a file or folder as a file system may take it: Windows and macOS do not tell
 * capitals from small letters, Windows leaves out dots and spaces at the end, macOS some
 * characters without width. `foldName` in text.ts only leaves out the capitals.
 */
function looseName(name: string): string {
  if (/^[a-z0-9_-]+$/.test(name)) return name;
  const folded = name
    .normalize('NFC')
    .replace(/[\u200c-\u200f\u202a-\u202e\u206a-\u206f\ufeff]/g, '')
    .toUpperCase()
    .toLowerCase();
  let end = folded.length;
  while (end > 0 && (folded[end - 1] === '.' || folded[end - 1] === ' ')) end--;
  return folded.slice(0, end);
}

/** `looseName` that remembers: git's list is sorted, so the same folders come again and again. */
function rememberNames(): (name: string) => string {
  const known = new Map<string, string>();
  return (name) => {
    let folded = known.get(name);
    if (folded === undefined) {
      if (known.size >= 1000) known.clear();
      known.set(name, (folded = looseName(name)));
    }
    return folded;
  };
}

function list(places: readonly string[]): string {
  const more = places.length - 3;
  return places.slice(0, 3).map((p) => clean(p, 80)).join(', ') + (more > 0 ? ` and ${more} more` : '');
}
