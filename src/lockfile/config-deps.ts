import { dirname, join, resolve } from 'node:path';

import { InputError } from '../errors.ts';
import { isOnDisk, readFile } from '../files.ts';
import { clean } from '../text.ts';
import { PackageCollector, readIntegrity, type Entry } from './collect.ts';
import type { ParsedLockfile } from './index.ts';
import { isExactVersion } from './spec.ts';
import { parseYaml } from './yaml.ts';

const SETTING = 'configDependencies';

/**
 * A pnpm lockfile with the `configDependencies` that only the settings name: pnpm 10 downloads
 * them before anything else, runs their pnpmfile, and does not write them into the lockfile
 * (pnpm 11 does). They are added as packages of the project, so every check sees them.
 *
 * Measured: pnpm 9 has no such setting. pnpm 10 refuses a version without a hash, and reads the
 * setting from package.json5 and package.yaml too. pnpm 11 reads only pnpm-workspace.yaml, and
 * installs a version, range or tag without a hash when the lockfile is not frozen.
 */
export async function withConfigDependencies(lockfile: string, lock: ParsedLockfile): Promise<ParsedLockfile> {
  if (lock.installer !== 'pnpm') return lock;
  const found = await configDependencies(resolve(dirname(lockfile)), lock.configDependencies ?? new Map());
  const isListed = (e: Entry) =>
    lock.entries.some((own) => own.name === e.name && own.version === e.version && own.integrity === e.integrity && e.resolved === undefined);
  const added = found.filter((e) => !isListed(e));
  if (added.length === 0) return lock;

  const all = new PackageCollector();
  for (const e of [...lock.entries, ...added]) all.add(e);
  const { packages, entries } = all.data();
  return {
    ...lock,
    packages,
    entries,
    directNames: new Set([...lock.directNames, ...added.map((e) => e.name)]),
    ...(lock.graph && { graph: { ...lock.graph, roots: [...lock.graph.roots, ...added.map((e) => e.path)] } }),
  };
}

/**
 * What pnpm finds: in the nearest pnpm-workspace.yaml, and under `pnpm` in the manifest there or of
 * the project. Without those that the lockfile has for the same spec (`locked`).
 */
async function configDependencies(root: string, locked: ReadonlyMap<string, string>): Promise<Entry[]> {
  const entries: Entry[] = [];
  const add = (deps: unknown, file: string) => {
    if (deps === undefined || deps === null) return;
    if (!isObject(deps)) throw unreadable(file, 'is not a mapping');
    for (const [name, value] of Object.entries(deps)) {
      const { integrity: spec, tarball } = isObject(value) ? value : { integrity: value, tarball: undefined };
      if (typeof spec !== 'string' || (tarball !== undefined && typeof tarball !== 'string')) {
        throw unreadable(file, `has no version for ${clean(name, 60)}`);
      }
      // As pnpm splits it: a version with build data is refused there.
      const at = spec.indexOf('+');
      const version = at < 0 ? spec : spec.slice(0, at);
      if (at < 0 && locked.get(name) === spec) continue;
      if (!isExactVersion(version)) throw unreadable(file, `has no exact version for ${clean(name, 60)}, and the lockfile has none for it`);
      const integrity = at < 0 ? undefined : readIntegrity(spec.slice(at + 1), `${file}: ${clean(name, 60)} in ${SETTING}`);
      entries.push({
        name, version, source: 'registry', path: `${SETTING}/${name}`, dev: false, optional: false,
        ...(integrity !== undefined && { integrity }),
        // Without the check of the registry's address this would be a way around the lockfile.
        ...(tarball !== undefined && { resolved: tarball }),
      });
    }
  };

  let workspace: string | undefined;
  for (let folder = root; workspace === undefined; folder = dirname(folder)) {
    const text = await readOptional(join(folder, 'pnpm-workspace.yaml'));
    if (text !== undefined) {
      workspace = folder;
      // Other settings may use YAML that is refused here; a backslash can spell the name.
      if (/configDependencies|\\|\0/.test(text)) add(member(parseYaml(text, 'pnpm-workspace.yaml'), SETTING), 'pnpm-workspace.yaml');
    }
    // Above a repository that is not on this disk there is nothing to know.
    if (folder === dirname(folder) || !isOnDisk()) break;
  }
  for (const folder of new Set([root, workspace ?? root])) {
    const [file, text] = await manifestOf(folder);
    if (text === undefined) continue;
    if (file === 'package.json5') {
      if (namesSetting(text)) throw unreadable(file, 'is not read in JSON5');
    } else if (file === 'package.yaml') {
      if (/configDependencies|\\|\0/.test(text)) add(member(member(parseYaml(text, file), 'pnpm'), SETTING), file);
    } else {
      // One that is no JSON is reported by those who need it; pnpm stops at it.
      add(member(member(parseJson(text), 'pnpm'), SETTING), file);
    }
  }
  return entries;
}

/** The first of the three files that pnpm takes for the manifest of a folder. */
async function manifestOf(folder: string): Promise<[string, string | undefined]> {
  for (const file of ['package.json', 'package.json5', 'package.yaml']) {
    const text = await readOptional(join(folder, file));
    if (text !== undefined) return [file, text];
  }
  return ['package.json', undefined];
}

/** Whether JSON5 text can have the setting: any letter of a name may be written as an escape. */
function namesSetting(text: string): boolean {
  const plain = text.replace(/\\(?:u([\da-f]{4})|x([\da-f]{2})|(?:\r\n|[\n\r\u2028\u2029])|([^]))/gi, (_, u?: string, x?: string, other?: string) =>
    u ?? x ? String.fromCharCode(Number.parseInt((u ?? x) as string, 16)) : (other ?? ''));
  return plain.includes(SETTING);
}

function unreadable(file: string, problem: string): InputError {
  return new InputError(`${file}: "${SETTING}" ${problem}; deepwatch cannot tell what pnpm installs first`);
}

async function readOptional(path: string): Promise<string | undefined> {
  try {
    return await readFile(path, 'utf8');
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return undefined;
    throw new InputError(`cannot read ${path}: ${(err as NodeJS.ErrnoException).code ?? 'unknown error'}`);
  }
}

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text.replace(/^\uFEFF/, ''));
  } catch {
    return undefined;
  }
}

function member(value: unknown, name: string): unknown {
  return isObject(value) && Object.hasOwn(value, name) ? value[name] : undefined;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
