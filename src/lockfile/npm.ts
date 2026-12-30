import { InputError } from '../errors.ts';
import { jsonProblem } from '../text.ts';
import type { LockedPackage, PackageSource } from '../types.ts';
import { binCommands } from './bin.ts';
import { PackageCollector, readIntegrity, type DepGraphData, type LockfileData } from './collect.ts';
import { isExactVersion } from './spec.ts';

/** The fields of a `packages` entry that deepwatch reads. */
interface NpmLockEntry {
  name?: unknown;
  version?: unknown;
  resolved?: unknown;
  integrity?: unknown;
  link?: unknown;
  dev?: unknown;
  optional?: unknown;
  devOptional?: unknown;
  hasInstallScript?: unknown;
  inBundle?: unknown;
  bin?: unknown;
  patched?: unknown;
}

const NODE_MODULES = 'node_modules/';
/** Fields of a `packages` entry that hold `{ name: spec }` maps from its package.json. */
const DEP_FIELDS = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'] as const;

/**
 * Parse an npm `package-lock.json` (lockfileVersion 2, 3 or 4) into unique name@version entries.
 *
 * npm 12 writes 4 for a project with patches or manifest extensions. It is 3 with a `patched`
 * record on an entry; what an extension adds to a package stands in its entry as usual.
 *
 * Skipped: the root project (key ""), workspace folders (keys outside node_modules) and
 * `link: true` entries, which are symlinks to those folders. They are local code, not
 * dependencies from the registry.
 */
export function parseNpmLockfile(text: string): LockedPackage[] {
  return readNpmLockfile(text).packages;
}

/** The packages, every copy of each, and the project's dependency specs, from an npm lockfile. */
export function readNpmLockfile(text: string): LockfileData {
  let lock: unknown;
  try {
    lock = JSON.parse(text);
  } catch (err) {
    throw new InputError(`package-lock.json is not valid JSON: ${jsonProblem(err)}`);
  }
  if (!isObject(lock)) {
    throw new InputError('package-lock.json: top level is not an object');
  }

  const version = lock['lockfileVersion'];
  if (version !== 2 && version !== 3 && version !== 4) {
    throw new InputError(
      `package-lock.json: lockfileVersion ${String(version)} is not supported (need 2, 3 or 4; regenerate it with npm 7 or newer)`,
    );
  }
  const packages = lock['packages'];
  if (!isObject(packages)) {
    throw new InputError('package-lock.json: missing "packages" object');
  }

  rejectBackslashes(packages, lock['dependencies']);

  const out = new PackageCollector();
  const graph = npmGraph(packages, out);
  out.graph(graph);
  const bundled = bundledPaths(packages, graph.edges);
  const patched = new Set<string>();
  const linked = new Set(Object.values(packages).flatMap((e) => (isObject(e) && e['link'] === true ? [e['resolved']] : [])));
  for (const [path, raw] of Object.entries(packages)) {
    if (!isObject(raw)) {
      throw new InputError(`package-lock.json: entry "${path}" is not an object`);
    }
    const entry = raw as NpmLockEntry;
    const installedAs = nameFromPath(path);
    if (installedAs === undefined) {
      // A folder is not downloaded. npm left the hash of a package that became a workspace.
      if (entry.resolved !== undefined || (entry.integrity !== undefined && !linked.has(path))) {
        throw new InputError(`package-lock.json: entry "${path}" is a folder of the project, but says where to download it or what its hash is`);
      }
      // The root and workspace folders: the project's own package.json files, repeated. npm ci
      // compares the installed versions with package.json, not these specs.
      out.folder(path);
      for (const field of DEP_FIELDS) out.specsOf(raw[field]);
      continue;
    }
    if (entry.link === true) {
      out.link(installedAs, typeof entry.resolved === 'string' ? entry.resolved : '');
      continue;
    }

    const name = typeof entry.name === 'string' ? entry.name : installedAs;
    if (typeof entry.version !== 'string' || entry.version === '') {
      throw new InputError(`package-lock.json: entry "${path}" has no version`);
    }
    const resolved = typeof entry.resolved === 'string' ? entry.resolved : undefined;
    const integrity = readIntegrity(entry.integrity, `package-lock.json: entry "${path}"`);
    // Without `resolved`, npm fetches `name@version`, and a URL, a range or a tag there is a spec as well.
    if (resolved === undefined && !isExactVersion(entry.version)) {
      throw new InputError(`package-lock.json: entry "${path}" has "${entry.version}" for a version`);
    }
    if (entry.patched !== undefined) {
      const file = isObject(entry.patched) && typeof entry.patched['path'] === 'string' ? entry.patched['path'] : 'no file named';
      patched.add(`${name}@${entry.version} (${file})`);
    }
    const bin = binCommands(name, entry.bin);
    out.add({
      name,
      version: entry.version,
      source: sourceOf(name, entry.version, resolved),
      path,
      dev: entry.dev === true,
      optional: entry.optional === true || entry.devOptional === true,
      hasInstallScript: entry.hasInstallScript === true,
      ...(resolved !== undefined && { resolved }),
      ...(integrity !== undefined && { integrity }),
      ...(entry.inBundle === true && bundled.has(path) && { bundled: true }),
      ...(bin.length > 0 && { bin }),
    });
  }
  return { ...out.data(), patched: [...patched].sort(), installed: (folder, name) => installedPath(packages, folder, name) };
}

/**
 * npm writes `/` in every key, on Windows too, where it would read a backslash as one: an entry
 * is then not what its key looks like. `dependencies` is the copy for npm 6 in lockfileVersion 2.
 */
function rejectBackslashes(packages: Record<string, unknown>, dependencies: unknown): void {
  const maps: unknown[] = [packages, dependencies];
  while (maps.length > 0) {
    const map = maps.pop();
    if (!isObject(map)) continue;
    for (const [key, entry] of Object.entries(map)) {
      if (key.includes('\\')) throw new InputError(`package-lock.json: backslash in the key "${key}", which npm does not write`);
      if (map !== packages && isObject(entry) && isObject(entry['dependencies'])) maps.push(entry['dependencies']);
    }
  }
}

/**
 * The entries that come inside another package's tarball: what its `bundleDependencies` name and
 * what those need, as far as it lies in its folder. npm decides by this list too, and downloads
 * an entry that only says `inBundle`. It also downloads all that the project itself bundles,
 * with everything below it.
 */
function bundledPaths(packages: Record<string, unknown>, edges: ReadonlyMap<string, readonly string[]>): Set<string> {
  const reach = (path: string, list: unknown, inside: string, found: Set<string>) => {
    const queue = (edges.get(path) ?? []).filter((p) => list === true || (Array.isArray(list) && list.includes(nameFromPath(p))));
    for (let next = queue.pop(); next !== undefined; next = queue.pop()) {
      if (!next.startsWith(inside) || found.has(next)) continue;
      found.add(next);
      queue.push(...(edges.get(next) ?? []));
    }
  };
  const lists = Object.entries(packages).map(([path, raw]) => [path, isObject(raw) ? raw['bundleDependencies'] : undefined] as const);
  const byProject = new Set<string>();
  for (const [path, list] of lists) if (nameFromPath(path) === undefined) reach(path, list, '', byProject);
  const found = new Set<string>();
  for (const [path, list] of lists) {
    // npm writes the list of a dependency as one, never as `true`.
    if (nameFromPath(path) === undefined || !Array.isArray(list) || foldersOf(path).some((p) => byProject.has(p))) continue;
    reach(path, list, `${path}/${NODE_MODULES}`, found);
  }
  return found;
}

/** `node_modules/a/node_modules/b` -> itself and `node_modules/a`. */
function foldersOf(path: string): string[] {
  const folders = [path];
  for (let at = path.lastIndexOf(`/${NODE_MODULES}`); at > 0; at = path.lastIndexOf(`/${NODE_MODULES}`, at - 1)) folders.push(path.slice(0, at));
  return folders;
}

/** Where Node finds `name` from `from`: `node_modules/<name>` there, then in each folder above. */
function installedPath(packages: Record<string, unknown>, from: string, name: string): string | undefined {
  let dir = from;
  for (;;) {
    const candidate = `${dir === '' ? '' : `${dir}/`}${NODE_MODULES}${name}`;
    if (Object.hasOwn(packages, candidate)) return candidate;
    if (dir === '') return undefined;
    const at = dir.lastIndexOf(`/${NODE_MODULES}`);
    // Up one level: `a/node_modules/b` -> `a`; `node_modules/a` or a workspace folder -> the root.
    dir = at !== -1 ? dir.slice(0, at) : '';
  }
}

/**
 * The graph by install path, resolved the way Node finds a module. A workspace link points to its
 * folder; the root's and the workspace folders' dependencies are the roots.
 */
function npmGraph(packages: Record<string, unknown>, out: PackageCollector): DepGraphData {
  const edges = new Map<string, string[]>();
  const roots: string[] = [];
  const resolve = (from: string, name: string) => installedPath(packages, from, name);
  for (const [path, raw] of Object.entries(packages)) {
    if (!isObject(raw)) continue;
    if (raw['link'] === true && typeof raw['resolved'] === 'string') {
      edges.set(path, [raw['resolved']]);
      continue;
    }
    const own = nameFromPath(path) === undefined;
    const fields = own ? DEP_FIELDS : DEP_FIELDS.filter((f) => f !== 'devDependencies');
    const deps = fields.flatMap((f) => (isObject(raw[f]) ? Object.keys(raw[f]) : []));
    const found = [...new Set(deps)].flatMap((name) => resolve(path, name) ?? []);
    edges.set(path, found);
    if (!own) continue;
    roots.push(...found);
    for (const field of fields) {
      for (const [name, spec] of Object.entries(isObject(raw[field]) ? raw[field] : {})) {
        out.directEntry(name, spec, resolve(path, name));
      }
    }
  }
  return { roots: [...new Set(roots)], edges };
}

/** `node_modules/a/node_modules/@s/b` -> `@s/b`; undefined for the root and workspace folders. */
function nameFromPath(path: string): string | undefined {
  const at = path.lastIndexOf(NODE_MODULES);
  if (at === -1) return undefined;
  const name = path.slice(at + NODE_MODULES.length);
  return name === '' ? undefined : name;
}

/**
 * Judge the source from `resolved`. A missing `resolved` means the registry: npm leaves it
 * out for registry packages with `omit-lockfile-registry-resolved`, and for bundled ones.
 * Any http(s) URL shaped like a registry tarball (`.../-/<name>-<version>.tgz`) counts as
 * the registry, so private registries and mirrors work too.
 */
function sourceOf(name: string, version: string, resolved: string | undefined): PackageSource {
  if (resolved === undefined) return 'registry';
  if (/^(git\+|git:|github:)/.test(resolved)) return 'git';
  if (resolved.startsWith('file:')) return 'file';
  try {
    const url = new URL(resolved);
    const base = name.slice(name.lastIndexOf('/') + 1);
    if (url.pathname.endsWith(`/-/${base}-${version}.tgz`)) return 'registry';
  } catch {
    // Not a URL; fall through.
  }
  return 'remote';
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
