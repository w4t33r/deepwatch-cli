import { InputError } from '../errors.ts';
import type { LockedPackage, PackageSource } from '../types.ts';
import { PackageCollector, readIntegrity, type LockfileData } from './collect.ts';
import { classify } from './graph.ts';
import { parseJson } from './json.ts';
import { fromNextFormat } from './pnpm-next.ts';
import { isExactVersion, nodeId, splitNameSpec, stripPeers, tarballPath, webUrl, withoutUserInfo } from './spec.ts';
import { DOCUMENT_MARKER, parseYamlDocuments, type YamlValue } from './yaml.ts';

type Obj = { [key: string]: YamlValue };

/**
 * Parse `pnpm-lock.yaml`: lockfileVersion 13 (pnpm 12), 9 (pnpm 9 to 11) and 6 (pnpm 8).
 *
 * v9 does not mark dev or optional per package, so both are derived by walking the
 * graph from the importers through `snapshots`. v6 records `dev` and `optional` on each
 * package (`dev` absent means both dev and prod). Workspace links are local code and
 * are skipped. `requiresBuild` is not read as an install script: pnpm 8 also sets it on
 * every platform-specific optional binary; the registry check looks at real scripts.
 *
 * pnpm 11 and later may put two documents in the file: first the "env" lockfile with
 * pnpm itself (`packageManagerDependencies`) and `configDependencies`, then the
 * project's. Both are scanned: CI downloads and runs the env packages first of all.
 * pnpm 12 writes the second one as JSON, in another shape (`pnpm-next.ts`).
 */
export function parsePnpmLockfile(text: string): LockedPackage[] {
  return readPnpmLockfile(text).packages;
}

/** The packages, every copy of each, and the project's dependency specs, from a pnpm lockfile. */
export function readPnpmLockfile(text: string): LockfileData {
  const docs = documents(text);
  if (docs.length === 0) throw new InputError('pnpm-lock.yaml is empty');
  if (docs.length > 2) throw new InputError(`pnpm-lock.yaml: expected at most two documents, found ${docs.length}`);
  const out = new PackageCollector();
  for (const [i, read] of docs.entries()) {
    if (!isObj(read)) throw new InputError('pnpm-lock.yaml: top level is not a mapping');
    const version = String(read['lockfileVersion'] ?? '');
    // As pnpm reads it: `13abc` is no version to it.
    const major = /^\d+(?:\.\d+)?$/.test(version) ? Number.parseInt(version, 10) : undefined;
    const doc = major === 13 ? fromNextFormat(read) : read;
    // pnpm would read another section than this parser does.
    if (major !== 13 && Object.hasOwn(read, 'projects')) {
      throw new InputError(`pnpm-lock.yaml: unexpected "projects" in lockfileVersion ${version}`);
    }
    if (major === 9 || major === 13) parseV9(doc, out);
    else if (major === 6) parseV6(doc, out);
    else {
      throw new InputError(
        `pnpm-lock.yaml: lockfileVersion "${version}" is not supported (need 6.x, 9.x or 13.x; regenerate it with pnpm 8 or newer)`,
      );
    }
    collectSpecs(doc, out);
    if (i === 0 && hasEnvDocument(text)) configDependencies(doc, out);
  }
  return out.data();
}

/** The documents of the file, each in YAML or JSON. Blank lines keep the line numbers of errors. */
function documents(text: string): YamlValue[] {
  const lines = text.split('\n');
  const docs: YamlValue[] = [];
  let start = 0;
  for (let i = 0; i <= lines.length; i++) {
    if (i < lines.length && !DOCUMENT_MARKER.test(lines[i] as string)) continue;
    const body = lines.slice(start, i).join('\n');
    const padded = '\n'.repeat(start) + body;
    if (body.trimStart().startsWith('{')) docs.push(parseJson(padded, 'pnpm-lock.yaml'));
    else docs.push(...parseYamlDocuments(padded, 'pnpm-lock.yaml'));
    start = i + 1;
  }
  return docs;
}

const IMPORTER_FIELDS = [
  'dependencies',
  'devDependencies',
  'optionalDependencies',
  'configDependencies',
  'packageManagerDependencies',
] as const;

/**
 * The project's dependency specs: each importer's `specifier` (v6 keeps a single project's
 * at the top level) and the overrides. The dependency maps of `snapshots` and `packages`
 * nothing else records, so they are not read.
 */
function collectSpecs(doc: Obj, out: PackageCollector): void {
  const importers = isObj(doc['importers']) ? Object.values(doc['importers']) : [];
  for (const folder of Object.keys(isObj(doc['importers']) ? doc['importers'] : {})) out.folder(folder);
  for (const spec of Object.values(isObj(doc['overrides']) ? doc['overrides'] : {})) out.spec(spec);
  for (const importer of [doc, ...importers]) {
    if (!isObj(importer)) continue;
    const specifiers = importer['specifiers'];
    for (const field of IMPORTER_FIELDS) {
      const deps = importer[field];
      if (!isObj(deps)) continue;
      for (const [name, dep] of Object.entries(deps)) {
        // Not `version`: pnpm does not check it, so an edited lockfile can say anything there.
        const written = isObj(dep) ? dep['specifier'] : isObj(specifiers) ? specifiers[name] : undefined;
        const spec = catalogSpec(doc, name, written);
        out.spec(spec);
        out.direct(name, spec);
        const ref = isObj(dep) ? dep['version'] : dep;
        const node = typeof ref === 'string' ? nodeId(name, ref.replace(/^\//, '')) : undefined;
        out.directEntry(name, spec, node === undefined ? undefined : stripPeers(node));
      }
    }
  }
}

/**
 * Whether pnpm 11 reads the first document as its "env" lockfile: the file has to begin with a
 * bare `---`, and another one ends it. Elsewhere it does not look for `configDependencies`.
 */
function hasEnvDocument(text: string): boolean {
  const lines = text.replace(/^\uFEFF/, '').replaceAll('\r\n', '\n');
  const end = lines.indexOf('\n---\n', 4);
  return lines.startsWith('---\n') && end !== -1 && documents(lines.slice(4, end)).length === 1;
}

/** Those that pnpm has in the root project of its env lockfile. */
function configDependencies(doc: Obj, out: PackageCollector): void {
  const root = isObj(doc['importers']) ? doc['importers']['.'] : undefined;
  const deps = isObj(root) ? root['configDependencies'] : undefined;
  const packages = isObj(doc['packages']) ? doc['packages'] : {};
  for (const [name, dep] of Object.entries(isObj(deps) ? deps : {})) {
    if (!isObj(dep) || typeof dep['specifier'] !== 'string') continue;
    if (Object.hasOwn(packages, `${name}@${String(dep['version'])}`)) out.configDependency(name, dep['specifier']);
  }
}

/** The spec behind `catalog:` or `catalog:<name>`, which the lockfile's catalogs repeat. */
function catalogSpec(doc: Obj, name: string, spec: YamlValue | undefined): YamlValue | undefined {
  if (typeof spec !== 'string' || !spec.startsWith('catalog:')) return spec;
  const catalogs = isObj(doc['catalogs']) ? doc['catalogs'] : {};
  const catalog = catalogs[spec.slice('catalog:'.length).trim() || 'default'];
  const entry = isObj(catalog) ? catalog[name] : undefined;
  return isObj(entry) ? entry['specifier'] : spec;
}

function parseV9(doc: Obj, out: PackageCollector): void {
  const packages = obj(doc['packages'], 'packages');
  const snapshots = obj(doc['snapshots'], 'snapshots');
  const importers = obj(doc['importers'], 'importers');
  rejectUnread(doc, packages, snapshots);

  const roots = { prod: [] as string[], dev: [] as string[], optional: [] as string[] };
  for (const importer of Object.values(importers)) {
    if (!isObj(importer)) continue;
    const add = (field: string, into: string[]) => {
      const deps = isObj(importer[field]) ? importer[field] : {};
      for (const [name, dep] of Object.entries(deps)) {
        const ref = isObj(dep) ? dep['version'] : dep;
        const node = typeof ref === 'string' ? nodeId(name, ref) : undefined;
        if (node) into.push(node);
      }
    };
    add('dependencies', roots.prod);
    add('configDependencies', roots.prod);
    add('packageManagerDependencies', roots.prod);
    add('devDependencies', roots.dev);
    add('optionalDependencies', roots.optional);
  }
  const edges = (node: string) => {
    const snap = snapshots[node];
    const pick = (field: string) =>
      isObj(snap) && isObj(snap[field])
        ? Object.entries(snap[field]).flatMap(([n, v]) => {
            const id = typeof v === 'string' ? nodeId(n, v) : undefined;
            return id ? [id] : [];
          })
        : [];
    return { deps: pick('dependencies'), optional: pick('optionalDependencies') };
  };

  const nodes = Object.keys(snapshots);
  const reach = classify({ roots, edges }, nodes);
  // Entries are keyed without peer suffixes: so is the graph.
  const graphEdges = new Map<string, string[]>();
  for (const node of nodes) {
    const e = edges(node);
    const key = stripPeers(node);
    graphEdges.set(key, [...new Set([...(graphEdges.get(key) ?? []), ...[...e.deps, ...e.optional].map(stripPeers)])]);
  }
  out.graph({
    roots: [...new Set([...roots.prod, ...roots.dev, ...roots.optional].map(stripPeers))],
    edges: graphEdges,
  });
  for (const node of nodes) {
    const key = stripPeers(node);
    const info = packages[key];
    if (!isObj(info)) throw new InputError(`pnpm-lock.yaml: snapshot "${node}" has no packages entry`);
    const r = reach.get(node) ?? { dev: false, optional: false };
    addPackage(out, key, info, r.dev, r.optional);
  }
}

/**
 * pnpm writes every package twice, in `packages` and in `snapshots`, and whatever the project
 * depends on is there. Where one is missing nothing here would look at it, and what pnpm makes of
 * it depends on its version and on the kind of dependency.
 */
function rejectUnread(doc: Obj, packages: Obj, snapshots: Obj): void {
  const listed = new Set(Object.keys(snapshots).map(stripPeers));
  for (const key of Object.keys(packages)) {
    if (!listed.has(key)) throw new InputError(`pnpm-lock.yaml: package "${key}" has no snapshots entry`);
  }
  rejectMissing(doc, snapshots, (name, ref) => {
    const node = nodeId(name, ref);
    return node === undefined || Object.hasOwn(snapshots, node);
  });
}

/** Refuse a dependency of the project or of one of `nodes` that has no entry. */
function rejectMissing(doc: Obj, nodes: Obj, isFound: (name: string, ref: string) => boolean): void {
  const linked = new Set<string>();
  const check = (of: string, owner: Obj, fields: readonly string[], isProject: boolean) => {
    for (const field of fields) {
      for (const [name, dep] of Object.entries(obj(owner[field], `${field} of ${of}`))) {
        const ref = isObj(dep) ? dep['version'] : dep;
        if (typeof ref !== 'string') throw new InputError(`pnpm-lock.yaml: "${name}" in ${field} of ${of} has no version`);
        if (isProject && ref.startsWith('link:')) linked.add(name);
        // A peer that a workspace package provides is written with its version, though it is no entry.
        if (isFound(name, ref) || (!isProject && linked.has(name))) continue;
        throw new InputError(`pnpm-lock.yaml: ${of} depends on "${name}" ${ref}, which has no entry`);
      }
    }
  };
  check('the project', doc, IMPORTER_FIELDS, true);
  for (const [id, importer] of Object.entries(obj(doc['importers'], 'importers'))) {
    check(`project "${id}"`, obj(importer, `project "${id}"`), IMPORTER_FIELDS, true);
  }
  for (const [key, node] of Object.entries(nodes)) {
    check(`"${key}"`, obj(node, key), ['dependencies', 'optionalDependencies'], false);
  }
}

function parseV6(doc: Obj, out: PackageCollector): void {
  const packages = obj(doc['packages'], 'packages');
  // A repository or a folder has its address alone for a key.
  rejectMissing(doc, packages, (name, ref) => {
    const node = nodeId(name, ref.replace(/^\//, ''));
    return node === undefined || [`/${node}`, node, ref].some((key) => Object.hasOwn(packages, key));
  });
  const ref = (name: string, dep: YamlValue | undefined) => {
    const v = isObj(dep) ? dep['version'] : dep;
    const id = typeof v === 'string' ? nodeId(name, v.replace(/^\//, '')) : undefined;
    return id === undefined ? undefined : stripPeers(id);
  };
  const graphEdges = new Map<string, string[]>();
  for (const [key, info] of Object.entries(packages)) {
    if (!isObj(info)) throw new InputError(`pnpm-lock.yaml: package "${key}" is not a mapping`);
    const deps = [info['dependencies'], info['optionalDependencies']].flatMap((d) =>
      isObj(d) ? Object.entries(d).flatMap(([n, v]) => ref(n, v) ?? []) : [],
    );
    graphEdges.set(stripPeers(key.replace(/^\//, '')), deps);
  }
  const roots: string[] = [];
  const importers = isObj(doc['importers']) ? Object.values(doc['importers']) : [];
  for (const importer of [doc, ...importers]) {
    if (!isObj(importer)) continue;
    for (const field of IMPORTER_FIELDS) {
      const deps = importer[field];
      if (!isObj(deps)) continue;
      for (const [n, v] of Object.entries(deps)) {
        const node = ref(n, v);
        if (node !== undefined) roots.push(node);
      }
    }
  }
  out.graph({ roots: [...new Set(roots)], edges: graphEdges });
  for (const [key, info] of Object.entries(packages) as Array<[string, Obj]>) {
    addPackage(out, stripPeers(key.replace(/^\//, '')), info, info['dev'] === true, info['optional'] === true);
  }
}

function addPackage(out: PackageCollector, key: string, info: Obj, dev: boolean, optional: boolean): void {
  const resolution = isObj(info['resolution']) ? info['resolution'] : {};
  const fromKey = splitNameSpec(key);
  const name = typeof info['name'] === 'string' ? info['name'] : fromKey?.name;
  const version = typeof info['version'] === 'string' ? info['version'] : fromKey?.spec;
  if (!name || !version) throw new InputError(`pnpm-lock.yaml: cannot tell name and version of "${key}"`);
  // `is-odd@work:3.0.1`: from the registry that pnpm-workspace.yaml calls `work`.
  const prefix = /^(?!(?:runtime|tool|crate):)([^:/]+):\d+\.\d+\.\d+/.exec(fromKey?.spec ?? '')?.[1];
  if (prefix !== undefined) {
    throw new InputError(`pnpm-lock.yaml: "${key}" comes from the registry with the prefix "${prefix}" in pnpm-workspace.yaml, which is not supported`);
  }
  const integrity = readIntegrity(resolution['integrity'], `pnpm-lock.yaml: package "${key}"`);
  // pnpm takes an empty one for none.
  const tarball = typeof resolution['tarball'] === 'string' && resolution['tarball'] !== '' ? resolution['tarball'] : undefined;
  const type = resolution['type'];
  const crate = type === 'crate' && fromKey?.spec.startsWith('crate:') === true;
  if (type !== undefined && !crate && (tarball !== undefined || !TYPES.has(String(type)))) {
    throw new InputError(`pnpm-lock.yaml: cannot tell what the resolution of "${key}" fetches`);
  }
  const binary = type === 'binary' || type === 'variations';
  // pnpm writes `name` and `version` only where the key has no version (a URL, a folder, a
  // runtime) and the resolution says what to fetch. Otherwise it installs by the key.
  const located = binary || crate || tarball !== undefined || ['repo', 'directory'].some((f) => typeof resolution[f] === 'string');
  if (!located || (fromKey && !/[:/]/.test(fromKey.spec))) {
    if (!fromKey || !isExactVersion(fromKey.spec)) throw new InputError(`pnpm-lock.yaml: package "${key}" has no exact version`);
    if (name !== fromKey.name || version !== fromKey.spec) {
      throw new InputError(`pnpm-lock.yaml: package "${key}" says it is ${name}@${version}`);
    }
  }
  if (binary) {
    const other = foreignDownload(resolution, key);
    out.add({ name, version, source: 'remote', path: key, dev, optional, runtime: other === undefined, ...(other !== undefined && { resolved: other }) });
    return;
  }
  if (crate) {
    // Built from crates.io, which nothing here asks: fine only where the project wants a crate.
    out.add({ name, version, source: 'remote', path: key, dev, optional, resolved: fromKey.spec, ...(integrity !== undefined && { integrity }) });
    return;
  }
  // Without a tarball only the `type` makes it a folder or a repository, and an exact version
  // in the key makes it neither: pnpm takes it from the registry, whatever else stands there.
  const other = ['tarball', 'gitHosted', 'repo', 'directory', 'type'].filter((f) => resolution[f] !== undefined && resolution[f] !== false);
  const isTyped = (type === 'git' && typeof resolution['repo'] === 'string') || (type === 'directory' && typeof resolution['directory'] === 'string');
  const odd = tarball === undefined && other.length > 0 && (!isTyped || (fromKey !== undefined && isExactVersion(fromKey.spec)));
  if (odd) {
    const shown = (value: YamlValue | undefined) => JSON.stringify(value, (_, v: unknown) => (typeof v === 'string' ? withoutUserInfo(v) : v));
    const oddSource = other.map((f) => `${f}: ${shown(resolution[f])}`).join(', ');
    out.add({ name, version, source: 'registry', path: key, dev, optional, oddSource, ...(integrity !== undefined && { integrity }) });
    return;
  }
  const source = sourceOf(resolution, tarball, name, version);
  // pnpm never writes a path without `file:`, and would take it from the registry, whatever it starts with.
  const isJoined = tarball !== undefined && source !== 'registry' && !tarball.startsWith('file:') && webUrl(tarball) === undefined;
  out.add({
    name,
    version,
    source,
    path: key,
    dev,
    optional,
    ...(tarball && { resolved: tarball }),
    ...(isJoined && { oddSource: `tarball: ${withoutUserInfo(tarball)}` }),
    ...(!tarball && typeof resolution['repo'] === 'string' && { resolved: resolution['repo'] }),
    ...(integrity !== undefined && { integrity }),
  });
}

/** The `type` of a resolution, where it has one. */
const TYPES: ReadonlySet<string> = new Set(['git', 'directory', 'binary', 'variations']);

function sourceOf(resolution: Obj, tarball: string | undefined, name: string, version: string): PackageSource {
  if (resolution['gitHosted'] === true || resolution['type'] === 'git' || typeof resolution['repo'] === 'string') {
    return 'git';
  }
  // pnpm fetches the tarball when an entry has both.
  if (tarball === undefined) return typeof resolution['directory'] === 'string' ? 'file' : 'registry';
  // A file of any name is unpacked as a tarball: only one that looks like it is judged as such.
  if (tarball.startsWith('file:')) return tarballPath(tarball) === undefined ? 'remote' : 'file';
  if (/^https:\/\/codeload\.github\.com\//.test(tarball)) return 'git';
  const base = name.slice(name.lastIndexOf('/') + 1);
  return tarball.endsWith(`/-/${base}-${version}.tgz`) ? 'registry' : 'remote';
}

/** Apart from its address, which the contents check looks for: malware fetches Bun to run in. */
const BUN = 'oven-sh/bun';
/**
 * Where pnpm downloads the runtimes of `devEngines.runtime` from, by the name in their key
 * (`node@runtime:24.0.0`, also written `node@tool:24.0.0`).
 */
const RUNTIMES: Record<string, (version: string) => string[]> = {
  // The channels of prereleases; Alpine's builds are on the second host.
  node: (v) =>
    (v.includes('-') ? ['rc', 'nightly', 'test', 'v8-canary'] : ['release']).flatMap((channel) =>
      ['nodejs.org', 'unofficial-builds.nodejs.org'].map((host) => `https://${host}/download/${channel}/v${v}/`),
    ),
  bun: (v) => [`https://github.com/${BUN}/releases/download/bun-v${v}/`],
  deno: (v) => [`https://github.com/denoland/deno/releases/download/v${v}/`],
};
const RUNTIME_KEY = /^(node|deno|bun)@(?:runtime|tool):(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$/;

/**
 * For a `binary` resolution, or the one of each platform in `variations`: the first URL that
 * is not the official download of the runtime version in the key, so that the lockfile check
 * reports it. The key says what pnpm installs; anything but a runtime has no official place.
 */
function foreignDownload(resolution: Obj, key: string): string | undefined {
  const { type, variants } = resolution;
  const parts = type === 'binary' ? [resolution] : Array.isArray(variants) ? variants.map((v) => isObj(v) && v['resolution']) : [];
  const urls = parts.flatMap((part) => {
    const found = isObj(part || null) ? [(part as Obj)['url'], (part as Obj)['tarball']].filter((u) => typeof u === 'string') : [];
    if (found.length === 0) throw new InputError(`pnpm-lock.yaml: package "${key}" has a download without a URL`);
    return found;
  });
  if (urls.length === 0) throw new InputError(`pnpm-lock.yaml: package "${key}" has no URL to fetch`);
  const [, name, version] = RUNTIME_KEY.exec(key) ?? [];
  const official = name && version ? (RUNTIMES[name] as (v: string) => string[])(version) : [];
  return urls.find((url) => !official.some((base) => URL.canParse(url) && new URL(url).href.startsWith(base)));
}

function obj(value: YamlValue | undefined, field: string): Obj {
  if (value === null || value === undefined) return {};
  if (!isObj(value)) throw new InputError(`pnpm-lock.yaml: "${field}" is not a mapping`);
  return value;
}

function isObj(value: YamlValue | undefined): value is Obj {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

