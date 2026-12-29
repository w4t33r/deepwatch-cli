import { InputError } from '../errors.ts';
import { nodeId, splitNameSpec } from './spec.ts';
import type { YamlValue } from './yaml.ts';

type Obj = { [key: string]: YamlValue };

const GROUPS = ['dependencies', 'devDependencies', 'optionalDependencies'] as const;
const EXACT = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

/**
 * lockfileVersion 13 (pnpm 12) rewritten as version 9, so that one parser and one set of
 * checks read both. What differs in 13:
 * - `projects` replaces `importers`, and a dependency can be its specifier alone when the
 *   version follows from it (`impliedVersion`);
 * - `packages` holds the graph too, with no `snapshots` section and no peer suffixes; an
 *   entry installed with several sets of peers lists them in its own `snapshots`;
 * - the integrity stands beside `resolution`, which is left out for a registry package;
 * - `overrides` and `catalogs` are in `settings`.
 *
 * What pnpm refuses is refused here too (a version that does not follow, a package without
 * integrity, a reference to a missing entry): an entry must not go unread in silence.
 */
export function fromNextFormat(doc: Obj): Obj {
  for (const field of ['importers', 'snapshots']) {
    // pnpm would ignore the section, or read the file as version 9.
    if (Object.hasOwn(doc, field)) fail(`unexpected "${field}" in lockfileVersion 13`);
  }
  const settings = mapping(doc['settings'], 'settings');
  const projects = mapping(doc['projects'], 'projects');
  const written = mapping(doc['packages'], 'packages');
  const catalogs = mapping(settings['catalogs'], 'catalogs');

  const packages: Obj = {};
  const snapshots: Obj = {};
  for (const [key, value] of Object.entries(written)) {
    const info = mapping(value, key);
    if (key.includes('(')) fail(`unexpected peer suffix in "${key}"`);
    // pnpm installs by the key: an entry that says it is another package was edited.
    const own = info['name'];
    if (own !== undefined && own !== splitNameSpec(key)?.name) fail(`"${key}" says it is ${String(own)}`);
    packages[key] = { resolution: resolution(key, info), ...versionOf(key, info) };
    snapshots[key] = edges(key, info, written);
  }

  const implied: Implied = { catalogs, injected: injected(Object.keys(written)), linked: linked(projects) };
  const importers: Obj = {};
  for (const [id, value] of Object.entries(projects)) {
    const project = mapping(value, id);
    const importer: Obj = {};
    // Version 13 has no others. A later pnpm may, and then its packages would count as nobody's.
    const unknown = Object.keys(project).find((k) => /dependencies$/i.test(k) && !(GROUPS as readonly string[]).includes(k));
    if (unknown !== undefined) fail(`unexpected "${unknown}" in project "${id}" of lockfileVersion 13`);
    for (const group of GROUPS) {
      const deps: Obj = {};
      for (const [name, dep] of Object.entries(mapping(project[group], group))) {
        const specifier = isObj(dep) ? dep['specifier'] : dep;
        if (typeof specifier !== 'string') fail(`"${name}" of project "${id}" has no specifier`);
        const version = (isObj(dep) ? dep['version'] : undefined) ?? impliedVersion(name, specifier, implied);
        if (typeof version !== 'string') fail(`cannot tell the version of "${name}" (${specifier}) of project "${id}"`);
        deps[name] = { specifier, version: target(name, version, written, `project "${id}"`) ?? version };
      }
      importer[group] = deps;
    }
    importers[id] = importer;
  }
  return { importers, packages, snapshots, catalogs: withSpecifiers(catalogs), overrides: mapping(settings['overrides'], 'overrides') };
}

/** The resolution with its integrity; for a registry package or a folder, the one its key implies. */
function resolution(key: string, info: Obj): Obj {
  const own = mapping(info['resolution'], `resolution of ${key}`);
  const beside = info['integrity'];
  if (beside !== undefined && typeof beside !== 'string') fail(`the integrity of "${key}" is not text`);
  if (beside !== undefined && (own['integrity'] ?? beside) !== beside) fail(`two different integrities for "${key}"`);
  const out: Obj = { ...own, ...(beside !== undefined && { integrity: beside }) };
  if (Object.keys(out).length > 0) {
    if (Object.keys(own).length === 0 && splitNameSpec(key)?.spec.startsWith('crate:')) out['type'] = 'crate';
    return out;
  }
  const folder = splitNameSpec(key)?.spec;
  if (!folder?.startsWith('file:')) fail(`"${key}" has neither a resolution nor an integrity`);
  return { type: 'directory', directory: folder.slice('file:'.length) };
}

/** The version of a package whose key has none, such as a URL. */
function versionOf(key: string, info: Obj): Obj {
  const version = info['version'];
  const spec = splitNameSpec(key)?.spec;
  if (version === undefined) return {};
  if (spec !== undefined && EXACT.test(spec) && version !== spec) fail(`"${key}" says it is version ${String(version)}`);
  return { version };
}

/** What an entry depends on, over all of its snapshots: chosen dependencies and bound peers. */
function edges(key: string, info: Obj, packages: Obj): Obj {
  const list = info['snapshots'] ?? [];
  if (!Array.isArray(list)) fail(`the snapshots of "${key}" are not a list`);
  const dependencies: Obj = {};
  const optionalDependencies: Obj = {};
  for (const part of [info, ...list.map((s) => mapping(s, `snapshot of ${key}`))]) {
    for (const [field, into] of [
      ['dependencies', dependencies],
      ['optionalDependencies', optionalDependencies],
      ['peerDependencies', dependencies],
    ] as const) {
      for (const [name, dep] of Object.entries(mapping(part[field], `${field} of ${key}`))) {
        // A peer as text is the range it accepts; `below` marks a peer of a package further down.
        const isPeer = field === 'peerDependencies';
        if (isPeer && (!isObj(dep) || dep['below'] === true)) continue;
        const ref = isObj(dep) ? dep['version'] : dep;
        if (ref === undefined && isObj(dep) && (isPeer || dep['specifier'] !== undefined)) continue;
        if (typeof ref !== 'string') fail(`cannot read "${name}" in ${field} of "${key}"`);
        const node = target(name, ref, packages, `"${key}"`);
        // By its key: snapshots of one package may have different versions of a dependency.
        if (node !== undefined) into[node] = node;
      }
    }
  }
  return { dependencies, optionalDependencies };
}

/** The key in `packages` that a reference names; undefined for a link to a workspace folder. */
function target(name: string, ref: string, packages: Obj, from: string): string | undefined {
  const node = nodeId(name, ref);
  if (node === undefined) return undefined;
  // pnpm spells the runtimes it installs both ways.
  const other = node.includes('@runtime:') ? node.replace('@runtime:', '@tool:') : node.replace('@tool:', '@runtime:');
  const found = [node, other].find((n) => Object.hasOwn(packages, n));
  return found ?? fail(`${from} depends on "${node}", which has no packages entry`);
}

interface Implied {
  catalogs: Obj;
  /** Workspace packages copied into node_modules: name -> path. */
  injected: Map<string, string | undefined>;
  /** Names of the projects others link to. */
  linked: Set<string>;
}

/** The version pnpm derives from a specifier written alone, or undefined when none follows. */
function impliedVersion(name: string, specifier: string, implied: Implied): string | undefined {
  if (specifier.startsWith('workspace:')) {
    const named = splitNameSpec(specifier.slice('workspace:'.length))?.name ?? name;
    const path = implied.injected.get(named);
    // Both, or neither: pnpm cannot tell either.
    if ((path !== undefined) === implied.linked.has(named)) return undefined;
    return path === undefined ? `link:${named}` : `${named}@file:${path}`;
  }
  if (specifier.startsWith('catalog:')) {
    const catalog = implied.catalogs[specifier.slice('catalog:'.length) || 'default'];
    const entry = isObj(catalog) ? catalog[name] : undefined;
    const wanted = isObj(entry) ? entry['specifier'] : entry;
    if (typeof wanted !== 'string') return undefined;
    const version = isObj(entry) ? entry['version'] : exactVersion(wanted);
    if (typeof version !== 'string') return undefined;
    const alias = wanted.startsWith('npm:') ? wanted.slice('npm:'.length) : undefined;
    return alias === undefined ? version : `${splitNameSpec(alias)?.name ?? alias}@${version}`;
  }
  if (exactVersion(specifier) === undefined) return undefined;
  return specifier.startsWith('npm:') ? specifier.slice('npm:'.length) : specifier;
}

/** The version in an exact specifier (`1.2.3`, `npm:name@1.2.3`) or one with a scheme (a URL, a path). */
function exactVersion(specifier: string): string | undefined {
  const version = specifier.startsWith('npm:') ? splitNameSpec(specifier.slice('npm:'.length))?.spec : specifier;
  return version !== undefined && (version.includes(':') || EXACT.test(version)) ? version : undefined;
}

/** A name with several folders gets undefined: its path does not follow from the name. */
function injected(keys: readonly string[]): Map<string, string | undefined> {
  const out = new Map<string, string | undefined>();
  for (const key of keys) {
    const at = splitNameSpec(key);
    if (at?.spec.startsWith('file:')) out.set(at.name, out.has(at.name) ? undefined : at.spec.slice('file:'.length));
  }
  return out;
}

function linked(projects: Obj): Set<string> {
  const names = Object.values(projects).flatMap((p) => (isObj(p) && typeof p['name'] === 'string' ? [p['name']] : []));
  return new Set(names.filter((n) => names.indexOf(n) === names.lastIndexOf(n)));
}

/** Catalog entries written as a specifier alone, as `{ specifier }`. */
function withSpecifiers(catalogs: Obj): Obj {
  const entries = (catalog: YamlValue) =>
    Object.entries(mapping(catalog, 'catalog')).map(([n, e]) => [n, typeof e === 'string' ? { specifier: e } : e]);
  return Object.fromEntries(Object.entries(catalogs).map(([name, c]) => [name, Object.fromEntries(entries(c))]));
}

function mapping(value: YamlValue | undefined, what: string): Obj {
  if (value === undefined) return {};
  return isObj(value) ? value : fail(`"${what}" is not a mapping`);
}

function isObj(value: YamlValue | undefined): value is Obj {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function fail(message: string): never {
  throw new InputError(`pnpm-lock.yaml: ${message}`);
}
