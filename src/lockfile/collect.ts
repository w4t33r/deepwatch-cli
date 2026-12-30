import { InputError } from '../errors.ts';
import { clean } from '../text.ts';
import type { LockedPackage, PackageSource } from '../types.ts';
import { isPackageName, realName, withoutUserInfo } from './spec.ts';

/** What a file of the project says about where packages come from (`registries.ts` decides). */
export interface RegistryRule {
  /** Lower case, e.g. `@corp`; without it, every package that no other rule names. */
  scope?: string;
  /** Base URL; undefined for one that cannot be told, such as a variable that is not set. */
  base?: string;
  /** The project's file that names it. */
  file: string;
  /**
   * `confirmed`: named outside the project too; with a scope, that scope may come from it.
   * `scope`: only this scope may come from it, and only the project says so.
   * `none`: not trusted, whatever comes from it.
   */
  trust: 'confirmed' | 'scope' | 'none';
}

/** `sha512-<base64>`, with or without options (`?...`). */
const HASH = /^(?:sha512|sha384|sha256|sha1|md5)-[A-Za-z0-9+/]+={0,2}(?:\?\S*)?$/;

/**
 * The integrity an entry records, or undefined when it has none. Installers skip a hash they
 * cannot read, and with no other they install unverified: one that holds nothing to compare
 * with is an error. `where` names the entry.
 */
export function readIntegrity(value: unknown, where: string): string | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== 'string' || !value.trim().split(/\s+/).some((h) => HASH.test(h))) {
    throw new InputError(`${where} has an integrity that is no hash`);
  }
  return value;
}

export interface Entry {
  name: string;
  version: string;
  source: PackageSource;
  /** Where the package sits: an install path or the lockfile key. */
  path: string;
  /** Without the credentials the lockfile may have in it. */
  resolved?: string;
  integrity?: string;
  /** The SHA-1 at the end of a `resolved` that is left out here: a file of an offline mirror (Yarn 1). */
  fileHash?: string;
  dev: boolean;
  optional: boolean;
  hasInstallScript?: boolean;
  /** Shipped inside its parent's tarball (npm `inBundle`): no URL or integrity of its own. */
  bundled?: boolean;
  /** Commands it installs, where the format records them (npm, Bun, Yarn 2+). */
  bin?: string[];
  /**
   * What the entry says about its source, when no package manager writes that. What it then
   * installs is a guess, so the entry counts as the registry's and gets a finding.
   */
  oddSource?: string;
  /**
   * A Node, Deno or Bun from its official site: the only `remote` entry without a `resolved`.
   * False for a download that stands in the place of one, whatever its address: always a finding.
   */
  runtime?: boolean;
  /** What the lockfile calls it, where its URL names another package or version (`onRegistries`). */
  called?: { name: string; version: string };
}

/** What a parser reads from a lockfile. */
export interface LockfileData {
  /** Unique name@version packages, copies merged. */
  packages: LockedPackage[];
  /** Every copy as the lockfile lists it: a tampered copy hides behind a clean one when merged. */
  entries: Entry[];
  /**
   * Dependency specs of the project itself (root and workspaces: `^1.2.0`, `npm:ms@2.0.0`, a
   * URL, ...) as the lockfile repeats them. A frozen install does not always compare them
   * with package.json, so with one at hand its specs count instead: `projectDeps`. Specs of
   * dependencies of dependencies are left out: nothing else records them.
   */
  specs: Set<string>;
  /** Names of the project's own dependencies (the real names behind npm aliases). */
  directNames: Set<string>;
  /**
   * What the lockfile installs for each dependency of the project: the name and spec the
   * project asks for, and the `Entry.path` it gets. For Yarn, whose entries list the specs
   * they answer, every spec in the lockfile.
   */
  direct: DirectEntry[];
  /** The project's own folders in the lockfile, relative to it: `` for the root, `packages/a`. */
  folders: string[];
  /** The entry that `name` gets in one of those folders, where the format can tell (npm). */
  installed?: (folder: string, name: string) => string | undefined;
  /** Folders installed as packages (npm `link` entries, workspaces included): name and folder. */
  links: Array<{ name: string; folder: string }>;
  /** Packages that the project changes with a patch file, as `name@version (file)` (npm). */
  patched?: string[];
  /** The `configDependencies` that pnpm 11 keeps in the lockfile: name and the spec it was locked for. */
  configDependencies?: Map<string, string>;
  /** Who depends on whom, by `Entry.path`; absent when the lockfile gives no graph. */
  graph?: DepGraphData;
}

export interface DirectEntry {
  name: string;
  spec: string;
  to: string;
}

/** A lockfile's dependency graph between entries, by `Entry.path`. */
export interface DepGraphData {
  /** Entries the project depends on directly (lockfile roots and workspaces). */
  roots: string[];
  /** An entry (or workspace folder) to the entries it depends on. */
  edges: Map<string, string[]>;
  /**
   * `name@spec` -> entry, for formats whose roots come from package.json (Yarn 1 records
   * none of its own): the caller adds those roots.
   */
  bySpec?: Map<string, string>;
}

/**
 * Collects lockfile entries into unique name@version packages. Copies of one version
 * are merged: a single prod copy makes it prod, a single required copy makes it
 * required, and any copy with an install script marks it. When copies come from different
 * sources, the registry's counts: advisories and the registry checks apply to it.
 */
export class PackageCollector {
  readonly #byId = new Map<string, LockedPackage>();
  readonly #entries: Entry[] = [];
  readonly #specs = new Set<string>();
  readonly #direct = new Set<string>();
  readonly #directEntries: DirectEntry[] = [];
  readonly #folders = new Set<string>();
  readonly #links: LockfileData['links'] = [];
  readonly #config = new Map<string, string>();
  #graph: DepGraphData | undefined;

  /** Set the dependency graph, once the parser has read every entry. */
  graph(graph: DepGraphData): void {
    this.#graph = graph;
  }

  add(found: Entry): void {
    // Nothing is looked up or fetched for a folder of the project, whatever its name.
    if (found.source !== 'file' && !isPackageName(found.name)) {
      throw new InputError(`the lockfile has a package with a name that npm does not allow: "${clean(found.name, 60)}"`);
    }
    // Only a folder may come from somewhere else without saying where: its files are in the project.
    const isUnproven = (found.source === 'git' || found.source === 'remote') && !found.resolved && !found.runtime;
    const e: Entry = {
      ...found,
      ...(found.resolved !== undefined && { resolved: withoutUserInfo(found.resolved) }),
      ...(isUnproven && { source: 'registry', oddSource: `${found.source}, without an address` }),
    };
    this.#entries.push(e);
    const id = `${e.name}@${e.version}`;
    const seen = this.#byId.get(id);
    if (seen) {
      if (!seen.paths.includes(e.path)) seen.paths.push(e.path);
      if (e.source === 'registry' && seen.source !== 'registry') {
        // A copy from a folder or git must not keep the registry's copy from being checked.
        seen.source = e.source;
        replace(seen, 'resolved', e.resolved);
        replace(seen, 'integrity', e.integrity);
      }
      seen.dev &&= e.dev;
      seen.optional &&= e.optional;
      seen.hasInstallScript ||= e.hasInstallScript === true;
      if (e.source === seen.source) {
        seen.resolved ??= e.resolved;
        seen.integrity ??= e.integrity;
      }
      return;
    }
    const pkg: LockedPackage = {
      name: e.name,
      version: e.version,
      source: e.source,
      paths: [e.path],
      dev: e.dev,
      optional: e.optional,
      hasInstallScript: e.hasInstallScript === true,
    };
    if (e.resolved !== undefined) pkg.resolved = e.resolved;
    if (e.integrity !== undefined) pkg.integrity = e.integrity;
    this.#byId.set(id, pkg);
  }

  /** Record a dependency spec as written in a package.json; anything but a string is ignored. */
  spec(spec: unknown): void {
    if (typeof spec === 'string' && spec !== '') this.#specs.add(spec);
  }

  /** Record a direct dependency of the project by the name it is declared under. */
  direct(name: string, spec?: unknown): void {
    if (name === '') return;
    this.#direct.add(typeof spec === 'string' ? realName(name, spec) : name);
  }

  /** Record a folder of the project itself. */
  folder(path: string): void {
    this.#folders.add(path === '.' ? '' : path);
  }

  /** Record a folder installed as a package. */
  link(name: string, folder: string): void {
    this.#links.push({ name, folder });
  }

  /** Record which entry a dependency of the project gets. */
  directEntry(name: string, spec: unknown, to: string | undefined): void {
    if (typeof spec === 'string' && to !== undefined) this.#directEntries.push({ name, spec, to });
  }

  /** Record every entry of a `{ name: spec }` dependency map of the project itself. */
  specsOf(deps: unknown): void {
    if (typeof deps !== 'object' || deps === null || Array.isArray(deps)) return;
    for (const [name, spec] of Object.entries(deps)) {
      this.spec(spec);
      this.direct(name, spec);
    }
  }

  list(): LockedPackage[] {
    return [...this.#byId.values()].sort(
      (a, b) => compare(a.name, b.name) || compare(a.version, b.version),
    );
  }

  configDependency(name: string, spec: string): void {
    this.#config.set(name, spec);
  }

  data(): LockfileData {
    return {
      packages: this.list(),
      entries: [...this.#entries],
      specs: new Set(this.#specs),
      directNames: new Set(this.#direct),
      direct: [...this.#directEntries],
      folders: [...this.#folders],
      links: [...this.#links],
      ...(this.#graph && { graph: this.#graph }),
      ...(this.#config.size > 0 && { configDependencies: new Map(this.#config) }),
    };
  }
}

function replace(pkg: LockedPackage, field: 'resolved' | 'integrity', value: string | undefined): void {
  if (value === undefined) delete pkg[field];
  else pkg[field] = value;
}

function compare(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}
