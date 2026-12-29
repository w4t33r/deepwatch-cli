import { InputError } from '../errors.ts';
import type { LockedPackage, PackageSource } from '../types.ts';
import { realName } from './spec.ts';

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
  resolved?: string;
  integrity?: string;
  dev: boolean;
  optional: boolean;
  hasInstallScript?: boolean;
  /** Shipped inside its parent's tarball (npm `inBundle`): no URL or integrity of its own. */
  bundled?: boolean;
  /** Commands it installs, where the format records them (npm, Bun, Yarn 2+). */
  bin?: string[];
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
  #graph: DepGraphData | undefined;

  /** Set the dependency graph, once the parser has read every entry. */
  graph(graph: DepGraphData): void {
    this.#graph = graph;
  }

  add(e: Entry): void {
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
