import { InputError } from '../errors.ts';
import { clean } from '../text.ts';
import type { LockedPackage, PackageSource } from '../types.ts';
import { binCommands } from './bin.ts';
import { PackageCollector, readIntegrity, type DepGraphData, type LockfileData } from './collect.ts';
import { isExactVersion, isFolderSpec, isGitSpec, isLocalAddress, isRegistrySpec, realName, splitNameSpec, tarballPath } from './spec.ts';
import { parseYaml, type YamlValue } from './yaml.ts';

/**
 * Parse `yarn.lock`: Yarn 1 (its own format) and Yarn 2+ "Berry" (YAML with __metadata).
 *
 * Neither format records which packages are dev dependencies, so every package is
 * reported as prod: the conservative answer, since dev-only packages only ever get a
 * discount. The caller warns about it.
 */
export function parseYarnLockfile(text: string): LockedPackage[] {
  return readYarnLockfile(text).packages;
}

/**
 * The packages, every copy of each, and the project's dependency specs, from a yarn.lock.
 * Yarn 1 records no project specs: those come from package.json.
 */
export function readYarnLockfile(text: string): LockfileData {
  return /^__metadata:/m.test(text) ? parseBerry(text) : parseClassic(text);
}

// ---------------------------------------------------------------- Yarn 1

interface ClassicEntry {
  line: number;
  specs: string[];
  fields: Map<string, string>;
  /** `dependencies` and `optionalDependencies`: name -> range. */
  deps: Map<string, string>;
}

function parseClassic(text: string): LockfileData {
  if (!/^# yarn lockfile v1\s*$/m.test(text)) {
    throw new InputError('yarn.lock: neither a Yarn 1 lockfile ("# yarn lockfile v1") nor a Yarn 2+ one');
  }
  const out = new PackageCollector();
  const entries = [...classicEntries(text)];
  out.graph(specGraph(entries.map((e) => ({ path: e.specs.join(', '), specs: e.specs, deps: e.deps }))));
  for (const entry of entries) {
    const first = entry.specs[0] as string;
    const parsed = splitNameSpec(first);
    const version = entry.fields.get('version');
    if (!parsed || !version) throw new InputError(`yarn.lock: line ${entry.line}: entry without name or version`);
    const name = realName(parsed.name, parsed.spec);
    // Yarn takes an empty one for none.
    const resolved = entry.fields.get('resolved') || undefined;
    const specs = entry.specs.map((s) => splitNameSpec(s)?.spec ?? ':');
    const isAsked = specs.some(isRegistrySpec);
    if (resolved === undefined && isAsked) {
      // Yarn 1 then asks the registry for the newest version in the range, whatever `version` says.
      throw new InputError(`yarn.lock: line ${entry.line}: "${first}" has no "resolved": Yarn would not install version ${version}`);
    }
    const path = entry.specs.join(', ');
    for (const text of entry.specs) {
      const spec = splitNameSpec(text);
      if (spec) out.directEntry(spec.name, spec.spec, path);
    }
    const integrity = readIntegrity(entry.fields.get('integrity'), `yarn.lock: line ${entry.line}: "${first}"`);
    // With an offline mirror, older Yarn 1 records the file there instead of a URL. Without the
    // mirror it asks the registry for that path, so any other name may be another package.
    const isFile = resolved !== undefined && /^[^/:]+$/.test(resolved);
    const isMirrored = isFile && resolved.replace(/#[0-9a-f]*$/, '') === `${name.replace('/', '-')}-${version}.tgz`;
    const fileHash = /#([0-9a-f]{40})$/.exec(resolved ?? '')?.[1];
    // Without a URL, the spec says where it comes from.
    const outside = specs.find((s) => !isRegistrySpec(s) && !isFolderSpec(s));
    const isPlain = isFile && /^[\w@.+~-]+(?:#[0-9a-f]*)?$/.test(resolved);
    const isBySpec = resolved === undefined || (isPlain && !isAsked);
    const location = isBySpec ? outside : resolved;
    out.add({
      name,
      version,
      source: isFile && isAsked ? 'registry' : classicSource((isBySpec && outside) || parsed.spec, resolved, name, version),
      path,
      dev: false,
      optional: false,
      ...(location !== undefined && !(isMirrored && isAsked) && { resolved: location }),
      ...(integrity && { integrity }),
      ...(isMirrored && isAsked && fileHash !== undefined && { fileHash }),
    });
  }
  return out.data();
}

/** `  version "1.0.0"`, `  dependencies:` or, two spaces deeper, `    "@s/n" "^1.0.0"`. */
const CLASSIC_FIELD = /^( {2}(?! )(?=[a-z])| {4}(?! ))([^\s":,#]+|"(?:[^"\\]|\\.)+")(?: ("(?:[^"\\]|\\.)*"|[^\s":,#]+)|:)$/i;

/** Entries are a header line of specs at column 0, then `  field value` lines. */
function* classicEntries(text: string): Generator<ClassicEntry> {
  let current: ClassicEntry | undefined;
  let section: string | undefined;
  if (/\r(?!\n)/.test(text)) throw new InputError('yarn.lock: carriage return without a line feed');
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i] as string;
    if (raw.trim() === '' || raw.trimStart().startsWith('#')) continue;
    if (!raw.startsWith(' ')) {
      if (current) yield current;
      if (!raw.endsWith(':')) throw new InputError(`yarn.lock: line ${i + 1}: expected an entry header`);
      current = { line: i + 1, specs: splitSpecs(raw.slice(0, -1), i + 1), fields: new Map(), deps: new Map() };
      section = undefined;
      continue;
    }
    if (!current) throw new InputError(`yarn.lock: line ${i + 1}: field outside an entry`);
    // The entry's own two-space fields; four-space lines list a dependency section.
    // Yarn reads more spellings than it writes (`resolved: "..."`): a line in one of them is
    // an error here, or a field would go unread.
    const m = CLASSIC_FIELD.exec(raw);
    if (!m) throw new InputError(`yarn.lock: line ${i + 1}: cannot read "${clean(raw, 60)}"`);
    const [, indent, name, value] = m as unknown as [string, string, string, string | undefined];
    if (indent.length === 2) {
      section = value === undefined ? name : undefined;
      if (value === undefined) continue;
      if (current.fields.has(name)) throw new InputError(`yarn.lock: line ${i + 1}: duplicate field "${name}"`);
      current.fields.set(name, unquote(value, i + 1));
    } else if (section === undefined || value === undefined) {
      throw new InputError(`yarn.lock: line ${i + 1}: unexpected indentation`);
    } else if (section === 'dependencies' || section === 'optionalDependencies') {
      current.deps.set(unquote(name, i + 1), unquote(value, i + 1));
    }
  }
  if (current) yield current;
}

/**
 * The graph of a yarn.lock: an entry's dependency `name` + `range` is the entry whose
 * header lists `name@range`. `roots` are the workspace entries' dependencies (Yarn 2+);
 * Yarn 1 has none, and the caller looks package.json's up in `bySpec`.
 */
function specGraph(
  entries: ReadonlyArray<{ path: string; specs: readonly string[]; deps: ReadonlyMap<string, string>; workspace?: boolean }>,
): DepGraphData {
  const bySpec = new Map<string, string>();
  for (const e of entries) for (const spec of e.specs) bySpec.set(spec, e.path);
  const find = (name: string, range: string) => bySpec.get(`${name}@${range}`) ?? bySpec.get(`${name}@npm:${range}`);
  const edges = new Map<string, string[]>();
  const roots: string[] = [];
  for (const e of entries) {
    const found = [...e.deps].flatMap(([name, range]) => find(name, range) ?? []);
    edges.set(e.path, found);
    if (e.workspace) roots.push(...found);
  }
  return { roots: [...new Set(roots)], edges, bySpec };
}

function splitSpecs(header: string, line: number): string[] {
  return header.split(/,\s*/).map((s) => unquote(s.trim(), line));
}

function unquote(value: string, line: number): string {
  if (!value.startsWith('"')) {
    // Yarn reads these as a boolean or a number, and quotes a string that starts like one.
    if (/^(?:true|false|\d)/.test(value)) throw new InputError(`yarn.lock: line ${line}: cannot read "${clean(value, 60)}"`);
    return value;
  }
  try {
    return JSON.parse(value) as string;
  } catch {
    throw new InputError(`yarn.lock: line ${line}: bad quoted string`);
  }
}

function classicSource(spec: string, resolved: string | undefined, name: string, version: string): PackageSource {
  if (isGitSpec(spec) || (resolved && /^https:\/\/codeload\.github\.com\//.test(resolved))) return 'git';
  // A file of any name is unpacked as a tarball: only one that looks like it is judged as such.
  if (resolved?.startsWith('file:')) return tarballPath(resolved) === undefined ? 'remote' : 'file';
  // A header lists several specs: with a URL, the first one does not decide.
  if (/^(?:file|link):/.test(spec) && (resolved === undefined || isLocalAddress(resolved))) return 'file';
  if (resolved === undefined) return 'registry';
  if (isGitSpec(resolved)) return 'git';
  const base = name.slice(name.lastIndexOf('/') + 1);
  const path = resolved.replace(/#.*$/s, '');
  return path.endsWith(`/-/${base}-${version}.tgz`) ? 'registry' : 'remote';
}

// ---------------------------------------------------------------- Yarn 2+

type Obj = { [key: string]: YamlValue };

function parseBerry(text: string): LockfileData {
  const doc = parseYaml(text, 'yarn.lock');
  if (!isObj(doc)) throw new InputError('yarn.lock: top level is not a mapping');
  const out = new PackageCollector();
  const graphEntries: Array<{ path: string; specs: string[]; deps: Map<string, string>; workspace: boolean }> = [];
  for (const [key, info] of Object.entries(doc)) {
    if (key === '__metadata' || !isObj(info)) continue;
    const deps = new Map<string, string>();
    for (const field of ['dependencies', 'optionalDependencies']) {
      const d = info[field];
      if (isObj(d)) for (const [n, v] of Object.entries(d)) if (typeof v === 'string') deps.set(n, v);
    }
    const resolution = typeof info['resolution'] === 'string' ? info['resolution'] : '';
    const workspace = splitNameSpec(resolution)?.spec.startsWith('workspace:') === true;
    graphEntries.push({ path: key, specs: key.split(/,\s*/), deps, workspace });
  }
  const graph = specGraph(graphEntries);
  out.graph(graph);
  for (const e of graphEntries) {
    for (const text of e.specs) {
      const spec = splitNameSpec(text);
      if (spec?.spec.startsWith('npm:')) out.directEntry(spec.name, plainTag(spec.spec), e.path);
    }
    if (!e.workspace) continue;
    for (const [name, spec] of e.deps) {
      out.directEntry(name, plainTag(spec), graph.bySpec?.get(`${name}@${spec}`) ?? graph.bySpec?.get(`${name}@npm:${spec}`));
    }
  }
  for (const [key, info] of Object.entries(doc)) {
    if (key === '__metadata') continue;
    if (!isObj(info)) throw new InputError(`yarn.lock: entry "${key}" is not a mapping`);
    const resolution = info['resolution'];
    const version = info['version'];
    if (typeof resolution !== 'string' || typeof version !== 'string') {
      throw new InputError(`yarn.lock: entry "${key}" has no resolution or version`);
    }
    const parsed = splitNameSpec(resolution);
    if (!parsed) throw new InputError(`yarn.lock: cannot read resolution "${resolution}"`);
    // Yarn installs what `resolution` says. `version` is only what the package.json inside
    // says: usually the same, but @lezer/highlight 1.2.1 was published calling itself 1.2.0.
    const { source, name, version: locked, url } = berryLocator(parsed, resolution);
    if (source === undefined) {
      // A workspace: its dependencies are the project's own specs.
      out.folder(parsed.spec.slice('workspace:'.length));
      const own = isObj(info['dependencies']) ? Object.entries(info['dependencies']) : [];
      out.specsOf(Object.fromEntries(own.map(([n, spec]) => [n, typeof spec === 'string' ? plainTag(spec) : spec])));
      continue;
    }
    const bin = binCommands(name, info['bin']);
    out.add({
      name,
      version: locked ?? version,
      source,
      path: key,
      dev: false,
      optional: false,
      ...(url !== undefined && { resolved: url }),
      ...(bin.length > 0 && { bin }),
    });
  }
  return out.data();
}

/** Yarn 2+ writes the tag `latest` as `npm:latest`, which npm would read as an alias. */
function plainTag(spec: string): string {
  return /^npm:[^@]+$/.test(spec) ? spec.slice('npm:'.length) : spec;
}

interface BerryLocator {
  /** Undefined for workspaces (local code). */
  source: PackageSource | undefined;
  /** The package itself, also behind a patch: `typescript` may be a patched `@typescript/typescript6`. */
  name: string;
  /** For the registry: the version Yarn fetches. */
  version?: string;
  /** Where it comes from, when that is not the registry's usual address. */
  url?: string;
}

/**
 * What a Berry resolution fetches, by its protocol. An unknown protocol is an error rather
 * than a guess.
 */
function berryLocator({ name, spec }: { name: string; spec: string }, resolution: string): BerryLocator {
  if (spec.startsWith('workspace:')) return { source: undefined, name };
  if (spec.startsWith('npm:')) {
    // `npm:1.0.0::__archiveUrl=https%3A%2F%2F...`: the URL Yarn downloads instead.
    const [version, ...params] = spec.slice('npm:'.length).split('::');
    const [url, ...more] = new URLSearchParams(params.join('&')).getAll('__archiveUrl');
    if (more.length > 0) throw new InputError(`yarn.lock: two URLs in "${resolution}"`);
    // Yarn trims it, and a URL loses a tab: what is installed would not be what is looked up.
    if (!isExactVersion(version as string)) {
      throw new InputError(`yarn.lock: "${name}" has "${clean(version as string, 60)}" for a version, which is not exact`);
    }
    return { source: 'registry', name, version: version as string, ...(url !== undefined && { url }) };
  }
  if (spec.startsWith('patch:')) {
    // patch:<inner resolution, encoded>#<patch file>: what is patched comes from there.
    const inner = splitNameSpec(decode((spec.slice('patch:'.length).split('#')[0] as string), resolution));
    if (!inner) throw new InputError(`yarn.lock: cannot read what "${resolution}" patches`);
    const locator = berryLocator(inner, resolution);
    // A patched workspace is a package from a folder, not one of the project's own.
    return locator.source === undefined ? { ...locator, source: 'file' } : locator;
  }
  if (isGitSpec(spec) || /#commit=/.test(spec)) return { source: 'git', name, url: spec };
  if (/^(file|link|portal|exec):/.test(spec)) return { source: 'file', name, url: spec.replace(/(?:#|::).*$/s, '') };
  if (/^https?:/.test(spec)) return { source: 'remote', name, url: spec };
  throw new InputError(`yarn.lock: unknown resolution protocol in "${resolution}"`);
}

function decode(text: string, resolution: string): string {
  try {
    return decodeURIComponent(text);
  } catch {
    throw new InputError(`yarn.lock: cannot read resolution "${resolution}"`);
  }
}

function isObj(value: YamlValue | undefined): value is Obj {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
