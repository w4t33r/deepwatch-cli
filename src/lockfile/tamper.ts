import { dirname, isAbsolute, join, posix } from 'node:path';

import { InputError } from '../errors.ts';
import { glob, prefetch, readFile } from '../files.ts';
import { clean, withoutCredentials, withoutEnd } from '../text.ts';
import { signal } from '../tiers.ts';
import type { Signal, SignalCode } from '../types.ts';
import { PackageCollector, type DirectEntry, type Entry, type LockfileData, type RegistryRule } from './collect.ts';
import { hasDotSegments, isExactVersion, isFolderSpec, isLocalAddress, isRegistrySpec, realName, repoKey, tarballPath, webUrl } from './spec.ts';
import { isSimple } from './storage.ts';
import { parseYaml, whereUnreadable } from './yaml.ts';

/**
 * Lockfile tampering: entries that make the package manager fetch something other than
 * what the project asked for. A pull request can change a `resolved` URL in a lockfile
 * that nobody reads; these checks look at every copy of every package, offline.
 */

/** npmjs and its Yarn 1 alias. Their tarball URLs always have the standard shape. */
export const DEFAULT_REGISTRIES: readonly string[] = [
  'https://registry.npmjs.org/',
  'https://registry.yarnpkg.com/',
];

/**
 * Every name under which npmjs serves its tarballs. Lockfiles have the two above; another one
 * is no trusted host, but where the project asks for it, it is npmjs that answers.
 */
export const NPMJS_HOST = /^registry\.(?:npmjs\.(?:org|com)|yarnpkg\.com)\.?$/;

/** The codes that say a URL in the lockfile is not what it should be. */
const URL_CODES: ReadonlySet<SignalCode> = new Set([
  'lockfile-url-mismatch',
  'lockfile-foreign-host',
  'lockfile-undeclared-url',
  'lockfile-name-mismatch',
]);

interface Registry {
  /** `host/path/`, without the scheme: http and https copies of a URL match the same registry. */
  key: string;
  /** Configured over plain http: its URLs are not flagged for http again. */
  http: boolean;
  /** npmjs or yarnpkg: a tarball path must have exactly the standard shape. */
  strict: boolean;
  /** Only packages of this scope may come from it. */
  scope?: string;
}

/** The registries by which URLs are judged, the longest first: one under a path wins over one at the host's root. */
function registryBases(registries: readonly string[], rules: readonly RegistryRule[] = []): Registry[] {
  const toRegistry = (url: string, scope?: string): Registry[] => {
    const base = normalizeBase(url);
    if (base === undefined) return [];
    const parsed = new URL(base);
    return [
      {
        key: `${parsed.host}${parsed.pathname}`,
        http: parsed.protocol === 'http:',
        strict: NPMJS_HOST.test(parsed.host) && parsed.pathname === '/',
        ...(scope !== undefined && { scope }),
      },
    ];
  };
  const bases = [
    ...registries.flatMap((url) => toRegistry(url)),
    ...rules.flatMap((r) => (r.trust !== 'none' && r.scope !== undefined && r.base !== undefined ? toRegistry(r.base, r.scope) : [])),
  ];
  return bases.sort((a, b) => b.key.length - a.key.length);
}

/** The registry that a URL lies on, if the package may come from it. `isAsked`: the project names this URL. */
function registryOf(url: URL, name: string, bases: readonly Registry[], isAsked: boolean): Registry | undefined {
  const key = `${url.host}${url.pathname}`;
  const base = bases.find((b) => key.startsWith(b.key) && (b.scope === undefined || b.scope === scopeOf(name)));
  return base ?? (isAsked && NPMJS_HOST.test(url.host) ? { key: `${url.host}/`, http: false, strict: true } : undefined);
}

/**
 * The lockfile with every entry whose URL lies on one of the `registries` as the registry package
 * that this URL names. The parsers go by how the URL is written, and there are many ways to
 * write one; an entry taken for a tarball from elsewhere would be listed and never checked.
 *
 * On npmjs, and wherever the project asks for the URL itself, name and version come from the
 * URL, whatever the entry says (`Entry.called`): that is what gets installed. Any other entry
 * whose URL does not name it stays as it is, and `lockfileSignals` reports it. Not for a registry
 * that only a file of the project names (`RegistryRule` with trust `scope`): it is asked nothing.
 */
export function onRegistries<T extends LockfileData>(
  lock: T,
  specs: ReadonlySet<string>,
  registries: readonly string[],
  rules: readonly RegistryRule[] = [],
): T {
  const bases = registryBases(registries, rules.filter((r) => r.trust === 'confirmed'));
  const urls = new Set([...specs].flatMap((spec) => urlKey(spec) ?? []));
  const names = new Set(lock.directNames);
  let changed = false;
  const entries = lock.entries.map((e): Entry => {
    const url = e.resolved === undefined ? undefined : webUrl(e.resolved);
    if (url === undefined || e.runtime === false) return e;
    const isAsked = urls.has(urlKey(e.resolved as string) as string);
    const base = registryOf(url, e.name, bases, isAsked);
    if (base === undefined) return e;
    const path = `${url.host}${url.pathname}`.slice(base.key.length);
    // Git may be on the host of a private registry, but not on npmjs, and not at the path of a package.
    if (e.source === 'git' && !base.strict && packageOf(path) === undefined) return e;
    const inUrl = base.strict || isAsked ? packageOf(path) : undefined;
    const { name, version } = inUrl && namesPackage(path, inUrl.name, inUrl.version, base.strict) ? inUrl : e;
    if (isAsked) names.add(name);
    const isNamed = namesPackage(path, name, version, base.strict);
    // Asked for, so without a finding elsewhere than on npmjs: then it is listed as not checked.
    const source = isNamed ? 'registry' : e.source === 'git' || isAsked ? 'remote' : e.source;
    if (source === e.source && name === e.name && version === e.version) return e;
    changed = true;
    // A lockfile that gives the URL in place of a version says nothing else about it.
    const isOther = name !== e.name || (version !== e.version && isExactVersion(e.version));
    return { ...e, name, version, source, ...(isOther && { called: { name: e.name, version: e.version } }) };
  });
  if (!changed) return lock;
  const merged = new PackageCollector();
  for (const e of entries) merged.add(e);
  return { ...lock, entries, packages: merged.list(), directNames: names };
}

/** A warning that names the packages whose URL is for another one than the lockfile calls them. */
export function calledWarning(entries: readonly Entry[]): string | undefined {
  const found = new Set(entries.flatMap((e) => (e.called ? [`${e.name}@${e.version} as ${calledId(e.called)}`] : [])));
  if (found.size === 0) return undefined;
  return `${found.size} package(s) are installed under another name or version, and were checked as what their URL names: ${[...found].sort().join(', ')}`;
}

function calledId({ name, version }: { name: string; version: string }): string {
  return isExactVersion(version) ? `${name}@${version}` : name;
}

/** Name and version in a tarball path of the usual shape: `@s/n/-/n-1.0.0.tgz`. */
function packageOf(path: string): { name: string; version: string } | undefined {
  const text = safeDecode(path);
  // Asked first: otherwise every `name/-/` in a long path is tried up to its end.
  if (!text.endsWith('.tgz') || /[\r\n\u2028\u2029]/.test(text)) return undefined;
  const m = /(?:^|\/)((?:@[^/]+\/)?[^/@.][^/]*)\/-\/(.+)\.tgz$/.exec(text);
  const [, name, file] = (m ?? []) as Array<string | undefined>;
  if (name === undefined || file === undefined) return undefined;
  const start = [name, name.slice(name.lastIndexOf('/') + 1)].find((n) => file.startsWith(`${n}-`));
  const version = start === undefined ? '' : file.slice(start.length + 1);
  return isExactVersion(version) ? { name, version } : undefined;
}

/**
 * Signals for lockfile entries, by `name@version`. `specs` are the project's own
 * dependency specs (a URL there is one the project asked for); `registries` are base URLs
 * of the registries tarballs may come from (DEFAULT_REGISTRIES and configured ones); `rules`
 * is what the project's own files say about them (`allowedRegistries`).
 *
 * - a URL on a registry that does not name this package and version: `lockfile-url-mismatch`
 *   (`registry.npmjs.org/@evil/lodash/-/lodash-4.17.21.tgz` for lodash@4.17.21);
 * - a registry-shaped URL on another host, or no URL where a file of the project sends the
 *   package to one that is not trusted: `lockfile-foreign-host`;
 * - any other URL, git repository or local tarball that the project did not ask for:
 *   `lockfile-undeclared-url`;
 * - another package in place of a direct dependency, or of any one in a yarn.lock:
 *   `lockfile-name-mismatch`;
 * - copies of one version with different hashes: `lockfile-hash-conflict`;
 * - plain http: `lockfile-http`;
 * - a registry package without an integrity hash, in a lockfile that records them:
 *   `lockfile-no-integrity` (npm would install it unverified).
 *
 * Folders are not checked, except that they are in the project or one that it asks for.
 */
export function lockfileSignals(
  entries: readonly Entry[],
  specs: ReadonlySet<string>,
  registries: readonly string[],
  direct: readonly DirectEntry[] = [],
  rules: readonly RegistryRule[] = [],
  own?: OwnSources,
): Map<string, Signal[]> {
  const bases = registryBases(registries, rules);
  const declared: Declared = {
    urls: new Set([...specs].flatMap((spec) => urlKey(spec) ?? [])),
    repos: new Set([...specs].flatMap((spec) => repoKey(spec) ?? [])),
    tarballs: [...specs].flatMap((spec) => tarballPath(spec) ?? []),
    crates: new Set(direct.filter((d) => d.spec.startsWith('crate:') && specs.has(d.spec)).map((d) => d.to)),
    ...(own && { paths: own.paths }),
  };
  const recordsIntegrity = entries.some((e) => e.source === 'registry' && e.integrity !== undefined);

  const out = new Map<string, Signal[]>();
  const add = (e: Entry, signal: Signal) => {
    const id = `${e.name}@${e.version}`;
    const list = out.get(id) ?? [];
    if (!list.some((s) => s.code === signal.code && s.text === signal.text)) list.push(signal);
    out.set(id, list);
  };
  for (const { entry, signal } of replaced(entries, specs, direct, own?.forced)) add(entry, signal);
  for (const { entry, signal } of hashConflicts(entries)) add(entry, signal);
  for (const e of entries) for (const signal of entrySignals(e, bases, declared, recordsIntegrity, rules)) add(e, signal);
  return out;
}

/** Whether a signal says the lockfile URL itself cannot be trusted (do not fetch it). */
export function isUrlSignal(signal: Pick<Signal, 'code'>): boolean {
  return URL_CODES.has(signal.code);
}

/** What the project's own specs point to besides the registry. */
interface Declared {
  /** `host/path`. */
  urls: ReadonlySet<string>;
  /** repoKey of git specs. */
  repos: ReadonlySet<string>;
  tarballs: readonly string[];
  /** `Entry.path` of the crates (pnpm 12) that the project asks for as crates. */
  crates: ReadonlySet<string>;
  /** OwnSources.paths; undefined without a package.json, where only the end of a path can be compared. */
  paths?: ReadonlySet<string>;
}

/** What only the project's files tell about its specs, and their lockfile copy does not. */
export interface OwnSources {
  /** Tarballs and folders on disk that the project asks for, relative to the lockfile. */
  paths: ReadonlySet<string>;
  /** Overrides, resolutions and catalogs: the keys that lead to a spec, and the spec. */
  forced: ReadonlyArray<{ keys: readonly string[]; spec: string }>;
}

/**
 * Direct dependencies whose entry is another package: the project asks for `lodash@^4`,
 * the lockfile installs `evil-pkg` under that name, and frozen installs do not compare the
 * two. The specs of dependencies are written nowhere but in the lockfile, and their aliases
 * are common (`string-width-cjs`): only a yarn.lock names the spec with each entry.
 */
function replaced(
  entries: readonly Entry[],
  specs: ReadonlySet<string>,
  direct: readonly DirectEntry[],
  forced?: OwnSources['forced'],
): Array<{ entry: Entry; signal: Signal }> {
  const byPath = new Map(entries.map((e) => [e.path, e]));
  // An override may put another package there on purpose: `"lodash": "npm:lodash-es@4"`.
  // Only for the package it names: an alias elsewhere in the project says nothing about this one.
  const aliases = new Set([...specs].filter((s) => s.startsWith('npm:')).map((s) => realName('', s)));
  const isForced = (name: string, wanted: string, to: string) =>
    forced === undefined
      ? aliases.has(to)
      : forced.some(({ keys, spec }) => realName('', spec) === to && keys.some((k) => names(k, name) || names(k, wanted)));
  return direct.flatMap(({ name, spec, to }) => {
    const entry = byPath.get(to);
    const wanted = realName(name, spec);
    // A URL for another package is a matter of its own (entrySignals).
    const got = entry?.called?.name ?? entry?.name ?? '';
    if (!entry || !isRegistrySpec(spec) || got === wanted || isForced(name, wanted, got)) return [];
    const text = `lockfile installs ${clean(got, 60)} where ${clean(wanted, 60)} is asked for`;
    return [{ entry, signal: signal('lockfile-name-mismatch', text) }];
  });
}

/** Whether the key of an override is about a package: `lodash`, `lodash@^4`, `foo>lodash`, `foo/lodash`. */
function names(key: string, name: string): boolean {
  const at = key.lastIndexOf(name);
  if (at === -1) return false;
  const before = key.slice(0, at);
  // `@s/lodash` is another package than `lodash`, `foo/lodash` is lodash below foo.
  return (before === '' || /[>/]$/.test(before)) && !/(?:^|[>/])@[^/>]+\/$/.test(before) && /^(?:@|$)/.test(key.slice(at + name.length));
}

/**
 * Copies of one registry version whose hashes differ: a version has one tarball, and only one
 * copy is looked up. Hashes of different algorithms cannot be compared. A copy with one more
 * hash differs too: installers take a tarball that matches any of them.
 */
function hashConflicts(entries: readonly Entry[]): Array<{ entry: Entry; signal: Signal }> {
  const known = new Map<string, { hashes: string; entry: Entry }>();
  const host = (e: Entry) => webUrl(e.resolved ?? '')?.host;
  const out: Array<{ entry: Entry; signal: Signal }> = [];
  for (const e of entries) {
    if (e.source !== 'registry') continue;
    for (const [algorithm, hashes] of hashesOf(e.integrity)) {
      const id = `${e.name}@${e.version} ${algorithm}`;
      const first = known.get(id);
      if (first === undefined) known.set(id, { hashes, entry: e });
      else if (first.hashes !== hashes) {
        // Two registries, one of which repacks, are worth knowing by name.
        const where = (c: Entry) => clean(c.path, 60) + (host(first.entry) !== host(e) ? ` (${clean(host(c) ?? 'no URL', 60)})` : '');
        const text = `copies of this version have different ${algorithm} hashes: ${where(first.entry)} and ${where(e)}`;
        out.push({ entry: e, signal: signal('lockfile-hash-conflict', text) });
      }
    }
  }
  return out;
}

/**
 * A warning for versions with copies from several registries and no hash to compare them by:
 * only the first copy is looked up, and another registry may serve something else.
 */
export function copiesWarning(entries: readonly Entry[]): string | undefined {
  const first = new Map<string, Entry>();
  const unknown = new Set<string>();
  const host = (e: Entry) => webUrl(e.resolved ?? '')?.host.replace(NPMJS_HOST, 'registry.npmjs.org');
  for (const e of entries) {
    if (e.source !== 'registry' || host(e) === undefined) continue;
    const id = `${e.name}@${e.version}`;
    const seen = first.get(id);
    if (seen === undefined) first.set(id, e);
    else if (host(seen) !== host(e)) {
      const known = hashesOf(seen.integrity);
      if (![...hashesOf(e.integrity).keys()].some((algorithm) => known.has(algorithm))) unknown.add(id);
    }
  }
  if (unknown.size === 0) return undefined;
  return `${unknown.size} package(s) come from several registries without hashes to compare, and only the first copy was checked: ${[...unknown].sort().join(', ')}`;
}

/**
 * A warning for versions of which only the registry's copy was checked, while another copy comes
 * from elsewhere. With the hash of the registry's copy it is the same tarball.
 */
export function otherCopiesWarning(entries: readonly Entry[]): string | undefined {
  const id = (e: Entry) => `${e.name}@${e.version}`;
  const known = new Map<string, Map<string, string>>();
  for (const e of entries) {
    if (e.source === 'registry') known.set(id(e), new Map([...(known.get(id(e)) ?? []), ...hashesOf(e.integrity)]));
  }
  const found = new Set<string>();
  for (const e of entries) {
    const checked = e.source === 'registry' ? undefined : known.get(id(e));
    if (checked === undefined) continue;
    const shared = [...hashesOf(e.integrity)].filter(([algorithm]) => checked.has(algorithm));
    const isSame = shared.length > 0 && shared.every(([algorithm, hashes]) => checked.get(algorithm) === hashes);
    if (!isSame) found.add(`${withoutCredentials(id(e))} (${e.source})`);
  }
  if (found.size === 0) return undefined;
  return `${found.size} package(s) also have a copy that is not from the registry, which was not checked: ${[...found].sort().join(', ')}`;
}

/** An integrity by algorithm, without options and order. */
function hashesOf(integrity: string | undefined): Map<string, string> {
  const all = new Map<string, Set<string>>();
  for (const hash of integrity?.trim().split(/\s+/) ?? []) {
    const m = /^(\w+)-([A-Za-z0-9+/]+)/.exec(hash);
    if (m) all.set(m[1] as string, (all.get(m[1] as string) ?? new Set()).add(m[2] as string));
  }
  return new Map([...all].map(([algorithm, set]) => [algorithm, [...set].sort().join(' ')]));
}

function unreadable(resolved: string): Signal {
  // A query may hold a token, so it is not shown.
  const written = resolved.replace(/\?.*$/s, '');
  return signal('lockfile-undeclared-url', `address that deepwatch cannot read: ${clean(written, 90)}`, { url: written });
}

/** A git repository or a file that no spec of the project names, or undefined. */
function undeclaredSource(e: Entry, declared: Declared): Signal | undefined {
  const resolved = e.resolved as string;
  const tarball = tarballPath(resolved);
  // Neither a URL that can be read nor anything else that can: what gets installed is a guess, whoever asks for it.
  const isUnreadable = tarball === undefined
    ? e.source === 'remote' && !resolved.startsWith('crate:')
    : !isLocalAddress(resolved);
  if (isUnreadable || (e.source !== 'git' && /https?:/i.test(resolved))) return unreadable(resolved);
  let what: string;
  if (tarball !== undefined) {
    const asked = declared.paths
      ? declared.paths.has(localPath(resolved))
      : declared.tarballs.some((d) => d === tarball || tarball.endsWith(`/${d}`) || d.endsWith(`/${tarball}`));
    if (asked) return undefined;
    what = 'local tarball';
  } else {
    if (declared.crates.has(e.path)) return undefined;
    const folder = e.source === 'file';
    const repo = folder || hasDotSegments(resolved) ? undefined : repoKey(resolved);
    if (repo !== undefined && declared.repos.has(repo)) return undefined;
    // A folder of the project is in the repository, where a reviewer sees its files. One outside
    // that the project asks for may bring others.
    if (folder && (!isOutside(localPath(resolved)) || !declared.paths || [...declared.paths].some(isOutside))) return undefined;
    if (folder) what = 'folder outside the project';
    else what = e.source === 'git' || repo !== undefined ? 'git source' : resolved.startsWith('crate:') ? 'crate' : 'source';
  }
  // As the lockfile writes it, without scheme and commit, to find the line and its history.
  const written = resolved.replace(/^[a-z][a-z0-9+.-]*:(?:\/\/)?/i, '').replace(/#.*$/s, '');
  const text = `${what} no project package.json asks for: ${clean(written, 90)}`;
  return signal('lockfile-undeclared-url', text, { url: written });
}

function entrySignals(
  e: Entry,
  bases: readonly Registry[],
  declared: Declared,
  recordsIntegrity: boolean,
  rules: readonly RegistryRule[],
): Signal[] {
  if (e.oddSource !== undefined) {
    const text = `lockfile entry names a source no package manager writes: ${clean(e.oddSource, 90)}`;
    return [signal('lockfile-undeclared-url', text, { url: e.oddSource })];
  }
  const found: Signal[] = [];
  const later: Signal[] = [];
  // One that comes in its parent's tarball has neither URL nor hash.
  const inTarball = e.bundled && e.resolved === undefined;
  if (e.source === 'registry' && recordsIntegrity && e.integrity === undefined && !inTarball) {
    later.push(signal('lockfile-no-integrity', 'no integrity hash in the lockfile'));
  }
  if (e.resolved === undefined) {
    // Bundled or not: only the lockfile says so, and the package it is in may not hold it.
    const rule = e.source === 'registry' ? untrustedRule(e.name, rules) : undefined;
    return rule ? [unnamedHost(e, rule), ...later] : later;
  }
  // Without both slashes, or with a space in front, npm finds a host in it, but Yarn 1 and pnpm a path on the registry.
  // Control characters are dropped by some readers, also between two dots, and kept by others.
  const isOddUrl = (webUrl(e.resolved) !== undefined || /^\s*https?:/i.test(e.resolved)) && !/^https?:\/\//i.test(e.resolved);
  if (isOddUrl || /[\u0000-\u001f\u007f]/.test(e.resolved)) return [unreadable(e.resolved), ...later];
  // A URL is judged as one even where the lockfile also names a folder: it is what gets fetched.
  const url = e.source === 'git' ? undefined : webUrl(e.resolved);
  if (url === undefined) {
    // Yarn 1 asks the registry for whatever path stands here.
    if (e.source === 'registry') {
      const text = `lockfile names another file than this package's: ${clean(e.resolved, 90)}`;
      return [signal('lockfile-url-mismatch', text, { url: e.resolved }), ...later];
    }
    const undeclared = undeclaredSource(e, declared);
    return undeclared ? [undeclared, ...later] : later;
  }

  const key = `${url.host}${url.pathname}`;
  const isAsked = e.runtime !== false && declared.urls.has(`${key}${url.search}`);
  const base = e.runtime === false ? undefined : registryOf(url, e.name, bases, isAsked);
  if (url.protocol === 'http:' && !base?.http) {
    found.push(signal('lockfile-http', 'lockfile URL uses plain http', { url: key }));
  }
  const shown = clean(`${url.host}${url.pathname}`, 90);
  const isNamed = base !== undefined && namesPackage(key.slice(base.key.length), e.name, e.version, base.strict);
  if (isAsked && (isNamed || base?.strict !== true)) {
    // The project asked for this URL itself. On npmjs it has to be the one of a package all the same.
  } else if (base === undefined && e.source === 'registry') {
    const text = `lockfile URL on ${url.host}, not a configured registry`;
    found.unshift(signal('lockfile-foreign-host', text, { url: key }));
  } else if (base === undefined) {
    // A query may hold a token, so it is not shown.
    const other = url.search !== '' && [...declared.urls].some((u) => u.replace(/\?.*$/s, '') === key);
    const text = `URL tarball no project package.json asks for: ${shown}${other ? ' (with this query)' : ''}`;
    found.unshift(signal('lockfile-undeclared-url', text, { url: key }));
  } else if (!isNamed || e.called) {
    const text = `lockfile URL is for another package or version${e.called ? ` than ${clean(calledId(e.called), 90)}` : ''}: ${shown}`;
    found.unshift(signal('lockfile-url-mismatch', text, { url: key }));
  }
  return [...found, ...later];
}

/** `@corp` of `@corp/tool`, in lower case. */
export function scopeOf(name: string): string | undefined {
  return name.startsWith('@') ? name.slice(0, name.indexOf('/')).toLowerCase() : undefined;
}

/** The rule that sends a package without a URL to a registry that is not trusted. */
function untrustedRule(name: string, rules: readonly RegistryRule[]): RegistryRule | undefined {
  const scope = scopeOf(name);
  const own = rules.filter((r) => scope !== undefined && r.scope === scope);
  // The setting of a scope goes before the one for every package.
  return (own.length > 0 ? own : rules.filter((r) => r.scope === undefined)).find((r) => r.trust === 'none');
}

function unnamedHost(e: Entry, rule: RegistryRule): Signal {
  const file = clean(rule.file, 60);
  if (rule.base === undefined) {
    return signal('lockfile-foreign-host', `${file} sends it to a registry that deepwatch cannot tell`);
  }
  const { host } = new URL(rule.base);
  return signal('lockfile-foreign-host', `${file} sends it to ${clean(host, 90)}, not a configured registry`, {
    url: `${host}/${e.name}`,
  });
}

/**
 * Whether a tarball path under a registry names this package and version. npmjs and
 * yarnpkg: exactly `<name>/-/<base>-<version>.tgz`. Other registries shape it their own
 * way (Artifactory `@s/n/-/@s/n-1.0.0.tgz`, GitHub Packages `download/@s/n/1.0.0/<sha>`):
 * with `/-/` the path is read as on npmjs, only that it may begin with the path of a repository.
 * Without it the name must be there as whole path segments, not inside another scope, and right
 * after it the version, alone or in the name of the tarball.
 */
export function namesPackage(path: string, name: string, version: string, strict: boolean): boolean {
  const rel = safeDecode(path);
  const base = name.slice(name.lastIndexOf('/') + 1);
  if (rel === `${name}/-/${base}-${version}.tgz` || rel === `${name}/-/${name}-${version}.tgz`) return true;
  if (strict) return false;
  const segs = rel.split('/');
  // A server may read any of these as another path than the one that stands here.
  if (/[;?#\\]/.test(rel) || segs.some((s) => s === '.' || s === '..')) return false;
  if (rel.includes('/-/')) {
    // Font Awesome has a folder for the version: `@s/n/-/1.0.0/n-1.0.0.tgz`.
    // Artifactory may repeat the name as a folder: `n/-/n/n-1.0.0.tgz`.
    const inPath = packageOf(path.replace(`/-/${version}/`, '/-/').replace(`/-/${name}/${name}-`, () => `/-/${name}-`));
    return inPath?.name === name && inPath.version === version;
  }
  const want = name.split('/');
  // No package has such a name.
  if (want.length > 2) return false;
  let end = -1;
  for (let i = 0; i + want.length <= segs.length; i++) {
    end += (segs[i] as string).length + 1;
    const here = want.every((w, j) => segs[i + j] === w);
    const inOtherScope = want.length === 1 && i > 0 && (segs[i - 1] as string).startsWith('@');
    if (!here || inOtherScope) continue;
    // `download/@s/n-1.0.0.tgz` (npmmirror) and `versions/1.0.0/content` (Azure Artifacts) have a word between.
    const rest = want.length === 1 ? end : end + 1 + (want[1] as string).length;
    const after = rel.slice(rest + 1).replace(/^(?:-|download|versions)\//, '');
    if ([`${version}.tgz`, `${base}-${version}.tgz`, `${name}-${version}.tgz`].includes(after)) return true;
    // In the folder of the version: this tarball, or one plain word (`content`, the hash of GitHub Packages).
    const inFolder = after.startsWith(`${version}/`) ? after.slice(version.length + 1) : undefined;
    if (after === version || inFolder === `${base}-${version}.tgz` || /^[\w-]+$/.test(inFolder ?? '')) return true;
  }
  return false;
}

/** `https://Host/a/b` -> `https://host/a/b/`; undefined unless it is an http(s) URL. */
export function normalizeBase(url: string): string | undefined {
  const parsed = webUrl(url);
  if (parsed === undefined) return undefined;
  return `${parsed.protocol}//${parsed.host}${withoutEnd(parsed.pathname, '/')}/`;
}

/** Workspace folders read at most: the patterns come from the repository being checked. */
const MAX_WORKSPACES = 1000;
/** Patterns compared at most, each by a walk through the folders. The most in 265 real projects was 49. */
const MAX_PATTERNS = 200;

export interface ManifestDeps {
  /** Whether there is a readable package.json next to the lockfile. */
  found: boolean;
  specs: string[];
  /** Real names behind npm aliases. */
  names: string[];
  /** `folder` is relative to the lockfile, `` for the root. */
  pairs: Array<{ folder: string; name: string; spec: string }>;
  /** Folders that package.json lists as `workspaces`, without those only the lockfile names. */
  workspaces: string[];
  forced: Array<{ keys: string[]; spec: string }>;
}

/**
 * Dependency specs and names of the package.json next to the lockfile, of its `workspaces`
 * and of the `folders` the lockfile lists, plus the specs of overrides, resolutions and
 * catalogs. No package.json gives none; one that cannot be read gives none and a warning.
 */
export async function manifestDeps(
  lockfile: string,
  warnings: string[],
  folders: readonly string[] = [],
): Promise<ManifestDeps> {
  const root = dirname(lockfile);
  const out: ManifestDeps = { found: false, specs: [], names: [], pairs: [], workspaces: [], forced: [] };
  const manifest = await readManifest(join(root, 'package.json'), warnings);
  if (!manifest) return out;
  out.found = true;
  const manifests: Array<[string, Record<string, unknown>]> = [['', manifest]];
  const { declared, all } = await workspaceFolders(root, manifest['workspaces'], folders, warnings);
  out.workspaces = declared;
  await prefetch(all.map((folder) => join(root, folder, 'package.json')));
  for (const folder of all) {
    const workspace = await readManifest(join(root, folder, 'package.json'), warnings);
    if (workspace) manifests.push([folder, workspace]);
  }
  for (const [folder, m] of manifests) {
    for (const field of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
      const deps = m[field];
      if (!isObject(deps)) continue;
      for (const [name, spec] of Object.entries(deps)) {
        if (typeof spec !== 'string') continue;
        out.specs.push(spec);
        out.names.push(realName(name, spec));
        out.pairs.push({ folder, name, spec });
      }
    }
  }
  const pnpm = manifest['pnpm'];
  const workspaces = isObject(manifest['workspaces']) ? manifest['workspaces'] : {};
  const forced = [
    manifest['overrides'], manifest['resolutions'], isObject(pnpm) ? pnpm['overrides'] : undefined,
    manifest['catalog'], manifest['catalogs'], workspaces['catalog'], workspaces['catalogs'],
  ];
  for (const file of ['pnpm-workspace.yaml', '.yarnrc.yml']) {
    const settings = await readSettings(join(root, file), warnings);
    forced.push(settings['overrides'], settings['catalog'], settings['catalogs']);
  }
  out.forced = forced.flatMap((value) => nestedSpecs(value));
  out.specs.push(...out.forced.map((f) => f.spec));
  return out;
}

/**
 * The project's own specs, and what the lockfile installs for them. From the package.json
 * files whenever there is one: the lockfile only repeats them, and npm, pnpm and Bun do not
 * all notice when it says something else or lists folders that do not exist.
 */
export function projectDeps(
  lock: Pick<LockfileData, 'specs' | 'direct' | 'installed'>,
  manifest: ManifestDeps,
): { specs: Set<string>; direct: DirectEntry[]; own?: OwnSources } {
  if (!manifest.found) return { specs: lock.specs, direct: lock.direct };
  const { installed } = lock;
  const direct = installed
    ? manifest.pairs.flatMap(({ folder, name, spec }) => {
        const to = installed(folder, name);
        return to === undefined ? [] : [{ name, spec, to }];
      })
    : lock.direct;
  // npm and pnpm write a path relative to the lockfile, Yarn 2+ and Bun as the workspace has it.
  const paths = [
    ...manifest.pairs.flatMap(({ folder, spec }) => [localPath(spec, folder), localPath(spec)]),
    ...manifest.forced.map(({ spec }) => localPath(spec)),
  ];
  return { specs: new Set(manifest.specs), direct, own: { paths: new Set(paths), forced: manifest.forced } };
}

/** Settings of pnpm or Yarn that can hold dependency specs; none and a warning if unreadable. */
async function readSettings(file: string, warnings: string[]): Promise<Record<string, unknown>> {
  try {
    const text = await readFile(file, 'utf8');
    if (!/^(?:overrides|catalogs?):/m.test(text)) return {};
    const doc: unknown = parseYaml(text, file);
    return isObject(doc) ? doc : {};
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
      const why = err instanceof InputError ? whereUnreadable(err) : (err as Error).message;
      warnings.push(`cannot read ${file}: ${why}; URLs in its overrides and catalogs are not known`);
    }
    return {};
  }
}

/**
 * A warning that names the folders installed as packages, which nothing here reads: those a
 * package.json asks for, and those an npm lockfile links besides the workspaces.
 */
export function folderWarning(
  lock: Pick<LockfileData, 'links'>,
  manifest: { pairs: ReadonlyArray<{ name: string; spec: string }>; workspaces: readonly string[] },
): string | undefined {
  const own = new Set(manifest.workspaces);
  const found = new Map<string, string>();
  for (const { name, folder } of lock.links) if (!own.has(folder)) found.set(name, folder);
  for (const { name, spec } of manifest.pairs) if (isFolderSpec(spec) && !found.has(name)) found.set(name, spec);
  if (found.size === 0) return undefined;
  const list = [...found].sort(([a], [b]) => (a < b ? -1 : 1)).map(([name, folder]) => `${name} (${withoutCredentials(folder)})`);
  return `${found.size} folder(s) installed as packages were not checked, review their files: ${list.join(', ')}`;
}

async function readManifest(file: string, warnings: string[]): Promise<Record<string, unknown> | undefined> {
  try {
    const doc: unknown = JSON.parse(await readFile(file, 'utf8'));
    return isObject(doc) ? doc : undefined;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
      // The message of JSON.parse quotes the file, which may hold a URL with a token.
      warnings.push(`cannot read ${file}: ${err instanceof SyntaxError ? 'not valid JSON' : (err as Error).message}`);
    }
    return undefined;
  }
}

/** Whether Node compares a pattern quickly. Real ones may have a single group, such as `!(docs)`. */
function isQuick(pattern: string): boolean {
  return isSimple(pattern.slice(0, 201).replace(/[!@?]\([\w|.-]*\)|\[[\w-]*\]/, 'x')) && pattern.length <= 200;
}

/**
 * The folders of `workspaces` (a list, or `{ packages: [...] }` in Yarn 1) and those the
 * lockfile lists (pnpm keeps the patterns elsewhere), below `root` only.
 */
async function workspaceFolders(
  root: string,
  workspaces: unknown,
  listed: readonly string[],
  warnings: string[],
): Promise<{ declared: string[]; all: string[] }> {
  const list = isObject(workspaces) ? workspaces['packages'] : workspaces;
  const below = (p: string) => !isAbsolute(p) && !p.split(/[\\/]/).includes('..');
  const patterns = [...new Set((Array.isArray(list) ? list : []).filter(
    (p): p is string => typeof p === 'string' && !p.startsWith('!') && below(p),
  ))];
  const [quick, slow] = [patterns.filter(isQuick), patterns.filter((p) => !isQuick(p))];
  if (slow.length > 0) {
    const shown = slow.slice(0, 5).map((p) => clean(p, 60)).join(', ');
    warnings.push(`${slow.length} workspace pattern(s) in package.json are too complex to follow, and dependencies of the folders they stand for are not known: ${shown}`);
  }
  const found = new Set<string>();
  const skip = (name: string) => /(?:^|[\\/])(?:node_modules|\.git)$/.test(name);
  if (quick.length > MAX_PATTERNS) {
    warnings.push(`package.json has ${quick.length} workspace patterns: only the first ${MAX_PATTERNS} were followed, and dependencies of the other folders are not known`);
  }
  for (const pattern of quick.slice(0, MAX_PATTERNS)) {
    for await (const file of glob(`${withoutEnd(pattern, '/')}/package.json`, { cwd: root, exclude: skip })) {
      if (found.size >= MAX_WORKSPACES) return { declared: [...found], all: tooMany(found, warnings) };
      found.add(dirname(file).replaceAll('\\', '/'));
    }
  }
  const declared = [...found];
  for (const folder of listed) {
    if (folder === '' || !below(folder) || skip(folder)) continue;
    if (!found.has(folder) && found.size >= MAX_WORKSPACES) return { declared, all: tooMany(found, warnings) };
    found.add(folder);
  }
  return { declared, all: [...found].sort() };
}

function tooMany(found: ReadonlySet<string>, warnings: string[]): string[] {
  warnings.push(`more than ${MAX_WORKSPACES} workspace folders: the rest were not read`);
  return [...found];
}

/** Every string in nested objects with the keys that lead to it: npm overrides nest by dependent. */
function nestedSpecs(value: unknown, keys: string[] = []): Array<{ keys: string[]; spec: string }> {
  if (typeof value === 'string') return [{ keys, spec: value }];
  return isObject(value) ? Object.entries(value).flatMap(([key, v]) => nestedSpecs(v, [...keys, key])) : [];
}

const MAX_PATH = 4096;

/** `file:../a/./b.tgz` in `folder` -> `../a/b.tgz`, relative to where the folder is. */
function localPath(spec: string, folder = ''): string {
  const path = safeDecode(spec.replace(/^(?:file|link|portal|exec):(?:\/\/(?=\/))?/, '').replace(/#.*$/s, '')).replaceAll('\\', '/');
  // No system opens a longer one, and node:path takes minutes for a million of `../`. It counts as outside.
  if (path.length > MAX_PATH) return `../${path}`;
  return (isAbsolute(path) ? posix.normalize(path) : posix.join(folder, path)).replace(/(.)\/$/, '$1');
}

/** Whether a localPath leaves the project. */
function isOutside(path: string): boolean {
  return /^\.\.(?:\/|$)/.test(path) || isAbsolute(path);
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** `host/path?query` of an http(s) URL, for comparing URLs whatever their scheme or fragment. */
function urlKey(text: string): string | undefined {
  const url = webUrl(text);
  return url === undefined ? undefined : `${url.host}${url.pathname}${url.search}`;
}

function safeDecode(path: string): string {
  try {
    return decodeURIComponent(path);
  } catch {
    return path;
  }
}
