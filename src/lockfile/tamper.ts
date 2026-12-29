import { glob, readFile } from 'node:fs/promises';
import { basename, dirname, isAbsolute, join } from 'node:path';

import { InputError } from '../errors.ts';
import { clean } from '../text.ts';
import type { Env, Signal, SignalCode } from '../types.ts';
import type { DirectEntry, Entry, LockfileData } from './collect.ts';
import { isFolderSpec, isRegistrySpec, realName, repoKey, tarballPath } from './spec.ts';
import { parseYaml, whereUnreadable } from './yaml.ts';

/**
 * Lockfile tampering: entries that make the package manager fetch something other than
 * what the project asked for. A pull request can change a `resolved` URL in a lockfile
 * that nobody reads; these checks look at every copy of every package, offline.
 */

export const LOCKFILE_POINTS = {
  urlMismatch: 60,
  foreignHost: 60,
  undeclaredUrl: 60,
  nameMismatch: 60,
  http: 30,
  noIntegrity: 20,
} as const;

/** npmjs and its Yarn 1 alias. Their tarball URLs always have the standard shape. */
export const DEFAULT_REGISTRIES: readonly string[] = [
  'https://registry.npmjs.org/',
  'https://registry.yarnpkg.com/',
];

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
}

/**
 * Signals for lockfile entries, by `name@version`. `specs` are the project's own
 * dependency specs (a URL there is one the project asked for); `registries` are base URLs
 * of the registries tarballs may come from (DEFAULT_REGISTRIES and configured ones).
 *
 * - a URL on a registry that does not name this package and version: `lockfile-url-mismatch`
 *   (`registry.npmjs.org/@evil/lodash/-/lodash-4.17.21.tgz` for lodash@4.17.21);
 * - a registry-shaped URL on another host: `lockfile-foreign-host`;
 * - any other URL, git repository or local tarball that the project did not ask for:
 *   `lockfile-undeclared-url`;
 * - another package in place of a direct dependency, or of any one in a yarn.lock:
 *   `lockfile-name-mismatch`;
 * - plain http: `lockfile-http`;
 * - a registry package without an integrity hash, in a lockfile that records them:
 *   `lockfile-no-integrity` (npm would install it unverified).
 *
 * Local folders are not checked.
 */
export function lockfileSignals(
  entries: readonly Entry[],
  specs: ReadonlySet<string>,
  registries: readonly string[],
  direct: readonly DirectEntry[] = [],
): Map<string, Signal[]> {
  const bases = registries.flatMap((url): Registry[] => {
    const base = normalizeBase(url);
    if (base === undefined) return [];
    const parsed = new URL(base);
    return [
      {
        key: `${parsed.host}${parsed.pathname}`,
        http: parsed.protocol === 'http:',
        strict: DEFAULT_REGISTRIES.includes(base),
      },
    ];
  });
  // Longest first, so a registry under a path wins over one at the host's root.
  bases.sort((a, b) => b.key.length - a.key.length);
  const declared: Declared = {
    urls: new Set([...specs].flatMap((spec) => urlKey(spec) ?? [])),
    repos: new Set([...specs].flatMap((spec) => repoKey(spec) ?? [])),
    tarballs: [...specs].flatMap((spec) => tarballPath(spec) ?? []),
  };
  const recordsIntegrity = entries.some((e) => e.source === 'registry' && e.integrity !== undefined);

  const out = new Map<string, Signal[]>();
  const add = (e: Entry, signal: Signal) => {
    const id = `${e.name}@${e.version}`;
    const list = out.get(id) ?? [];
    if (!list.some((s) => s.code === signal.code && s.text === signal.text)) list.push(signal);
    out.set(id, list);
  };
  for (const { entry, signal } of replaced(entries, specs, direct)) add(entry, signal);
  for (const e of entries) for (const signal of entrySignals(e, bases, declared, recordsIntegrity)) add(e, signal);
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
): Array<{ entry: Entry; signal: Signal }> {
  const byPath = new Map(entries.map((e) => [e.path, e]));
  // An override may put another package there on purpose: `"lodash": "npm:lodash-es@4"`.
  const aliases = new Set([...specs].filter((s) => s.startsWith('npm:')).map((s) => realName('', s)));
  return direct.flatMap(({ name, spec, to }) => {
    const entry = byPath.get(to);
    const wanted = realName(name, spec);
    if (!entry || !isRegistrySpec(spec) || entry.name === wanted || aliases.has(entry.name)) return [];
    const text = `lockfile installs ${clean(entry.name, 60)} where ${clean(wanted, 60)} is asked for`;
    return [{ entry, signal: signal('lockfile-name-mismatch', text, LOCKFILE_POINTS.nameMismatch) }];
  });
}

/** A git repository or a file that no spec of the project names, or undefined. */
function undeclaredSource(e: Entry, declared: Declared): Signal | undefined {
  const resolved = e.resolved as string;
  const tarball = tarballPath(resolved);
  let what: string;
  if (tarball !== undefined) {
    if (declared.tarballs.some((d) => d === tarball || tarball.endsWith(`/${d}`) || d.endsWith(`/${tarball}`))) return undefined;
    what = 'local tarball';
  } else {
    // A folder: its files are in the repository, where a reviewer sees them.
    if (e.source === 'file') return undefined;
    const repo = repoKey(resolved);
    if (repo !== undefined && declared.repos.has(repo)) return undefined;
    what = 'git source';
  }
  // As the lockfile writes it, without scheme and commit, to find the line and its history.
  const written = resolved.replace(/^[a-z][a-z0-9+.-]*:(?:\/\/)?/i, '').replace(/#.*$/, '');
  const text = `${what} no project package.json asks for: ${clean(written, 90)}`;
  return signal('lockfile-undeclared-url', text, LOCKFILE_POINTS.undeclaredUrl, written);
}

function entrySignals(
  e: Entry,
  bases: readonly Registry[],
  declared: Declared,
  recordsIntegrity: boolean,
): Signal[] {
  const found: Signal[] = [];
  const later: Signal[] = [];
  if (e.source === 'registry' && recordsIntegrity && e.integrity === undefined && !e.bundled) {
    later.push(signal('lockfile-no-integrity', 'no integrity hash in the lockfile', LOCKFILE_POINTS.noIntegrity));
  }
  if (e.resolved === undefined) return later;
  // A URL is judged as one even where the lockfile also names a folder: it is what gets fetched.
  const url = e.source === 'git' ? undefined : parseUrl(e.resolved);
  if (url === undefined) {
    const undeclared = undeclaredSource(e, declared);
    return undeclared ? [undeclared, ...later] : later;
  }

  const key = `${url.host}${url.pathname}`;
  const base = bases.find((b) => key.startsWith(b.key));
  if (url.protocol === 'http:' && !base?.http) {
    found.push(signal('lockfile-http', 'lockfile URL uses plain http', LOCKFILE_POINTS.http, key));
  }
  const shown = clean(`${url.host}${url.pathname}`, 90);
  if (declared.urls.has(key)) {
    // The project asked for this URL itself.
  } else if (base === undefined && e.source === 'registry') {
    const text = `lockfile URL on ${url.host}, not a configured registry`;
    found.unshift(signal('lockfile-foreign-host', text, LOCKFILE_POINTS.foreignHost, key));
  } else if (base === undefined) {
    const text = `URL tarball no project package.json asks for: ${shown}`;
    found.unshift(signal('lockfile-undeclared-url', text, LOCKFILE_POINTS.undeclaredUrl, key));
  } else if (!namesPackage(key.slice(base.key.length), e.name, e.version, base.strict)) {
    const text = `lockfile URL is for another package or version: ${shown}`;
    found.unshift(signal('lockfile-url-mismatch', text, LOCKFILE_POINTS.urlMismatch, key));
  }
  return [...found, ...later];
}

/**
 * Whether a tarball path under a registry names this package and version. npmjs and
 * yarnpkg: exactly `<name>/-/<base>-<version>.tgz`. Other registries shape it their own
 * way (Artifactory `@s/n/-/@s/n-1.0.0.tgz`, GitHub Packages `download/@s/n/1.0.0/<sha>`):
 * the name must be there as whole path segments, not inside another scope, followed by
 * the version.
 */
export function namesPackage(path: string, name: string, version: string, strict: boolean): boolean {
  const rel = safeDecode(path);
  const base = name.slice(name.lastIndexOf('/') + 1);
  if (rel === `${name}/-/${base}-${version}.tgz` || rel === `${name}/-/${name}-${version}.tgz`) return true;
  if (strict) return false;
  const segs = rel.split('/');
  const want = name.split('/');
  for (let i = 0; i + want.length <= segs.length; i++) {
    const here = want.every((w, j) => segs[i + j] === w);
    const inOtherScope = want.length === 1 && i > 0 && (segs[i - 1] as string).startsWith('@');
    if (here && !inOtherScope) return segs.slice(i + want.length).some((s) => s.includes(version));
  }
  return false;
}

/** `https://Host/a/b` -> `https://host/a/b/`; undefined unless it is an http(s) URL. */
export function normalizeBase(url: string): string | undefined {
  const parsed = parseUrl(url.trim());
  if (parsed === undefined) return undefined;
  return `${parsed.protocol}//${parsed.host}${parsed.pathname.replace(/\/*$/, '/')}`;
}

/** A registry for a message, without its path: some registries take a token there. */
function hostOnly(base: string): string {
  const { origin, pathname } = new URL(base);
  return `${origin}/${pathname === '/' ? '' : '...'}`;
}

export interface RegistryConfig {
  /** Base URLs, DEFAULT_REGISTRIES first. */
  registries: string[];
  /** Scopes an .npmrc sends to a registry other than npmjs or yarnpkg, e.g. `@corp`. */
  privateScopes: string[];
  /**
   * Whether packages without a scope setting may come from another registry than npmjs or
   * yarnpkg. A setting that cannot be read counts: it may be one.
   */
  otherDefault: boolean;
  warnings: string[];
}

/** Whether the project's settings may send this package to another registry than npmjs or yarnpkg. */
export function fromElsewhere(name: string, config: Pick<RegistryConfig, 'privateScopes' | 'otherDefault'>): boolean {
  return config.otherDefault || config.privateScopes.includes(name.toLowerCase().replace(/\/.*$/, ''));
}

/**
 * The registries a lockfile may fetch tarballs from: npmjs and yarnpkg, `--registry`,
 * `$npm_config_registry`, and the `registry` / `@scope:registry` settings of the .npmrc
 * next to the lockfile and of the user config npm reads (`$npm_config_userconfig`, which
 * npm and npx set). A setting that cannot be read is a warning and is left out, which only
 * makes the check stricter; a bad `--registry` is an InputError.
 */
export async function allowedRegistries(
  lockfile: string,
  extra: readonly string[],
  env: Env,
): Promise<RegistryConfig> {
  const warnings: string[] = [];
  const found = [...DEFAULT_REGISTRIES];
  const privateScopes = new Set<string>();
  const isOther = (base: string | undefined) => base === undefined || !DEFAULT_REGISTRIES.includes(base.replace(/^http:/, 'https:'));
  let otherDefault = env['YARN_NPM_REGISTRY_SERVER'] ? isOther(normalizeBase(env['YARN_NPM_REGISTRY_SERVER'])) : false;
  for (const url of extra) {
    const base = normalizeBase(url);
    if (base === undefined) throw new InputError(`--registry must be an http(s) URL, got "${url}"`);
    found.push(base);
    otherDefault ||= isOther(base);
  }
  const fromEnv = env['npm_config_registry'] ?? env['NPM_CONFIG_REGISTRY'];
  if (fromEnv) {
    const base = normalizeBase(fromEnv);
    otherDefault ||= isOther(base);
    if (base === undefined) warnings.push(`npm_config_registry is not an http(s) URL; ignored`);
    else found.push(base);
  }
  const userconfig = env['npm_config_userconfig'] ?? env['NPM_CONFIG_USERCONFIG'];
  const root = dirname(lockfile);
  const own = [join(root, '.npmrc'), ...(basename(lockfile) === 'yarn.lock' ? [join(root, '.yarnrc.yml')] : [])]
    .filter((file) => file !== userconfig);
  /** Registries the project's own files name, with that file. */
  const named = new Map<string, string>();
  for (const file of [...own, ...(userconfig ? [userconfig] : [])]) {
    let text: string;
    try {
      text = await readFile(file, 'utf8');
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
        warnings.push(`cannot read ${file}: ${(err as Error).message}; its registries are not trusted`);
        otherDefault = true;
      }
      continue;
    }
    const { urls, problems, scopes } = file.endsWith('.yarnrc.yml') ? yarnrcRegistries(text, env) : npmrcRegistries(text, env);
    for (const p of problems) warnings.push(`${file}: ${p}`);
    const scoped = scopes.map((s) => s.url);
    const defaults = urls.filter((url) => {
      const at = scoped.indexOf(url);
      if (at !== -1) scoped.splice(at, 1);
      return at === -1;
    });
    otherDefault ||= problems.length > 0 || defaults.some((url) => isOther(normalizeBase(url)));
    for (const { scope, url } of scopes) {
      const base = normalizeBase(url);
      if (base !== undefined && !DEFAULT_REGISTRIES.includes(base.replace(/^http:/, 'https:'))) privateScopes.add(scope);
    }
    for (const url of urls) {
      const base = normalizeBase(url);
      // A variable's value may be a secret: only a value that the file itself spells out is shown.
      const literal = text.includes(url);
      if (base === undefined) warnings.push(`${file}: a registry is not an http(s) URL; ignored`);
      else if (!own.includes(file)) found.push(base);
      else if (!named.has(base)) {
        named.set(base, `${literal ? hostOnly(base) : 'one set by a variable'} (${basename(file)})`);
      }
    }
  }
  // Whoever can change the lockfile can change these files too.
  const unconfirmed = [...named].filter(([base]) => !found.includes(base)).map(([, text]) => text);
  if (unconfirmed.length > 0) {
    warnings.push(
      `trusted as a registry only because a file of the project names it: ${[...new Set(unconfirmed)].join(', ')}; ` +
        'make sure that it is yours, --registry <url> or your own npm settings confirm it',
    );
  }
  // Yarn asks for an own setting before it uses http: here it does not make http fine.
  found.push(...[...named].map(([base, text]) => (text.endsWith('(.yarnrc.yml)') ? base.replace(/^http:/, 'https:') : base)));
  return { registries: [...new Set(found)], privateScopes: [...privateScopes].sort(), otherDefault, warnings };
}

/**
 * The `registry` and `@scope:registry` values of an .npmrc, with `${VAR}` expanded the
 * way npm does (`${VAR?}` may be unset). Lines it cannot expand are reported, not guessed.
 */
export function npmrcRegistries(
  text: string,
  env: Env,
): { urls: string[]; problems: string[]; scopes: Array<{ scope: string; url: string }> } {
  const urls: string[] = [];
  const problems: string[] = [];
  const scopes: Array<{ scope: string; url: string }> = [];
  text.split(/\r?\n/).forEach((raw, i) => {
    const line = raw.trim();
    if (line === '' || line.startsWith('#') || line.startsWith(';')) return;
    const m = /^(?:(@[^:=\s]+):)?registry\s*=\s*(.*)$/i.exec(line);
    if (!m) return;
    let value = (m[2] as string).trim().replace(/^"(.*)"$/, '$1').replace(/^'(.*)'$/, '$1');
    let missing: string | undefined;
    value = value.replace(/\$\{([^${}?]+)(\?)?\}/g, (_, name: string, optional: string | undefined) => {
      const v = env[name];
      if (v === undefined && optional === undefined) missing ??= name;
      return v ?? '';
    });
    if (missing !== undefined) problems.push(`line ${i + 1}: registry uses \${${missing}}, which is not set; ignored`);
    else if (value !== '') {
      urls.push(value);
      if (m[1] !== undefined) scopes.push({ scope: (m[1] as string).toLowerCase(), url: value });
    }
  });
  return { urls, problems, scopes };
}

/**
 * The `npmRegistryServer` of a .yarnrc.yml and of its `npmScopes`, with `${VAR}`,
 * `${VAR-default}` and `${VAR:-default}` expanded the way Yarn 2+ does.
 */
export function yarnrcRegistries(text: string, env: Env): ReturnType<typeof npmrcRegistries> {
  const out: ReturnType<typeof npmrcRegistries> = { urls: [], problems: [], scopes: [] };
  if (!text.includes('npmRegistryServer')) return out;
  let doc: unknown;
  try {
    doc = parseYaml(text);
  } catch (err) {
    out.problems.push(`${whereUnreadable(err)}; its registries are not trusted`);
    return out;
  }
  const add = (settings: unknown, scope?: string) => {
    const raw = isObject(settings) ? settings['npmRegistryServer'] : undefined;
    if (typeof raw !== 'string') return;
    let missing: string | undefined;
    const url = raw.replace(/\$\{(\w+)(?:(:)?-([^}]*))?\}/g, (_, name: string, colon?: string, fallback?: string) => {
      const v = env[name];
      if (v !== undefined && (v !== '' || colon === undefined)) return v;
      if (fallback === undefined && v === undefined) missing ??= name;
      return fallback ?? '';
    });
    if (missing !== undefined) out.problems.push(`npmRegistryServer uses \${${missing}}, which is not set; ignored`);
    else {
      out.urls.push(url);
      if (scope !== undefined) out.scopes.push({ scope: `@${scope.toLowerCase()}`, url });
    }
  };
  add(doc);
  const scopes = isObject(doc) ? doc['npmScopes'] : undefined;
  for (const [scope, settings] of Object.entries(isObject(scopes) ? scopes : {})) add(settings, scope);
  return out;
}

/** Workspace folders read at most: the patterns come from the repository being checked. */
const MAX_WORKSPACES = 1000;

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
  const out: ManifestDeps = { found: false, specs: [], names: [], pairs: [], workspaces: [] };
  const manifest = await readManifest(join(root, 'package.json'), warnings);
  if (!manifest) return out;
  out.found = true;
  const manifests: Array<[string, Record<string, unknown>]> = [['', manifest]];
  const { declared, all } = await workspaceFolders(root, manifest['workspaces'], folders, warnings);
  out.workspaces = declared;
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
  for (const value of forced) out.specs.push(...nestedStrings(value));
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
): { specs: Set<string>; direct: DirectEntry[] } {
  if (!manifest.found) return { specs: lock.specs, direct: lock.direct };
  const { installed } = lock;
  const direct = installed
    ? manifest.pairs.flatMap(({ folder, name, spec }) => {
        const to = installed(folder, name);
        return to === undefined ? [] : [{ name, spec, to }];
      })
    : lock.direct;
  return { specs: new Set(manifest.specs), direct };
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
  const list = [...found].sort(([a], [b]) => (a < b ? -1 : 1)).map(([name, folder]) => `${name} (${folder})`);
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
  const patterns = (Array.isArray(list) ? list : []).filter(
    (p): p is string => typeof p === 'string' && !p.startsWith('!') && below(p),
  );
  const found = new Set<string>();
  const skip = (name: string) => /(?:^|[\\/])(?:node_modules|\.git)$/.test(name);
  for (const pattern of patterns) {
    for await (const file of glob(`${pattern.replace(/\/+$/, '')}/package.json`, { cwd: root, exclude: skip })) {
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

/** Every string in nested objects: npm overrides nest by dependent. */
function nestedStrings(value: unknown): string[] {
  if (typeof value === 'string') return [value];
  return isObject(value) ? Object.values(value).flatMap(nestedStrings) : [];
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function signal(code: SignalCode, text: string, points: number, url?: string): Signal {
  return url === undefined ? { code, text, points } : { code, text, points, url };
}

/** An http(s) URL, or undefined. */
function parseUrl(text: string): URL | undefined {
  if (!/^https?:\/\//i.test(text)) return undefined;
  try {
    return new URL(text);
  } catch {
    return undefined;
  }
}

/** `host/path` of an http(s) URL, for comparing URLs whatever their scheme, query or fragment. */
function urlKey(text: string): string | undefined {
  const url = parseUrl(text);
  return url === undefined ? undefined : `${url.host}${url.pathname}`;
}

function safeDecode(path: string): string {
  try {
    return decodeURIComponent(path);
  } catch {
    return path;
  }
}
