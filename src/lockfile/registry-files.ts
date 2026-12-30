import { isAbsolute, join, relative } from 'node:path';

import { InputError } from '../errors.ts';
import { readFile } from '../files.ts';
import { clean, withoutEnd } from '../text.ts';
import type { Env } from '../types.ts';
import type { Installer } from './index.ts';
import { networkSettings, type NetworkSetting } from './network.ts';
import { namesFolder, namesLockfile, switchesLockfile } from './storage.ts';
import { parseToml, type TomlTable, type TomlValue } from './toml.ts';
import { parseYaml, whereUnreadable, type YamlValue } from './yaml.ts';

/**
 * The registries that `pnpm-workspace.yaml` and `bunfig.toml` name. pnpm and Bun fetch from
 * them although nothing in their lockfiles says so. This only reads the settings; whether such
 * a registry is trusted is decided elsewhere. A setting that names one but cannot be read for
 * sure is an InputError: leaving it out would hide where the packages come from. An unknown
 * setting moves nothing, as both look theirs up by name: it is a warning if it sounds like one.
 */
export interface NamedRegistry {
  file: string;
  /** The setting that names it, e.g. `registries` or `install.scopes`. */
  setting: string;
  /** As written: it may hold credentials, so never print it. */
  url: string;
  /** Only for packages of this scope, e.g. `@corp`. Without a scope and a prefix: for every package. */
  scope?: string;
  /** Only for dependencies written with it (`work:^1.0.0`). */
  prefix?: string;
  /** The value comes from an environment variable of this machine. */
  fromVariable?: true;
}

export interface RegistrySettings {
  registries: NamedRegistry[];
  /** Proxies, and TLS checks that are off. */
  network: NetworkSetting[];
  /** Files with code that pnpm runs to change what it installs. */
  hooks: string[];
  /** Folders of a cache or store, and settings about the lockfile: each with its value as written. */
  folders: Array<[string, string]>;
  warnings: string[];
}

const NOTHING = (): RegistrySettings => ({ registries: [], network: [], hooks: [], folders: [], warnings: [] });

/** Unknown names that a newer package manager may take for a registry. */
const SOUNDS_LIKE_REGISTRY = /regist|scope|url/i;

/** Never with the value, which may be a token. */
function unknownSetting(file: string, where: string, name: string): string {
  // A name can be a URL, with a password in it.
  const shown = /^[\w.@ -]+$/.test(name) ? `"${clean(name, 40)}"` : 'a name that is no word';
  return `${file}: deepwatch does not know ${shown} in ${where}; if it names a registry, that was not checked`;
}

/** The registries that the settings in this folder name for a package manager. */
export async function namedRegistries(root: string, installer: Installer, env: Env): Promise<RegistrySettings> {
  if (installer === 'bun') {
    const text = await readOptional(join(root, 'bunfig.toml'), 'bunfig.toml');
    return text === undefined ? NOTHING() : bunRegistries(text, env);
  }
  if (installer !== 'pnpm') return NOTHING();
  const text = await readOptional(join(root, 'pnpm-workspace.yaml'), 'pnpm-workspace.yaml');
  if (text === undefined) return NOTHING();
  const { registries, network, hooks, folders, warnings, includes } = pnpmRegistries(text);
  for (const file of includes) {
    const path = join(root, file);
    const inside = relative(root, path);
    if (inside.startsWith('..') || isAbsolute(inside)) {
      throw new InputError('pnpm-workspace.yaml: "include" names a file outside the project, which is not read');
    }
    const included = await readOptional(path, file);
    if (included === undefined) throw new InputError(`pnpm-workspace.yaml: the included file ${file} does not exist`);
    const nested = pnpmRegistries(included, file, true);
    registries.push(...nested.registries);
    warnings.push(...nested.warnings);
    network.push(...nested.network);
    hooks.push(...nested.hooks);
    folders.push(...nested.folders);
  }
  return { registries, network, hooks, folders, warnings };
}

async function readOptional(path: string, name: string): Promise<string | undefined> {
  try {
    return await readFile(path, 'utf8');
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return undefined;
    throw new InputError(`cannot read ${name}, which may name registries: ${(err as NodeJS.ErrnoException).code ?? 'unknown error'}`);
  }
}

/** Settings of pnpm that decide where packages come from. */
const PNPM_SETTINGS: ReadonlySet<string> = new Set(['registry', 'registries', 'namedRegistries', 'pnprServer']);
/** Others that are read here, and that an `include` may take from another file. */
const PNPM_OTHERS: ReadonlySet<string> = new Set([
  'proxy', 'httpProxy', 'httpsProxy', 'strictSsl', 'ca', 'cafile', 'caFile', 'pnpmfile', 'globalPnpmfile',
  'storeDir', 'cacheDir', 'globalVirtualStoreDir', 'lockfileDir', 'gitBranchLockfile', 'mergeGitBranchLockfiles',
]);
/** Settings of pnpm that sound like it but do not move a package. */
const PNPM_HARMLESS: ReadonlySet<string> = new Set([
  'registrySupportsTimeField', 'packageManagerRegistries', 'lockfileIncludeTarballUrl', 'projectScopedOptionalPeers',
]);
/** A setting about the lockfile that is turned off. `lockfile` alone is no reason to read a file: it also has the format. */
const LOCKFILE_OFF = /(?:^[^\S\r\n\u2028\u2029]*|[{,]\s*)["']?(?:package-?lock|(?:shared-?workspace-?)?lockfile)["']?\s*:\s*["']?(?:false|no|off|[!&*])/im;
/** In lower case: pnpm 10 forms one name for scripts from `strictSsl` and `strictSSL`. */
const PNPM_NAMES: ReadonlyMap<string, string> = new Map(
  ['userconfig', 'globalconfig', ...PNPM_OTHERS, 'workspaceDir', 'useLockfile', 'update', 'lockfile', 'packageLock', 'sharedWorkspaceLockfile'].map((name) => [name.toLowerCase(), name]),
);
/**
 * How pnpm writes its own settings. It hands every other key at the top of pnpm-workspace.yaml to
 * scripts as well, under a name that it forms from the key. So a key in any other form is refused,
 * and not searched for the settings that it may turn into.
 */
const PNPM_KEY = /^[a-z][A-Za-z0-9]*$/;

/** The settings of a project's pnpm-workspace.yaml, which an install in a script may follow. An InputError if they cannot be told. */
export function pnpmSettings(text: string, file: string): Record<string, YamlValue> {
  const doc = parseYaml(text, file) ?? {};
  if (!isMapping(doc)) throw new InputError(`${file}: the top level is not a mapping; deepwatch cannot tell where the packages come from`);
  const odd = Object.keys(doc).find((key) => !PNPM_KEY.test(key));
  if (odd !== undefined) {
    const shown = /^[\w.@ -]+$/.test(odd) ? `the setting "${clean(odd, 40)}"` : 'a setting';
    throw new InputError(`${file}: ${shown} is not written as pnpm writes its settings (letters and digits, like storeDir); deepwatch cannot tell where the packages come from`);
  }
  return doc;
}

/**
 * What pnpm 10 hands from pnpm-workspace.yaml to every script as `npm_config_*`: the npm, pnpm
 * or Bun that a script starts follows it.
 */
export function pnpmHandedOn(doc: Record<string, YamlValue>, file: string): Pick<RegistrySettings, 'registries' | 'network'> {
  const fail = (problem: string): never => {
    throw new InputError(`${file} ${problem}; deepwatch cannot tell where the packages come from`);
  };
  const settings = namedSettings(doc);
  for (const [name, value] of settings) {
    if ((name === 'userconfig' || name === 'globalconfig') && value !== null) fail(`sets ${name}, another file with settings`);
  }
  const url = Object.hasOwn(doc, 'registry') ? (doc['registry'] ?? null) : null;
  const network = networkSettings(file, settings);
  // pnpm leaves out a registry with a variable.
  if (url === null || (typeof url === 'string' && url.includes('${'))) return { registries: [], network };
  if (typeof url !== 'string' || !isHttpUrl(url)) return fail('has a registry that is not an http(s) URL');
  return { registries: [{ file, setting: 'registry', url }], network };
}

const namedSettings = (doc: Record<string, YamlValue>) =>
  Object.entries(doc).map(([key, value]): [string, YamlValue] => [PNPM_OTHERS.has(key) ? key : (PNPM_NAMES.get(key.toLowerCase()) ?? key), value]);

/** What an entry of `registries` keyed by URL may say. */
const DECLARATION_FIELDS: ReadonlySet<string> = new Set([
  'serverType', 'supportsTimeField', 'missingTime', 'networkConcurrency', 'scopes', 'prefix', 'ecosystem', 'packages',
]);
const OTHER_ECOSYSTEMS: ReadonlySet<unknown> = new Set(['cargo', 'pypi']);

/**
 * The registries of a pnpm-workspace.yaml: `registry`, `registries` by scope (`default` for all)
 * or by URL, `namedRegistries`, and the `pnprServer` that resolves in pnpm's place. `includes`
 * are the local files that may hold these settings instead.
 */
export function pnpmRegistries(
  text: string,
  file = 'pnpm-workspace.yaml',
  included = false,
  /** False for the user's own config.yaml: pnpm 10, which hands settings on, does not read that one. */
  isHanded = true,
): RegistrySettings & { includes: string[] } {
  const registries: NamedRegistry[] = [];
  const warnings: string[] = [];
  const includes: string[] = [];
  // Without these words, or an escape that could spell them, there is nothing to read in a file of
  // the user: other settings may use YAML that is refused here. A NUL is text in another encoding.
  const nothing = { ...NOTHING(), includes };
  if (!isHanded && !/regist|scope|url|include|pnprServer|proxy|ssl|pnpmfile|storeDir|cacheDir|lockfileDir|workspaceDir|useLockfile|gitBranchLockfile|(?<![\w-])update(?![\w-])|\$\{|^[^\S\r\n\u2028\u2029]*["']?ca(?:file)?["']?\s*:|\\|\0/im.test(text)) {
    if (!LOCKFILE_OFF.test(text)) return nothing;
    try {
      if (!isMapping(parseYaml(text, file))) throw new InputError(`${file}: the top level is not a mapping`);
    } catch (err) {
      if (!(err instanceof InputError)) throw err;
      // Only good for a warning, so what cannot be read is one too: pnpm may read it well.
      const why = `${file} may make an install leave this lockfile out, which deepwatch cannot tell (${whereUnreadable(err)})`;
      return { ...nothing, warnings: [`${why}: look for lockfile, packageLock and sharedWorkspaceLockfile in it`] };
    }
  }
  const fail = (problem: string): never => {
    throw new InputError(`${file}: ${problem}; deepwatch cannot tell where the packages come from`);
  };
  const doc = isHanded ? pnpmSettings(text, file) : parseYaml(text, file);
  if (doc === null) return nothing;
  if (!isMapping(doc)) return fail('the top level is not a mapping');

  const add = (setting: string, url: YamlValue | undefined, more: { scope?: string; prefix?: string } = {}) => {
    if (typeof url !== 'string' || !isHttpUrl(url)) return fail(`"${setting}" has a registry that is not an http(s) URL`);
    if (url.includes('${')) return fail(`"${setting}" has a registry with a variable, which pnpm refuses in this file`);
    registries.push({ file, setting, url, ...more });
  };
  const get = (name: string) => (Object.hasOwn(doc, name) ? doc[name] : undefined);
  // pnpm 10 and 11 fill in variables in names too, and `${X-registries}` is one of any name.
  const hasVariable = (name: string) => name.includes('${');
  for (const key of Object.keys(doc)) {
    if (hasVariable(key)) return fail('a setting has a variable in its name');
    if (SOUNDS_LIKE_REGISTRY.test(key) && !PNPM_SETTINGS.has(key) && !PNPM_HARMLESS.has(key)) {
      warnings.push(unknownSetting(file, 'the settings', key));
    }
  }

  const registry = get('registry');
  if (registry !== undefined && registry !== null) add('registry', registry);
  const network = isHanded ? pnpmHandedOn(doc, file).network : networkSettings(file, Object.entries(doc));
  const server = get('pnprServer');
  if (server !== undefined && server !== null) add('pnprServer', server);
  const named = get('namedRegistries') ?? {};
  if (!isMapping(named)) return fail('"namedRegistries" is not a mapping');
  for (const [prefix, url] of Object.entries(named)) add('namedRegistries', url, { prefix });

  const entries = get('registries') ?? {};
  if (!isMapping(entries)) return fail('"registries" is not a mapping');
  for (const [key, value] of Object.entries(entries)) {
    if (!isMapping(value)) {
      if (key === 'default') add('registries', value);
      else if (/^@[^/\s]+$/.test(key)) add('registries', value, { scope: key.toLowerCase() });
      else if (/[:/]/.test(key)) fail('"registries" has a registry without its settings');
      // Without its `@`, pnpm finds no package for it.
      else warnings.push(unknownSetting(file, '"registries"', key));
      continue;
    }
    for (const field of Object.keys(value)) {
      if (!DECLARATION_FIELDS.has(field)) warnings.push(unknownSetting(file, 'an entry of "registries"', field));
    }
    const { scopes = [], prefix, ecosystem = 'npm' } = value;
    if (OTHER_ECOSYSTEMS.has(ecosystem)) continue;
    if (ecosystem !== 'npm') fail('"registries" has an entry for an unknown ecosystem');
    if (!Array.isArray(scopes)) return fail('"registries" has "scopes" that are not a list');
    for (const scope of scopes) {
      if (typeof scope !== 'string' || !/^@[^/\s]*$/.test(scope)) return fail('"registries" has a scope that does not start with "@"');
      // A bare `@` is the registry of all packages.
      add('registries', key, scope === '@' ? {} : { scope: scope.toLowerCase() });
    }
    if (prefix === undefined) continue;
    if (typeof prefix !== 'string') return fail('"registries" has a prefix that is not text');
    add('registries', key, { prefix });
  }

  const include = get('include') ?? {};
  if (!isMapping(include)) return fail('"include" is not a mapping');
  if (included && Object.keys(include).length > 0) return fail('"include" in an included file');
  for (const [source, settings] of Object.entries(include)) {
    if (settings !== '*' && !(Array.isArray(settings) && settings.every((s) => typeof s === 'string'))) {
      return fail('"include" has a source without a list of settings');
    }
    if (settings !== '*' && settings.some((s) => hasVariable(s as string))) return fail('"include" has a variable in the name of a setting');
    if (settings !== '*' && !settings.some((s) => [PNPM_SETTINGS, PNPM_OTHERS].some((names) => names.has((s as string).split('.')[0] as string)))) {
      if (!settings.some((s) => switchesLockfile(s as string))) continue;
      // Only good for a warning, so what cannot be read is one too.
      if (/^\.\.?\/[^*?[\]{}\\]*$/.test(source)) includes.push(source);
      else warnings.push(`${file} takes a setting about the lockfile from another file, which deepwatch did not read`);
      continue;
    }
    if (!/^\.\.?\//.test(source)) return fail('"include" takes registries from a package');
    if (/[*?[\]{}\\]/.test(source)) return fail('"include" has a pattern for a file name');
    includes.push(source);
  }
  const settings = isHanded ? namedSettings(doc) : Object.entries(doc);
  const all = (name: string) => settings.flatMap(([key, value]) => (key === name ? [value] : []));
  // A mapping has settings of pnpm 11, and does nothing in 10.
  if (all('update').some((update) => update && !isMapping(update))) {
    throw new InputError(`${file} sets update: pnpm 10 would install newer versions than the lockfile has, which deepwatch does not check. Take the setting out`);
  }
  const hooks = ['pnpmfile', 'globalPnpmfile'].flatMap((name) => all(name).flatMap((value) => value ?? [])).map(String);
  const folders = settings.flatMap(([name, value]): Array<[string, string]> =>
    (namesFolder('pnpm', name) || namesLockfile(name) || switchesLockfile(name)) && value !== null && name !== 'useLockfile' ? [[name, String(value)]] : [],
  );
  // pnpm 10 takes whatever counts as false in JavaScript.
  if (all('useLockfile').some((value) => value !== true)) folders.push(['useLockfile', 'false']);
  return { registries, network, hooks, folders, warnings, includes };
}

/** The registries of a bunfig.toml: `registry` in `[install]`, and `[install.scopes]`. */
export function bunRegistries(text: string, env: Env, file = 'bunfig.toml'): RegistrySettings {
  // As for pnpm: without these words there is nothing to read.
  if (!/regist|scope|url|proxy|ssl|\bca|cache|\\|\0/i.test(text)) return NOTHING();
  const registries: NamedRegistry[] = [];
  const warnings: string[] = [];
  const fail = (problem: string): never => {
    throw new InputError(`${file}: ${problem}; deepwatch cannot tell where the packages come from`);
  };
  const install = parseToml(text, file).get('install');
  if (install === undefined) return NOTHING();
  if (!(install instanceof Map)) return fail('"install" is not a table');

  const add = (setting: string, value: TomlValue, scope?: string) => {
    let url = value;
    if (value instanceof Map) {
      for (const key of value.keys()) {
        if (key !== 'url' && SOUNDS_LIKE_REGISTRY.test(key)) warnings.push(unknownSetting(file, `a registry of "${setting}"`, key));
      }
      // Without a URL, Bun keeps the default registry.
      if (!value.has('url')) return;
      url = value.get('url') as TomlValue;
    }
    if (typeof url !== 'string') return fail(`"${setting}" has a registry that is not text`);
    // Bun takes the variable only when the whole value is one.
    const variable = url.startsWith('$');
    if (variable) url = env[withoutEnd(url.slice(1), '/')] ?? fail(`"${setting}" has a registry from a variable that is not set`);
    if (!isHttpUrl(url)) return fail(`"${setting}" has a registry that is not an http(s) URL`);
    registries.push({ file, setting, url, ...(scope !== undefined && { scope }), ...(variable && { fromVariable: true as const }) });
  };

  for (const [key, value] of install as TomlTable) {
    if (key === 'registry') add('install.registry', value);
    else if (key === 'scopes') {
      if (!(value instanceof Map)) return fail('"install.scopes" is not a table');
      for (const [name, registry] of value) {
        const scope = name.replace(/^@/, '');
        if (!/^[^@/\s]+$/.test(scope)) return fail('"install.scopes" has a name that is no scope');
        add('install.scopes', registry, `@${scope.toLowerCase()}`);
      }
    } else if (SOUNDS_LIKE_REGISTRY.test(key)) {
      warnings.push(unknownSetting(file, '"install"', key));
    }
  }
  const cache = install.get('cache');
  const dir = cache instanceof Map ? cache.get('dir') : cache;
  const folders: Array<[string, string]> = dir === undefined || dir === true ? [] : [[cache instanceof Map ? 'install.cache.dir' : 'install.cache', String(dir)]];
  return { registries, network: networkSettings(file, install), hooks: [], folders, warnings };
}

function isMapping(value: YamlValue | undefined): value is { [key: string]: YamlValue } {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isHttpUrl(value: string): boolean {
  const url = URL.parse(value);
  return url !== null && /^https?:$/.test(url.protocol);
}
