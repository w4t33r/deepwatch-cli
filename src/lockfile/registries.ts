import { readdir, readFile, stat } from 'node:fs/promises';
import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { parseEnv } from 'node:util';

import { InputError } from '../errors.ts';
import { clean, shellQuote } from '../text.ts';
import type { Env } from '../types.ts';
import type { RegistryRule } from './collect.ts';
import type { Installer, ParsedLockfile } from './index.ts';
import { describeNetwork, networkSetting, networkSettings, type NetworkSetting } from './network.ts';
import { namedRegistries } from './registry-files.ts';
import {
  corepackProblems, inProject, isNoFolder, isOnOtherComputer, listsFolder, lockfileWarnings, namesFolder, namesLockfile, switchesLockfile, type FolderSetting, type Project,
} from './storage.ts';
import { DEFAULT_REGISTRIES, normalizeBase } from './tamper.ts';
import { parseYaml, whereUnreadable } from './yaml.ts';

/**
 * Which registries packages may come from. npmjs, yarnpkg, `--registry`, the environment and
 * the user's own npm settings count. A file of the project does not: whoever can change the
 * lockfile can change that file as well, and the package manager follows it although nothing
 * in the lockfile says so.
 */
export interface RegistryConfig {
  /** Base URLs that any package may come from, DEFAULT_REGISTRIES first. */
  registries: string[];
  /** Where the project's own files send a scope or, with Yarn 1 only, every package. */
  rules: RegistryRule[];
  /** Scopes that a setting sends to a registry other than npmjs or yarnpkg, e.g. `@corp`. */
  privateScopes: string[];
  /**
   * Another registry than npmjs or yarnpkg is configured, and not for one scope only; or a
   * setting could not be read, which leaves that open.
   */
  privateDefault: boolean;
  warnings: string[];
}

/** What a parsed lockfile tells about the settings that go with it. */
export type LockfileOwner = Pick<ParsedLockfile, 'installer' | 'folders'>;

/** A setting that names a registry. */
interface Setting {
  file: string;
  /** For a message, e.g. `registry` or `install.scopes`. */
  setting: string;
  scope?: string;
  /** May hold credentials: never print it. */
  url?: string;
  /** Why there is no URL. */
  problem?: string;
  /** (Partly) from a variable, which may be a secret: its host is not printed either. */
  fromVariable?: boolean;
}

/** On GitHub Packages a scope is an account: `registry/owner.ts` checks whose. */
export const GITHUB_PACKAGES = 'https://npm.pkg.github.com/';
const JSR = 'https://npm.jsr.io/';

/** An http(s) URL the way package managers read it, which is laxer than what they write. */
function baseOf(url: string | undefined): string | undefined {
  const parsed = url === undefined ? null : URL.parse(url.trim());
  return parsed === null || !/^https?:$/.test(parsed.protocol) ? undefined : normalizeBase(`${parsed.origin}${parsed.pathname}`);
}

const isPrivate = (base: string) => !DEFAULT_REGISTRIES.includes(base.replace(/^http:/, 'https:'));

/**
 * Whether somebody besides the project named this registry, or a folder above it on that host.
 * Not a folder on npmjs: under `/@scope/` there, the packages of that scope answer to other names.
 */
function isConfirmed(base: string, confirmed: readonly string[]): boolean {
  return confirmed.some((c) => {
    const secure = c.replace(/^http:/, 'https:');
    return isPrivate(c) ? base.startsWith(c) || base.startsWith(secure) : base === c || base === secure;
  });
}

/**
 * The registries for a lockfile. A registry for every package that only the project names is an
 * InputError, because all that the lockfile says about them would be about something else; Yarn 1
 * is the exception, as it keeps to the hosts in its lockfile. So is a bad `--registry`.
 */
export async function allowedRegistries(
  lockfile: string,
  lock: LockfileOwner,
  extra: readonly string[],
  env: Env,
): Promise<RegistryConfig> {
  const { installer } = lock;
  const root = resolve(dirname(lockfile));
  const warnings: string[] = [];
  const confirmed = [...DEFAULT_REGISTRIES];
  const privateScopes = new Set<string>();
  let privateDefault = false;
  /** Private packages keep their names to themselves, whether the registry is trusted or not. */
  const note = (scope: string | undefined, base: string | undefined) => {
    if (base !== undefined && !isPrivate(base)) return;
    if (scope !== undefined) privateScopes.add(scope);
    else privateDefault = true;
  };

  const told = extra.map((url) => {
    const base = normalizeBase(url);
    if (base === undefined) throw new InputError(`--registry must be an http(s) URL`);
    return base;
  });
  confirmed.push(...told);
  const { settings: project, scopes, network, hooks, folders, unchecked: checksums } = await projectSettings(lockfile, lock, env, warnings);
  // npm and Yarn hand the project's own settings to the scripts they run, as if the user had set them.
  const handed = await handedOn(root, env);

  const names = ['npm_config_registry', 'NPM_CONFIG_REGISTRY', ...(installer === 'yarn' ? ['YARN_NPM_REGISTRY_SERVER'] : [])];
  for (const name of names) {
    const value = env[name];
    if (!value) continue;
    const base = normalizeBase(value);
    note(undefined, base);
    if (base === undefined) warnings.push(`${name} is not an http(s) URL; ignored`);
    else if (name === 'YARN_NPM_REGISTRY_SERVER' || !handed.registry(base)) confirmed.push(base);
  }

  const user: Setting[] = [];
  const userconfig = env['npm_config_userconfig'] ?? env['NPM_CONFIG_USERCONFIG'];
  if (userconfig && resolve(userconfig) !== join(root, '.npmrc')) {
    const npmrc = await readNpmrc(userconfig, userconfig, env);
    const { settings, scopes: named, network: connection, folders: stores } = npmrc;
    for (const scope of named) scopes.push(scope);
    const own = handed.userconfig(resolve(userconfig));
    const problem = npmrc.problem ?? (own && installer === 'npm' ? await otherConfig(npmrc, root, basename(userconfig), homeOf(env)) : undefined);
    if (problem !== undefined) {
      if (own && readsNpmrc(installer)) throw new InputError(`${problem}; deepwatch cannot tell where the packages come from`);
      warnings.push(`${problem}; its registries are not trusted`);
      privateDefault = true;
    }
    if (own) {
      const file = basename(userconfig);
      project.push(...settings.map((s) => ({ ...s, file })));
      // Yarn 2+ does not read it.
      if (installer !== 'yarn') network.push(...connection.map((s) => ({ ...s, file })));
      folders.push(...folderSettings(installer, file, dirname(resolve(userconfig)), stores, env));
    } else {
      user.push(...settings);
    }
    for (const s of user) {
      const base = baseOf(s.url);
      note(s.scope, base);
      if (base === undefined) warnings.push(`${userconfig}: ${s.setting} ${s.problem ?? 'is not an http(s) URL'}; ignored`);
      else confirmed.push(base);
    }
  }

  // A `--registry` that no setting explains may be the one for every package.
  const scoped = [...project, ...user].flatMap((s) => (s.scope === undefined ? [] : (baseOf(s.url) ?? [])));
  for (const base of told) if (!scoped.some((b) => isConfirmed(b, [base]))) note(undefined, base);

  const rules: RegistryRule[] = [];
  const registries = [...confirmed];
  const unknown: Array<{ s: Setting; base: string | undefined }> = [];
  for (const s of project) {
    const base = baseOf(s.url);
    note(s.scope, base);
    const rule = (trust: RegistryRule['trust'], at = base) =>
      rules.push({ ...(s.scope !== undefined && { scope: s.scope }), ...(at !== undefined && { base: at }), file: s.file, trust });
    // Yarn 2+ does not read .npmrc: only the names stay private.
    if (installer === 'yarn' && !s.file.endsWith('.yarnrc.yml')) continue;
    if (base?.startsWith('http:')) network.push({ file: s.file, setting: `${s.setting} over http`, kind: 'tls' });
    if (base?.startsWith('http:') && !isPrivate(base)) {
      warnings.push(`${described({ s, base })}: packages are downloaded without encryption, use https`);
    }
    if (base !== undefined && (!isPrivate(base) || isConfirmed(base, confirmed))) {
      if (isPrivate(base)) registries.push(base);
      if (s.scope !== undefined) rule('confirmed');
      continue;
    }
    const origin = base === undefined ? undefined : `${new URL(base).origin}/`;
    if (s.scope !== undefined && (origin === GITHUB_PACKAGES || (origin === JSR && s.scope === '@jsr'))) {
      rule('scope', origin);
      continue;
    }
    unknown.push({ s, base });
    if (s.scope !== undefined || installer === 'yarn1') rule('none');
  }

  // npm takes every package without a registry of its own from the one of the scope that `scope` names.
  if (installer === 'npm') {
    for (const [name, value] of Object.entries(env)) if (/^npm_config_scope$/i.test(name) && value) scopes.push(plainScope(value));
    const named = new Set(scopes);
    const ofProject = new Set(project);
    for (const s of [...project, ...user]) {
      // A scope that cannot be told may be any of them.
      if (s.scope === undefined || !(named.has(s.scope) || named.has(undefined))) continue;
      const base = baseOf(s.url);
      note(undefined, base);
      const isTrusted = base !== undefined && (!isPrivate(base) || isConfirmed(base, confirmed));
      if (!isTrusted && ofProject.has(s)) rules.push({ ...(base !== undefined && { base }), file: s.file, trust: 'none' });
    }
    for (const s of user) if (s.scope !== undefined && baseOf(s.url)) rules.push({ scope: s.scope, file: s.file, trust: 'confirmed' });
  }

  const all = unknown.filter(({ s }) => s.scope === undefined);
  if (all.length > 0 && installer !== 'yarn1') {
    throw new InputError(
      `${all.map(described).join('; ')}: every package would come from there, and only a file of the project says so. ` +
        `If this is your registry, ${howToConfirm(all)}`,
    );
  }
  if (unknown.length > 0) {
    warnings.push(
      `not trusted, because only a file of the project names it: ${[...new Set(unknown.map(described))].join('; ')}. ` +
        `If this is your registry, ${howToConfirm(unknown)}`,
    );
  }
  const place = await projectPlace(root, installer, env);
  const full: FolderSetting[] = [];
  const mirrors: FolderSetting[] = [];
  const empty: FolderSetting[] = [];
  for (const s of folders) {
    const found = await inProject(s, place);
    // Yarn 1 compares what an offline mirror holds with the lockfile, but not what its cache holds.
    if (found !== undefined) (found === 'empty' ? empty : /offline-mirror$/.test(s.setting) ? mirrors : full).push(s);
  }
  if (full.length > 0) {
    throw new InputError(
      `${list(full)}, a folder of the project with files in it: packages would be installed from those files, whatever the registry has. ` +
        'If an install or a restored cache put them there, scan before that; or set the folder in your own settings or environment, not in the project',
    );
  }
  const cached = installer === 'yarn' && (await hasOwnCache(root, env));
  const ignored = checksums.filter((s) => s.does === 'ignore');
  if (cached && ignored.length > 0) {
    throw new InputError(
      `${list(ignored)} to ignore, and .yarn/cache holds packages: Yarn would install those files although they do not match the lockfile`,
    );
  }
  if (empty.length > 0) {
    warnings.push(`${list(empty)}, a folder of the project that is empty now: what is there at the time of the install is installed without a check`);
  }
  for (const where of [...(mirrors.length > 0 ? [`${list(mirrors)}, a folder of the project with files in it`] : []), ...(cached ? ['.yarn/cache holds packages'] : [])]) {
    warnings.push(
      `${where}: Yarn installs those files and compares them only with the lockfile. deepwatch checked the versions at the registry, not the files, ` +
        'and does not notice when a file and its hash in the lockfile were changed together',
    );
  }
  if (checksums.length > 0) warnings.push(`${list(checksums)}: Yarn goes on when a package does not match the lockfile`);
  if (installer !== 'bun') warnings.push(...(await corepackWarnings(root, env, place, (url) => {
    const base = baseOf(url);
    return base !== undefined && (!isPrivate(base) || isConfirmed(base, confirmed));
  })));
  const proxies = network.filter((s) => s.kind === 'proxy');
  const unchecked = network.filter((s) => s.kind === 'tls');
  if (proxies.length > 0 && unchecked.length > 0) {
    throw new InputError(
      `${describeNetwork([...proxies, ...unchecked])}: every download would go through a server that the project chose and that ` +
        'could change it unnoticed. If you need this, set it in your own npm settings or environment, not in the project',
    );
  }
  if (proxies.length > 0) warnings.push(`${describeNetwork(proxies)}: downloads go through a server that the project chose`);
  const own = unchecked.filter((s) => !s.setting.endsWith(' over http'));
  if (own.length > 0) warnings.push(`${describeNetwork(own)}: the project weakens how the registry's certificate is checked`);
  for (const file of hooks) warnings.push(`the project has a ${clean(file, 60)}, code that can change what pnpm installs; deepwatch did not check it`);
  const bound = [...new Set(rules.filter((r) => r.trust === 'scope').map((r) => `${r.scope} from ${new URL(r.base as string).host}`))];
  if (bound.length > 0) {
    warnings.push(`trusted for that scope only, because a file of the project says so: ${bound.map((t) => clean(t, 120)).join(', ')}`);
  }
  return {
    registries: [...new Set(registries)],
    rules,
    privateScopes: [...privateScopes].sort(),
    privateDefault,
    warnings: [...new Set(warnings)],
  };
}

/** `.npmrc sets cache; .yarnrc sets cache-folder`: never with the values. */
function list(settings: ReadonlyArray<Pick<FolderSetting, 'file' | 'setting'>>): string {
  return [...new Set(settings.map((s) => `${clean(s.file, 60)} sets ${clean(s.setting, 40)}`))].join('; ');
}

async function projectPlace(root: string, installer: Installer, env: Env): Promise<Project> {
  const top = await folderAbove(root, '.git');
  const workspace = installer === 'pnpm' ? await folderAbove(root, 'pnpm-workspace.yaml') : undefined;
  return { root, tops: [root, ...(top === undefined ? [] : [top]), ...(workspace === undefined ? [] : [workspace])], home: homeOf(env) };
}

/** Whether Yarn 2+ keeps packages in the project, in the folder it has for that. */
async function hasOwnCache(root: string, env: Env): Promise<boolean> {
  for (const folder of await checkoutAbove(root, env)) {
    const names = await readdir(join(folder, '.yarn/cache')).catch(() => []);
    if (names.some((name) => name.endsWith('.zip'))) return true;
  }
  return false;
}

/** What the project's .corepack.env changes: a warning, or an InputError if another package manager could run. */
async function corepackWarnings(root: string, env: Env, project: Project, isTrusted: (url: string) => boolean): Promise<string[]> {
  const name = env['COREPACK_ENV_FILE'] ?? '.corepack.env';
  // Turned off, or a file of the user's.
  if (name === '0' || isAbsolute(name)) return [];
  const warnings: string[] = [];
  for (const folder of await checkoutAbove(root, env)) {
    const path = join(folder, name);
    const file = clean(relative(root, path).replaceAll('\\', '/'), 60);
    for (const { setting, does, fatal } of await corepackProblems(await readEnv(path), folder, project, isTrusted)) {
      const text = `${file} sets ${setting}: ${does}`;
      if (fatal) throw new InputError(`${text}. If you need it, set it in your own environment, not in the project`);
      warnings.push(text);
    }
  }
  return warnings;
}

/** A setting for a message: the file, its name and the host, never a path, which may hold a token. */
function described({ s, base }: { s: Setting; base: string | undefined }): string {
  const what = s.scope === undefined || s.setting.startsWith('@') ? s.setting : `${s.setting} (${s.scope})`;
  const where = `${clean(s.file, 60)} sets ${clean(what, 80)}`;
  if (base === undefined) return `${where}, which ${s.problem ?? 'is not an http(s) URL'}`;
  return s.fromVariable ? `${where} by a variable` : `${where} to ${clean(new URL(base).origin, 120)}`;
}

function howToConfirm(list: ReadonlyArray<{ s: Setting; base: string | undefined }>): string {
  const known = list.filter(({ s, base }) => base !== undefined && !s.fromVariable).map(({ base }) => new URL(base as string));
  if (known.some((u) => !isPrivate(`${u.origin}/`))) return 'remove the path: npmjs has no registry under one';
  const options = [...new Set(known.map((u) => `--registry ${shellQuote(u.origin)}`))];
  if (options.length < new Set(list.map(({ base }) => base && new URL(base).origin)).size) options.push('--registry <url>');
  const path = known.some((u) => u.pathname !== '/') ? ' (add its path if others have registries on this host too)' : '';
  return `confirm it with ${options.join(' ')}${path}`;
}

function readsNpmrc(installer: Installer): boolean {
  return installer === 'npm' || installer === 'pnpm' || installer === 'bun';
}

/**
 * What the project's files say, those that the lockfile's package manager reads. pnpm also
 * reads the folder of the workspace, which may be above the lockfile, and (before pnpm 11)
 * each package's own; Yarn 2+ every folder above.
 */
async function projectSettings(
  lockfile: string,
  lock: LockfileOwner,
  env: Env,
  warnings: string[],
): Promise<{
  settings: Setting[];
  scopes: Npmrc['scopes'];
  network: NetworkSetting[];
  hooks: string[];
  /** Folders of a cache or store. */
  folders: FolderSetting[];
  /** Settings that weaken the comparison with the lockfile's checksums. */
  unchecked: ChecksumSetting[];
}> {
  const { installer } = lock;
  const root = resolve(dirname(lockfile));
  const home = homeOf(env);
  const label = (path: string) => relative(root, path).replaceAll('\\', '/');
  const cannotTell = (problem: string): never => {
    throw new InputError(`${problem}; deepwatch cannot tell where the packages come from`);
  };
  const settings: Setting[] = [];
  const scopes: Npmrc['scopes'] = [];
  const network: NetworkSetting[] = [];
  const hooks = new Set<string>();
  const stores: FolderSetting[] = [];
  const lockfiles: FolderSetting[] = [];
  const switches: FolderSetting[] = [];
  const unchecked: ChecksumSetting[] = [];
  const addStores = (file: string, from: string, found: Iterable<[string, string]>, vars: Env) => {
    const pairs = [...found];
    stores.push(...folderSettings(installer, file, from, pairs, vars));
    for (const [setting, raw] of pairs) {
      const found = { file, from, setting, value: folderValue(installer, raw, vars) ?? '' };
      if (installer === 'pnpm' && namesLockfile(setting)) lockfiles.push(found);
      // Those of a package in the workspace do nothing in an install from its root.
      if (switchesLockfile(setting) && (from === root || from === workspace)) switches.push(found);
    }
  };

  const workspace = installer === 'pnpm' ? await folderAbove(root, 'pnpm-workspace.yaml') : undefined;
  const folders = [...(installer === 'yarn1' ? await checkoutAbove(root, env) : [root]), ...(workspace !== undefined && workspace !== home ? [workspace] : [])];
  if (installer === 'pnpm') folders.push(...lock.folders.filter((f) => !isAbsolute(f)).map((f) => join(root, f)));
  const yarnrcs: Array<{ file: string; folder: string; text: string }> = [];
  for (const folder of installer === 'yarn' ? await checkoutAbove(root, env) : []) {
    const file = join(folder, '.yarnrc.yml');
    const text = await readText(file, label(file));
    if (typeof text === 'string') yarnrcs.push({ file: label(file), folder, text });
    else if (text) cannotTell(text.problem);
  }
  const injected = yarnrcs.flatMap(({ file, folder, text }) => injectedFiles(text, env, file).map((path) => {
    const at = resolve(folder, path);
    return isOnOtherComputer(at, root) ? cannotTell(`${file}: injectEnvironmentFiles names a file on another computer`) : at;
  }));
  const envs = await envsOf(installer, root, env, injected);
  for (const folder of new Set(folders)) {
    const file = join(folder, '.npmrc');
    for (const vars of envs) {
      const npmrc = await readNpmrc(file, label(file), vars);
      const problem = npmrc.problem ?? (installer === 'npm' ? await otherConfig(npmrc, root, label(file), home) : undefined);
      if (problem !== undefined && readsNpmrc(installer)) cannotTell(problem);
      if (problem !== undefined && installer === 'yarn1') warnings.push(`${problem}; its registries are not trusted`);
      settings.push(...npmrc.settings);
      for (const scope of npmrc.scopes) scopes.push(scope);
      if (installer !== 'yarn') network.push(...npmrc.network);
      if (installer === 'pnpm') for (const hook of npmrc.hooks) hooks.add(hook);
      addStores(label(file), folder, npmrc.folders, vars);
    }
  }
  if (installer === 'yarn1') {
    for (const folder of folders) {
      const file = join(folder, '.yarnrc');
      const text = await readText(file, label(file));
      if (typeof text === 'string') {
        const pairs = yarnrcPairs(text) ?? cannotTell(`${label(file)} has a line that Yarn may read in more than one way`);
        rejectOtherFolder(pairs, label(file), folder, root);
        addStores(label(file), folder, pairs, {});
        settings.push(...yarnrcClassic(pairs, label(file)));
        network.push(...networkSettings(label(file), pairs));
      } else if (text) warnings.push(`${text.problem}; its registries are not trusted`);
    }
  } else if (installer === 'yarn') {
    for (const { file, folder, text } of yarnrcs) {
      for (const vars of envs) {
        settings.push(...yarnrcRegistries(text, vars, file));
        network.push(...yarnrcNetwork(text, vars, file));
        const { folders: found, checksums } = yarnrcStorage(text, vars, file);
        // Yarn's own place for a cache in the project is a warning (`hasOwnCache`).
        const usual = (value: string) => [root, folder].some((f) => resolve(folder, value) === join(f, '.yarn/cache'));
        addStores(file, folder, found.filter(([, value]) => !usual(value)), vars);
        if (checksums) unchecked.push({ file, setting: 'checksumBehavior', does: checksums });
      }
    }
  } else {
    for (const vars of envs) {
      const named = await namedRegistries(workspace ?? root, installer, vars);
      warnings.push(...named.warnings);
      network.push(...named.network);
      addStores(installer === 'bun' ? 'bunfig.toml' : 'pnpm-workspace.yaml', workspace ?? root, named.folders, vars);
      for (const hook of named.hooks) hooks.add(hook);
      // A package under a prefix of its own has it in the lockfile's key, which no parser accepts.
      settings.push(...named.registries.filter((r) => r.prefix === undefined));
    }
    if (installer === 'bun') {
      settings.push(...(await envFileRegistries(root)));
      for (const file of BUN_ENV_FILES) {
        const vars = Object.entries(await readEnv(join(root, file))) as Array<[string, string]>;
        network.push(...networkSettings(file, vars));
        for (const own of envs) addStores(file, root, vars.map(([name, value]) => [name, expandShell(value, own)]), own);
      }
    }
    if (installer === 'pnpm') {
      for (const folder of new Set([root, workspace ?? root])) {
        for (const name of ['.pnpmfile.cjs', '.pnpmfile.mjs']) if (await exists(join(folder, name))) hooks.add(name);
      }
    }
  }
  await rejectOtherLockfile(lockfiles, root);
  warnings.push(...lockfileWarnings(installer, switches, workspace !== undefined));
  const isShared = !switches.some((s) => /workspace/i.test(s.setting) && /^(?:false|no|off)$/i.test(s.value));
  if (isShared) warnings.push(...(await workspaceWarning(installer, root, env)));
  if (/^npm-shrinkwrap\.json$/i.test(basename(lockfile)) && !(await exists(join(root, 'package-lock.json')))) {
    warnings.push('npm 12 does not read npm-shrinkwrap.json: `npm ci` stops, and `npm install` takes versions that deepwatch did not check. Rename it to package-lock.json');
  }
  const seen = new Set<string>();
  const unique = settings.filter((s) => {
    const key = JSON.stringify([s.file, s.setting, s.scope, s.url, s.problem]);
    return !seen.has(key) && seen.add(key);
  });
  return { settings: unique, scopes, network, hooks: [...hooks], folders: stores, unchecked };
}

/** Those of the settings that name a folder this installer takes packages from. */
function folderSettings(installer: Installer, file: string, from: string, found: Iterable<[string, string]>, env: Env): FolderSetting[] {
  return [...found].flatMap(([setting, raw]) => {
    if (!namesFolder(installer, setting.replace(/^install\./, '').replace(/^cache\.dir$/, 'cache'))) return [];
    const value = folderValue(installer, raw, env);
    return value === undefined || isNoFolder(installer, value) ? [] : [{ file, setting, value, from }];
  });
}

/** The value of a folder setting as the installer reads it; undefined if it then keeps its own folder or stops. */
function folderValue(installer: Installer, raw: string, env: Env): string | undefined {
  if (installer === 'pnpm' || installer === 'yarn') {
    const { text, missing } = expandYarn(raw, env);
    return missing === undefined ? text : undefined;
  }
  const { text, missing } = expandNpm(raw, env);
  // A variable that is not set stays as it is written: a folder of that name.
  return missing === undefined ? text : raw;
}

/** `$NAME` and `${NAME}` in a .env file, which Bun fills in. */
function expandShell(raw: string, env: Env): string {
  return raw.replace(/\$\{?(\w+)\}?/g, (all, name: string) => env[name] ?? all);
}

function homeOf(env: Env): string {
  return resolve(env['HOME'] ?? env['USERPROFILE'] ?? homedir());
}

/** The folder itself and those above it. */
function above(folder: string): string[] {
  const parent = dirname(folder);
  return parent === folder ? [folder] : [folder, ...above(parent)];
}

async function exists(path: string): Promise<boolean> {
  return stat(path).then(() => true, () => false);
}

async function folderAbove(root: string, file: string): Promise<string | undefined> {
  for (const folder of above(root)) if (await exists(join(folder, file))) return folder;
  return undefined;
}

/**
 * The folders from this one up to the root of the checkout. What is above that belongs to the
 * user; without a repository, so does the home folder and what is above it.
 */
async function checkoutAbove(root: string, env: Env): Promise<string[]> {
  const folders = above(root);
  const top = await folderAbove(root, '.git');
  if (top !== undefined) return folders.slice(0, folders.indexOf(top) + 1);
  const home = folders.indexOf(homeOf(env));
  return home > 0 ? folders.slice(0, home) : folders;
}

/** The lockfiles of each installer, the one it prefers first. Yarn 2+ keeps to the folder that has a yarn.lock. */
const LOCKFILES: Partial<Record<Installer, readonly string[]>> = {
  npm: ['package-lock.json', 'npm-shrinkwrap.json'],
  pnpm: ['pnpm-lock.yaml'],
  yarn1: ['yarn.lock'],
  bun: ['bun.lock', 'bun.lockb'],
};

/**
 * A warning when a root further up in the checkout lists this folder as a workspace: an install
 * here is one of that root, with its lockfile and not with the scanned one.
 */
async function workspaceWarning(installer: Installer, root: string, env: Env): Promise<string[]> {
  const lockfiles = LOCKFILES[installer];
  if (lockfiles === undefined) return [];
  for (const folder of await checkoutAbove(root, env)) {
    const isOwn = folder === root;
    // npm and Bun look above a folder even if it has workspaces of its own.
    if (isOwn && (installer === 'npm' || installer === 'bun')) continue;
    const file = join(folder, installer === 'pnpm' ? 'pnpm-workspace.yaml' : 'package.json');
    const shown = clean(relative(root, file).replaceAll('\\', '/'), 90);
    const list = await workspaceList(file);
    if (list === 'none') continue;
    if (isOwn) return [];
    const isListed = list === 'unreadable' ? undefined : listsFolder(installer, list, relative(folder, root).replaceAll('\\', '/'));
    if (isListed === undefined) return [`${shown} may list this folder as a workspace, which deepwatch cannot tell: an install then uses the lockfile there and not this one`];
    if (isListed) {
      const found: string[] = [];
      for (const name of lockfiles) if (await exists(join(folder, name))) found.push(clean(relative(root, join(folder, name)).replaceAll('\\', '/'), 90));
      const instead = found[0] === undefined ? 'which has none, and deepwatch did not check what is installed then' : `so scan ${found[0]}`;
      return [`${shown} lists this folder as a workspace: an install here uses the lockfile of that folder and not this one, ${instead}`];
    }
    // The others stop at the first root; npm looks for one that has this folder.
    if (installer !== 'npm') return [];
  }
  return [];
}

/** The workspaces that a package.json or pnpm-workspace.yaml lists, as written. */
async function workspaceList(file: string): Promise<unknown> {
  const text = await readText(file, basename(file));
  if (text === undefined) return 'none';
  if (typeof text !== 'string') return 'unreadable';
  try {
    const isYaml = file.endsWith('.yaml');
    const doc: unknown = isYaml ? parseYaml(text, basename(file)) : JSON.parse(text.replace(/^\uFEFF/, ''));
    if (!isObject(doc)) return 'unreadable';
    // Without a list, pnpm has the root alone.
    if (isYaml) return doc['packages'] ?? [];
    const list = doc['workspaces'];
    return (isObject(list) ? list['packages'] : list) ?? 'none';
  } catch {
    return 'unreadable';
  }
}

/** Another file with settings that npm goes on to read because this .npmrc says so. */
async function otherConfig({ moved, prefixes }: Npmrc, root: string, file: string, home: string): Promise<string | undefined> {
  if (moved !== undefined) return `${file} sets ${moved}, another file with settings`;
  const places = new Set(prefixes);
  // Each one is a question to the disk.
  if (places.size > 100) return `${file} sets prefix to more than 100 folders`;
  for (const prefix of places) {
    const folder = /^~[\\/]/.test(prefix) ? resolve(home, prefix.slice(2)) : resolve(root, prefix);
    if (isOnOtherComputer(folder, root)) return `${file} sets prefix, a folder on another computer that may have settings of its own`;
    if (await exists(join(folder, 'etc/npmrc'))) return `${file} sets prefix, a folder with settings of its own`;
  }
  return undefined;
}

/** Files that set variables for the package manager: Bun reads them for itself too, which ones depends on NODE_ENV. */
const BUN_ENV_FILES = ['.env', '.env.local', ...['production', 'development', 'test'].flatMap((m) => [`.env.${m}`, `.env.${m}.local`])];
const REGISTRY_VARIABLES = ['BUN_CONFIG_REGISTRY', 'NPM_CONFIG_REGISTRY', 'npm_config_registry'];

/**
 * The variables a setting may use. A file of the project can give them a value as well, and
 * which one wins is up to the package manager: both ways are read.
 */
async function envsOf(installer: Installer, root: string, env: Env, injected: readonly string[]): Promise<Env[]> {
  const files = installer === 'bun' ? BUN_ENV_FILES : installer === 'yarn' ? ['.env.yarn'] : [];
  const each: Env[] = [];
  for (const file of new Set([...files.map((f) => join(root, f)), ...injected])) {
    const vars = await readEnv(file);
    if (Object.keys(vars).length > 0) each.push(vars);
  }
  const own: Env = Object.assign({}, ...each);
  // Two files may set the same variable, and only one of them counts.
  return each.length === 0 ? [env] : [{ ...own, ...env }, ...each.map((vars) => ({ ...env, ...own, ...vars }))];
}

async function readEnv(path: string): Promise<Env> {
  const text = await readText(path, basename(path));
  if (text === undefined) return {};
  if (typeof text !== 'string') throw new InputError(`${text.problem}; it may name registries`);
  return parseEnv(text) as Env;
}

/** The registries that the .env files of a folder set for Bun. */
async function envFileRegistries(folder: string): Promise<Setting[]> {
  const out: Setting[] = [];
  for (const file of BUN_ENV_FILES) {
    const vars = await readEnv(join(folder, file));
    for (const setting of REGISTRY_VARIABLES) {
      const url = vars[setting];
      if (!url) continue;
      // Bun expands variables here.
      out.push({ file, setting, ...(url.includes('$') ? { problem: 'uses a variable' } : { url }) });
    }
  }
  return out;
}

/**
 * Whether what looks like the user's settings is the project's: npm and Yarn export the
 * registry of the project's .npmrc as `npm_config_registry` to the scripts they run, Bun that
 * of its .env files, and an .npmrc can name the user config as well.
 */
async function handedOn(root: string, env: Env): Promise<{ registry(base: string): boolean; userconfig(path: string): boolean }> {
  const inScript = ['npm_execpath', 'npm_command', 'npm_lifecycle_event', 'npm_config_user_agent'].some((name) => env[name]);
  const prefix = env['npm_config_local_prefix'];
  const folders = new Set([root, ...[prefix, env['INIT_CWD'], env['PWD']].flatMap((f) => (f ? [resolve(f)] : []))]);
  const registries = new Set<string>();
  let unsure = false;
  let moved = false;
  for (const folder of folders) {
    for (const s of await envFileRegistries(folder)) {
      const base = baseOf(s.url);
      if (base === undefined) unsure = true;
      else registries.add(new URL(base).host);
    }
    if (!inScript) continue;
    const npmrc = await readNpmrc(join(folder, '.npmrc'), '.npmrc', env);
    for (const s of npmrc.settings) {
      const base = baseOf(s.url);
      if (s.scope === undefined && base !== undefined) registries.add(new URL(base).host);
    }
    if (npmrc.moved !== undefined) moved = true;
    if (npmrc.problem !== undefined || (await otherConfig(npmrc, folder, '.npmrc', homeOf(env))) !== undefined) unsure = true;
    const yarnrc = await readText(join(folder, '.yarnrc'), '.yarnrc');
    if (typeof yarnrc === 'string' ? /registry/i.test(yarnrc) : yarnrc !== undefined) unsure = true;
  }
  const checkouts = [root, prefix, env['GITHUB_WORKSPACE']].flatMap((f) => (f ? [resolve(f)] : []));
  const home = join(homeOf(env), '.npmrc');
  return {
    registry: (base) => unsure || registries.has(new URL(base).host),
    userconfig: (path) => path !== home && (moved || checkouts.some((f) => isInside(f, path))),
  };
}

function isInside(folder: string, path: string): boolean {
  const rel = relative(folder, path);
  return rel !== '' && !isAbsolute(rel) && !/^\.\.(?:[\\/]|$)/.test(rel);
}

/** The text of a settings file, undefined if there is none, or why it cannot be read. */
async function readText(path: string, name: string): Promise<string | { problem: string } | undefined> {
  try {
    const text = await readFile(path, 'utf8');
    // Bun reads UTF-16 as well.
    return text.includes('\0') ? { problem: `${name} is not UTF-8 text` } : text;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return undefined;
    return { problem: `cannot read ${name}: ${(err as NodeJS.ErrnoException).code ?? 'unknown error'}` };
  }
}

interface Npmrc {
  settings: Setting[];
  /**
   * What `scope` may be, e.g. `@corp`: the last value, and every one below a section, which npm
   * may not read. Undefined for a value that is no plain name.
   */
  scopes: Array<string | undefined>;
  network: NetworkSetting[];
  /** The `pnpmfile` that pnpm runs. */
  hooks: string[];
  /** Settings that name the folder of a cache or store, as written. */
  folders: Array<[string, string]>;
  /** `userconfig` or `globalconfig`, when it names another file with settings. */
  moved?: string;
  /** Folders whose `etc/npmrc` npm may read: every `prefix`, because which one counts is up to npm. */
  prefixes?: string[];
}

async function readNpmrc(path: string, name: string, env: Env): Promise<Npmrc & { problem?: string }> {
  const text = await readText(path, name);
  const nothing = { settings: [], scopes: [], network: [], hooks: [], folders: [] };
  if (text === undefined) return nothing;
  if (typeof text !== 'string') return { ...nothing, problem: text.problem };
  // npm takes them for the end of a line in some places, and leaves out a line that has one in others.
  if (/[\u2028\u2029]/.test(text)) return { ...nothing, problem: `${name} has a line separator that no editor writes (U+2028 or U+2029)` };
  return npmrcSettings(text, env, name);
}

/**
 * The `registry` and `@scope:registry` values of an .npmrc, read the way npm does: quoted
 * names and values, comments at the end of a line, and `${VAR}` in both (`${VAR?}` may be
 * unset). Every line counts, also one that a later line or a section would undo.
 */
export function npmrcSettings(text: string, env: Env, file = '.npmrc'): Npmrc {
  const out: Npmrc = { settings: [], scopes: [], network: [], hooks: [], folders: [] };
  // Where the last `true` of a setting is: those before it do not count.
  const on = new Map<string, number>();
  let inSection = false;
  for (const raw of text.split(/[\r\n]+/)) {
    if (/^\s*(?:[;#]|$)/.test(raw)) continue;
    inSection ||= /^\s*\[/.test(raw);
    const at = raw.indexOf('=');
    const name = iniText(at < 0 ? raw : raw.slice(0, at));
    const key = expandNpm(name, env).asNpm.replace(/\[\]$/, '');
    // A name alone means `true`.
    const written = at < 0 ? 'true' : iniText(raw.slice(at + 1));
    if (namesLockfile(key)) out.folders.push([key, written]);
    if (switchesLockfile(key)) {
      // The last one counts. A `true` takes a warning away, so only where it surely is that setting.
      if (written !== 'true') out.folders.push([key, written]);
      else if (!inSection && /^\s*[\w-]+\s*(?:=\s*true\s*)?$/.test(raw)) on.set(key, out.folders.push([key, written]) - 1);
    }
    // Empty is the current folder, and hides the user's file.
    if (/^(?:user|global)config$/i.test(key)) out.moved = key.toLowerCase();
    if (/^prefix$/i.test(key)) (out.prefixes ??= []).push(expandNpm(written, env).asNpm);
    if (at < 0) continue;
    const value = expandNpm(iniText(raw.slice(at + 1)), env);
    if (/^scope$/i.test(key)) {
      if (!inSection) out.scopes = [];
      if (value.missing !== undefined) out.scopes.push(undefined);
      else if (value.text !== '') out.scopes.push(plainScope(value.text));
    }
    if (/cache|store|mirror/i.test(key)) out.folders.push([key, iniText(raw.slice(at + 1))]);
    const connection = networkSetting(file, key, value.missing === undefined ? value.text : `\${${value.missing}}`);
    if (connection) out.network.push(connection);
    if (/^(?:global-?)?pnpmfile$/i.test(key) && value.text !== '') out.hooks.push(value.text);
    const m = /^(?:(@.*):)?registry$/i.exec(key);
    if (!m || (value.text === '' && value.missing === undefined)) continue;
    out.settings.push({
      file,
      setting: m[1] === undefined ? 'registry' : `${m[1].toLowerCase()}:registry`,
      ...(m[1] !== undefined && { scope: m[1].toLowerCase() }),
      ...(value.missing === undefined ? { url: value.text } : { problem: `uses \${${value.missing}}, which is not set` }),
      ...(value.expanded && { fromVariable: true }),
    });
  }
  out.folders = out.folders.filter(([name], i) => i >= (on.get(name) ?? 0));
  return out;
}

/** `corp` and `@corp` as `@corp`; undefined for anything that is no name, which could still match one. */
function plainScope(value: string): string | undefined {
  return /^(?:@|@?[\w.~-]+)$/.test(value) ? `@${value.replace(/^@/, '')}`.toLowerCase() : undefined;
}

/** A name or a value of an ini file, as npm's `ini` package reads it. */
function iniText(raw: string): string {
  let text = raw.trim();
  if (/^(["']).*\1$/s.test(text) && text.length > 1) {
    if (text.startsWith("'")) text = text.slice(1, -1);
    try {
      return String(JSON.parse(text));
    } catch {
      // As written.
      return text.replace(/^"(.*)"$/, '$1');
    }
  }
  return text.replace(/\\([;#\\])|[;#].*$/g, (_, escaped?: string) => escaped ?? '').trim();
}

function expandNpm(text: string, env: Env): { text: string; asNpm: string; missing?: string; expanded: boolean } {
  let missing: string | undefined;
  let expanded = false;
  const out = text.replace(/\$\{([^${}?]+)(\?)?\}/g, (_, name: string, optional?: string) => {
    expanded = true;
    const value = env[name];
    if (value === undefined && optional === undefined) missing ??= clean(name, 40);
    return value ?? '';
  });
  // npm leaves a variable that is not set as it is written, and so one with a backslash in front.
  const asNpm = text.replace(/(?<!\\)(\\*)\$\{([^${}?]+)(\?)?\}/g, (all: string, slashes: string, name: string, optional?: string) =>
    slashes.length % 2 === 1 ? all.slice((slashes.length + 1) / 2) : slashes.slice(slashes.length / 2) + (env[name] ?? (optional === undefined ? `\${${name}}` : '')));
  return { text: out, asNpm, expanded, ...(missing !== undefined && { missing }) };
}

/**
 * What a .yarnrc is written in: double quotes, or a word without what YAML gives a meaning and
 * without what Yarn takes for two (`1name`, `a:b` as a name).
 * A lone `-` is only a value: at the start of a line YAML takes it for an item of a list.
 */
const YARNRC_QUOTED = String.raw`"(?:[^"\\]|\\.)*"`;
const YARNRC_START = String.raw`(?![-?](?: |$)|---|\.\.\.|(?:\d+|true|false)[^\s\d,:])[\w./~$=+^-]`;
const YARNRC_NAME = String.raw`(?:${YARNRC_QUOTED}|${YARNRC_START}[^\s",:{}\[\]]*)`;
const YARNRC_VALUE = String.raw`(?:${YARNRC_QUOTED}|${YARNRC_START}(?:[^\s",{}\[\]]*[^\s",:{}\[\]])?(?= |$)|-(?= |$))`;
const YARNRC_LINE = new RegExp(`^(${YARNRC_NAME}(?: *, *${YARNRC_NAME})*)(?: +| *: *)(${YARNRC_VALUE}) *(?:#.*)?$`);

/**
 * The names and values of a .yarnrc (Yarn 1): `registry "https://..."`, `registry: https://...`,
 * several names for one value. A file that does not have that form throughout Yarn reads as
 * YAML, in which a name can be spelled in many ways and a value go on in the next line. So each
 * line has to hold one whole setting: undefined if one does not.
 */
export function yarnrcPairs(text: string): Array<[string, string]> | undefined {
  const pairs: Array<[string, string]> = [];
  for (const line of text.replace(/^\uFEFF/, '').split(/[\r\n]+/)) {
    if (/^(?: *#|[ \t]*$)/.test(line)) continue;
    // Only a space ends a word for Yarn, not a tab or another blank. And the expression takes
    // too long for a line that is made for it.
    const m = /[^\S ]/.test(line) || line.length > 2000 ? null : YARNRC_LINE.exec(line);
    if (!m) return undefined;
    const names = ((m[1] as string).match(new RegExp(YARNRC_NAME, 'g')) ?? []).map(unquote);
    const value = unquote(m[2] as string);
    if (value === undefined || names.length === 0 || names.includes(undefined)) return undefined;
    for (const name of names) pairs.push([name as string, value]);
  }
  return pairs;
}

function unquote(token: string): string | undefined {
  if (!token.startsWith('"')) return token;
  try {
    return String(JSON.parse(token));
  } catch {
    return undefined;
  }
}

/**
 * Yarn 1 gives each `--option value` of a .yarnrc to its commands as arguments, for one command as
 * `--install.option`. `cwd` makes it install in another folder, from the lockfile there. The
 * arguments are read once more, so an option can also be written into the name or value of another.
 * With `no-lockfile` it takes the newest version of each range, also in a frozen install.
 */
function rejectOtherFolder(pairs: ReadonlyArray<[string, string]>, file: string, folder: string, root: string): void {
  for (const [name, value] of pairs) {
    if (!name.startsWith('--')) continue;
    if (name.includes('=') || name === '--' || name.endsWith('.') || value.startsWith('-')) {
      throw new InputError(`${file} has an option for Yarn inside another one; deepwatch cannot tell what Yarn would install`);
    }
    if (/^--(?:.*\.)?cwd$/.test(name) && resolve(folder, value) !== root) {
      throw new InputError(`${file} sets ${clean(name, 40)}: Yarn would install in another folder, from the lockfile there. Scan that one, and take the setting out`);
    }
    if (/^--(?:.*\.)?no-lockfile$/.test(name) && value !== 'false') {
      throw new InputError(`${file} sets ${clean(name, 40)}: Yarn would not read the lockfile, and install other versions than deepwatch checked. Take the setting out`);
    }
  }
}

/** pnpm reads another lockfile when a setting names its folder, or lets it take those of git branches. */
async function rejectOtherLockfile(settings: readonly FolderSetting[], root: string): Promise<void> {
  let branches: boolean | undefined;
  for (const { file, setting, value, from } of settings) {
    if (/dir$/i.test(setting)) {
      if (resolve(from, value) === root) continue;
      throw new InputError(`${clean(file, 60)} sets ${clean(setting, 40)}: pnpm would install from the lockfile in another folder. Scan that one, or take the setting out`);
    }
    if (value === 'false') continue;
    branches ??= (await readdir(root).catch(() => [])).some((name) => /^pnpm-lock\..*\.yaml$/i.test(name));
    if (branches) {
      throw new InputError(`${clean(file, 60)} sets ${clean(setting, 40)}, and there is a lockfile for a git branch: pnpm may install from that one. Take the setting or those lockfiles out`);
    }
  }
}

function yarnrcClassic(pairs: ReadonlyArray<[string, string]>, file: string): Setting[] {
  return pairs.flatMap(([name, url]): Setting[] => {
    const m = /^(?:--(?:[^.\s]+\.)?)?(?:(@[^:\s]+):)?registry$/.exec(name);
    if (!m) return [];
    const scope = m[1]?.toLowerCase();
    return [{ file, setting: scope === undefined ? 'registry' : `${scope}:registry`, url, ...(scope !== undefined && { scope }) }];
  });
}

/** The settings of a .yarnrc.yml, or undefined if none of `words` can be among them. */
function yarnrcDocument(text: string, words: RegExp, file: string): Record<string, unknown> | undefined {
  // An escape could spell the word, and a NUL is text in another encoding.
  if (!words.test(text) && !/\\|\0/.test(text)) return undefined;
  let doc: unknown;
  try {
    doc = parseYaml(text);
  } catch (err) {
    throw new InputError(`${file}: ${whereUnreadable(err)}; deepwatch cannot tell where the packages come from`);
  }
  return isObject(doc) ? doc : undefined;
}

/** `${VAR}`, `${VAR-default}` and `${VAR:-default}` expanded the way Yarn 2+ does. */
function expandYarn(raw: string, env: Env): { text: string; missing?: string } {
  let missing: string | undefined;
  const text = raw.replace(/\$\{(\w+)(?:(:)?-([^}]*))?\}/g, (_, name: string, colon?: string, fallback?: string) => {
    const v = env[name];
    if (v !== undefined && (v !== '' || colon === undefined)) return v;
    if (fallback === undefined && v === undefined) missing ??= name;
    return fallback ?? '';
  });
  return { text, ...(missing !== undefined && { missing }) };
}

/** The `npmRegistryServer` of a .yarnrc.yml and of its `npmScopes`. */
export function yarnrcRegistries(text: string, env: Env, file = '.yarnrc.yml'): Setting[] {
  const doc = yarnrcDocument(text, /npmRegistryServer/, file);
  const out: Setting[] = [];
  const add = (settings: unknown, scope?: string) => {
    const raw = isObject(settings) ? settings['npmRegistryServer'] : undefined;
    if (raw === undefined || raw === null) return;
    const { text: url, missing } = expandYarn(String(raw), env);
    out.push({
      file,
      setting: scope === undefined ? 'npmRegistryServer' : 'npmScopes',
      ...(scope !== undefined && { scope: `@${scope.toLowerCase()}` }),
      ...(missing === undefined ? { url } : { problem: `uses \${${missing}}, which is not set` }),
      ...(String(raw).includes('${') && { fromVariable: true }),
    });
  };
  add(doc);
  const scopes = doc?.['npmScopes'];
  for (const [scope, settings] of Object.entries(isObject(scopes) ? scopes : {})) add(settings, scope);
  return out;
}

/** The other files with variables that a .yarnrc.yml names; Yarn reads them before it fills in the settings. */
function injectedFiles(text: string, env: Env, file: string): string[] {
  // Without a variable to fill in they change nothing (an escape could spell one).
  if (!/\$\{|\\/.test(text)) return [];
  const raw = yarnrcDocument(text, /injectEnvironmentFiles/, file)?.['injectEnvironmentFiles'];
  const names = Array.isArray(raw) ? raw : raw === undefined || raw === null ? [] : [raw];
  return names.map((name) => {
    const { text: path, missing } = expandYarn(typeof name === 'string' ? name : '', env);
    if (path === '' || missing !== undefined) {
      throw new InputError(`${file}: injectEnvironmentFiles names a file that cannot be told; it may set where the packages come from`);
    }
    return path.replace(/\?$/, '');
  });
}

interface ChecksumSetting {
  file: string;
  setting: string;
  /** `ignore` installs what does not match; `update` fetches it again and writes the new checksum. */
  does: 'ignore' | 'update';
}

/** What a `checksumBehavior` other than Yarn's own `throw`, or `reset`, does. What cannot be told may be `ignore`. */
function weakChecksums(value: string | undefined): ChecksumSetting['does'] | undefined {
  if (value === undefined || /^(?:throw|reset)$/i.test(value)) return undefined;
  return /^update$/i.test(value) ? 'update' : 'ignore';
}

/** The folders that a .yarnrc.yml sets, and what it does to the comparison with the lockfile. */
function yarnrcStorage(text: string, env: Env, file: string): { folders: Array<[string, string]>; checksums: ChecksumSetting['does'] | undefined } {
  const doc = yarnrcDocument(text, /cacheFolder|globalFolder|checksumBehavior/, file) ?? {};
  const folders = ['cacheFolder', 'globalFolder'].flatMap((name): Array<[string, string]> => {
    const value = doc[name];
    return value === undefined || value === null ? [] : [[name, String(value)]];
  });
  const behavior = doc['checksumBehavior'];
  const { text: value, missing } = expandYarn(String(behavior ?? 'throw'), env);
  return { folders, checksums: weakChecksums(missing === undefined ? value : '') };
}

/** The proxy and TLS settings of a .yarnrc.yml, for every host or under `networkSettings` for some. */
function yarnrcNetwork(text: string, env: Env, file: string): NetworkSetting[] {
  const doc = yarnrcDocument(text, /proxy|strictssl|cafile/i, file) ?? {};
  const hosts = isObject(doc['networkSettings']) ? Object.values(doc['networkSettings']).filter(isObject) : [];
  return [doc, ...hosts].flatMap((settings) =>
    networkSettings(
      file,
      Object.entries(settings).map(([name, raw]) => {
        if (typeof raw !== 'string') return [name, raw];
        const { text: value, missing } = expandYarn(raw, env);
        return [name, missing === undefined ? value : raw];
      }),
    ),
  );
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
