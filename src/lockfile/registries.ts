import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { parseEnv } from 'node:util';

import { InputError } from '../errors.ts';
import { isOnDisk, readdir, readFile, readFromDisk, realpath, stat } from '../files.ts';
import { clean, shellQuote } from '../text.ts';
import type { Env } from '../types.ts';
import type { RegistryRule } from './collect.ts';
import type { Installer, ParsedLockfile } from './index.ts';
import { describeNetwork, networkSetting, networkSettings, type NetworkSetting } from './network.ts';
import { pnpmAuthFiles, pnpmConfig, pnpmConfigFolders, pnpmVariables, type PnpmSetting } from './pnpm-user.ts';
import { namedRegistries, pnpmHandedOn, pnpmSettings } from './registry-files.ts';
import {
  corepackProblems, inProject, isNoFolder, isOnOtherComputer, listsFolder, lockfileWarnings, namesFolder, namesLockfile, switchesLockfile, type FolderSetting, type Project,
} from './storage.ts';
import { DEFAULT_REGISTRIES, normalizeBase, scopeOf } from './tamper.ts';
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
  /** The project brings an offline mirror (Yarn 1) with files in it: `registry/published.ts` compares the hashes. */
  hasMirror: boolean;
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
  /** npm surely reads it as this setting: no capitals, no section, no list. */
  isPlain?: boolean;
  /** npm surely does not read it as this setting: below a section, or `Registry`. */
  isUnread?: boolean;
  /** In a file of the user, but filled in from a variable that a file of the project sets. */
  isGiven?: true;
}

/** On GitHub Packages a scope is an account: `registry/owner.ts` checks whose. */
export const GITHUB_PACKAGES = 'https://npm.pkg.github.com/';
const JSR = 'https://npm.jsr.io/';

/** An http(s) URL the way package managers read it, which is laxer than what they write. */
function baseOf(url: string | undefined): string | undefined {
  // `URL` leaves out a line break or a tab, so that two hosts become one that nobody named.
  const parsed = url === undefined || /[\t\r\n]/.test(url.trim()) ? null : URL.parse(url.trim());
  return parsed === null || !/^https?:$/.test(parsed.protocol) ? undefined : normalizeBase(`${parsed.origin}${parsed.pathname}`);
}

/**
 * Where everybody has packages, each account under a scope of its own: the part of the host that
 * a setting for one scope is about, undefined for any other registry. On GitLab only at this
 * address: a project there has one of its own, with packages of any scope.
 */
function sharedBase(base: string): string | undefined {
  const { hostname, pathname } = new URL(base);
  const host = hostname.replace(/\.$/, '');
  if ([GITHUB_PACKAGES, JSR].some((url) => new URL(url).hostname === host)) return originOf(base);
  return host === 'gitlab.com' && pathname === '/api/v4/packages/npm/' ? base : undefined;
}

const originOf = (base: string) => `${new URL(base).origin}/`;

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
  const handed = await handedOn(root, env, installer);

  /** What looks like the user's setting, but has its value from the project: an install here follows it. */
  const fromProject = (s: Setting) => {
    const base = baseOf(s.url);
    note(s.scope, base);
    // Yarn keeps to its lockfile or to a setting of its own.
    if (base === undefined || !isPrivate(base) || installer === 'yarn' || installer === 'yarn1') return;
    if (s.scope !== undefined) warnings.push(`not trusted, because a file of the project gives it: ${described({ s, base })}. If this is your registry, ${howToConfirm([{ s, base }])}`);
    else if (!project.some((other) => other.scope === undefined && baseOf(other.url) === base)) project.push(s);
  };
  const names = ['npm_config_registry', 'NPM_CONFIG_REGISTRY', ...(installer === 'yarn' ? ['YARN_NPM_REGISTRY_SERVER'] : [])];
  for (const name of names) {
    const value = env[name];
    if (!value) continue;
    const base = normalizeBase(value);
    note(undefined, base);
    if (base === undefined) warnings.push(`${name} is not an http(s) URL; ignored`);
    else if (name === 'YARN_NPM_REGISTRY_SERVER' || !handed.registry(base)) confirmed.push(base);
    else fromProject({ file: `$${name}, given to this script by the project,`, setting: 'registry', url: value });
  }

  const user: Setting[] = [];
  /** The user's lines that no install follows: they confirm nothing. */
  const unread: Setting[] = [];
  /** The scopes that the user takes from a host that everybody has packages on. */
  const ownScopes: RegistryRule[] = [];
  const userconfig = env['npm_config_userconfig'] ?? env['NPM_CONFIG_USERCONFIG'];
  // Where a relative path in the user's own settings starts, which are on this disk wherever the project is.
  const here = isOnDisk() ? root : resolve('.');
  const [variables, ...files] = (await npmSources(env, lockfile, installer)) as [NpmSource, ...NpmSource[]];
  for (const source of files) {
    // Read as the project's already.
    if (isOnDisk() && source.path === join(root, '.npmrc')) continue;
    // The one that a variable names is followed as a file of the project, if it is one.
    const isNamed = source.isNamed && source.isProjectFile;
    const problem = source.problem ?? (isNamed && followsNpmrc(installer) ? await readFromDisk(() => otherConfig(source, here, basename(source.path), homeOf(env))) : undefined);
    if (problem !== undefined) {
      if (isNamed && readsNpmrc(installer)) throw new InputError(`${problem}; deepwatch cannot tell where the packages come from`);
      warnings.push(`${problem}; its registries are not trusted`);
      privateDefault = true;
    }
    for (const scope of source.scopes) scopes.push(scope);
    if (isNamed) {
      const file = basename(source.path);
      project.push(...source.settings.map((s) => ({ ...s, file })));
      // Yarn 2+ does not read it.
      if (installer !== 'yarn') network.push(...source.network.map((s) => ({ ...s, file })));
      folders.push(...folderSettings(installer, file, dirname(source.path), source.folders, env));
    } else if (!source.isNamed && source.isProjectFile) {
      for (const s of source.settings) {
        const base = baseOf(s.url);
        note(s.scope, base);
        if (base === undefined || isPrivate(base)) warnings.push(`not trusted, because the file is in the project: ${described({ s, base })}`);
      }
    } else {
      for (const s of source.settings) if (s.isGiven && !s.isUnread) fromProject({ ...s, file: `${basename(s.file)}, with a variable of the project,` });
      user.push(...source.settings.filter((s) => !s.isUnread && !s.isGiven));
      unread.push(...source.settings.filter((s) => s.isUnread));
    }
  }
  user.push(...variables.settings.filter((s) => s.scope !== undefined && !handed.registry(baseOf(s.url) ?? NOWHERE, s.scope)));
  for (const s of installer === 'pnpm' ? pnpmVariables(env) : []) {
    const base = baseOf(s.url);
    if (base !== undefined && handed.registry(base, s.scope)) fromProject({ ...s, file: 'the environment, from a file of the project,' });
    else user.push({ ...s, file: 'the environment' });
  }
  for (const s of user) {
    const base = baseOf(s.url);
    note(s.scope, base);
    if (base === undefined) warnings.push(`${s.file}: ${s.setting} ${s.problem ?? 'is not an http(s) URL'}; ignored`);
    // Somebody else's scope there is not the user's.
    else if (s.scope !== undefined && sharedBase(base) !== undefined) ownScopes.push({ scope: s.scope, base: sharedBase(base) as string, file: s.file, trust: 'confirmed' });
    else confirmed.push(base);
  }
  for (const s of unread) {
    const base = baseOf(s.url);
    note(s.scope, base);
    if (base !== undefined && isPrivate(base) && !user.some((other) => other.scope === s.scope && baseOf(other.url) === base)) {
      warnings.push(`${s.file}: ${s.setting} is below a [section] or has capital letters, so npm does not read it; ignored`);
    }
  }

  // A `--registry` that no setting explains may be the one for every package.
  const scoped = [...project, ...user].flatMap((s) => (s.scope === undefined ? [] : (baseOf(s.url) ?? [])));
  for (const base of told) if (!scoped.some((b) => isConfirmed(b, [base]))) note(undefined, base);

  const rules: RegistryRule[] = [...ownScopes];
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
    const origin = base === undefined ? undefined : originOf(base);
    if (base !== undefined && ownScopes.some((own) => own.scope === s.scope && isConfirmed(base, [own.base as string]))) {
      rule('confirmed', sharedBase(base) ?? base);
      continue;
    }
    if (s.scope !== undefined && (origin === GITHUB_PACKAGES || (origin === JSR && s.scope === '@jsr'))) {
      // Not where the user takes the scope from a registry of their own. npmjs is the default, and
      // actions/setup-node writes it by itself; `@jsr` on JSR belongs to JSR, whatever mirror there is.
      const isOther = (at: string | undefined) => at !== undefined && isPrivate(at);
      const other = origin === JSR ? undefined : user.find((own) => own.scope === s.scope && isOther(baseOf(own.url)));
      if (other !== undefined) {
        warnings.push(
          `not trusted, because your own settings name another registry for ${clean(s.scope, 80)}: ${described({ s, base })}, but ` +
            `${described({ s: other, base: baseOf(other.url) })}. If the project is right, ${howToConfirm([{ s, base }])}`,
        );
        rule('none');
        continue;
      }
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
      // The user's own setting for a scope on a shared host says nothing about the packages of others there.
      if (!isTrusted && (ofProject.has(s) || (base !== undefined && sharedBase(base) !== undefined))) rules.push({ ...(base !== undefined && { base }), file: s.file, trust: 'none' });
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
  let hasMirror = false;
  const empty: FolderSetting[] = [];
  for (const s of folders) {
    const found = await inProject(s, place);
    // Yarn 1 compares what an offline mirror holds with the lockfile, but not what its cache holds.
    // So the hashes of the lockfile are compared with those that npmjs publishes.
    if (found === 'full' && /offline-mirror$/.test(s.setting)) hasMirror = true;
    else if (found !== undefined) (found === 'empty' ? empty : full).push(s);
  }
  // The user's own setting may name a folder of the project just as well.
  if (installer === 'yarn1' && !hasMirror) {
    for (const s of await userMirrors(root, env, userconfig, warnings)) {
      // A folder of this computer is not in a repository that is not on it.
      if (isOnDisk() || isInside(root, resolve(root, s.value))) hasMirror ||= (await inProject(isOnDisk() ? s : { ...s, from: root }, place)) === 'full';
    }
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
  if (cached) {
    warnings.push(
      '.yarn/cache holds packages: Yarn installs those files and compares them only with the lockfile. deepwatch checked the versions at the registry, not the files, ' +
        'and does not notice when a file and its hash in the lockfile were changed together; `yarn install --immutable --check-cache` notices it',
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
    hasMirror,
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

/** pnpm up to 9 goes from the project's .npmrc to another one, later ones do not, and the lockfile does not tell which one installs. */
function followsNpmrc(installer: Installer): boolean {
  return installer === 'npm' || installer === 'pnpm';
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
      const npmrc = await readNpmrc(file, label(file), vars, installer);
      const problem = npmrc.problem ?? (followsNpmrc(installer) ? await otherConfig(npmrc, root, label(file), home) : undefined);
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
  // The same for Yarn 1 and its .yarnrc, which it reads in the folders above as well.
  if (installer === 'npm' || installer === 'pnpm' || installer === 'bun') {
    for (const folder of new Set([...(await checkoutAbove(root, env)), ...folders])) {
      const text = await readText(join(folder, '.yarnrc'), label(join(folder, '.yarnrc')));
      if (text === undefined) continue;
      if (typeof text !== 'string') return cannotTell(text.problem);
      const file = `${label(join(folder, '.yarnrc'))}, which Yarn 1 hands to scripts,`;
      const pairs = yarnrcPairs(text) ?? cannotTell(`${file} has a line that Yarn may read in more than one way`);
      for (const vars of envs) {
        const handed = npmrcSettings(yarnrcHandedOn(pairs), vars, file, installer);
        const problem = await otherConfig(handed, folder, file, home);
        if (problem !== undefined) cannotTell(problem);
        settings.push(...handed.settings);
        network.push(...handed.network);
        if (installer === 'pnpm') for (const hook of handed.hooks) hooks.add(hook);
        addStores(file, folder, handed.folders, vars);
      }
    }
  }
  // `npm ci` in a script that pnpm 10 runs gets the registry of pnpm-workspace.yaml as a variable.
  if (installer === 'npm' || installer === 'bun') {
    const above = await folderAbove(root, 'pnpm-workspace.yaml');
    const file = join(above ?? root, 'pnpm-workspace.yaml');
    const text = above === undefined || above === home ? undefined : await readText(file, label(file));
    if (typeof text === 'string') {
      const handed = pnpmHandedOn(pnpmSettings(text, label(file)), label(file));
      settings.push(...handed.registries.map((r) => ({ ...r, file: `${label(file)}, which pnpm 10 hands to scripts,` })));
      network.push(...handed.network);
    } else if (text) cannotTell(text.problem);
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

/**
 * The files outside the checkout that Yarn 1 reads (`getPossibleConfigLocations`): in the home
 * folder, for root on Linux in /usr/local/share as well, in the global `etc`, and in every folder
 * above the project. So the home folder counts with `userconfig` too when the project is below it.
 */
async function yarn1Files(root: string, env: Env, userconfig: string | undefined): Promise<{ npmrcs: Set<string>; yarnrcs: Set<string> }> {
  const home = homeOf(env);
  const isRoot = process.platform !== 'win32' && process.getuid?.() === 0;
  const bin = dirname(process.execPath);
  const prefix = env['PREFIX'] || (process.platform === 'win32' ? bin : join(env['DESTDIR'] ?? '', dirname(bin)));
  const homes = isRoot ? ['/usr/local/share', home] : [home];
  const own = new Set(await checkoutAbove(root, env));
  const outside = above(root).filter((folder) => !own.has(folder));
  const files = (name: string, homeFiles: string[]) =>
    new Set([...homeFiles, join(prefix, 'etc', name), ...outside.map((folder) => join(folder, `.${name}`))]);
  // Yarn's own variable names the file for both; npm's goes before it, for .npmrc only.
  const yarns = Object.entries(env).find(([name, value]) => /^yarn_userconfig$/i.test(name) && value)?.[1];
  const inHomes = (name: string, moved: string | undefined) =>
    homes.map((folder, i) => (i === 0 && moved ? resolve(moved) : join(folder, name)));
  return { npmrcs: files('npmrc', inHomes('.npmrc', userconfig || yarns)), yarnrcs: files('yarnrc', inHomes('.yarnrc', yarns)) };
}

/** The offline mirrors that the user's files and environment name for Yarn 1. */
async function userMirrors(root: string, env: Env, userconfig: string | undefined, warnings: string[]): Promise<FolderSetting[]> {
  const home = homeOf(env);
  const out = folderSettings('yarn1', 'environment', root, Object.entries(env).flatMap(([name, value]): Array<[string, string]> =>
    (/^(?:yarn|npm_config)_yarn[-_]offline[-_]mirror$/i.test(name) && value ? [['yarn-offline-mirror', value]] : [])), env);
  const { npmrcs, yarnrcs } = await yarn1Files(root, env, userconfig);
  const problems: string[] = [];
  for (const path of npmrcs) {
    const { folders, problem } = await readFromDisk(() => readNpmrc(path, clean(path, 120), env));
    if (problem !== undefined) problems.push(problem);
    out.push(...folderSettings('yarn1', '.npmrc', dirname(path), folders, env));
  }
  for (const path of yarnrcs) {
    const text = await readFromDisk(() => readText(path, clean(path, 120)));
    const pairs = typeof text === 'string' ? yarnrcPairs(text) : [];
    if (typeof text === 'object') problems.push(text.problem);
    else if (pairs === undefined && /offline-mirror/.test(text as string)) problems.push(`${clean(path, 120)} has a line that Yarn may read in more than one way`);
    out.push(...folderSettings('yarn1', '.yarnrc', dirname(path), pairs ?? [], {}));
  }
  for (const problem of problems) warnings.push(`${problem}: deepwatch cannot tell whether it names an offline mirror`);
  return out.filter((s) => /offline-mirror$/.test(s.setting));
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

/** The folder itself and those above it. Where a clone of a repository that is not on this disk would be, nobody knows. */
function above(folder: string): string[] {
  const parent = dirname(folder);
  return parent === folder || !isOnDisk() ? [folder] : [folder, ...above(parent)];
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

/** Another file with settings that npm or pnpm goes on to read because this .npmrc says so. */
async function otherConfig({ moved, prefixes }: Npmrc, root: string, file: string, home: string): Promise<string | undefined> {
  if (moved !== undefined) return `${file} sets ${moved}, another file with settings`;
  const places = new Set(prefixes);
  // Each one is a question to the disk.
  if (places.size > 100) return `${file} sets prefix to more than 100 folders`;
  const tops = places.size === 0 ? [] : [root, (await folderAbove(root, '.git')) ?? root];
  for (const prefix of places) {
    const folder = /^~[\\/]/.test(prefix) ? resolve(home, prefix.slice(2)) : resolve(root, prefix);
    if (isOnOtherComputer(folder, root)) return `${file} sets prefix, a folder on another computer that may have settings of its own`;
    if (await exists(join(folder, 'etc/npmrc'))) return `${file} sets prefix, a folder with settings of its own`;
    if (isInside(root, folder) && !prefix.includes('${')) continue;
    // The checkout may be in another place where the packages are installed: `/app/x` is `x` here.
    const names = folder.split(/[\\/]/).slice(1);
    if (names.length > 100) return `${file} sets prefix to more than 100 folders`;
    for (const place of new Set(tops.flatMap((top) => names.map((_, i) => join(top, ...names.slice(i + 1), 'etc/npmrc'))))) {
      if (await exists(place)) return `${file} sets prefix, which may be a folder of the project with settings of its own`;
    }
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

/** The registries that the .env files of a folder set for single scopes: `npm_config_@corp:registry`. */
async function envFileScopes(folder: string): Promise<string[]> {
  const each = await Promise.all(BUN_ENV_FILES.map((file) => readEnv(join(folder, file))));
  return each.flatMap((vars) => Object.entries(vars).flatMap(([name, url]) => (/^npm_config_@.*:registry$/i.test(name) && url ? [url] : [])));
}

/** The registries that the .env files of a folder set for pnpm 11 and later. */
async function envFilePnpm(folder: string): Promise<PnpmSetting[]> {
  return (await projectEnvs(folder)).flatMap(pnpmVariables);
}

function projectEnvs(folder: string): Promise<Env[]> {
  return Promise.all([...BUN_ENV_FILES, '.envrc'].map((file) => readEnv(join(folder, file))));
}

/** The names, in small letters, of the variables that the .env files of the project set, up to the top of the checkout. */
async function givenVariables(root: string, env: Env): Promise<Set<string>> {
  const folders = (await folderAbove(root, '.git')) === undefined ? [root] : await checkoutAbove(root, env);
  const envs = (await Promise.all(folders.map(projectEnvs))).flat();
  return new Set(envs.flatMap(Object.keys).map((name) => name.toLowerCase()));
}

/** What one place of npm's settings says: the environment or a file. */
interface NpmSource extends Npmrc {
  /** Empty for the environment. */
  path: string;
  /** Why the file cannot be read. */
  problem?: string;
  /** A setting names the file, instead of npm's usual place for it. */
  isNamed: boolean;
  /** The user's .npmrc, while a variable names a file of the project in its place. */
  isHidden?: boolean;
  /** npm's settings for every user. */
  isGlobal?: true;
  /** Only pnpm 11 and later read it. */
  isPnpms?: true;
  /** The file is one of the project, whatever names it. */
  isProjectFile: boolean;
  /** Whether it, or this registry in it, may come from the project. */
  isOfProject: (base: string, scope?: string) => boolean;
}

/** A URL that no setting names. */
const NOWHERE = 'http://invalid./';

const PROJECT_NPMRC = "the project's .npmrc";

/** Where the user's own npm settings take a package from. */
export interface UserRegistry {
  /** npmjs when they name none. */
  base: string;
  /** The setting is for the package's own scope, so the name is private. */
  isForScope: boolean;
  /** Why an install may take it from elsewhere, or that a setting cannot be read. */
  problem?: string;
}

/**
 * The registry that the user's own npm settings give for a package. What a file of the project
 * says instead is a `problem`: whoever wrote the project would choose what is looked up.
 * `lockfile`: an .npmrc next to it is the project's for a scan, in the home folder too.
 */
export async function registryOfUser(name: string, env: Env, lockfile?: string): Promise<UserRegistry> {
  const sources = await npmSources(env, lockfile);
  const problems = sources.flatMap((source) => source.problem ?? []);
  const project = await projectNpmrcs(env, problems);
  const scope = scopeOf(name);
  const own = choose(sources, scope);
  const base = own?.base ?? NPMJS_BASE;
  if (own !== undefined && own.base === undefined) problems.push(described(own));
  else problems.push(...(await projectProblems(name, sources, project, own, env)));
  const isForScope = own?.base !== undefined && scope !== undefined &&
    (own.s.scope === scope || [...sources, ...project].some((source) => source.settings.some((s) => s.scope === scope && chosenBase(s) === base)));
  return { base, isForScope, ...(problems.length > 0 && { problem: [...new Set(problems)].join('; ') }) };
}

const NPMJS_BASE = DEFAULT_REGISTRIES[0] as string;

interface Choice {
  source: NpmSource;
  s: Setting;
  /** Undefined when it is no URL. */
  base: string | undefined;
}

/** What a setting makes npm ask, npmjs under either of its names as one. */
function chosenBase(s: Setting): string | undefined {
  const base = baseOf(s.url);
  return base !== undefined && !isPrivate(base) ? NPMJS_BASE : base;
}

/**
 * The user's setting that npm follows for a package of this scope, as if those for the scope
 * `without` were not there. `route` is npm's `scope` setting: it names the scope whose registry
 * has every package without one of its own.
 */
function choose(sources: readonly NpmSource[], scope: string | undefined, route = routeOf(sources), without?: { scope: string | undefined }): Choice | undefined {
  for (const wanted of [...[scope, route].filter((one) => one !== undefined), undefined]) {
    if (without !== undefined && without.scope === wanted) continue;
    for (const source of sources) {
      const s = source.settings.filter((one) => one.scope === wanted).at(-1);
      if (s === undefined) continue;
      const base = baseOf(s.url);
      if (base === undefined || !source.isOfProject(base, s.scope)) return { source, s, base: chosenBase(s) };
    }
  }
  return undefined;
}

const NO_ROUTE = '';

function routeOf(sources: readonly NpmSource[]): string | undefined {
  return sources.find((source) => source.scopes.length > 0)?.scopes[0];
}

/**
 * Why npm may take the package from elsewhere than the user's settings say, because of the
 * project's. Every line counts, not only the one that npm follows: that depends on capitals,
 * sections and lists, and on the version of npm.
 */
async function projectProblems(name: string, sources: readonly NpmSource[], project: readonly NpmSource[], own: Choice | undefined, env: Env): Promise<string[]> {
  const scope = scopeOf(name);
  const base = own?.base ?? NPMJS_BASE;
  const [variables] = sources as [NpmSource];
  const out: string[] = [];
  // Nothing but a line for the same scope comes before the user's own for it.
  const isSettled = own !== undefined && !own.source.isHidden && scope !== undefined && own.s.scope === scope && name.startsWith(`${scope}/`) &&
    own.source.settings.every((s) => s.scope !== scope || s.isPlain) && !own.source.blank?.some((b) => b.scope === scope);
  const named = new Set([...sources, ...project].flatMap((source) => source.scopes));
  const matters = (of: string | undefined) => (isSettled ? of === scope : of === undefined || of === scope || named.has(of) || named.has(undefined));
  // The environment comes before every file.
  const isSetBefore = (of: string | undefined) => variables.settings.some((s) => s.scope === of && !variables.isOfProject(baseOf(s.url) ?? NOWHERE, s.scope));
  const lines = [...sources, ...project].flatMap((source) =>
    source.settings.flatMap((s) => {
      const url = baseOf(s.url);
      if (project.includes(source) ? isSetBefore(s.scope) : url === undefined || !source.isOfProject(url, s.scope)) return [];
      return [{ s, base: chosenBase(s), suffix: project.includes(source) ? '' : ', and that may come from a file of the project' }];
    }));
  for (const line of lines) if (matters(line.s.scope) && line.base !== base) out.push(`${described(line)}${line.suffix}`);

  const differs = (other: Choice | undefined) => (other?.base ?? NPMJS_BASE) !== base;
  if (differs(choose(sources.filter((source) => !source.isHidden), scope))) out.push('npm_config_userconfig names a file of the project, which hides your .npmrc');
  for (const source of project) {
    const hides = (setting: string) => out.push(`${PROJECT_NPMRC} sets ${clean(setting, 80)}, which hides a setting of yours`);
    if (source.moved !== undefined) out.push(`${PROJECT_NPMRC} sets ${source.moved}, another file with settings`);
    for (const from of new Set([resolve('.'), dirname(source.path)])) {
      const problem = source.moved === undefined ? await otherConfig(source, from, PROJECT_NPMRC, homeOf(env)) : undefined;
      if (problem !== undefined) out.push(problem);
    }
    if (source.prefixes !== undefined && differs(choose(sources.filter((s) => !s.isGlobal), scope))) hides('prefix');
    for (const blank of source.blank ?? []) {
      if (blank.setting === 'scope') {
        if (!isSettled && differs(choose(sources, scope, NO_ROUTE))) hides('scope');
      } else if (matters(blank.scope) && !isSetBefore(blank.scope) && differs(choose(sources, scope, undefined, { scope: blank.scope }))) {
        hides(blank.setting);
      }
    }
    if (isSettled) continue;
    // Another `scope` leads to another of the user's registries.
    const routes = source.scopes.includes(undefined) ? sources.flatMap((one) => one.settings.map((s) => s.scope ?? NO_ROUTE)) : source.scopes;
    if (routes.some((route) => differs(choose(sources, scope, route)))) hides('scope');
  }
  return out;
}


/**
 * Whether a file is one of the project, whoever names it: in the checkout, up to its top, or
 * where npm and GitHub say that the project is. Without a repository only what is below the
 * folder of the lockfile counts, because nobody knows where the project ends.
 */
async function projectFiles(folder: string, hasLockfile: boolean, handed: Handed, env: Env): Promise<(path: string) => Promise<boolean>> {
  // No file on this disk is one of a repository that is not on it.
  const top = isOnDisk() ? await folderAbove(folder, '.git') : undefined;
  // Without a lockfile the home folder is no project, not even when it is a repository.
  const isKnown = isOnDisk() && (hasLockfile || (top !== undefined && top !== homeOf(env)));
  const checkout = isKnown ? (top ?? folder) : undefined;
  return async (path) => handed.userconfig(path) || (checkout !== undefined &&
    // Through a link as well: `~/.npmrc` may be a file of the repository that is scanned.
    (isInside(checkout, path) || isInside(await realpath(checkout).catch(() => checkout), await realpath(path).catch(() => path))));
}

/**
 * The places of the user's npm settings, in npm's order: the environment, the user's .npmrc,
 * the global one.
 */
async function npmSources(env: Env, lockfile: string | undefined, installer: Installer = 'npm'): Promise<NpmSource[]> {
  const folder = lockfile === undefined ? resolve('.') : resolve(dirname(lockfile));
  const handed = await handedOn(folder, env, installer);
  const home = homeOf(env);
  const isElsewhere = !isOnDisk();
  const isOfProject = await projectFiles(folder, lockfile !== undefined, handed, env);
  const from = async (path: string, isNamed: boolean, npmrc: Npmrc): Promise<NpmSource> => {
    const isProjectFile = await isOfProject(path);
    return { ...npmrc, path, isNamed, isProjectFile, isOfProject: () => isProjectFile };
  };
  const isYarn = installer === 'yarn' || installer === 'yarn1';
  const given = lockfile === undefined || isYarn ? new Set<string>() : await givenVariables(folder, env);
  const others = Object.fromEntries(Object.entries(env).filter(([name]) => !given.has(name.toLowerCase())));
  /** Marks the registries that are not there without the variables that the project sets. */
  const marked = async <T extends Npmrc>(readWith: (vars: Env) => Promise<T>): Promise<T> => {
    const all = await readFromDisk(() => readWith(env));
    if (given.size === 0) return all;
    const own = await readFromDisk(() => readWith(others));
    const isOwn = (s: Setting) => own.settings.some((o) => o.scope === s.scope && o.url === s.url);
    return { ...all, settings: all.settings.map((s) => (isOwn(s) ? s : { ...s, isGiven: true as const })) };
  };
  const read = async (path: string, isNamed = false) => from(path, isNamed, await marked((vars) => readNpmrc(path, path, vars, installer)));
  const place = (value: string) => (/^~[\\/]/.test(value) ? resolve(home, value.slice(2)) : resolve(value));

  const variables: NpmSource = { ...npmVariables(env), path: '', isNamed: false, isProjectFile: false, isOfProject: handed.registry };
  const own = join(home, '.npmrc');
  const file = variables.userconfig === undefined ? own : place(variables.userconfig);
  /** npm starts in the folder that it installs, which need not be the one deepwatch runs in. */
  const placesOf = (value: string) => new Set([place(value), ...(isElsewhere || /^~[\\/]/.test(value) ? [] : [resolve(folder, value)])]);
  const sources = [variables, await read(file, file !== own)];
  for (const path of variables.userconfig === undefined ? [] : placesOf(variables.userconfig)) {
    if (path !== file && path !== own) sources.push(await read(path, true));
  }
  // A file of the project in its place hides the user's.
  if (file !== own && sources.some((s) => s.isProjectFile)) sources.push({ ...(await read(own)), isHidden: true });
  const first = (key: 'globalconfig' | 'prefix') => sources.find((s) => s[key] !== undefined)?.[key];
  const named = first('globalconfig');
  const prefix = first('prefix');
  const globals = named !== undefined ? [...placesOf(named)] : [...(prefix === undefined ? [defaultPrefix(env)] : placesOf(prefix))].map((at) => join(at, 'etc/npmrc'));
  for (const path of globals) sources.push({ ...(await read(path, named !== undefined || prefix !== undefined)), isGlobal: true });
  if (installer !== 'pnpm') return sources;

  const readPnpms = async (path: string, isNamed: boolean): Promise<NpmSource> =>
    ({ ...(await from(path, isNamed, await marked((vars) => readNpmrc(path, path, vars, installer)))), isPnpms: true });
  const authFiles = pnpmAuthFiles(env);
  for (const { folder: at, isNamed } of pnpmConfigFolders(env, home)) {
    const path = join(at, 'config.yaml');
    const { authFile, ...config } = await marked((vars) => readPnpmConfig(path, vars));
    sources.push({ ...(await from(path, isNamed, config)), isPnpms: true });
    if (authFile !== undefined) authFiles.push(authFile);
    sources.push(await readPnpms(join(at, 'auth.ini'), isNamed));
  }
  for (const value of authFiles) {
    for (const path of placesOf(value)) {
      if (path !== own) sources.push(await readPnpms(path, true));
      else if (file !== own) sources.push(await readPnpms(own, false));
    }
  }
  return sources;
}

/**
 * The .npmrc of the project in the current folder, as npm finds it: next to the nearest
 * package.json or node_modules, or in the workspace above that, whether this package is in it or not.
 */
async function projectNpmrcs(env: Env, problems: string[]): Promise<NpmSource[]> {
  const cwd = resolve('.');
  let nearest: string | undefined;
  const roots: string[] = [];
  for (const folder of above(cwd)) {
    const manifest = await readFile(join(folder, 'package.json'), 'utf8').catch(() => undefined);
    if (nearest === undefined) {
      if (manifest !== undefined || (await exists(join(folder, 'node_modules')))) nearest = folder;
    } else if (manifest !== undefined && hasWorkspaces(manifest)) roots.push(folder);
  }
  const out: NpmSource[] = [];
  for (const folder of [...roots, nearest ?? cwd]) {
    // In the home folder it is the user's.
    if (folder === homeOf(env)) continue;
    const { problem, ...npmrc } = await readNpmrc(join(folder, '.npmrc'), PROJECT_NPMRC, env);
    if (problem !== undefined) problems.push(problem);
    out.push({ ...npmrc, path: join(folder, '.npmrc'), isNamed: false, isProjectFile: true, isOfProject: () => true });
  }
  return out;
}

/** The `config.yaml` of a user of pnpm 11 or later. */
async function readPnpmConfig(path: string, env: Env): Promise<Npmrc & { problem?: string; authFile?: string }> {
  const nothing = { settings: [], scopes: [], network: [], hooks: [], folders: [] };
  const text = await readText(path, path);
  if (text === undefined) return nothing;
  if (typeof text !== 'string') return { ...nothing, problem: text.problem };
  try {
    const { registries, ...config } = pnpmConfig(text, path, env);
    return { ...nothing, ...config, settings: registries.map((s) => ({ ...s, file: path })) };
  } catch (err) {
    if (!(err instanceof InputError)) throw err;
    return { ...nothing, problem: err.message.replace('; deepwatch cannot tell where the packages come from', '') };
  }
}

/** The `npm_config_*` variables, whose names npm reads in any case and with `_` for `-`. */
function npmVariables(env: Env): Npmrc {
  const out: Npmrc = { settings: [], scopes: [], network: [], hooks: [], folders: [] };
  for (const [name, value] of Object.entries(env)) {
    const key = /^npm_config_(.+)$/i.exec(name)?.[1]?.replace(/(?!^)_/g, '-').toLowerCase();
    if (key !== undefined && value) addSetting(out, key, value, { env, file: 'the environment', inSection: false, hasDefault: false, isList: false, isPnpm: false });
  }
  return out;
}

/** Whether a package.json may be the root of workspaces: one that cannot be read may be. */
function hasWorkspaces(manifest: string): boolean {
  try {
    const parsed: unknown = JSON.parse(manifest.replace(/^\uFEFF/, ''));
    return isObject(parsed) && parsed['workspaces'] !== undefined;
  } catch {
    return true;
  }
}

/** Where npm's global files are when no setting says so; its own npmrc on Windows names the first. */
function defaultPrefix(env: Env): string {
  if (process.platform === 'win32' && env['APPDATA']) return join(env['APPDATA'], 'npm');
  const node = dirname(process.execPath);
  return env['PREFIX'] || (process.platform === 'win32' ? node : dirname(node));
}

interface Handed {
  registry(base: string, scope?: string): boolean;
  userconfig(path: string): boolean;
}

/**
 * Whether what looks like the user's settings is the project's: npm and Yarn export the
 * registry of the project's .npmrc as `npm_config_registry` to the scripts they run, Bun that
 * of its .env files, and an .npmrc can name the user config as well.
 */
async function handedOn(root: string, env: Env, installer: Installer): Promise<Handed> {
  const inScript = ['npm_execpath', 'npm_command', 'npm_lifecycle_event', 'npm_config_user_agent'].some((name) => env[name]);
  const prefix = env['npm_config_local_prefix'];
  const folders = new Set([root, ...[prefix, env['INIT_CWD'], env['PWD']].flatMap((f) => (f ? [resolve(f)] : []))]);
  const registries = new Set<string>();
  /** Those of single scopes, whichever: only a variable for a scope can come from them. */
  const ofScopes = new Set<string>();
  let unsure = false;
  let unsureOfScopes = false;
  let moved = false;
  // `node --env-file` and direnv hand these on as well.
  const lookPnpm = async (folder: string): Promise<void> => {
    for (const s of await envFilePnpm(folder)) {
      const base = baseOf(s.url);
      // pnpm takes them as they are, but what loads the file may fill in variables.
      if (base === undefined || s.url?.includes('$')) unsure = true;
      else (s.scope === undefined ? registries : ofScopes).add(new URL(base).host);
    }
  };
  const look = async (folder: string): Promise<void> => {
    for (const s of await envFileRegistries(folder)) {
      const base = baseOf(s.url);
      if (base === undefined) unsure = true;
      else registries.add(new URL(base).host);
    }
    if (installer === 'pnpm') await lookPnpm(folder);
    for (const url of await envFileScopes(folder)) {
      const base = baseOf(url);
      // npm fills in variables here, and which host that gives is not worked out.
      if (url.includes('$')) unsureOfScopes = true;
      else if (base !== undefined) ofScopes.add(new URL(base).host);
    }
  };
  const lookScript = async (folder: string): Promise<void> => {
    const npmrc = await readNpmrc(join(folder, '.npmrc'), '.npmrc', env, installer);
    for (const s of npmrc.settings) {
      const base = baseOf(s.url);
      if (base !== undefined) (s.scope === undefined ? registries : ofScopes).add(new URL(base).host);
    }
    if (npmrc.moved !== undefined) moved = true;
    if (npmrc.problem !== undefined || (await otherConfig(npmrc, folder, '.npmrc', homeOf(env))) !== undefined) unsure = true;
    const yarnrc = await readText(join(folder, '.yarnrc'), '.yarnrc');
    const pairs = typeof yarnrc === 'string' ? yarnrcPairs(yarnrc) : undefined;
    if (pairs === undefined && (typeof yarnrc === 'string' ? /registry|\\/i.test(yarnrc) : yarnrc !== undefined)) unsure = true;
    const handed = npmrcSettings(yarnrcHandedOn(pairs ?? []), env, '.yarnrc', installer);
    if (handed.moved !== undefined) moved = true;
    for (const s of handed.settings) {
      const base = baseOf(s.url);
      if (base === undefined) unsure = true;
      else registries.add(new URL(base).host);
    }
    // pnpm 10 hands on every setting there, under its name in small letters and without signs.
    const yaml = await readText(join(folder, 'pnpm-workspace.yaml'), 'pnpm-workspace.yaml');
    const named = typeof yaml === 'string' ? urlsIn(yaml) : { urls: [], isSure: yaml === undefined, isMoved: false };
    for (const url of named.urls) registries.add(new URL(url).host);
    if (!named.isSure) unsure = true;
    if (named.isMoved) moved = true;
  };
  // The variables come from a folder on this disk, wherever the lockfile is.
  for (const folder of folders) await (folder === root ? look(folder) : readFromDisk(() => look(folder)));
  // Up to the top of the checkout, where the .env of a whole workspace is.
  if (installer !== 'yarn' && installer !== 'yarn1' && (await folderAbove(root, '.git')) !== undefined) {
    for (const folder of await checkoutAbove(root, env)) if (!folders.has(folder)) await look(folder);
  }
  // A package manager reads the files of the workspace above as well.
  const above = inScript ? await Promise.all([...folders].map((folder) => (folder === root ? checkoutAbove(root, env) : readFromDisk(() => checkoutAbove(folder, env))))) : [];
  for (const folder of new Set(above.flat())) await (folder === root ? lookScript(folder) : readFromDisk(() => lookScript(folder)));
  const checkouts = [isOnDisk() ? root : undefined, prefix, env['GITHUB_WORKSPACE']].flatMap((f) => (f ? [resolve(f)] : []));
  const home = join(homeOf(env), '.npmrc');
  return {
    registry: (base, scope) => unsure || registries.has(new URL(base).host) || (scope !== undefined && (unsureOfScopes || ofScopes.has(new URL(base).host))),
    userconfig: (path) => path !== home && (moved || checkouts.some((f) => isInside(f, path))),
  };
}

/** The URLs in a pnpm-workspace.yaml, whatever they are for. Not sure when it, or a registry in it, cannot be told. */
function urlsIn(yaml: string): { urls: string[]; isSure: boolean; isMoved: boolean } {
  const out = { urls: [] as string[], isSure: true, isMoved: false };
  const visit = (value: unknown, key: string): void => {
    if (typeof value === 'string') {
      const base = value.includes('${') ? undefined : baseOf(value);
      if (base !== undefined) out.urls.push(base);
      else if (value.includes('${') && /regist/i.test(key)) out.isSure = false;
    } else if (Array.isArray(value)) for (const one of value) visit(one, key);
    else if (isObject(value)) for (const [name, one] of Object.entries(value)) visit(one, `${key} ${name}`);
  };
  try {
    const doc = pnpmSettings(yaml, 'pnpm-workspace.yaml');
    visit(doc, '');
    out.isMoved = Object.keys(doc).some((name) => /^(?:user|global)config$/i.test(name));
  } catch {
    out.isSure = false;
    out.isMoved = true;
  }
  return out;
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
  /** `userconfig` or `globalconfig`, when it names another file with settings; for pnpm `workspace-prefix`, the folder of one, as well. */
  moved?: string;
  /** A folder whose `etc/npmrc` npm reads. */
  prefix?: string;
  userconfig?: string;
  globalconfig?: string;
  /** `scope`, `registry` and `@scope:registry` without a value: they hide what the user has set. */
  blank?: Array<{ setting: string; scope?: string }>;
  /** Folders whose `etc/npmrc` npm may read: every `prefix`, because which one counts is up to npm. */
  prefixes?: string[];
}

async function readNpmrc(path: string, name: string, env: Env, installer?: Installer): Promise<Npmrc & { problem?: string }> {
  const text = await readText(path, name);
  const nothing = { settings: [], scopes: [], network: [], hooks: [], folders: [] };
  if (text === undefined) return nothing;
  if (typeof text !== 'string') return { ...nothing, problem: text.problem };
  // npm takes them for the end of a line in some places, and leaves out a line that has one in others.
  if (/[\u2028\u2029]/.test(text)) return { ...nothing, problem: `${name} has a line separator that no editor writes (U+2028 or U+2029)` };
  return npmrcSettings(text, env, name, installer);
}

/**
 * The `registry` and `@scope:registry` values of an .npmrc, read the way npm does: quoted
 * names and values, comments at the end of a line, and `${VAR}` in both (`${VAR?}` may be
 * unset). Every line counts, also one that a later line or a section would undo. For pnpm the
 * defaults it knows (`${VAR-default}`) count as well, whether the variable is set or not.
 */
export function npmrcSettings(text: string, env: Env, file = '.npmrc', installer?: Installer): Npmrc {
  const out: Npmrc = { settings: [], scopes: [], network: [], hooks: [], folders: [] };
  // Where the last `true` of a setting is: those before it do not count.
  const on = new Map<string, number>();
  const read = (part: string) => (installer === 'pnpm' ? withDefaults(part, env) : [part]);
  let inSection = false;
  // What npm takes for one. The other is anything that looks like it.
  let isBelowSection = false;
  for (const raw of text.split(/[\r\n]+/)) {
    if (/^\s*(?:[;#]|$)/.test(raw)) continue;
    inSection ||= /^\s*\[/.test(raw);
    isBelowSection ||= /^\[[^\]]*\]\s*$/.test(raw);
    const at = raw.indexOf('=');
    // A name alone means `true`.
    let written = at < 0 ? 'true' : iniText(raw.slice(at + 1));
    // pnpm takes the quotes off once more: `"a" ; b`, `'"a"'`.
    if (installer === 'pnpm' && /^".*"$/.test(written)) written = iniText(written);
    for (const name of read(iniText(at < 0 ? raw : raw.slice(0, at)))) {
      const full = expandNpm(name, env).asNpm;
      const key = full.replace(/\[\]$/, '');
      if (namesLockfile(key)) out.folders.push([key, written]);
      if (switchesLockfile(key)) {
        // The last one counts. A `true` takes a warning away, so only where it surely is that setting.
        if (written !== 'true') out.folders.push([key, written]);
        else if (!inSection && /^\s*[\w-]+\s*(?:=\s*true\s*)?$/.test(raw)) on.set(key, out.folders.push([key, written]) - 1);
      }
      // Empty is the current folder, and hides the user's file.
      if (/^(?:user|global)config$/i.test(key) || (installer === 'pnpm' && /^workspace-prefix$/i.test(key))) out.moved = key.toLowerCase();
      if (at >= 0 && /cache|store|mirror/i.test(key)) out.folders.push([key, written]);
      for (const one of read(written)) {
        if (/^prefix$/i.test(key)) (out.prefixes ??= []).push(expandNpm(one, env).asNpm);
        if (at < 0) addBlank(out, key);
        else addSetting(out, key, one, { env, file, inSection, isBelowSection, hasDefault: one !== written, isList: key !== full, isPnpm: installer === 'pnpm' });
      }
    }
  }
  out.folders = out.folders.filter(([name], i) => i >= (on.get(name) ?? 0));
  return out;
}

/** What a setting says about registries, the connection, other files with settings and code that pnpm runs. */
function addSetting(out: Npmrc, key: string, written: string, at: { env: Env; file: string; inSection: boolean; isBelowSection?: boolean; hasDefault: boolean; isList: boolean; isPnpm: boolean }): void {
  const { file } = at;
  const value = expandNpm(written, at.env);
  const place = /^(?:prefix|userconfig|globalconfig)$/.exec(key.toLowerCase())?.[0];
  if (place !== undefined && value.text !== '') out[place as 'prefix' | 'userconfig' | 'globalconfig'] = value.text;
  if (/^scope$/i.test(key)) {
    if (!at.inSection) out.scopes = [];
    if (value.missing !== undefined) out.scopes.push(undefined);
    // Nothing in a list is a scope without a name: `@:registry`.
    else if (value.text !== '' || at.isList) out.scopes.push(plainScope(value.text || '@'));
  }
  const connection = networkSetting(file, key, value.missing === undefined ? value.text : `\${${value.missing}}`);
  if (connection) out.network.push(connection);
  if (/^(?:global-?)?pnpmfile$/i.test(key) && value.text !== '') out.hooks.push(value.text);
  // Yarn 1 leaves out a `_` at the start when it hands a setting to a script.
  const m = /^_*(?:(@.*):)?registry$/i.exec(key);
  if (value.text === '' && value.missing === undefined) return addBlank(out, key);
  if (!m) return;
  const scope = m[1]?.toLowerCase();
  out.settings.push({
    file,
    setting: scope === undefined ? 'registry' : `${scope}:registry`,
    // For pnpm the scope ends at the first colon.
    ...(scope !== undefined && { scope: at.isPnpm ? scope.replace(/:.*$/, '') : scope }),
    ...(value.missing === undefined ? { url: value.text } : { problem: `uses \${${value.missing}}, which is not set` }),
    ...((value.expanded || at.hasDefault) && { fromVariable: true }),
    ...(!at.inSection && !at.isList && key === key.toLowerCase() && { isPlain: true }),
    ...((at.isBelowSection || !key.endsWith('registry') || key.startsWith('_')) && { isUnread: true }),
  });
}

function addBlank(out: Npmrc, key: string): void {
  const m = /^(?:scope|(?:(@.*):)?registry)$/i.exec(key);
  if (m) (out.blank ??= []).push({ setting: key.toLowerCase(), ...(m[1] !== undefined && { scope: m[1].toLowerCase() }) });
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
 * A text with `${VAR-default}` or `${VAR:-default}` filled in, as pnpm does it: with the variable,
 * and without it, because where the packages are installed it may not be set.
 */
function withDefaults(text: string, env: Env): string[] {
  const fill = (vars: Env) =>
    text.replace(/(?<!\\)(\\*)\$\{([^${}]+)\}/g, (all: string, slashes: string, inside: string) => {
      const m = /(?<![^:-])([^:-]+)(:?)-(.+)/.exec(inside);
      if (m === null || slashes.length % 2 === 1) return all;
      const value = vars[m[1] as string];
      return slashes.slice(slashes.length / 2) + (value === undefined || (value === '' && m[2] === ':') ? (m[3] as string) : value);
    });
  return [...new Set([fill(env), fill({})])];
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
    const m = /^(?:--(?:[^.\s]+\.)?)?(?:(@[^:\s]+):)?registry$/i.exec(name);
    if (!m) return [];
    const scope = m[1]?.toLowerCase();
    return [{ file, setting: scope === undefined ? 'registry' : `${scope}:registry`, url, ...(scope !== undefined && { scope }) }];
  });
}

/**
 * The settings of a .yarnrc as npm, pnpm or Bun get them in a script, in the form of an .npmrc: Yarn 1
 * hands each on as `npm_config_*`, without a `_` at the start and with one for any sign, and they read
 * that in small letters with `-` for `_`. Of the arguments for its commands (`--registry`), only the registry is among them.
 */
function yarnrcHandedOn(pairs: ReadonlyArray<[string, string]>): string {
  return pairs
    .map(([name, value]) => {
      const key = /^--(?:[^.\s]+\.)?registry$/i.test(name) ? 'registry' : name.replace(/^_+/, '').replace(/[\W_]/g, '-').toLowerCase();
      return `${key}=${JSON.stringify(value)}`;
    })
    .join('\n');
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
