import { join, resolve } from 'node:path';

import { InputError } from '../errors.ts';
import type { Env } from '../types.ts';
import type { NetworkSetting } from './network.ts';
import { pnpmRegistries } from './registry-files.ts';
import { parseYaml } from './yaml.ts';

/**
 * Where pnpm 11 and later keep a user's settings, seen in real installs: the `PNPM_CONFIG_*`
 * variables, and a folder with a `config.yaml` and an `auth.ini`. Earlier ones read
 * `npm_config_*` instead, and the lockfile does not tell which one installs, so both count.
 */

/** A registry that a user's settings name. */
export interface PnpmSetting {
  /** For a message, e.g. `PNPM_CONFIG_REGISTRY`. */
  setting: string;
  scope?: string;
  /** May hold credentials: never print it. */
  url?: string;
  /** Why there is no URL. */
  problem?: string;
  fromVariable?: true;
}

/** The values of one `PNPM_CONFIG_*` variable, in whichever case it is set. */
function valuesOf(env: Env, setting: string): Array<[string, string]> {
  const wanted = `pnpm_config_${setting}`;
  return Object.entries(env).flatMap(([name, value]): Array<[string, string]> => (name.toLowerCase() === wanted && value ? [[name, value]] : []));
}

/** The files that these variables name in the place of the user's .npmrc. */
export function pnpmAuthFiles(env: Env): string[] {
  return ['npmrc_auth_file', 'userconfig'].flatMap((setting) => valuesOf(env, setting).map(([, path]) => path));
}

/** The registries that the variables name: `REGISTRY`, the `PNPR_SERVER` that resolves in its place, and those of `_AUTH`. */
export function pnpmVariables(env: Env): PnpmSetting[] {
  return [
    ...['registry', 'pnpr_server'].flatMap((name) => valuesOf(env, name).map(([setting, url]) => ({ setting, url }))),
    ...valuesOf(env, '_auth').flatMap(([setting, text]) => {
      try {
        return authRegistries(setting, JSON.parse(text));
      } catch {
        return [{ setting, problem: 'cannot be read' }];
      }
    }),
  ];
}

/** The registries that credentials are for: `{ "<url>": { "@": {…}, "@corp": {…} } }`, `@` for every package. pnpm installs from them. */
function authRegistries(setting: string, auth: unknown): PnpmSetting[] {
  if (!isObject(auth)) return [{ setting, problem: 'cannot be read' }];
  return Object.entries(auth).flatMap(([url, scopes]) =>
    Object.keys(isObject(scopes) ? scopes : {}).flatMap((scope) => (scope.startsWith('@') ? [{ setting, url, ...(scope !== '@' && { scope: scope.toLowerCase() }) }] : [])));
}

/**
 * The folders that may hold the user's settings. `isNamed`: a variable says so, which can lead into
 * the project.
 */
export function pnpmConfigFolders(env: Env, home: string, platform: NodeJS.Platform = process.platform): Array<{ folder: string; isNamed: boolean }> {
  const xdg = env['XDG_CONFIG_HOME'];
  const local = env['LOCALAPPDATA'];
  const usual =
    platform === 'darwin' ? join(home, 'Library/Preferences/pnpm')
    : platform === 'win32' && local ? join(resolve(local), 'pnpm/config')
    : join(home, '.config/pnpm');
  const named = (folder: string) => ({ folder, isNamed: folder !== join(home, '.config/pnpm') });
  return [
    // pnpm 12 only.
    ...valuesOf(env, 'home').map(([, folder]) => named(resolve(folder))),
    xdg ? named(join(resolve(xdg), 'pnpm')) : { folder: usual, isNamed: false },
  ];
}

/** What a user's `config.yaml` says about where packages come from. */
export interface PnpmConfig {
  registries: PnpmSetting[];
  network: NetworkSetting[];
  folders: Array<[string, string]>;
  /** The file that it names in the place of the user's .npmrc. */
  authFile?: string;
}

/** Reads a `config.yaml`; an InputError if what it says about registries cannot be told. Unlike in a project, variables count here. */
export function pnpmConfig(text: string, name: string, env: Env): PnpmConfig {
  let missing = false;
  // Nothing is filled in after the last brace, where each `${NAME-` would be looked through to the end.
  const end = text.lastIndexOf('}') + 1;
  const filled = text.slice(0, end).replace(/\$\{(\w+)(?:(:)?-([^}]*))?\}/g, (all, variable: string, colon?: string, fallback?: string) => {
    const value = env[variable];
    if (value !== undefined && (value !== '' || colon === undefined)) return value;
    missing ||= fallback === undefined;
    return fallback ?? all;
  }) + text.slice(end);
  const fromVariable = filled !== text || missing;
  const { registries, network, folders, includes } = pnpmRegistries(filled, name, false, false);
  if (includes.length > 0) throw new InputError(`${name}: "include" names another file, which is not read`);
  const doc = /npmrcAuthFile|_auth|\\|\0/.test(filled) ? parseYaml(filled, name) : undefined;
  const own = isObject(doc) ? doc : {};
  const authFile = own['npmrcAuthFile'];
  const auth = own['_auth'];
  return {
    registries: [
      ...registries.filter((r) => r.prefix === undefined).map(({ setting, url, scope }) => ({
        setting, url, ...(scope !== undefined && { scope }), ...(fromVariable && { fromVariable: true as const }),
      })),
      ...(auth === undefined || auth === null ? [] : authRegistries('_auth', auth)),
    ],
    network,
    folders,
    ...(typeof authFile === 'string' && authFile !== '' && { authFile }),
  };
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
