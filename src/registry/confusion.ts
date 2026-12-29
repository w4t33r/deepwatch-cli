import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

import { InputError, ServiceError } from '../errors.ts';
import { fetchHead, fetchJson, type HttpOptions } from '../http.ts';
import { mapLimit } from '../pool.ts';
import { compareVersions, isBreakingBump } from '../semver.ts';
import { clean } from '../text.ts';
import { signal } from '../tiers.ts';
import type { LockedPackage, Signal } from '../types.ts';
import { namesRegistry, provenanceSource, tarballUrl } from './registry.ts';

/**
 * Dependency confusion: a package that comes from a private registry, and whose name
 * also exists on public npmjs. An install that misses the private registry setting (a
 * new CI runner, a developer machine, `npm install` without the lockfile) takes the
 * public package instead, which is what the attack relies on.
 *
 * A proxy registry (Artifactory, Verdaccio) that mirrors npmjs serves public packages
 * too: those have the same version on npmjs and are fine. The exception is a package
 * in a scope the .npmrc sends to the private registry: it is internal by configuration,
 * so the same version on npmjs is worth a look. A proxy that already served a public
 * package under an unscoped internal name looks just like a mirror, and is not caught.
 *
 * Many organizations publish to GitHub Packages and to npmjs at once. There the scope is
 * the name of a GitHub account, so provenance from a repository of that account says who
 * publishes the public package (`sameOwner`): the clash is then a weak signal.
 */

export interface ConfusionOptions {
  cacheDir: string;
  /** Scopes an .npmrc sends to a private registry (RegistryConfig.privateScopes). */
  privateScopes: readonly string[];
  concurrency?: number;
  http?: HttpOptions;
}

export interface ConfusionResult {
  /** By `name@version`. */
  signals: Map<string, Signal[]>;
  warnings: string[];
}

const NPMJS = 'https://registry.npmjs.org';
/** Only here is a scope the name of the account that owns it. */
const GITHUB_PACKAGES = 'npm.pkg.github.com';
const CORGI = 'application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8';
const CACHE_FILE = 'confusion.json';
const CACHE_VERSION = 1;

interface Cache {
  v: number;
  /** `tarball URL` of packages whose version npmjs has too: a mirror, for good. */
  mirrors: string[];
}

/** Packages whose tarball the lockfile records on a registry other than npmjs or yarnpkg. */
export function fromPrivateRegistry(p: LockedPackage): boolean {
  return p.source === 'registry' && namesRegistry(p) && !tarballUrl(p).startsWith(`${NPMJS}/`);
}

export async function checkConfusion(pkgs: readonly LockedPackage[], opts: ConfusionOptions): Promise<ConfusionResult> {
  const candidates = pkgs.filter(fromPrivateRegistry);
  const signals = new Map<string, Signal[]>();
  if (candidates.length === 0) return { signals, warnings: [] };
  const cache = await readCache(opts.cacheDir);
  const mirrors = new Set(cache.mirrors);
  const unclaimed: string[] = [];
  const scopes = new Set(opts.privateScopes.map((s) => s.toLowerCase()));

  await mapLimit(candidates, opts.concurrency ?? 8, async (p) => {
    const id = `${p.name}@${p.version}`;
    const own = tarballUrl(p);
    const scope = p.name.startsWith('@') ? p.name.slice(0, p.name.indexOf('/')).toLowerCase() : undefined;
    const internal = scope !== undefined && scopes.has(scope);
    // The scope may have become private since.
    if (!internal && mirrors.has(own)) return;
    const host = clean(new URL(own).host, 60);

    const base = p.name.slice(p.name.lastIndexOf('/') + 1);
    const head = await fetchHead(`${NPMJS}/${p.name}/-/${base}-${p.version}.tgz`, opts.http);
    if (head.status >= 200 && head.status < 300) {
      if (!internal) {
        mirrors.add(own);
        return;
      }
      if (await sameOwner(p, own, opts)) {
        signals.set(id, [ownSignal(scope, host)]);
        return;
      }
      signals.set(id, [
        signal('public-name-clash', `${scope} is sent to ${host}, but npmjs has this very version too: unless your organization publishes it there, a proxy may have served the public package`),
      ]);
      return;
    }

    let doc: unknown;
    try {
      doc = await fetchJson(`${NPMJS}/${encodeName(p.name)}`, { headers: { accept: CORGI } }, opts.http);
    } catch (err) {
      if (err instanceof ServiceError && (err.status === 404 || err.status === 410)) {
        if (scope === undefined) unclaimed.push(p.name);
        return;
      }
      throw err;
    }
    if (await sameOwner(p, own, opts, doc)) {
      signals.set(id, [ownSignal(scope as string, host)]);
      return;
    }
    const tags = isObject(doc) && isObject(doc['dist-tags']) ? doc['dist-tags'] : {};
    const latest = typeof tags['latest'] === 'string' ? tags['latest'] : undefined;
    const higher = latest !== undefined && (compareVersions(latest, p.version) ?? 0) > 0;
    signals.set(id, [
      signal(
        'public-name-clash',
        `from ${host}, but npmjs has a public package of this name` +
        (latest === undefined ? '' : ` (latest ${clean(latest, 40)})`) +
        (higher ? ': an install without the private registry setting takes the public one' : ''),
      ),
    ]);
  });

  await writeCache(opts.cacheDir, { v: CACHE_VERSION, mirrors: [...mirrors].sort() });
  const warnings = unclaimed.length === 0
    ? []
    : [
        `${unclaimed.length} package(s) from a private registry have names nobody owns on npmjs, so anyone ` +
          `could publish them there: claim the names or move them under a scope you own: ${unclaimed.sort().join(', ')}`,
      ];
  return { signals, warnings };
}

function ownSignal(scope: string, host: string): Signal {
  const text = `from ${host}; npmjs has the package too, built from a repository of the GitHub account ${clean(scope.slice(1), 60)}`;
  return signal('public-name-clash', text, { strength: 'weak', group: 'name' });
}

/**
 * Whether the versions that an install from npmjs could get were built, says their provenance,
 * from a repository of the GitHub account that the scope names. Any version from the locked one
 * up may be installed, so each needs provenance; it is read for the ones most likely to be
 * (`likelyVersions`). Asked on each scan: with a stolen token, the next version is somebody
 * else's. What cannot be read is a no.
 */
export async function sameOwner(p: Pick<LockedPackage, 'name' | 'version'>, own: string, opts: Pick<ConfusionOptions, 'http'>, known?: unknown): Promise<boolean> {
  if (new URL(own).host !== GITHUB_PACKAGES || !p.name.startsWith('@')) return false;
  const owner = p.name.slice(1, p.name.indexOf('/')).toLowerCase();
  try {
    const doc = known ?? (await fetchJson(`${NPMJS}/${encodeName(p.name)}`, { headers: { accept: CORGI } }, opts.http));
    const versions = isObject(doc) && isObject(doc['versions']) ? doc['versions'] : {};
    const names = Object.keys(versions);
    // A version that cannot be compared counts too.
    const above = names.filter((v) => (compareVersions(v, p.version) ?? 0) >= 0);
    if (!above.every((v) => hasAttestations(versions[v]))) return false;
    const likely = likelyVersions(p.version, doc, names);
    if (likely.length === 0) return false;
    const sources = await Promise.all(likely.map((v) => provenanceSource(versions[v], NPMJS, opts)));
    return sources.every((s) => {
      if (s === undefined || s === 'broken') return false;
      const [host, account, repository, ...rest] = s.repository.split('/');
      return host === 'github.com' && account === owner && repository !== undefined && rest.length === 0;
    });
  } catch (err) {
    if (err instanceof ServiceError) return false;
    throw err;
  }
}

function hasAttestations(raw: unknown): boolean {
  return isObject(raw) && isObject(raw['dist']) && isObject(raw['dist']['attestations']);
}

/**
 * The locked version, `latest`, and the highest release and the highest version of all, each
 * for `~`, for `^` and for any range.
 */
function likelyVersions(locked: string, doc: unknown, versions: readonly string[]): string[] {
  const tags = isObject(doc) && isObject(doc['dist-tags']) ? doc['dist-tags'] : {};
  const sorted = versions.filter((v) => compareVersions(v, locked) !== undefined).sort((a, b) => compareVersions(a, b) as number);
  const minor = /^\d+\.\d+\./.exec(locked)?.[0];
  const ranges = [
    sorted.filter((v) => minor !== undefined && v.startsWith(minor)),
    sorted.filter((v) => isBreakingBump(locked, v) === false),
    sorted,
  ];
  const found = new Set<unknown>([versions.includes(locked) ? locked : undefined, tags['latest']]);
  for (const range of ranges) {
    found.add(range.at(-1));
    found.add(range.filter((v) => !v.includes('-')).at(-1));
  }
  return [...found].filter((v) => typeof v === 'string');
}

function encodeName(name: string): string {
  return name.startsWith('@') ? `@${encodeURIComponent(name.slice(1))}` : encodeURIComponent(name);
}

async function readCache(dir: string): Promise<Cache> {
  let text: string;
  try {
    text = await readFile(join(dir, CACHE_FILE), 'utf8');
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return { v: CACHE_VERSION, mirrors: [] };
    throw new InputError(`cannot read confusion cache: ${(err as Error).message}`);
  }
  try {
    const cache = JSON.parse(text) as Cache;
    if (cache.v === CACHE_VERSION && Array.isArray(cache.mirrors)) return cache;
  } catch {
    // A corrupt cache only costs a re-check.
  }
  return { v: CACHE_VERSION, mirrors: [] };
}

async function writeCache(dir: string, cache: Cache): Promise<void> {
  const path = join(dir, CACHE_FILE);
  const tmp = `${path}.${process.pid}.tmp`;
  try {
    await mkdir(dir, { recursive: true });
    await writeFile(tmp, JSON.stringify(cache));
    await rename(tmp, path);
  } catch (err) {
    throw new InputError(`cannot write confusion cache: ${(err as Error).message}`);
  }
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
