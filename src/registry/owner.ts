import { ServiceError } from '../errors.ts';
import { fetchJson, type HttpOptions } from '../http.ts';
import type { Entry, RegistryRule } from '../lockfile/collect.ts';
import { GITHUB_PACKAGES } from '../lockfile/registries.ts';
import { webUrl } from '../lockfile/spec.ts';
import { scopeOf } from '../lockfile/tamper.ts';
import { mapLimit } from '../pool.ts';
import { signal } from '../tiers.ts';
import type { Signal } from '../types.ts';
import { sameOwner } from './confusion.ts';

const NPMJS = 'https://registry.npmjs.org';
const ACCEPT = 'application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8';

/**
 * Whose scope it is. On GitHub Packages `@corp` is the GitHub account `corp`, which need not
 * be who owns `@corp` on npmjs. So where only the project's files send a scope there, a package
 * is trusted if npmjs has none of that name, has this version with the same contents, or has
 * it from a repository of that account. Asked before anything is fetched from there. The
 * others get `lockfile-foreign-host`, by `name@version`.
 */
export async function checkScopeOwners(
  entries: readonly Entry[],
  rules: readonly RegistryRule[],
  opts: { http?: HttpOptions; concurrency?: number },
): Promise<Map<string, Signal[]>> {
  const scopes = new Set(rules.filter((r) => r.trust === 'scope' && r.base === GITHUB_PACKAGES).map((r) => r.scope));
  const host = new URL(GITHUB_PACKAGES).host;
  const byName = new Map<string, Entry[]>();
  for (const e of entries) {
    if (!scopes.has(scopeOf(e.name))) continue;
    // Its tarball URLs (`/download/@corp/tool/1.0.0/<hash>`) do not look like a registry's.
    if (e.resolved === undefined ? e.source !== 'registry' : e.source === 'git' || webUrl(e.resolved)?.host !== host) continue;
    byName.set(e.name, [...(byName.get(e.name) ?? []), e]);
  }
  const signals = new Map<string, Signal[]>();
  await mapLimit([...byName], opts.concurrency ?? 8, async ([name, copies]) => {
    const doc = await publicDocument(name, opts.http);
    if (doc === undefined) return;
    const versions = isObject(doc) && isObject(doc['versions']) ? doc['versions'] : {};
    for (const version of new Set(copies.map((e) => e.version))) {
      const same = copies.filter((e) => e.version === version);
      if (same.every((e) => sameContents(e, versions[version]))) continue;
      if (await sameOwner({ name, version }, GITHUB_PACKAGES, opts, doc)) continue;
      const text = `from ${host}, where the scope is the GitHub account of that name; npmjs has a package of the same name, and nothing public shows that both have the same owner; if this scope is yours, pass --registry https://${host}`;
      const url = webUrl(same[0]?.resolved ?? '');
      signals.set(`${name}@${version}`, [signal('lockfile-foreign-host', text, { url: url ? `${url.host}${url.pathname}` : `${host}/${name}` })]);
    }
  });
  return signals;
}

/** What npmjs says about a name, or undefined if it has no such package. */
async function publicDocument(name: string, http: HttpOptions | undefined): Promise<unknown> {
  try {
    return await fetchJson(`${NPMJS}/@${encodeURIComponent(name.slice(1))}`, { headers: { accept: ACCEPT } }, http);
  } catch (err) {
    if (err instanceof ServiceError && (err.status === 404 || err.status === 410)) return undefined;
    throw err;
  }
}

/**
 * Whether the lockfile accepts only the contents that npmjs has. Which of several hashes counts
 * depends on the installer and the algorithms it knows, so each one must be one of npmjs.
 */
function sameContents(e: Entry, raw: unknown): boolean {
  const dist = isObject(raw) && isObject(raw['dist']) ? raw['dist'] : {};
  const published = hashes(`${typeof dist['integrity'] === 'string' ? dist['integrity'] : ''} ${sha1Integrity(dist['shasum'])}`);
  // Yarn 1 may keep the hash in the URL.
  const locked = hashes(e.integrity ?? sha1Integrity(/#([0-9a-f]{40})$/.exec(e.resolved ?? '')?.[1]));
  return locked.length > 0 && locked.every((h) => published.includes(h));
}

/** The hashes of an integrity, without their options. */
function hashes(integrity: string): string[] {
  return integrity.split(/\s+/).filter((h) => h !== '').map((h) => h.replace(/\?.*$/, ''));
}

function sha1Integrity(hex: unknown): string {
  return typeof hex === 'string' && /^[0-9a-f]{40}$/.test(hex) ? `sha1-${Buffer.from(hex, 'hex').toString('base64')}` : '';
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
