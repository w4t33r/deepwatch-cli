import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

import { InputError, ServiceError } from '../errors.ts';
import { fetchJson, type HttpOptions } from '../http.ts';
import type { Entry } from '../lockfile/collect.ts';
import { webUrl } from '../lockfile/spec.ts';
import { mapLimit } from '../pool.ts';
import { clean } from '../text.ts';
import { signal } from '../tiers.ts';
import type { Signal } from '../types.ts';

/**
 * The hashes that npmjs publishes for a version, compared with those of the lockfile. An
 * install that downloads needs no such check: a wrong hash stops it. But with an offline
 * mirror of Yarn 1 in the project, the files come with the project, and whoever changes one
 * can change its hash in the lockfile as well.
 */

const NPMJS = 'https://registry.npmjs.org';
const CACHE_FILE = 'published.json';
const CACHE_VERSION = 1;
/** What npmjs publishes, and Yarn 1 writes. Old versions may have only the second. */
const USUAL = ['sha512', 'sha1'];
/** A whole hash of a kind that npmjs has, or one of another kind. */
const HASH = /^(?:sha512-[\w+/]{86}==|sha1-[\w+/]{27}=|sha(?!512-|1-)\d+-[\w+/]+={0,2})$/;

export interface PublishedOptions {
  cacheDir: string;
  /** Whether npmjs may be asked about an entry: it comes from there. */
  isPublic: (e: Entry) => boolean;
  concurrency?: number;
  http?: HttpOptions;
  onChecked?: (done: number, total: number) => void;
}

export interface PublishedResult {
  /** By `name@version`. */
  signals: Map<string, Signal[]>;
  warnings: string[];
}

interface Cache {
  v: number;
  /** By `name@version`: a published version never gets other contents. */
  hashes: Record<string, string[]>;
}

/**
 * Compares every registry entry of a lockfile whose project brings the files itself. Every
 * copy, not the merged packages: each has a hash of its own. An entry without a hash is a
 * warning: Yarn takes the file as it is, and old lockfiles have such entries.
 */
export async function checkPublishedHashes(entries: readonly Entry[], opts: PublishedOptions): Promise<PublishedResult> {
  const own = entries.filter((e) => e.source === 'registry');
  const bare = own.filter((e) => lockedHashes(e).length === 0);
  const byId = new Map<string, Entry[]>();
  const unknown: Entry[] = [];
  for (const e of own) {
    if (lockedHashes(e).length === 0) continue;
    const copies = byId.get(idOf(e));
    if (!opts.isPublic(e)) unknown.push(e);
    else if (copies) copies.push(e);
    else byId.set(idOf(e), [e]);
  }
  const cache = await readCache(opts.cacheDir);
  const signals = new Map<string, Signal[]>();
  /** npmjs has only an older kind of hash than the one that Yarn goes by. */
  const older: Entry[] = [];
  let done = 0;
  await mapLimit([...byId], opts.concurrency ?? 8, async ([id, copies]) => {
    const { name, version } = copies[0] as Entry;
    const published = cache.hashes[id] ?? (await publishedHashes(name, version, opts.http));
    if (published.length > 0) cache.hashes[id] = published;
    for (const e of copies) {
      const odd = lockedHashes(e).filter((h) => !published.includes(h));
      if (odd.length === 0) continue;
      const kinds = new Set(published.map(algorithmOf));
      const wrong = odd.find((h) => kinds.has(algorithmOf(h)) || !USUAL.includes(algorithmOf(h)));
      const tail = tailHash(e);
      if (published.length === 0) unknown.push(e);
      // Yarn compares the file with the SHA-1 at the end of `resolved` as well.
      else if (wrong === undefined) older.push(...(tail !== '' && published.includes(tail) ? [] : [e]));
      else signals.set(id, [conflict(algorithmOf(wrong), kinds.has(algorithmOf(wrong)))]);
    }
    opts.onChecked?.(++done, byId.size);
  });
  await writeCache(opts.cacheDir, cache);

  const warnings: string[] = [];
  const warn = (left: readonly Entry[], why: string) => {
    const ids = idsOf(left.filter((e) => !signals.has(idOf(e))));
    if (ids.length > 0) warnings.push(`${ids.length} package(s) may be installed from the project's offline mirror, ${why}: ${shown(ids)}`);
  };
  const unnoticed = 'a file that was changed together with its hash is not noticed';
  warn(
    bare,
    'and the lockfile has no hash for them, so Yarn takes the file there as it is. ' +
      'To get the hashes, take their entries out of yarn.lock and run `yarn install` without the mirror (check the versions afterwards: Yarn may take newer ones)',
  );
  warn(unknown, `and npmjs has no hash to compare the lockfile with (another registry, or not published there): ${unnoticed}`);
  warn(older, `and npmjs has only an older kind of hash for them than the lockfile: ${unnoticed}`);
  // Yarn 1 takes these from the mirror as well: git repositories without any comparison, tarballs by the hash in the lockfile.
  const outside = entries.filter((e) => e.source === 'git' || (e.source === 'remote' && webUrl(e.resolved ?? '') !== undefined));
  warn(outside, 'although they come from git or a URL, and nothing tells whether the file there is the right one');
  return { signals, warnings };
}

function conflict(algorithm: string, isPublished: boolean): Signal {
  const text = isPublished
    ? `the ${algorithm} hash in the lockfile is not the one npmjs publishes for this version, and the project brings the file itself (offline mirror)`
    : `the lockfile has a hash of a kind that npmjs does not publish (${clean(algorithm, 20)}), and the project brings the file itself (offline mirror)`;
  return signal('lockfile-hash-conflict', text);
}

/** Nothing for a version that npmjs does not have, which the registry check reports. */
async function publishedHashes(name: string, version: string, http: HttpOptions | undefined): Promise<string[]> {
  const path = name.startsWith('@') ? `@${encodeURIComponent(name.slice(1))}` : encodeURIComponent(name);
  const url = `${NPMJS}/${path}/${encodeURIComponent(version)}`;
  let doc: unknown;
  try {
    doc = await fetchJson(url, {}, http);
  } catch (err) {
    if (err instanceof ServiceError && (err.status === 404 || err.status === 410)) return [];
    throw err;
  }
  // `/name/latest` is an answer too: only the version itself will do.
  if (!isObject(doc) || doc['name'] !== name || doc['version'] !== version) throw new ServiceError(`${url}: not the version that was asked for`);
  const found = distHashes(doc);
  if (!found.every((h) => HASH.test(h))) throw new ServiceError(`${url}: a hash that cannot be read`);
  return found;
}

/** The hashes that a version's document in the registry names. */
export function distHashes(doc: unknown): string[] {
  const dist = isObject(doc) && isObject(doc['dist']) ? doc['dist'] : {};
  return hashes(`${typeof dist['integrity'] === 'string' ? dist['integrity'] : ''} ${sha1Integrity(dist['shasum'])}`);
}

/** The hashes of a lockfile entry. Yarn 1 may keep one more in the URL, and compares both. */
export function lockedHashes(e: Pick<Entry, 'integrity' | 'resolved' | 'fileHash'>): string[] {
  return [...new Set([...hashes(e.integrity ?? ''), ...hashes(tailHash(e))])];
}

function tailHash(e: Pick<Entry, 'resolved' | 'fileHash'>): string {
  return sha1Integrity(e.fileHash ?? /#([0-9a-f]{40})$/.exec(e.resolved ?? '')?.[1]);
}

/** The hashes of an integrity, without their options. */
function hashes(integrity: string): string[] {
  return integrity.split(/\s+/).filter((h) => h !== '').map((h) => h.replace(/\?.*$/, ''));
}

function sha1Integrity(hex: unknown): string {
  return typeof hex === 'string' && /^[0-9a-f]{40}$/.test(hex) ? `sha1-${Buffer.from(hex, 'hex').toString('base64')}` : '';
}

const algorithmOf = (hash: string) => hash.replace(/-.*$/s, '');
const idOf = (e: Pick<Entry, 'name' | 'version'>) => `${e.name}@${e.version}`;
const idsOf = (entries: readonly Entry[]) => [...new Set(entries.map(idOf))].sort();

function shown(ids: readonly string[]): string {
  const more = ids.length > 10 ? ` and ${ids.length - 10} more` : '';
  return `${ids.slice(0, 10).join(', ')}${more}`;
}

async function readCache(dir: string): Promise<Cache> {
  const empty: Cache = { v: CACHE_VERSION, hashes: Object.create(null) };
  let text: string;
  try {
    text = await readFile(join(dir, CACHE_FILE), 'utf8');
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return empty;
    throw new InputError(`cannot read the cache of published hashes: ${(err as Error).message}`);
  }
  try {
    const cache = JSON.parse(text) as Cache;
    if (cache.v !== CACHE_VERSION || !isObject(cache.hashes)) return empty;
    for (const [id, list] of Object.entries(cache.hashes)) {
      if (Array.isArray(list) && list.every((h) => typeof h === 'string')) empty.hashes[id] = list;
    }
  } catch {
    // A corrupt cache only costs asking again.
  }
  return empty;
}

async function writeCache(dir: string, cache: Cache): Promise<void> {
  const path = join(dir, CACHE_FILE);
  const tmp = `${path}.${process.pid}.tmp`;
  try {
    await mkdir(dir, { recursive: true });
    await writeFile(tmp, JSON.stringify(cache));
    await rename(tmp, path);
  } catch (err) {
    throw new InputError(`cannot write the cache of published hashes: ${(err as Error).message}`);
  }
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
