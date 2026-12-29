import { createHash } from 'node:crypto';
import { gunzipSync } from 'node:zlib';

import type { OsvResult } from '../advisories/osv.ts';
import { ServiceError } from '../errors.ts';
import { fetchBytes, TooLargeError, type HttpOptions } from '../http.ts';
import type { Entry } from '../lockfile/collect.ts';
import { mapLimit } from '../pool.ts';
import { tarballUrl } from '../registry/registry.ts';
import { clean } from '../text.ts';
import type { LockedPackage } from '../types.ts';
import { readTar, TarError } from './tar.ts';

/**
 * npm keeps some names as an empty package, version `0.0.1-security`: the name of a removed
 * package, or one that is easily asked for by mistake (`fs`, `http`). OSV or GitHub may call every
 * version of such a name malware, the empty one included, and many lockfiles have it.
 *
 * Anyone can publish a version with that number, so the number proves nothing. The tarball
 * does: malware advisories are left out only when it holds a package.json that runs and
 * installs nothing, npm's own README, and nothing else. Whatever cannot be read stays malware.
 */

const VERSION = '0.0.1-security';
/** Only npm makes these packages: the same version on another registry says nothing. */
const NPMJS = 'https://registry.npmjs.org/';
const FILES = ['README.md', 'package.json'];
/** SHA-256 of the README npm writes. Another text may be npm's too, but then nothing tells. */
const NPM_README = '70911edb523c9ce477899edec2142f8283033d59a382609e9ad83886171b1d7b';
/** Anything else in package.json could run code, add a command or bring in a dependency. */
const FIELDS: ReadonlySet<string> = new Set([
  'name', 'version', 'description', 'main', 'scripts', 'repository', 'keywords', 'author', 'license', 'bugs', 'homepage',
]);
const MAX_BYTES = 16 * 1024;
const MAX_UNPACKED = 64 * 1024;

/** What a copy in the lockfile says about where its bytes come from. */
export type PlaceholderCopy = Pick<Entry, 'name' | 'version' | 'source' | 'resolved' | 'integrity' | 'bundled'>;

export interface PlaceholderOptions {
  http?: HttpOptions;
  /**
   * Every copy the lockfile lists: one that may install other bytes keeps the advisory for all.
   * Absent without a lockfile, when only the version on npmjs is asked about.
   */
  entries?: readonly PlaceholderCopy[];
}

/**
 * `osv` without the malware advisories of verified placeholders, and a warning that names them.
 * `osv` must have npm's advisories in it already (`addNpmMalware`): added later, they would stay.
 */
export async function withoutPlaceholders(
  osv: OsvResult,
  pkgs: readonly LockedPackage[],
  opts: PlaceholderOptions,
): Promise<{ osv: OsvResult; warnings: string[] }> {
  const isMalware = (id: string) => osv.advisories.get(id)?.malicious === true;
  const suspects = pkgs.filter(
    (p) => p.version === VERSION && osv.byPackage.get(`${p.name}@${p.version}`)?.some(isMalware),
  );
  const byPackage = new Map(osv.byPackage);
  const warnings = await mapLimit(suspects, 4, async (p) => {
    if (!(await isEmpty(p, opts))) return [];
    const id = `${p.name}@${p.version}`;
    const ids = osv.byPackage.get(id) as string[];
    const rest = ids.filter((a) => !isMalware(a));
    if (rest.length > 0) byPackage.set(id, rest);
    else byPackage.delete(id);
    const left = [...new Set(ids.filter(isMalware).map((a) => osv.advisories.get(a)?.id ?? a))].join(', ');
    return [`${clean(id, 80)} is an empty placeholder with no code, so ${left} is not applied; the dependency does nothing and can be removed`];
  });
  return { osv: { ...osv, byPackage }, warnings: warnings.flat() };
}

async function isEmpty(p: LockedPackage, opts: PlaceholderOptions): Promise<boolean> {
  const url = tarballUrl(p);
  const copies = opts.entries?.filter((e) => e.name === p.name && e.version === p.version);
  if (!url.startsWith(NPMJS) || copies?.length === 0) return false;
  // Only a hash ties what is read here to what gets installed: without one, as in a Yarn 2+
  // lockfile, settings outside the project may name another registry.
  const isHashed = (c: PlaceholderCopy) =>
    c.source === 'registry' && !c.bundled && tarballUrl(c) === url && c.integrity !== undefined;
  if (copies && !copies.every(isHashed)) return false;
  try {
    const bytes = await fetchBytes(url, opts.http, MAX_BYTES);
    return (copies ?? []).every((c) => isHashOf(bytes, c.integrity as string)) && isEmptyPackage(bytes, p.name);
  } catch (err) {
    if (err instanceof ServiceError || err instanceof TooLargeError || err instanceof TarError) return false;
    throw err;
  }
}

/**
 * Whether every hash of an integrity is one of these bytes. Installers pick one of several, and
 * skip those they cannot read: with a hash in any other form nothing tells which they compare.
 */
function isHashOf(bytes: Uint8Array, integrity: string): boolean {
  const hashes = integrity.trim().split(/\s+/).map((h) => /^(sha512|sha384|sha256|sha1)-([A-Za-z0-9+/]+={0,2})$/.exec(h));
  return hashes.every((h) => h !== null && createHash(h[1] as string).update(bytes).digest('base64') === h[2]);
}

/** Whether a tarball holds nothing but a harmless package.json for `name` and npm's README. */
export function isEmptyPackage(bytes: Uint8Array, name: string): boolean {
  const { files, odd } = readTar(bytes, { maxUnpacked: MAX_UNPACKED, maxEntries: FILES.length });
  // npm packs its own without any of these. isPlainTar, stricter still, looks at the rest.
  if (odd.length > 0) return false;
  if ([...files.keys()].sort().join() !== FILES.join()) return false;
  if (createHash('sha256').update(files.get('README.md') as Uint8Array).digest('hex') !== NPM_README) return false;
  if (!isPlainTar(gunzipSync(bytes, { maxOutputLength: MAX_UNPACKED }), files)) return false;

  let manifest: unknown;
  try {
    manifest = JSON.parse(Buffer.from(files.get('package.json') as Uint8Array).toString('utf8'));
  } catch {
    return false;
  }
  if (typeof manifest !== 'object' || manifest === null || Array.isArray(manifest)) return false;
  const { name: own, version, scripts, main } = manifest as Record<string, unknown>;
  return (
    own === name &&
    version === VERSION &&
    (main === undefined || main === 'index.js') &&
    Object.keys(manifest).every((k) => FIELDS.has(k)) &&
    (scripts === undefined || (typeof scripts === 'object' && scripts !== null && Object.keys(scripts).every((k) => k === 'test')))
  );
}

/**
 * Whether the archive is these files as npm packs them, and then zeros: each a plain file
 * entry with its exact name in the header, no link and no long name, and zeros after its
 * data. Another reader of tar files then finds the same two files and no more.
 */
function isPlainTar(tar: Buffer, files: ReadonlyMap<string, Uint8Array>): boolean {
  const isField = (header: Buffer, start: number, end: number, value: string) =>
    header.subarray(start, end).equals(Buffer.concat([Buffer.from(value), Buffer.alloc(end - start - value.length)]));
  const left = new Set(files.keys());
  let at = 0;
  while (left.size > 0) {
    const header = tar.subarray(at, at + 512);
    if (header.length < 512) return false;
    const name = [...left].find((f) => isField(header, 0, 100, `package/${f}`));
    if (name === undefined) return false;
    left.delete(name);
    // Type `0` is a plain file; then the target of a link, and at 345 a prefix of the name.
    if (header[156] !== 0x30 || !isField(header, 157, 257, '') || !isField(header, 345, 500, '')) return false;
    const data = files.get(name) as Uint8Array;
    const start = at + 512;
    at = start + Math.ceil(data.length / 512) * 512;
    if (!tar.subarray(start, start + data.length).equals(data)) return false;
    if (tar.subarray(start + data.length, at).some((b) => b !== 0)) return false;
  }
  return !tar.subarray(at).some((b) => b !== 0);
}
