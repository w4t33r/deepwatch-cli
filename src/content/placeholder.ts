import { gunzipSync } from 'node:zlib';

import type { OsvResult } from '../advisories/osv.ts';
import { ServiceError } from '../errors.ts';
import { fetchBytes, TooLargeError, type HttpOptions } from '../http.ts';
import { mapLimit } from '../pool.ts';
import { tarballUrl } from '../registry/registry.ts';
import { clean } from '../text.ts';
import type { LockedPackage } from '../types.ts';
import { integrityMismatch } from './check.ts';
import { readTgz, TarError } from './tar.ts';

/**
 * npm keeps some names as an empty package, version `0.0.1-security`: the name of a removed
 * package, or one that is easily asked for by mistake (`fs`, `http`). OSV may call every
 * version of such a name malware, the empty one included, and many lockfiles have it.
 *
 * Anyone can publish a version with that number, so the number proves nothing. The tarball
 * does: malware advisories are left out only when it holds a package.json that runs and
 * installs nothing, a README, and not one byte more. Whatever cannot be read stays malware.
 */

const VERSION = '0.0.1-security';
/** Only npm makes these packages: the same version on another registry says nothing. */
const NPMJS = 'https://registry.npmjs.org/';
const FILES = ['README.md', 'package.json'];
/** Anything else in package.json could run code, add a command or bring in a dependency. */
const FIELDS: ReadonlySet<string> = new Set([
  'name', 'version', 'description', 'main', 'scripts', 'repository', 'keywords', 'author', 'license', 'bugs', 'homepage',
]);
const MAX_BYTES = 16 * 1024;
const MAX_UNPACKED = 64 * 1024;

/** `osv` without the malware advisories of verified placeholders, and a warning that names them. */
export async function withoutPlaceholders(
  osv: OsvResult,
  pkgs: readonly LockedPackage[],
  http?: HttpOptions,
): Promise<{ osv: OsvResult; warnings: string[] }> {
  const isMalware = (id: string) => osv.advisories.get(id)?.malicious === true;
  const suspects = pkgs.filter(
    (p) => p.version === VERSION && osv.byPackage.get(`${p.name}@${p.version}`)?.some(isMalware),
  );
  const byPackage = new Map(osv.byPackage);
  const warnings = await mapLimit(suspects, 4, async (p) => {
    if (!(await isEmpty(p, http))) return [];
    const id = `${p.name}@${p.version}`;
    const ids = osv.byPackage.get(id) as string[];
    const rest = ids.filter((a) => !isMalware(a));
    if (rest.length > 0) byPackage.set(id, rest);
    else byPackage.delete(id);
    const left = ids.filter(isMalware).join(', ');
    return [`${clean(id, 80)} is an empty placeholder with no code, so ${left} is not applied; the dependency does nothing and can be removed`];
  });
  return { osv: { ...osv, byPackage }, warnings: warnings.flat() };
}

async function isEmpty(p: LockedPackage, http: HttpOptions | undefined): Promise<boolean> {
  const url = tarballUrl(p);
  if (!url.startsWith(NPMJS)) return false;
  // An integrity that cannot be compared is not a match. Yarn 2+ records none for the tarball.
  if (p.integrity && !/(^|\s)sha(512|384|256|1)-[A-Za-z0-9+/=]+(\s|$)/.test(p.integrity)) return false;
  try {
    const bytes = await fetchBytes(url, http, MAX_BYTES);
    return integrityMismatch(bytes, p.integrity) === undefined && isEmptyPackage(bytes, p.name);
  } catch (err) {
    if (err instanceof ServiceError || err instanceof TooLargeError || err instanceof TarError) return false;
    throw err;
  }
}

/** Whether a tarball holds nothing but a harmless package.json for `name` and a README. */
export function isEmptyPackage(bytes: Uint8Array, name: string): boolean {
  const files = readTgz(bytes, { maxUnpacked: MAX_UNPACKED, maxEntries: FILES.length });
  if ([...files.keys()].sort().join() !== FILES.join()) return false;
  // Two entries (a header and whole blocks of data) and zeros: no link, no second archive,
  // nothing that another reader of tar files would find and this one skips.
  const tar = gunzipSync(bytes, { maxOutputLength: MAX_UNPACKED });
  const used = [...files.values()].reduce((n, data) => n + 512 + Math.ceil(data.length / 512) * 512, 0);
  if (tar.subarray(used).some((b) => b !== 0)) return false;

  let manifest: unknown;
  try {
    manifest = JSON.parse(Buffer.from(files.get('package.json') as Uint8Array).toString('utf8'));
  } catch {
    return false;
  }
  if (typeof manifest !== 'object' || manifest === null || Array.isArray(manifest)) return false;
  const { name: own, version, scripts } = manifest as Record<string, unknown>;
  return (
    own === name &&
    version === VERSION &&
    Object.keys(manifest).every((k) => FIELDS.has(k)) &&
    (scripts === undefined || (typeof scripts === 'object' && scripts !== null && Object.keys(scripts).every((k) => k === 'test')))
  );
}
