import { createHash } from 'node:crypto';
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

import { InputError, LongAnswerError, ServiceError } from '../errors.ts';
import { fetchBytes, fetchSize, TooLargeError, type HttpOptions } from '../http.ts';
import { mapLimit } from '../pool.ts';
import { registryBase, settledBefore, type RegistryFacts } from '../registry/registry.ts';
import { clean } from '../text.ts';
import { signal } from '../tiers.ts';
import type { LockedPackage, Signal } from '../types.ts';
import { analyzeContents, strongest } from './analyze.ts';
import { installCode, type Contents } from './install-code.ts';
import { isDocumentation, loadedCode } from './loaded.ts';
import { DEFAULT_LIMITS, readTar, readTgz, TarError, type TarContents, type TarLimits } from './tar.ts';

/**
 * The content check: download the tarballs of recent versions, and for those that contain
 * something suspicious an earlier version to compare with. Nothing is extracted to disk or
 * run. Failures are warnings: this check adds evidence, a scan does not depend on it.
 *
 * Versions that something points at (a registry signal, an install script) and plain ones
 * have a limit each, so that many of one kind cannot push out the other.
 */

export interface ContentTarget {
  pkg: LockedPackage;
  /** The tarball URL the registry check used. */
  tarball: string;
  facts: RegistryFacts;
  /** Nothing but its age points at it (isPlain): read only when small, or when it grew. */
  plain?: boolean;
  /** Steps from the project in the lockfile's graph; 1 is a direct dependency. */
  distance?: number;
  /** The direct dependency (`name@version`) that brings it; absent when nothing in the lockfile leads to it. */
  via?: string;
}

export interface ContentOptions {
  cacheDir: string;
  /** At most this many suspicious versions are read per run; a warning tells about the rest. */
  limit?: number;
  /** The same for plain ones. */
  plainLimit?: number;
  /** Compressed tarball size above which a package is skipped. */
  maxBytes?: number;
  /** An earlier version to compare with came out at least this long before. Default 72. */
  cooldownHours?: number;
  /** Called after each version, for a progress line. */
  onRead?: (done: number, total: number) => void;
  http?: HttpOptions;
}

export interface ContentResult {
  /** By `name@version`; only packages with a content signal. */
  signals: Map<string, Signal[]>;
  /** `name@version` of the packages whose contents were read. */
  checked: string[];
  warnings: string[];
}

const CACHE_FILE = 'content.json';
/**
 * 9: files are read to their end; strings of binding.gyp are read as Python reads them, and what Node and Bun
 * preload counts in every form (install-code.ts).
 * 8: install commands are read without their quotes, line by line, and into packages in folders and
 * copies (install-code.ts); more programs, addresses and credential files count, and more ways to load a file.
 * 6: signals have a strength (tiers.ts); archives are read as npm reads them (tar.ts); what a
 * package loads is read whatever its name (loaded.ts); hidden names and evaluated answers of a
 * server count, agent settings that only list permissions (runtime.ts) or a renamed executable do not.
 */
const CACHE_VERSION = 9;
const DEFAULT_LIMIT = 100;
const DEFAULT_PLAIN_LIMIT = 500;
const TIMEOUT_MS = 120_000;
/** Packages that a warning names; it counts the rest. */
const NAMED_MAX = 10;

interface Limits {
  /** Compressed size. */
  maxBytes: number;
  tar: TarLimits;
}
/**
 * Each package holds its tarball and an earlier version's in memory. Two at a time with the
 * full limits (up to 128 MB unpacked apiece) bounds that to about half a gigabyte, and so do
 * eight with the small ones. A plain version that needs more is read again after these, alone.
 */
const FULL: Limits = { maxBytes: 32 * 1024 * 1024, tar: DEFAULT_LIMITS };
const SMALL: Limits = { maxBytes: 2 * 1024 * 1024, tar: { ...DEFAULT_LIMITS, maxUnpacked: 32 * 1024 * 1024 } };
const CONCURRENCY = 2;
const PLAIN_CONCURRENCY = 8;

interface Cache {
  v: number;
  /** By `tarball#integrity#previous version#cooldown`: the same inputs give the same verdict. */
  entries: Record<string, Verdict>;
}

interface Verdict {
  signals: Signal[];
  /** Code that could not be read (InstallCode.unread, LoadedCode.unread). */
  unread: string[];
}

/** A verdict, and why it was reached without the earlier version it needed. Such a one is not cached. */
type Checked = Verdict & { uncompared?: string };

/** A plain version needs the full limits: it, or the version to compare with, is larger than most. */
class NeedsFullLimits extends Error {}

/**
 * Whether a scan reads the package's contents: a registry package whose URL is trusted,
 * uploaded within the comparison window.
 */
export function wantsContentCheck(facts: RegistryFacts | undefined): boolean {
  return facts?.current !== undefined && !facts.removed && !facts.old;
}

/** Whether nothing but its age is a reason to read a version. */
export function isPlain(facts: RegistryFacts, registrySignals: readonly Signal[]): boolean {
  return registrySignals.length === 0 && !facts.current?.hasInstallScript;
}

export async function checkContents(targets: readonly ContentTarget[], opts: ContentOptions): Promise<ContentResult> {
  const warnings: string[] = [];
  const near = takeTurns(targets);
  const take = (list: ContentTarget[], limit: number, kind: string) => {
    const rest = list.slice(limit);
    if (rest.length > 0) {
      warnings.push(`content check limited to ${limit} ${kind} versions; ${rest.length} not checked: ${named(rest)}`);
    }
    return list.slice(0, limit);
  };
  const suspicious = take(near.filter((t) => !t.plain), opts.limit ?? DEFAULT_LIMIT, 'suspicious');
  const plain = take(near.filter((t) => t.plain), opts.plainLimit ?? DEFAULT_PLAIN_LIMIT, 'recent');
  const cache = await readCache(opts.cacheDir);
  const signals = new Map<string, Signal[]>();
  const checked: string[] = [];
  const skipped: string[] = [];
  const tooLarge: ContentTarget[] = [];
  const unread: string[] = [];
  const uncompared: string[] = [];
  const report = (id: string, verdict: Verdict) => {
    checked.push(id);
    if (verdict.signals.length > 0) signals.set(id, verdict.signals);
    if (verdict.unread.length > 0) unread.push(`${id} (${verdict.unread.join('; ')})`);
  };
  const total = suspicious.length + plain.length;
  let done = 0;

  const read = async (t: ContentTarget, limits: Limits): Promise<void> => {
    const id = idOf(t);
    const key = `${t.tarball}#${t.pkg.integrity ?? ''}#${t.facts.previous?.version ?? ''}#${opts.cooldownHours ?? 72}`;
    const cached = cache.entries[key];
    if (cached) {
      report(id, cached);
      return;
    }
    try {
      const { uncompared: why, ...found } = await checkOne(t, limits, opts);
      if (why === undefined) cache.entries[key] = found;
      else uncompared.push(`${id} (${why})`);
      report(id, found);
    } catch (err) {
      if (err instanceof TooLargeError && limits === SMALL) {
        tooLarge.push(t);
        return;
      }
      if (err instanceof TooLargeError || err instanceof TarError) {
        skipped.push(`${id} (${clean((err as Error).message.replace(/^\S+: /, ''), 80)})`);
        return;
      }
      // Any failed download, a 5xx or a timeout included: this check adds evidence, and a
      // flaky tarball must not turn the whole scan into an error. The warning names it.
      if (err instanceof ServiceError) {
        skipped.push(`${id} (${err.status !== undefined ? `HTTP ${err.status}` : 'download failed'})`);
        return;
      }
      throw err;
    }
  };

  const larger: ContentTarget[] = [];
  await Promise.all([
    mapLimit(suspicious, CONCURRENCY, async (t) => {
      await read(t, FULL);
      opts.onRead?.(++done, total);
    }),
    mapLimit(plain, PLAIN_CONCURRENCY, async (t) => {
      try {
        await read(t, SMALL);
      } catch (err) {
        if (!(err instanceof NeedsFullLimits)) throw err;
        larger.push(t);
        return;
      }
      opts.onRead?.(++done, total);
    }),
  ]);
  for (const t of larger) {
    await read(t, FULL);
    opts.onRead?.(++done, total);
  }

  if (tooLarge.length > 0) {
    const mb = SMALL.maxBytes / 1024 / 1024;
    warnings.push(`contents of ${tooLarge.length} recent version(s) over ${mb} MB not read, nothing else points at them: ${named(tooLarge)}`);
  }
  if (skipped.length > 0) warnings.push(`content check skipped for ${skipped.length} package(s): ${skipped.join(', ')}`);
  if (unread.length > 0) {
    warnings.push(`the code of ${unread.length} package(s) could not be read in full: ${unread.sort().join(', ')}`);
  }
  if (uncompared.length > 0) {
    warnings.push(`contents of ${uncompared.length} package(s) not compared with the version before: ${uncompared.sort().join(', ')}`);
  }
  await writeCache(opts.cacheDir, cache);
  return { signals, checked: checked.sort(), warnings };
}

const idOf = (t: ContentTarget) => `${t.pkg.name}@${t.pkg.version}`;

/**
 * Nearest to the project first, and one of each direct dependency in turn, so that no
 * dependency can use up a limit with the packages it brings. Within its turns, packages with an
 * earlier version alternate with new ones, which cost nothing to publish by the hundred. What
 * nothing in the lockfile leads to takes the first turn: an attacker may have cut it off. Keeps
 * the order otherwise.
 */
function takeTurns(targets: readonly ContentTarget[]): ContentTarget[] {
  const groups = new Map<string | undefined, ContentTarget[]>([[undefined, []]]);
  for (const t of [...targets].sort((a, b) => (a.distance ?? 0) - (b.distance ?? 0))) {
    const group = groups.get(t.via);
    if (group) group.push(t);
    else groups.set(t.via, [t]);
  }
  const out: ContentTarget[] = [];
  let left = [...groups.values()].map((g) => {
    const isNew = (t: ContentTarget) => !t.facts.previous || t.facts.unsettled === true;
    return alternate(g.filter((t) => !isNew(t)), g.filter(isNew));
  });
  for (let i = 0; left.length > 0; i++) {
    left = left.filter((g) => i < g.length);
    out.push(...left.map((g) => g[i] as ContentTarget));
  }
  return out;
}

function alternate<T>(a: readonly T[], b: readonly T[]): T[] {
  const both = Math.min(a.length, b.length);
  const pairs = a.slice(0, both).flatMap((x, i) => [x, b[i] as T]);
  return [...pairs, ...a.slice(both), ...b.slice(both)];
}

/**
 * For a warning: the packages the project chose itself (or that nothing leads to), then how
 * many others, and which direct dependency brings most of them.
 */
function named(list: readonly ContentTarget[]): string {
  const own = list.filter((t) => (t.distance ?? 0) <= 1);
  const shown = own.slice(0, NAMED_MAX);
  const rest = list.length - shown.length;
  if (rest === 0) return shown.map(idOf).join(', ');
  const brought = new Map<string, number>();
  for (const { via, distance } of list) {
    if (via !== undefined && (distance ?? 0) > 1) brought.set(via, (brought.get(via) ?? 0) + 1);
  }
  const [most] = [...brought].sort((a, b) => b[1] - a[1]);
  const others = `${rest}${shown.length > 0 ? ' more' : ' of your dependencies\' packages'}`;
  return [...shown.map(idOf), others + (most ? ` (${most[1]} through ${most[0]})` : '')].join(', ');
}

async function checkOne(t: ContentTarget, limits: Limits, opts: ContentOptions): Promise<Checked> {
  const http = { timeoutMs: TIMEOUT_MS, ...opts.http };
  const maxBytes = Math.min(limits.maxBytes, opts.maxBytes ?? Infinity);
  let bytes: Uint8Array;
  try {
    bytes = await fetchBytes(t.tarball, http, maxBytes);
  } catch (err) {
    if (err instanceof TooLargeError && limits === SMALL && (await hasGrown(t, opts))) throw new NeedsFullLimits();
    throw err;
  }
  const mismatch = integrityMismatch(bytes, t.pkg.integrity);
  if (mismatch) {
    const text = `the registry served a tarball that does not match the lockfile's ${mismatch} hash`;
    return {
      signals: [signal('content-integrity-mismatch', text)],
      unread: [],
    };
  }
  let contents: TarContents;
  try {
    contents = readTar(bytes, limits.tar);
  } catch (err) {
    // A warning is not enough for an archive that a package manager may still install.
    if (!(err instanceof TarError)) throw err;
    // A small tarball that unpacks to a lot is unusual, and a way to stay unread.
    if (!err.malformed) throw limits === SMALL ? new NeedsFullLimits() : err;
    // Without a hash that was right, it may just be the download that broke off.
    if (err.cutOff && !isVerified(t.pkg.integrity)) throw err;
    const text = `the tarball is damaged, and package managers may read it differently: ${clean(err.message, 80)}`;
    return { signals: [signal('ambiguous-archive', text)], unread: [] };
  }
  const current = { version: t.pkg.version, files: contents.files };
  const { before, unsettled, uncompared } = await findEarlier(t, current, limits, maxBytes, opts);
  const compared = analyzeContents(current, before, t.facts.current);
  // The version before may be part of the same takeover: what a first release fails for counts too.
  const alone = before && unsettled ? analyzeContents(current, undefined, t.facts.current) : [];
  const signals = strongest([...compared, ...alone]);
  const pairs = contents.sameNames.filter((pair) => !pair.every((path) => isForPeople(current, path)));
  if (contents.odd.length > 0) signals.unshift(ambiguous(contents.odd));
  else if (pairs.length > 0) signals.unshift(twoInOne(pairs));
  return {
    signals,
    unread: [...installCode(current).unread, ...loadedCode(current).unread],
    ...(uncompared !== undefined && { uncompared }),
  };
}

const NOTHING: Contents = { version: '', files: new Map() };

/**
 * The earlier version to compare with; none for a first release. It is downloaded only when
 * the new one shows something against an empty package, which is never less than against a
 * real one. If it cannot be read, an older one does; without any, only the rules for a first
 * release apply, and `uncompared` says so. `unsettled`: only recent versions precede it, perhaps
 * from the same hands, whatever its age now (`RegistryFacts.unsettled` is within the cooldown only).
 */
async function findEarlier(
  t: ContentTarget,
  current: Contents,
  limits: Limits,
  maxBytes: number,
  opts: ContentOptions,
): Promise<{ before?: Contents; unsettled?: boolean; uncompared?: string }> {
  const previous = t.facts.previous?.version;
  if (previous === undefined) return {};
  if (analyzeContents(current, NOTHING, t.facts.current).length === 0) return { before: NOTHING };
  let uncompared: string | undefined;
  let versions = [previous];
  let unsettled = t.facts.unsettled === true;
  try {
    const earlier = await settledBefore(t.pkg, t.tarball, opts);
    ({ versions, unsettled } = earlier);
    // The facts could not tell, for lack of its tarball: a first release after all.
    if (versions.length === 0 && earlier.nameOnly !== undefined) return {};
    if (earlier.unread !== undefined) uncompared = `${earlier.unread} may only reserve the name, and could not be read to tell`;
  } catch (err) {
    if (!(err instanceof ServiceError)) throw err;
    // A publisher can make the document that long, with many versions of a large package.json.
    if (err instanceof LongAnswerError) unsettled = true;
    uncompared = `compared with ${previous}, the registry did not list older ones`;
  }
  for (const version of versions) {
    try {
      const bytes = await fetchBytes(tarballOf(t, version), { timeoutMs: TIMEOUT_MS, ...opts.http }, maxBytes);
      return { before: { version, files: readTgz(bytes, limits.tar) }, unsettled, ...(uncompared !== undefined && { uncompared }) };
    } catch (err) {
      if (err instanceof ServiceError) continue;
      if (!(err instanceof TooLargeError || err instanceof TarError)) throw err;
      if (limits === SMALL && !(err instanceof TarError && err.malformed)) throw new NeedsFullLimits();
    }
  }
  return { uncompared: 'no earlier version could be read' };
}

/**
 * Whether a plain version over the small limit was under it before: a payload is often much
 * larger than the package. When nothing says so, it is read too: the registry does not tell, or
 * there is no earlier version that is surely from before a takeover.
 */
async function hasGrown(t: ContentTarget, opts: ContentOptions): Promise<boolean> {
  if (!t.facts.previous) return true;
  try {
    const { versions: [version], unsettled } = await settledBefore(t.pkg, t.tarball, opts);
    // None at all when the only one before just reserves the name.
    if (unsettled || version === undefined) return true;
    const size = await fetchSize(tarballOf(t, version), opts.http);
    return size === undefined || size <= SMALL.maxBytes;
  } catch (err) {
    if (err instanceof ServiceError) return true;
    throw err;
  }
}

function tarballOf(t: ContentTarget, version: string): string {
  const file = t.pkg.name.slice(t.pkg.name.lastIndexOf('/') + 1);
  return `${registryBase(t.pkg.name, t.tarball)}/${t.pkg.name}/-/${file}-${version}.tgz`;
}

function ambiguous(why: readonly string[]): Signal {
  const shown = why.slice(0, 3).join(', ') + (why.length > 3 ? ` and ${why.length - 3} more` : '');
  return signal('ambiguous-archive', `the tarball is built so that tools can read different files from it: ${clean(shown, 200)}`);
}

/** For people only: neither the install nor the code of the package runs it. */
function isForPeople(contents: Contents, path: string): boolean {
  const install = installCode(contents);
  return isDocumentation(contents, path) && !install.isCutShort && !install.sources.some((s) => s.name === path);
}

/** Not conclusive, unlike `ambiguous`: where case counts, both files are there. */
function twoInOne(pairs: ReadonlyArray<readonly [string, string]>): Signal {
  const [a, b] = pairs[0] as readonly [string, string];
  const more = pairs.length > 1 ? `, and ${pairs.length - 1} more` : '';
  const text = `Windows and macOS install one of two different files whose names differ in case only: ${clean(a, 60)} and ${clean(b, 60)}${more}`;
  return signal('ambiguous-archive', text, { strength: 'sufficient' });
}

/** Whether integrityMismatch had a hash to compare. */
function isVerified(integrity: string | undefined): boolean {
  return integrity !== undefined && integrityMismatch(new Uint8Array(), integrity) !== undefined;
}

/**
 * The strongest algorithm, when none of its hashes match (npm's ssri takes any), or undefined when it matches or cannot be checked
 * (no integrity, or only a format deepwatch does not know, like Yarn 2+ checksums).
 */
export function integrityMismatch(bytes: Uint8Array, integrity: string | undefined): string | undefined {
  if (!integrity) return undefined;
  const order = ['sha512', 'sha384', 'sha256', 'sha1'];
  const hashes = integrity
    .split(/\s+/)
    // Options (`?...`) change nothing about the hash, and installers compare it.
    .map((h) => /^(sha512|sha384|sha256|sha1)-([A-Za-z0-9+/=]+)(?:\?\S*)?$/.exec(h))
    .filter((m): m is RegExpExecArray => m !== null)
    .sort((a, b) => order.indexOf(a[1] as string) - order.indexOf(b[1] as string));
  const best = hashes[0];
  if (!best) return undefined;
  const digest = createHash(best[1] as string).update(bytes).digest('base64');
  return hashes.some((h) => h[1] === best[1] && h[2] === digest) ? undefined : (best[1] as string);
}

async function readCache(dir: string): Promise<Cache> {
  let text: string;
  try {
    text = await readFile(join(dir, CACHE_FILE), 'utf8');
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return { v: CACHE_VERSION, entries: {} };
    throw new InputError(`cannot read content cache: ${(err as Error).message}`);
  }
  try {
    const cache = JSON.parse(text) as Cache;
    if (cache.v === CACHE_VERSION && typeof cache.entries === 'object' && cache.entries !== null) return cache;
  } catch {
    // A corrupt cache only costs a re-check.
  }
  return { v: CACHE_VERSION, entries: {} };
}

async function writeCache(dir: string, cache: Cache): Promise<void> {
  const path = join(dir, CACHE_FILE);
  const tmp = `${path}.${process.pid}.tmp`;
  try {
    await mkdir(dir, { recursive: true });
    await writeFile(tmp, JSON.stringify(cache));
    await rename(tmp, path);
  } catch (err) {
    throw new InputError(`cannot write content cache: ${(err as Error).message}`);
  }
}
