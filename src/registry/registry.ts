import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

import { holdsNameOnly, mayHoldNameOnly, NAME_ONLY_BYTES } from '../content/name-only.ts';
import { TarError } from '../content/tar.ts';
import { InputError, NotJsonError, ServiceError } from '../errors.ts';
import { fetchBytes, fetchHead, fetchJson, shown, TooLargeError, type HttpOptions } from '../http.ts';
import { binCommands, shadowedCommands } from '../lockfile/bin.ts';
import { isExactVersion, isRemoteSpec, webUrl } from '../lockfile/spec.ts';
import { namesPackage, NPMJS_HOST } from '../lockfile/tamper.ts';
import { mapLimit } from '../pool.ts';
import { compareVersions, isPrerelease } from '../semver.ts';
import { withoutEnd } from '../text.ts';
import type { LockedPackage } from '../types.ts';
import { riskyScripts, type RiskyScript } from './scripts.ts';

/** What the registry says about one published version. */
export interface VersionFacts {
  version: string;
  hasInstallScript: boolean;
  /** Bytes, as reported by the registry. */
  unpackedSize?: number;
  /** The version carries a provenance attestation (built in CI, linked to a repo). */
  provenance: boolean;
  /** Names in `dependencies` and `optionalDependencies`; absent when there are none. */
  dependencies?: string[];
  /** Those of them that come from git or a URL instead of the registry. */
  remoteDependencies?: string[];
  /** Commands it installs over ones it has no claim to, e.g. `node` (see lockfile/bin.ts). */
  shadows?: string[];
  /** Where the provenance says it was built. Read only when both versions have provenance. */
  provenanceSource?: ProvenanceSource;
  /** The registry serves something else than an attestation at its address: the source is unknown. */
  provenanceBroken?: boolean;
}

/** The repository and workflow a provenance attestation names, e.g. github.com/o/r. */
export interface ProvenanceSource {
  /** `host/owner/repo`, lowercased, without scheme, `.git` or ref. */
  repository: string;
  /** Path of the workflow file, e.g. `.github/workflows/release.yml`. */
  workflow: string;
  /** What was built, e.g. `refs/heads/main` or `refs/tags/v1.2.3`. */
  ref?: string;
  /** What started the workflow, e.g. `push`. */
  event?: string;
  /** GitHub's number for the repository: a rename or a move to another owner keeps it. */
  repositoryId?: string;
  /** GitHub's number for its owner: a rename keeps it, a move to another owner does not. */
  ownerId?: string;
}

export interface RegistryFacts {
  /**
   * The tarball's Last-Modified. Equals the publish time for recent versions, but old
   * tarballs get re-uploaded, so on its own it only proves "not newer than this".
   */
  uploadedAt?: string;
  /** Exact publish time; looked up only when the upload is recent enough to matter. */
  publishedAt?: string;
  /** The npm registry no longer serves this version. npm removes malware this way. */
  removed?: boolean;
  /**
   * npmjs does not have this version (or no package of this name) and no record that it ever
   * did: a typing mistake or a bad merge, not a removal. OSV may know better, see `settle`.
   */
  neverPublished?: 'version' | 'package';
  /** Uploaded before the comparison window: not compared with the previous version. */
  old?: boolean;
  current?: VersionFacts;
  /**
   * The version to compare with; absent for a first release. Within the cooldown: the
   * highest version below that came out at least a cooldown earlier, since a takeover often
   * publishes twice and the second release looks like the first. Later too, when the version
   * right before would hide what changed (hidesChange, or a risky install command). Otherwise,
   * or when there is none, the highest version below. A release is compared with a prerelease
   * only when the package has no earlier release.
   */
  previous?: VersionFacts;
  /**
   * Nothing settled to compare with: `previous` came out less than a cooldown before this
   * version, perhaps from the same hands. What a first release is judged by counts as well.
   */
  unsettled?: boolean;
  /** The highest version below, when `previous` is an earlier one. */
  skipped?: VersionFacts;
  /**
   * An earlier version that only reserves the name (content/name-only.ts). There is no other,
   * so there is no `previous`: this one is judged as a first release.
   */
  nameOnly?: string;
  /** Whether `previous` only reserves the name could not be read. Not cached. */
  previousUnread?: boolean;
  /** Install hooks that the current version adds, e.g. { postinstall: "node setup.js" }. */
  newScripts?: Record<string, string>;
  /** Install hooks whose command looks like a payload (see scripts.ts), new or not. */
  riskyScripts?: RiskyScript[];
  /**
   * Other release versions published within 24 hours of this one; looked up within the
   * cooldown. A takeover often publishes several lines at once (ua-parser-js 0.7.29,
   * 0.8.0 and 1.0.0).
   */
  burst?: number;
  /**
   * Days since the package last published any version before this one; looked up within
   * the cooldown. Takeovers favour abandoned packages (coa 2.0.3 came after three years).
   */
  dormantDays?: number;
  /**
   * The npm account that published this version never published an earlier one. Only
   * this flag is kept, never the account's name; looked up within the cooldown.
   */
  newPublisher?: boolean;
  /**
   * The previous version was published by CI (npm's trusted publishing), this one with a
   * person's token; looked up within the cooldown.
   */
  leftTrustedPublisher?: boolean;
  /**
   * A prerelease between `previous` and this version (`2.0.0-rc.2` for 2.0.0, and for 2.0.1
   * when 2.0.0 never came out) that has provenance, when this version has none. `previous` is
   * then an earlier release and may not tell.
   */
  provenancePrerelease?: string;
  /** The same for CI: it published this prerelease, and a token this version; looked up within the cooldown. */
  trustedPrerelease?: string;
  /** Days from the package's very first version to this one; looked up within the cooldown. */
  packageDays?: number;
}

export interface RegistryOptions {
  /** Called after each package, for a progress line. */
  onChecked?: (done: number, total: number) => void;
  cacheDir: string;
  now: Date;
  /** Versions younger than this get an exact publish time. Default 72. */
  cooldownHours?: number;
  /** Versions uploaded within this many days are compared with the previous one. Default 30. */
  compareDays?: number;
  concurrency?: number;
  /** false: no tarball is read, so an empty first version is compared with like any other. */
  content?: boolean;
  http?: HttpOptions;
}

export interface RegistryResult {
  /** By `name@version`. Packages that could not be checked are absent. */
  facts: Map<string, RegistryFacts>;
  warnings: string[];
}

const NPMJS = 'https://registry.npmjs.org';
const CACHE_FILE = 'registry.json';
/**
 * 10: risky install commands are found behind quotes and backslashes as well (scripts.ts).
 * 9: a release is compared with a settled version after the cooldown too, when the one before hides a change.
 */
const CACHE_VERSION = 10;
/** A cached version is asked for again after this long: npm may have removed it since. */
const RECHECK_MS = 24 * 3_600_000;
const HOUR_MS = 3_600_000;
const DAY_MS = 24 * HOUR_MS;
const INSTALL_HOOKS = ['preinstall', 'install', 'postinstall'] as const;
const CORGI = 'application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8';
const PACKUMENT_TIMEOUT_MS = 120_000;

interface Cache {
  v: number;
  /** By tarball URL: the same name@version on two registries is two different things. */
  entries: Record<string, { checkedAt: string; facts: RegistryFacts }>;
}

/**
 * Collect registry facts for registry packages, metadata only (nothing is downloaded
 * or installed). Three steps, so most packages cost one HEAD request:
 *
 * 1. HEAD the tarball. 404/410 on registry.npmjs.org means the version was removed,
 *    unless the lockfile did not name a registry (pnpm, Yarn 2+, Bun) and npmjs has no
 *    such package at all: then it most likely comes from a private registry. The full
 *    packument tells a removed version from one that never existed (neverPublished).
 *    A tarball older than `compareDays` is old: nothing more to check.
 * 2. Recent ones: the abbreviated packument (versions with install-script flag, size,
 *    provenance, dependency names) to compare with the previous version. If an install
 *    hook is new, the single-version document gives its command. If both versions have
 *    provenance, their attestations give the repository and workflow they were built from.
 * 3. Uploads within `cooldownHours`: the full packument for the exact publish time, whether
 *    this version's publisher published any earlier one, and which version to compare with
 *    (see RegistryFacts.previous). Older uploads get it too in the rare case that the version
 *    right before has the same change, or the same risky install command, and came out less
 *    than a cooldown earlier.
 *
 * A published version does not change, so results are cached by tarball URL, and the
 * verdict must not depend on the cache:
 *
 * - a version younger than the cooldown is looked up every run and never cached: its
 *   burst, publisher and dormancy only count within the cooldown;
 * - cached facts are judged by the version's age today (asScanned), not when they were read;
 * - a cached version gets a new HEAD after a day, since npm may have removed it; removals
 *   themselves are never cached.
 *
 * Only the fields above are kept from the documents; maintainer names and e-mails are
 * never read into the cache.
 */
export async function checkRegistry(
  pkgs: readonly LockedPackage[],
  opts: RegistryOptions,
): Promise<RegistryResult> {
  const cache = await readCache(opts.cacheDir);
  const facts = new Map<string, RegistryFacts>();
  const problems = new Map<string, string[]>();
  const cooldownMs = (opts.cooldownHours ?? 72) * HOUR_MS;
  const judge = (f: RegistryFacts) => asScanned(f, opts.now, opts.cooldownHours, opts.compareDays);
  const isFresh = (f: RegistryFacts) => uploadAge(f, opts.now) < cooldownMs;
  const note = (kind: string, id: string) => problems.set(kind, [...(problems.get(kind) ?? []), id]);

  const wanted = pkgs.filter((p) => p.source === 'registry');
  let done = 0;
  await mapLimit(
    wanted,
    opts.concurrency ?? 16,
    async (pkg) => {
      const id = `${pkg.name}@${pkg.version}`;
      const tarball = tarballUrl(pkg);
      const cached = cache.entries[tarball];
      try {
        if (cached && !isFresh(cached.facts) && (opts.content !== false || cached.facts.nameOnly === undefined)) {
          const since = opts.now.getTime() - Date.parse(cached.checkedAt);
          const recent = since >= 0 && since < RECHECK_MS;
          if (recent || (await isUnchanged(tarball, cached.facts, opts))) {
            if (!recent) cached.checkedAt = opts.now.toISOString();
            facts.set(id, judge(cached.facts));
            return;
          }
        }
        delete cache.entries[tarball];
        const { facts: found } = await lookup(pkg, tarball, opts);
        if (found === 'no-access') return note('no access (private registry?)', id);
        if (found === 'not-found') return note('not found on their registry', id);
        if (found === 'not-on-npmjs') {
          return note('no such package on registry.npmjs.org (private? the lockfile does not name its registry)', id);
        }
        const judged = judge(found);
        facts.set(id, judged);
        // A broken attestation is asked for again: npm may repair it. So is a tarball that was not read.
        const settled = !found.removed && !found.neverPublished && !hasBrokenProvenance(found) && !found.previousUnread;
        if (settled && !isFresh(found)) {
          cache.entries[tarball] = { checkedAt: opts.now.toISOString(), facts: judged };
        }
      } catch (err) {
        if (err instanceof ServiceError && err.status !== undefined && err.status < 500) {
          return note(`registry answered HTTP ${err.status}`, id);
        }
        throw err;
      } finally {
        opts.onChecked?.(++done, wanted.length);
      }
    },
  );

  await writeCache(opts.cacheDir, cache);
  const warnings = [...problems].map(
    ([kind, ids]) => `registry check skipped for ${ids.length} package(s), ${kind}: ${ids.join(', ')}`,
  );
  const broken = [...facts].filter(([, f]) => hasBrokenProvenance(f)).map(([id]) => id);
  if (broken.length > 0) {
    warnings.push(`provenance not compared for ${broken.length} package(s), the registry serves a broken attestation: ${broken.join(', ')}`);
  }
  return { facts, warnings };
}

function hasBrokenProvenance(f: RegistryFacts): boolean {
  return f.current?.provenanceBroken === true || f.previous?.provenanceBroken === true;
}

/** Milliseconds since the upload; NaN when the registry gave no date. */
function uploadAge(facts: RegistryFacts, now: Date): number {
  return now.getTime() - (facts.uploadedAt ? Date.parse(facts.uploadedAt) : NaN);
}

/**
 * A packument's `time` without the versions that came out less than `windowMs` before
 * `version`: they may be part of the same takeover. All of it when nothing else is left.
 */
export function settledTimes(
  time: Readonly<Record<string, unknown>>,
  version: string,
  windowMs: number,
): Record<string, unknown> {
  const t0 = Date.parse(String(time[version]));
  const before = Object.entries(time).filter(
    ([v, t]) => v !== version && v !== 'created' && v !== 'modified' && Date.parse(String(t)) <= t0 - windowMs,
  );
  return before.length === 0 ? time : { ...Object.fromEntries(before), [version]: time[version] };
}

/** How many earlier versions settledBefore gives: the next ones are for when the first cannot be read. */
const EARLIER_MAX = 3;

/**
 * The versions to compare the contents of `pkg` with, best first (versionsBelow): those that came
 * out at least a cooldown earlier (settledTimes), whatever its age now. `RegistryFacts.previous`
 * is that only within the cooldown; later it is the one right before, maybe of the same takeover.
 * With nothing settled below, `versions` are the recent ones and `unsettled` is set, as in the facts.
 * Versions that only reserve the name are left out first (reservedNames), or else `1.0.1` would be
 * compared with an empty `0.0.0`, for being the only settled one. `nameOnly` names the highest of
 * them; `unread` is one that may be such, but could not be read: it is compared with after all.
 */
export async function settledBefore(
  pkg: Pick<LockedPackage, 'name' | 'version'>,
  tarball: string,
  opts: { cooldownHours?: number; http?: HttpOptions } = {},
): Promise<{ versions: string[]; unsettled: boolean; nameOnly?: string; unread?: string }> {
  const base = registryBase(pkg.name, tarball);
  const full = await fetchFull(base, pkg.name, opts);
  if (!isObject(full) || !isObject(full['versions'])) return { versions: [], unsettled: false };
  const below = versionsBelow(full['versions'], pkg.version);
  const cooldownMs = (opts.cooldownHours ?? 72) * HOUR_MS;
  const time = settledTimes(isObject(full['time']) ? full['time'] : {}, pkg.version, cooldownMs);
  const choose = (from: string[]): string[] => {
    const settled = from.filter((v) => Object.hasOwn(time, v));
    return settled.length > 0 ? settled : from;
  };
  let versions = choose(below);
  // Only when it would be compared with: the tarball need not be read otherwise.
  const isReached = !mayHoldNameOnly(pkg.version) && versions.slice(0, EARLIER_MAX).some(mayHoldNameOnly);
  const names = isReached ? await reservedNames(pkg, full['versions'], async () => full, base, opts) : [];
  if (names) versions = choose(below.filter((v) => !names.includes(v)));
  const first = versions[0];
  return {
    versions: versions.slice(0, EARLIER_MAX),
    unsettled: versions.some((v) => isRecent(full, v, pkg.version, cooldownMs)),
    ...(names === undefined && first !== undefined && mayHoldNameOnly(first) && { unread: first }),
    ...(names?.[0] !== undefined && { nameOnly: names[0] }),
  };
}

function fetchFull(base: string, name: string, opts: { http?: HttpOptions }): Promise<unknown> {
  return fetchJson(`${base}/${encodeName(name)}`, {}, { timeoutMs: PACKUMENT_TIMEOUT_MS, ...opts.http });
}

/** Whether `before` came out less than `windowMs` before `version`, or after it. A missing publish time counts as recent. */
function isRecent(full: unknown, before: string, version: string, windowMs: number): boolean {
  const times = isObject(full) && isObject(full['time']) ? full['time'] : {};
  return !(Date.parse(String(times[version])) - Date.parse(String(times[before])) >= windowMs);
}

/**
 * The versions below `version`, the one to compare with first. A release is compared with a
 * release, unless there is none: prereleases come from other workflows (playwright's nightly
 * builds) or hold something else (`0.174.0-win32-x64` of @openai/codex).
 */
function versionsBelow(versions: Record<string, unknown>, version: string): string[] {
  const below = Object.keys(versions)
    .filter((v) => (compareVersions(v, version) ?? 0) < 0)
    .sort((a, b) => compareVersions(b, a) ?? 0);
  if (isPrerelease(version)) return below;
  return [...below.filter((v) => !isPrerelease(v)), ...below.filter(isPrerelease)];
}

/** The first of versionsBelow; with `time`, only among the versions it lists. */
function versionBefore(
  versions: Record<string, unknown>,
  version: string,
  time?: Readonly<Record<string, unknown>>,
): VersionFacts | undefined {
  const before = versionsBelow(versions, version).find((v) => time === undefined || Object.hasOwn(time, v));
  return before === undefined ? undefined : versionFacts(before, versions[before]);
}

/**
 * Whether `previous` shares with `current` what an older version did not have, and that the rules
 * count: no provenance, an install script, a dependency from outside the registry. A takeover that
 * publishes twice looks so, and so does any later release after an honest change: only the
 * publish times tell the two apart.
 */
function hidesChange(versions: Record<string, unknown>, current: VersionFacts, previous: VersionFacts): boolean {
  const remote = (current.remoteDependencies ?? []).filter((d) => previous.remoteDependencies?.includes(d));
  const isUnproven = !current.provenance && !previous.provenance;
  const hasScript = current.hasInstallScript && previous.hasInstallScript;
  if (!isUnproven && !hasScript && remote.length === 0) return false;
  return versionsBelow(versions, current.version).some((v) => {
    const older = versionFacts(v, versions[v]);
    if (older === undefined) return false;
    return (
      (isUnproven && older.provenance) ||
      (hasScript && !older.hasInstallScript) ||
      remote.some((d) => !older.remoteDependencies?.includes(d))
    );
  });
}

function tarballAt(base: string, name: string, version: string): string {
  return `${base}/${name}/-/${name.slice(name.lastIndexOf('/') + 1)}-${version}.tgz`;
}

/** Versions `0.0.0…` looked at: a package that has more of them uses them for releases. */
const MAX_RESERVED = 3;

/**
 * The versions that only reserve the name, the highest first; undefined when that could not be
 * read, and they are compared with like any other. The facts (lookup) and the contents
 * (settledBefore) both go by it. Every other release is higher than `0.0.0`, so this costs the
 * full packument and a small download only for a package with little else to compare with. One
 * with provenance does say something: whether that was dropped. So does one from another npm
 * account: the name may have been taken over, and then all that is new counts.
 */
async function reservedNames(
  pkg: Pick<LockedPackage, 'name' | 'version'>,
  versions: Record<string, unknown>,
  loadFull: () => Promise<unknown>,
  base: string,
  opts: Pick<RegistryOptions, 'content' | 'http'>,
): Promise<string[] | undefined> {
  const below = Object.keys(versions).filter(mayHoldNameOnly).sort((a, b) => compareVersions(b, a) ?? 0);
  if (below.length > MAX_RESERVED) return [];
  if (opts.content === false) return undefined;
  // At any age, unlike elsewhere: the answer must not change when the cooldown ends.
  let full: unknown;
  try {
    full = await loadFull();
  } catch (err) {
    if (err instanceof ServiceError) return undefined;
    throw err;
  }
  const read = await Promise.all(
    below.map(async (v) => {
      if (versionFacts(v, versions[v])?.provenance || !samePublisher(full, pkg.version, v)) return false;
      try {
        return holdsNameOnly(await fetchBytes(tarballAt(base, pkg.name, v), opts.http, NAME_ONLY_BYTES));
      } catch (err) {
        if (err instanceof TooLargeError || err instanceof TarError) return false;
        if (err instanceof ServiceError) return undefined;
        throw err;
      }
    }),
  );
  return read.includes(undefined) ? undefined : below.filter((_, i) => read[i]);
}

/**
 * The prereleases of `version` itself and those above `previous`, the highest first; with
 * `time`, only those it lists. Whoever publishes picks the number, so not only its own.
 */
function prereleasesOf(
  versions: Record<string, unknown>,
  version: string,
  previous: string | undefined,
  time?: Readonly<Record<string, unknown>>,
): string[] {
  if (isPrerelease(version)) return [];
  const between = (v: string): boolean =>
    (compareVersions(v, version) ?? 0) < 0 && previous !== undefined && (compareVersions(v, previous) ?? 0) > 0;
  return Object.keys(versions)
    .filter((v) => isPrerelease(v) && (v.startsWith(`${version}-`) || between(v)))
    .filter((v) => time === undefined || Object.hasOwn(time, v))
    .sort((a, b) => compareVersions(b, a) ?? 0);
}

/** Whether the registry still serves the tarball, and it is the upload the facts are about. */
async function isUnchanged(tarball: string, facts: RegistryFacts, opts: RegistryOptions): Promise<boolean> {
  const head = await fetchHead(tarball, opts.http);
  return head.status < 300 && (head.lastModified === undefined || head.lastModified === facts.uploadedAt);
}

export interface LookupOptions extends RegistryOptions {
  /**
   * For `deepwatch inspect`: no age limits (compare with the previous version and read the
   * full packument however old the upload), install scripts and provenance of both
   * versions, and the documents themselves in the result.
   */
  deep?: boolean;
}

/** The registry documents a deep lookup read, for display. Not cached. */
export interface PackageDocs {
  /** The abbreviated packument's `versions`. */
  versions: Record<string, unknown>;
  /** The full packument. */
  full?: unknown;
  /** Install hooks of the installed and the previous version, from their manifests. */
  scripts: { current?: Record<string, string>; previous?: Record<string, string> };
}

export type Lookup = RegistryFacts | 'no-access' | 'not-found' | 'not-on-npmjs';

/** Registry facts about one package version from `tarball`; see checkRegistry for the steps. */
export async function lookup(
  pkg: LockedPackage,
  tarball: string,
  opts: LookupOptions,
): Promise<{ facts: Lookup; docs?: PackageDocs }> {
  const deep = opts.deep === true;
  const cooldownMs = (opts.cooldownHours ?? 72) * HOUR_MS;
  const compareMs = (opts.compareDays ?? 30) * 24 * HOUR_MS;
  const onNpmjs = tarball.startsWith(`${NPMJS}/`);
  const head = await fetchHead(tarball, opts.http);
  if (head.status === 401 || head.status === 403) return { facts: 'no-access' };
  if (head.status === 404 || head.status === 410) {
    if (!onNpmjs) return { facts: 'not-found' };
    if (!namesRegistry(pkg) && !(await packageExists(pkg.name, opts))) return { facts: 'not-on-npmjs' };
    const gone = await removedTimeline(pkg, registryBase(pkg.name, tarball), opts);
    if (deep || typeof gone.facts !== 'object') return gone;
    const { neverPublished } = gone.facts;
    return { facts: neverPublished ? { neverPublished } : { removed: true } };
  }
  if (head.status >= 400) {
    throw new ServiceError(`${shown(tarball)}: HTTP ${head.status}`, head.status);
  }

  const facts: RegistryFacts = {};
  if (head.lastModified) facts.uploadedAt = head.lastModified;
  const uploaded = head.lastModified ? Date.parse(head.lastModified) : NaN;
  if (!deep && opts.now.getTime() - uploaded > compareMs) return { facts: { ...facts, old: true } };

  const base = registryBase(pkg.name, tarball);
  const corgi = await fetchJson(
    `${base}/${encodeName(pkg.name)}`,
    { headers: { accept: CORGI } },
    { timeoutMs: PACKUMENT_TIMEOUT_MS, ...opts.http },
  );
  const versions = isObject(corgi) && isObject(corgi['versions']) ? corgi['versions'] : {};
  const docs: PackageDocs = { versions, scripts: {} };
  const current = versionFacts(pkg.version, versions[pkg.version]);
  if (!current) return { facts: onNpmjs ? { ...facts, removed: true } : 'not-found', ...(deep && { docs }) };
  const shadows = shadowsOf(pkg.name, versions[pkg.version]);
  if (shadows.length > 0) current.shadows = shadows;
  facts.current = current;

  // Within the cooldown: the exact publish time, and what the package was before the attack.
  let settled: Record<string, unknown> | undefined;
  if (deep || Number.isNaN(uploaded) || opts.now.getTime() - uploaded < cooldownMs) {
    const full = await fetchJson(
      `${base}/${encodeName(pkg.name)}`,
      {},
      { timeoutMs: PACKUMENT_TIMEOUT_MS, ...opts.http },
    );
    docs.full = full;
    const times = isObject(full) && isObject(full['time']) ? full['time'] : {};
    const time = times[pkg.version];
    if (typeof time === 'string' && !Number.isNaN(Date.parse(time))) {
      facts.publishedAt = time;
      // A registry that sends no Last-Modified: the publish time gives the version its age.
      facts.uploadedAt ??= new Date(time).toISOString();
    }
    // By age, not by `deep`: inspect must compare with the same version as a scan.
    if (uploadAge(facts, opts.now) < cooldownMs) settled = settledTimes(times, pkg.version, cooldownMs);
    if (facts.publishedAt) {
      const burst = nearbyVersions(times, pkg.version).filter((n) => !n.version.includes('-')).length;
      if (burst > 0) facts.burst = burst;
      const dormant = daysSinceLastRelease(settled ?? times, pkg.version);
      if (dormant !== undefined) facts.dormantDays = dormant;
      // A registry that lists some publish times only says nothing about the package's age.
      const complete = Object.keys(versions).every((v) => typeof times[v] === 'string');
      const days = complete ? daysSinceFirstRelease(times, pkg.version) : undefined;
      if (days !== undefined) facts.packageDays = days;
    }
    if (isObject(full) && isFirstByPublisher({ ...full, time: settled ?? times }, pkg.version)) {
      facts.newPublisher = true;
    }
  }

  let last = versionBefore(versions, pkg.version);
  const isFresh = settled !== undefined;
  if (current.hasInstallScript) docs.scripts.current = await installHooks(base, pkg.name, pkg.version, opts);
  const risky = riskyScripts(docs.scripts.current ?? {});
  if (!isFresh && last && ((risky.length > 0 && last.hasInstallScript) || hidesChange(versions, current, last))) {
    // One HEAD settles it for most: the version before is older than that. An hour to spare, since the
    // full packument has the exact time, and inspect goes by it.
    const before = docs.full === undefined ? await fetchHead(tarballAt(base, pkg.name, last.version), opts.http) : undefined;
    const apart = uploaded - Date.parse(before?.lastModified ?? '');
    if (!(apart >= cooldownMs + HOUR_MS)) {
      const full = (docs.full ??= await fetchFull(base, pkg.name, opts));
      settled = settledTimes(isObject(full) && isObject(full['time']) ? full['time'] : {}, pkg.version, cooldownMs);
    }
  }
  let previous = (settled && versionBefore(versions, pkg.version, settled)) ?? last;
  if (previous && mayHoldNameOnly(previous.version) && !mayHoldNameOnly(pkg.version)) {
    const names = await reservedNames(pkg, versions, async () => (docs.full ??= await fetchFull(base, pkg.name, opts)), base, opts);
    if (names === undefined) facts.previousUnread = true;
    else if (names.length > 0) {
      const real = Object.fromEntries(Object.entries(versions).filter(([v]) => !names.includes(v)));
      last = versionBefore(real, pkg.version);
      previous = (settled && versionBefore(real, pkg.version, settled)) ?? last;
      if (!previous) facts.nameOnly = names[0] as string;
    }
  }
  if (previous) facts.previous = previous;
  if (previous && isFresh && isRecent(docs.full, previous.version, pkg.version, cooldownMs)) facts.unsettled = true;
  if (previous && docs.full !== undefined && leftTrustedPublisher(docs.full, pkg.version, previous.version)) {
    facts.leftTrustedPublisher = true;
  }
  if (last && last.version !== previous?.version) facts.skipped = last;
  const candidates = prereleasesOf(versions, pkg.version, previous?.version, settled);
  const proven = current.provenance ? undefined : candidates.find((v) => versionFacts(v, versions[v])?.provenance);
  if (proven !== undefined) facts.provenancePrerelease = proven;
  const byCi = docs.full === undefined ? undefined : candidates.find((v) => leftTrustedPublisher(docs.full, pkg.version, v));
  if (byCi !== undefined) facts.trustedPrerelease = byCi;

  // A scan compares sources only when both versions have provenance; inspect shows each.
  if (deep || (previous?.provenance && current.provenance)) {
    const [now, before] = await Promise.all([
      current.provenance ? provenanceSource(versions[pkg.version], base, opts) : undefined,
      previous?.provenance ? provenanceSource(versions[previous.version], base, opts) : undefined,
    ]);
    if (now === 'broken') current.provenanceBroken = true;
    else if (now) current.provenanceSource = now;
    if (previous) {
      if (before === 'broken') previous.provenanceBroken = true;
      else if (before) previous.provenanceSource = before;
    }
  }

  if (docs.scripts.current) {
    if (!previous?.hasInstallScript || facts.unsettled) facts.newScripts = docs.scripts.current;
    if (risky.length > 0) {
      // Only a risky command that is new or changed counts: compare with the previous version.
      if (previous?.hasInstallScript) {
        docs.scripts.previous = await hooksIfReadable(base, pkg.name, previous.version, opts);
        for (const r of risky) if (docs.scripts.previous?.[r.hook] === r.command) r.unchanged = previous.version;
      }
      facts.riskyScripts = risky;
    }
  }
  if (deep && previous?.hasInstallScript && docs.scripts.previous === undefined) {
    docs.scripts.previous = await installHooks(base, pkg.name, previous.version, opts);
  }

  return deep ? { facts, docs } : { facts };
}

/** npm puts it in the place of a package that it took down. */
const PLACEHOLDER = '0.0.1-security';

/**
 * A version npmjs does not have: removed, or never published. npm keeps the publish times of
 * removed versions in the full packument, and a takeover often publishes several at once
 * (ua-parser-js 0.7.29, 0.8.0 and 1.0.0), which `inspect` shows.
 */
async function removedTimeline(
  pkg: LockedPackage,
  base: string,
  opts: LookupOptions,
): Promise<{ facts: Lookup; docs?: PackageDocs }> {
  let full: unknown;
  let corgi: unknown;
  try {
    const http = { timeoutMs: PACKUMENT_TIMEOUT_MS, ...opts.http };
    [corgi, full] = await Promise.all([
      fetchJson(`${base}/${encodeName(pkg.name)}`, { headers: { accept: CORGI } }, http),
      fetchJson(`${base}/${encodeName(pkg.name)}`, {}, http),
    ]);
  } catch (err) {
    const status = err instanceof ServiceError ? err.status : undefined;
    if (status === 404 || status === 410) return { facts: { neverPublished: 'package' } };
    // Nothing to tell the two apart: a scan assumes the worst instead of skipping the package.
    if (!opts.deep && status !== undefined && status < 500 && status !== 429) return { facts: { removed: true } };
    throw err;
  }
  const facts: RegistryFacts = neverPublished(pkg.version, full) ? { neverPublished: 'version' } : { removed: true };
  const versions = isObject(corgi) && isObject(corgi['versions']) ? corgi['versions'] : {};
  const times = isObject(full) && isObject(full['time']) ? full['time'] : {};
  const time = times[pkg.version];
  if (typeof time === 'string' && !Number.isNaN(Date.parse(time))) facts.publishedAt = time;
  // The placeholder that npm leaves behind, and what came out after this version, were not before it.
  const earlier = Object.fromEntries(
    Object.entries(versions).filter(([v]) => v !== PLACEHOLDER && !(Date.parse(String(times[v])) > Date.parse(String(time)))),
  );
  const previous =
    versionBefore(earlier, pkg.version, settledTimes(times, pkg.version, (opts.cooldownHours ?? 72) * HOUR_MS)) ??
    versionBefore(earlier, pkg.version);
  if (previous) facts.previous = previous;
  return { facts, docs: { versions, full, scripts: {} } };
}

/**
 * Whether the registry has no trace of a version it does not have: a typing mistake, not a
 * removal. npm keeps the publish time of a removed version, except when it replaced the whole
 * package with a `-security` placeholder (flatmap-stream): there a missing time proves nothing.
 */
function neverPublished(version: string, full: unknown): boolean {
  if (!isObject(full) || !isObject(full['time']) || !isObject(full['versions'])) return false;
  if (Object.keys(full['versions']).some((v) => v.endsWith('-security'))) return false;
  return full['time'][version] === undefined && full['versions'][version] === undefined;
}

/** The facts once OSV has answered: a version it knows existed, so npm removed it. */
export function settle(facts: RegistryFacts, knownToOsv: boolean): RegistryFacts {
  if (!knownToOsv || !facts.neverPublished) return facts;
  const { neverPublished: _, ...rest } = facts;
  return { ...rest, removed: true };
}

/**
 * The facts a scan would have collected, from deep ones: nothing but the upload time for
 * an upload older than the comparison window, nothing that only the full
 * packument tells outside the cooldown. Gives `inspect` the same score as `scan`.
 */
export function asScanned(facts: RegistryFacts, now: Date, cooldownHours = 72, compareDays = 30): RegistryFacts {
  if (facts.removed || facts.neverPublished) return facts;
  const age = uploadAge(facts, now);
  if (age > compareDays * 24 * HOUR_MS) {
    return { ...(facts.uploadedAt !== undefined && { uploadedAt: facts.uploadedAt }), old: true };
  }
  if (age >= cooldownHours * HOUR_MS) {
    const {
      publishedAt: _p,
      newPublisher: _n,
      burst: _b,
      dormantDays: _d,
      leftTrustedPublisher: _t,
      trustedPrerelease: _r,
      packageDays: _a,
      unsettled: _u,
      ...rest
    } = facts;
    return rest;
  }
  return facts;
}

/**
 * Other versions published within 24 hours of `version`, from a full packument's `time`,
 * oldest first. Prereleases are included here; callers that count a burst leave them out.
 */
export function nearbyVersions(
  time: Readonly<Record<string, unknown>>,
  version: string,
): Array<{ version: string; publishedAt: string }> {
  const t0 = Date.parse(String(time[version]));
  if (Number.isNaN(t0)) return [];
  return Object.entries(time)
    .filter(([v, t]) => v !== version && v !== 'created' && v !== 'modified' && typeof t === 'string')
    .map(([v, t]) => ({ version: v, publishedAt: t as string }))
    .filter((n) => Math.abs(Date.parse(n.publishedAt) - t0) <= DAY_MS)
    .sort((a, b) => Date.parse(a.publishedAt) - Date.parse(b.publishedAt));
}

/**
 * Whole days between `version` and the latest release of any version before it, by publish
 * time rather than by version number: a backport to an old line is not a revival.
 * Undefined for a first release or when the times are missing.
 */
export function daysSinceLastRelease(time: Readonly<Record<string, unknown>>, version: string): number | undefined {
  const t0 = Date.parse(String(time[version]));
  if (Number.isNaN(t0)) return undefined;
  let last = -Infinity;
  for (const [v, t] of Object.entries(time)) {
    if (v === version || v === 'created' || v === 'modified') continue;
    const at = Date.parse(String(t));
    if (!Number.isNaN(at) && at < t0 && at > last) last = at;
  }
  return last === -Infinity ? undefined : Math.floor((t0 - last) / DAY_MS);
}

/** Whole days from the package's first version to `version`: 0 for the first one itself. */
export function daysSinceFirstRelease(time: Readonly<Record<string, unknown>>, version: string): number | undefined {
  const at = Date.parse(String(time[version]));
  // npm keeps the times of removed versions, so unpublishing does not make an old package new.
  const all = Object.entries(time)
    .filter(([v]) => v !== 'modified')
    .map(([, t]) => Date.parse(String(t)))
    .filter((t) => !Number.isNaN(t));
  return Number.isNaN(at) || all.length === 0 ? undefined : Math.max(0, Math.floor((at - Math.min(...all)) / DAY_MS));
}

/**
 * Whether one npm account published both versions. False when it cannot tell, and for a trusted
 * publisher: its name is the same for every package, so it does not say whose workflow it is.
 */
function samePublisher(full: unknown, a: string, b: string): boolean {
  const versions = isObject(full) && isObject(full['versions']) ? full['versions'] : {};
  const [x, y] = [a, b].map((v) => {
    const raw = versions[v];
    const user = isObject(raw) && isObject(raw['_npmUser']) ? raw['_npmUser'] : {};
    return user['trustedPublisher'] === undefined && typeof user['name'] === 'string' ? user['name'] : undefined;
  });
  return x !== undefined && x === y;
}

/** Whether CI published `previous` as a trusted publisher and somebody's token published `version`. */
function leftTrustedPublisher(full: unknown, version: string, previous: string): boolean {
  const versions = isObject(full) && isObject(full['versions']) ? full['versions'] : {};
  const user = (v: string) => {
    const raw = versions[v];
    return isObject(raw) && isObject(raw['_npmUser']) ? raw['_npmUser'] : undefined;
  };
  const by = user(version);
  return by !== undefined && by['trustedPublisher'] === undefined && user(previous)?.['trustedPublisher'] !== undefined;
}

/** installHooks, or undefined when the registry will not serve that manifest (4xx). */
async function hooksIfReadable(
  base: string,
  name: string,
  version: string,
  opts: RegistryOptions,
): Promise<Record<string, string> | undefined> {
  try {
    return await installHooks(base, name, version, opts);
  } catch (err) {
    if (err instanceof ServiceError && err.status !== undefined && err.status < 500) return undefined;
    throw err;
  }
}

/** The install hooks of one version, from its manifest. */
async function installHooks(
  base: string,
  name: string,
  version: string,
  opts: RegistryOptions,
): Promise<Record<string, string>> {
  const doc = await fetchJson(`${base}/${encodeName(name)}/${encodeURIComponent(version)}`, {}, opts.http);
  const scripts = isObject(doc) && isObject(doc['scripts']) ? doc['scripts'] : {};
  const hooks: Record<string, string> = {};
  for (const hook of INSTALL_HOOKS) {
    if (typeof scripts[hook] === 'string') hooks[hook] = scripts[hook];
  }
  return hooks;
}

/**
 * Whether `version` is the first release its npm account published of this package,
 * judged from the full packument's `_npmUser` and `time`. Names are compared here and
 * dropped. False when it cannot tell: no publisher on this version, or on no earlier one.
 * A trusted publisher (OIDC from a CI workflow) is not a person's account and is not
 * counted: a switch to it is a hardening, not a takeover.
 */
export function isFirstByPublisher(full: unknown, version: string): boolean {
  if (!isObject(full) || !isObject(full['versions']) || !isObject(full['time'])) return false;
  const versions = full['versions'];
  const time = full['time'];
  const publisher = (v: string): { name: string; trusted: boolean } | undefined => {
    const raw = versions[v];
    const user = isObject(raw) && isObject(raw['_npmUser']) ? raw['_npmUser'] : undefined;
    return typeof user?.['name'] === 'string'
      ? { name: user['name'], trusted: user['trustedPublisher'] !== undefined }
      : undefined;
  };
  const by = publisher(version);
  const at = Date.parse(String(time[version]));
  if (!by || by.trusted || Number.isNaN(at)) return false;
  const earlier = new Set(
    Object.keys(versions)
      .filter((v) => v !== version && Date.parse(String(time[v])) < at)
      .flatMap((v) => publisher(v)?.name ?? []),
  );
  return earlier.size > 0 && !earlier.has(by.name);
}

/**
 * The source a version's provenance names, from the attestations the registry links to.
 * Only a URL on the same registry is fetched. A 4xx answer means no source, and a body
 * that is not JSON is marked: npm has served `OK` for chart.js 4.6.2, and one broken
 * attestation must not leave the whole scan without a verdict. This reads
 * what the attestation says; it does not verify its signature.
 */
export async function provenanceSource(
  raw: unknown,
  base: string,
  opts: Pick<RegistryOptions, 'http'>,
): Promise<ProvenanceSource | 'broken' | undefined> {
  const dist = isObject(raw) && isObject(raw['dist']) ? raw['dist'] : {};
  const url = isObject(dist['attestations']) ? dist['attestations']['url'] : undefined;
  if (typeof url !== 'string' || !sameOrigin(url, base)) return undefined;
  try {
    return readProvenance(await fetchJson(url, {}, opts.http));
  } catch (err) {
    if (err instanceof NotJsonError) return 'broken';
    if (err instanceof ServiceError && err.status !== undefined && err.status < 500) return undefined;
    throw err;
  }
}

/**
 * The repository (with its id), workflow, ref and event of the SLSA provenance in an npm attestations document:
 * `predicate.buildDefinition.externalParameters.workflow` (SLSA v1), or
 * `predicate.invocation.configSource` (v0.2, the first npm provenance).
 */
export function readProvenance(doc: unknown): ProvenanceSource | undefined {
  const list = isObject(doc) && Array.isArray(doc['attestations']) ? doc['attestations'] : [];
  for (const att of list) {
    if (!isObject(att) || !String(att['predicateType']).startsWith('https://slsa.dev/provenance/')) continue;
    const bundle = isObject(att['bundle']) ? att['bundle'] : {};
    const payload = isObject(bundle['dsseEnvelope']) ? bundle['dsseEnvelope']['payload'] : undefined;
    if (typeof payload !== 'string') continue;
    let statement: unknown;
    try {
      statement = JSON.parse(Buffer.from(payload, 'base64').toString('utf8'));
    } catch {
      continue;
    }
    const predicate = isObject(statement) && isObject(statement['predicate']) ? statement['predicate'] : {};
    const v1 = dig(predicate, 'buildDefinition', 'externalParameters', 'workflow');
    if (typeof v1?.['repository'] === 'string' && typeof v1['path'] === 'string') {
      const github = dig(predicate, 'buildDefinition', 'internalParameters', 'github');
      const event = github?.['event_name'];
      return {
        repository: normalizeRepo(v1['repository']),
        workflow: v1['path'],
        ...(typeof v1['ref'] === 'string' && { ref: v1['ref'] }),
        ...(typeof event === 'string' && { event }),
        ...ids(github?.['repository_id'], github?.['repository_owner_id']),
      };
    }
    const v02 = dig(predicate, 'invocation', 'configSource');
    if (typeof v02?.['uri'] === 'string' && typeof v02['entryPoint'] === 'string') {
      const ref = /@(refs\/.+)$/s.exec(v02['uri'])?.[1];
      const environment = dig(predicate, 'invocation', 'environment');
      const event = environment?.['GITHUB_EVENT_NAME'];
      return {
        repository: normalizeRepo(v02['uri']),
        workflow: workflowPath(v02['entryPoint'], normalizeRepo(v02['uri'])),
        ...(ref !== undefined && { ref }),
        ...(typeof event === 'string' && { event }),
        ...ids(environment?.['GITHUB_REPOSITORY_ID'], environment?.['GITHUB_REPOSITORY_OWNER_ID']),
      };
    }
  }
  return undefined;
}

/** `O/R/.github/workflows/x.yml@refs/heads/main`, as SLSA v0.2 writes it, -> `.github/workflows/x.yml`, as v1 does. */
function workflowPath(entryPoint: string, repository: string): string {
  // Only the build's own repository is left out: a workflow of another one keeps its name.
  const own = `${repository.slice(repository.indexOf('/') + 1)}/`;
  const path = entryPoint.replace(/@refs\/.*$/s, '');
  return path.toLowerCase().startsWith(own) ? path.slice(own.length) : path;
}

function ids(repository: unknown, owner: unknown): { repositoryId?: string; ownerId?: string } {
  const isId = (value: unknown): value is string => typeof value === 'string' && /^\d+$/.test(value);
  return { ...(isId(repository) && { repositoryId: repository }), ...(isId(owner) && { ownerId: owner }) };
}

/** `git+https://github.com/O/R.git@refs/heads/main` -> `github.com/o/r`. */
function normalizeRepo(uri: string): string {
  const repository = uri
    .replace(/^git\+/, '')
    .replace(/@refs\/.*$/s, '')
    .replace(/^[a-z][a-z0-9+.-]*:\/\//i, '')
    .replace(/\.git$/, '');
  return withoutEnd(repository, '/').toLowerCase();
}

function dig(value: Record<string, unknown>, ...keys: string[]): Record<string, unknown> | undefined {
  let at: unknown = value;
  for (const key of keys) at = isObject(at) ? at[key] : undefined;
  return isObject(at) ? at : undefined;
}

function sameOrigin(url: string, base: string): boolean {
  try {
    return new URL(url).origin === new URL(base).origin;
  } catch {
    return false;
  }
}

function versionFacts(version: string, raw: unknown): VersionFacts | undefined {
  if (!isObject(raw)) return undefined;
  const dist = isObject(raw['dist']) ? raw['dist'] : {};
  const facts: VersionFacts = {
    version,
    hasInstallScript: raw['hasInstallScript'] === true,
    provenance: isObject(dist['attestations']) && isObject(dist['attestations']['provenance']),
  };
  if (typeof dist['unpackedSize'] === 'number') facts.unpackedSize = dist['unpackedSize'];
  const deps = [raw['dependencies'], raw['optionalDependencies']].flatMap((d) => (isObject(d) ? Object.keys(d) : []));
  if (deps.length > 0) facts.dependencies = [...new Set(deps)].sort();
  const remote = [raw['dependencies'], raw['optionalDependencies']].flatMap((d) =>
    isObject(d) ? Object.entries(d).flatMap(([n, spec]) => (typeof spec === 'string' && isRemoteSpec(spec) ? [n] : [])) : [],
  );
  if (remote.length > 0) facts.remoteDependencies = [...new Set(remote)].sort();
  return facts;
}

/** Commands that a version document (packument entry or manifest) installs over known ones. */
export function shadowsOf(name: string, raw: unknown): string[] {
  return isObject(raw) ? shadowedCommands(name, binCommands(name, raw['bin'])) : [];
}

/** Whether the lockfile recorded where the tarball comes from, rather than us assuming npmjs. */
export function namesRegistry(pkg: Pick<LockedPackage, 'resolved'>): boolean {
  return webUrl(pkg.resolved ?? '') !== undefined;
}

/** Whether the name is the one in an npmjs URL: public, even where that URL should not be there. */
export function isNamedByNpmjs(p: Pick<LockedPackage, 'name' | 'version' | 'resolved'>): boolean {
  const url = webUrl(p.resolved ?? '');
  return url !== undefined && NPMJS_HOST.test(url.host) && namesPackage(url.pathname.slice(1), p.name, p.version, true);
}

/** The version that `latest` stands for, as an install without a version takes it. No answer is an error. */
export async function latestVersion(name: string, base: string, http: HttpOptions = {}): Promise<string> {
  let doc: unknown;
  try {
    doc = await fetchJson(`${base}/${encodeName(name)}`, { headers: { accept: CORGI } }, { timeoutMs: PACKUMENT_TIMEOUT_MS, ...http });
  } catch (err) {
    const status = err instanceof ServiceError ? err.status : undefined;
    if (status === 404 || status === 410) throw new InputError(`${base} has no package named ${name}: it never had one, or all of it was removed`);
    if (status === 401 || status === 403) throw new ServiceError(`${base} refused access to ${name}`, status);
    throw err;
  }
  const tags = isObject(doc) && isObject(doc['dist-tags']) ? doc['dist-tags'] : {};
  const versions = isObject(doc) && isObject(doc['versions']) ? doc['versions'] : {};
  const latest = Object.hasOwn(tags, 'latest') ? tags['latest'] : undefined;
  if (typeof latest !== 'string' || !isExactVersion(latest) || !Object.hasOwn(versions, latest)) {
    throw new InputError(`${base} names no latest version of ${name}: name the one to look at, as ${name}@<version>`);
  }
  // Anyone can use that number, but either way it is not the package that was asked for.
  if (base === NPMJS && /^0\.0\.1-security(?:\.|$)/.test(latest)) {
    throw new InputError(
      `the latest version of ${name} is ${latest}: npm gives this number to the empty package that it puts in the place of one it took down, ` +
        `or under a name it keeps for itself. Do not add ${name}; to look at one version all the same, name it, as ${name}@${latest}`,
    );
  }
  return latest;
}

/** Whether a registry (npmjs unless `base` says otherwise) knows the package name: 404 on the packument means no. */
export async function packageExists(name: string, opts: RegistryOptions, base = NPMJS): Promise<boolean> {
  try {
    await fetchJson(`${base}/${encodeName(name)}`, { headers: { accept: CORGI } }, {
      timeoutMs: PACKUMENT_TIMEOUT_MS,
      ...opts.http,
    });
    return true;
  } catch (err) {
    if (err instanceof ServiceError && (err.status === 404 || err.status === 410)) return false;
    throw err;
  }
}

/**
 * The tarball URL from the lockfile, or the npmjs one when the lockfile omits it.
 * registry.yarnpkg.com (Yarn 1) is an alias of npmjs (`NPMJS_HOST`), its `#sha1` suffix is not part of the
 * URL, and one URL can be written in many ways: on npmjs it is always the one built here,
 * elsewhere a normalized one, so that a package is checked and cached once.
 */
export function tarballUrl(pkg: Pick<LockedPackage, 'name' | 'version' | 'resolved'>): string {
  const base = pkg.name.slice(pkg.name.lastIndexOf('/') + 1);
  const usual = `${NPMJS}/${pkg.name}/-/${base}-${pkg.version}.tgz`;
  if (!namesRegistry(pkg)) return usual;
  const url = plainUrl(pkg.resolved as string);
  if (url === undefined) return pkg.resolved as string;
  if (!NPMJS_HOST.test(url.host)) return url.href;
  return namesPackage(url.pathname.slice(1), pkg.name, pkg.version, true) ? usual : `${NPMJS}${url.pathname}${url.search}`;
}

/** Without its fragment and without escapes that change nothing: `%2D` is `-` to every server, `%2F` is not `/`. */
function plainUrl(text: string): URL | undefined {
  const url = webUrl(text);
  if (url === undefined) return undefined;
  url.hash = '';
  return URL.parse(url.href.replace(/%([0-9a-f]{2})/gi, (escape, hex: string) => {
    const c = String.fromCharCode(Number.parseInt(hex, 16));
    return /[\w.~-]/.test(c) ? c : escape;
  })) ?? undefined;
}

/** `https://host/path/@s/n/-/n-1.0.0.tgz` -> `https://host/path`: ask the same registry. */
export function registryBase(name: string, tarball: string): string {
  const at = tarball.indexOf(`/${name}/-/`);
  return at === -1 ? new URL(tarball).origin : tarball.slice(0, at);
}

function encodeName(name: string): string {
  return name.startsWith('@') ? `@${encodeURIComponent(name.slice(1))}` : encodeURIComponent(name);
}

async function readCache(dir: string): Promise<Cache> {
  let text: string;
  try {
    text = await readFile(join(dir, CACHE_FILE), 'utf8');
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return { v: CACHE_VERSION, entries: {} };
    throw new InputError(`cannot read registry cache: ${(err as Error).message}`);
  }
  try {
    const cache = JSON.parse(text) as Cache;
    if (cache.v === CACHE_VERSION && isObject(cache.entries)) return cache;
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
    throw new InputError(`cannot write registry cache: ${(err as Error).message}`);
  }
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
