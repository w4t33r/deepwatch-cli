import { addNpmMalware, askableAtNpmjs, isFromNpmjs, queryNpmMalware } from './advisories/npm.ts';
import { queryOsv } from './advisories/osv.ts';
import { checkContents, isPlain, wantsContentCheck, type ContentTarget } from './content/check.ts';
import { withoutPlaceholders } from './content/placeholder.ts';
import { InputError } from './errors.ts';
import { readFile } from './files.ts';
import type { HttpOptions } from './http.ts';
import { applyAllowlist, type AllowEntry } from './allowlist.ts';
import { loadIntel, type Intel } from './intel/cache.ts';
import { parseLockfile, rejectUnreadable } from './lockfile/index.ts';
import { binSignal, shadowedCommands } from './lockfile/bin.ts';
import { withConfigDependencies } from './lockfile/config-deps.ts';
import { introducedBy, shortestPaths } from './lockfile/introduced.ts';
import { findLines } from './lockfile/locate.ts';
import { committedModules } from './lockfile/committed.ts';
import { allowedRegistries } from './lockfile/registries.ts';
import {
  calledWarning, copiesWarning, otherCopiesWarning, folderWarning, isUrlSignal, lockfileSignals, manifestDeps, onRegistries, projectDeps,
} from './lockfile/tamper.ts';
import { checkConfusion } from './registry/confusion.ts';
import { checkScopeOwners } from './registry/owner.ts';
import { checkPublishedHashes } from './registry/published.ts';
import { checkRegistry, isNamedByNpmjs, settle, tarballUrl } from './registry/registry.ts';
import { hijackSignals } from './registry/signals.ts';
import { typosquatSignal } from './registry/typosquat.ts';
import { buildFindings, bySeriousness, noLongerFailing, unjudged, type FailOn, type Finding } from './score.ts';
import { hijackRank } from './tiers.ts';
import { withoutCredentials } from './text.ts';
import type { Env, LockedPackage, Signal } from './types.ts';
import { VERSION } from './version.ts';

export interface ScanOptions {
  lockfile: string;
  failOn: FailOn;
  cacheDir: string;
  /** KEV/EPSS from the cache only. OSV is still queried. */
  offline?: boolean;
  osvUrl?: string;
  /** A release younger than this counts as fresh. Default 72. */
  cooldownHours?: number;
  /** More registries that lockfile URLs may point to (`--registry`), besides npmjs and .npmrc. */
  registries?: string[];
  /** Accepted risk (`--allowlist`): left out of the verdict, kept in the report. */
  allowlist?: readonly AllowEntry[];
  /** Read the tarballs of recent versions (`--no-content` turns it off). Default true. */
  content?: boolean;
  /** For `npm_config_registry` and `npm_config_userconfig`. Default: process.env. */
  env?: Env;
  kevUrls?: string[];
  epssBaseUrl?: string;
  http?: HttpOptions;
  now?: () => Date;
  /** Told what the scan is doing, for a progress line. */
  onProgress?: (text: string) => void;
}

export interface Report {
  tool: 'deepwatch';
  /** The deepwatch version that made the report. */
  version: string;
  generatedAt: string;
  lockfile: string;
  failOn: FailOn;
  /** True when at least one finding meets --fail-on: the CLI exits with 1. */
  failed: boolean;
  summary: {
    packages: number;
    /** Registry packages sent to OSV. */
    checked: number;
    /** git/file/remote packages: advisories for a registry name do not apply to them. */
    notChecked: number;
    /** Packages with at least one advisory. */
    vulnerable: number;
    /** Packages with at least one registry hijack signal. */
    flagged: number;
    /** Packages with a lockfile problem: a URL that is not what it should be, no integrity, ... */
    lockfileIssues: number;
    /** Packages whose tarball contents were read (recent versions only). */
    contentChecked: number;
    failing: number;
    /** Findings that would fail without the allowlist. */
    allowed: number;
  };
  /** Data freshness; absent when no advisory had a CVE to look up. */
  intel?: {
    kev: { version: string; released: string; fetchedAt: string };
    epss: { scoreDate: string; pastScoreDate?: string; fetchedAt: string };
  };
  warnings: string[];
  findings: Finding[];
}

export async function scan(opts: ScanOptions): Promise<Report> {
  const now = opts.now ?? (() => new Date());
  rejectUnreadable(opts.lockfile);
  const text = await readLockfile(opts.lockfile);
  const read = await withConfigDependencies(opts.lockfile, parseLockfile(opts.lockfile, text));
  const warnings: string[] = [...read.warnings];

  const config = await allowedRegistries(opts.lockfile, read, opts.registries ?? [], opts.env ?? process.env);
  warnings.push(...config.warnings);
  const manifest = await manifestDeps(opts.lockfile, warnings, read.folders, read.installer);
  warnings.push(...(await committedModules(opts.lockfile, read, manifest.workspaces)));
  const { specs, direct, own } = projectDeps(read, manifest);
  const parsed = onRegistries(read, specs, config.registries, config.rules);
  const pkgs = parsed.packages;
  const signals = lockfileSignals(parsed.entries, specs, config.registries, direct, config.rules, own);
  const owners = await checkScopeOwners(parsed.entries, config.rules, { ...(opts.http && { http: opts.http }) });
  for (const [id, found] of owners) signals.set(id, [...(signals.get(id) ?? []), ...found]);
  if ([...signals.values()].flat().some((s) => s.code === 'lockfile-foreign-host')) {
    warnings.push(
      'some packages come from registries deepwatch was not told about; if you use one, pass --registry <url> ' +
        'or name it in your own npm settings: a file of the project is not enough',
    );
  }
  // Offline, and for versions of any age. pnpm and Yarn 1 do not record the commands:
  // there the registry tells, for recent versions (signals.ts).
  for (const e of parsed.entries) {
    const signal = binSignal(shadowedCommands(e.name, e.bin ?? []));
    const id = `${e.name}@${e.version}`;
    const known = signals.get(id) ?? [];
    if (signal && !known.some((s) => s.code === signal.code)) signals.set(id, [...known, signal]);
  }
  // A URL that is not what it should be is not fetched, not even for a HEAD request.
  const untrusted = new Set([...signals].filter(([, list]) => list.some(isUrlSignal)).map(([id]) => id));
  const trusted = (p: { name: string; version: string }) => !untrusted.has(`${p.name}@${p.version}`);

  const registry = pkgs.filter((p) => p.source === 'registry');
  const byId = new Map<string, LockedPackage>();
  const idsByName = new Map<string, string[]>();
  for (const p of registry) {
    const id = `${p.name}@${p.version}`;
    byId.set(id, p);
    idsByName.set(p.name, [...(idsByName.get(p.name) ?? []), id]);
  }
  // Yarn 1 records no roots: package.json's dependencies are looked up by `name@spec`.
  const extraRoots = manifest.pairs.flatMap((p) => [p, { name: p.name, spec: `npm:${p.spec}` }]);
  const other = pkgs.filter((p) => p.source !== 'registry');
  if (other.length > 0) {
    const list = other.map((p) => `${withoutCredentials(`${p.name}@${p.version}`)} (${p.source})`).join(', ');
    warnings.push(`${other.length} package(s) not from the registry were not checked: ${list}`);
  }

  const folders = folderWarning(parsed, manifest);
  if (folders !== undefined) warnings.push(folders);
  const copies = copiesWarning(parsed.entries);
  if (copies !== undefined) warnings.push(copies);
  const otherCopies = otherCopiesWarning(parsed.entries);
  if (otherCopies !== undefined) warnings.push(otherCopies);
  const called = calledWarning(parsed.entries);
  if (called !== undefined) warnings.push(called);

  const cooldownHours = opts.cooldownHours ?? 72;
  const osvOptions = { ...(opts.osvUrl && { baseUrl: opts.osvUrl }), ...(opts.http && { http: opts.http }) };
  const step = opts.onProgress ?? (() => {});
  step(`Looking up ${registry.length} packages`);
  const [fromOsv, facts, confusion] = await Promise.all([
    queryOsv(registry, osvOptions),
    checkRegistry(registry.filter(trusted), {
      cacheDir: opts.cacheDir,
      now: now(),
      cooldownHours,
      onChecked: (done, total) =>
        step(done < total ? `Checking releases on the registry: ${done} of ${total}` : 'Waiting for advisories (OSV)'),
      ...(opts.content === false && { content: false }),
      ...(opts.http && { http: opts.http }),
    }),
    checkConfusion(registry.filter(trusted), {
      cacheDir: opts.cacheDir,
      privateScopes: config.privateScopes,
      ...(opts.http && { http: opts.http }),
    }),
  ]);
  // After the registry check, which tells whether npmjs has a package the lockfile gives no URL for.
  const known = (id: string) => facts.facts.has(id);
  const npmjs = askableAtNpmjs(registry.filter((p) => trusted(p) || isNamedByNpmjs(p)), { ...config, known });
  const npm = await queryNpmMalware(npmjs.ask, opts.http);
  const listed = addNpmMalware(fromOsv, npm);
  if (config.hasMirror) {
    const published = await checkPublishedHashes(parsed.entries.filter((e) => trusted(e) || isNamedByNpmjs(e)), {
      cacheDir: opts.cacheDir,
      // An npmjs URL is public whatever the project's settings say about the name, and the registry check asks for it too.
      isPublic: (e) => isNamedByNpmjs(e) || isFromNpmjs(e, { ...config, known }),
      onChecked: (done, total) => step(`Comparing hashes with npmjs: ${done} of ${total}`),
      ...(opts.http && { http: opts.http }),
    });
    warnings.push(...published.warnings);
    for (const [id, found] of published.signals) {
      // Copies that differ have the signal already.
      const before = signals.get(id) ?? [];
      signals.set(id, [...before, ...found.filter((s) => !before.some((b) => b.code === s.code))]);
    }
  }
  // After both malware sources: either may list a placeholder.
  // Reads a tarball, like the content check: not with that turned off or --offline, not from an untrusted URL.
  const { osv, warnings: placeholders } =
    opts.content === false || opts.offline
      ? { osv: listed, warnings: [] }
      : await withoutPlaceholders(listed, registry.filter(trusted), { ...(opts.http && { http: opts.http }), entries: parsed.entries });
  warnings.push(...facts.warnings, ...confusion.warnings, ...npmjs.warnings, ...npm.warnings, ...placeholders);
  for (const [id, found] of confusion.signals) signals.set(id, [...(signals.get(id) ?? []), ...found]);
  const targets: Array<ContentTarget & { rank: number[] }> = [];
  for (const [id, f] of facts.facts) {
    const found: Signal[] = hijackSignals(settle(f, listed.byPackage.has(id)), now(), cooldownHours);
    // The lockfile may have told already that it installs a command over a known one.
    const known = signals.get(id) ?? [];
    const fresh = found.filter((s) => s.code !== 'bin-shadows-command' || !known.some((k) => k.code === s.code));
    if (fresh.length > 0) signals.set(id, [...known, ...fresh]);
    const pkg = byId.get(id);
    if (pkg && wantsContentCheck(f)) {
      targets.push({ pkg, tarball: tarballUrl(pkg), facts: f, plain: isPlain(f, found), rank: hijackRank(found) });
    }
  }

  // Typosquats among the names the project chose, and the names a release newly added.
  const added = [...facts.facts.values()].flatMap((f) =>
    f.previous ? (f.current?.dependencies ?? []).filter((d) => !f.previous?.dependencies?.includes(d)) : [],
  );
  for (const name of new Set([...parsed.directNames, ...manifest.names, ...added])) {
    const squat = typosquatSignal(name);
    if (!squat) continue;
    for (const id of idsByName.get(name) ?? []) {
      signals.set(id, [...(signals.get(id) ?? []), squat]);
    }
  }

  let contentChecked = 0;
  if (opts.content !== false && targets.length > 0) {
    step(`Reading ${targets.length} recent tarball(s)`);
    // The most suspicious first, among those as near to the project (takeTurns in check.ts).
    targets.sort((a, b) => bySeriousness(a.rank, b.rank) || (a.pkg.name < b.pkg.name ? -1 : 1));
    const chains = shortestPaths(parsed, targets.map((t) => `${t.pkg.name}@${t.pkg.version}`), extraRoots);
    for (const t of targets) {
      const chain = chains.get(`${t.pkg.name}@${t.pkg.version}`);
      if (!chain) continue;
      t.distance = chain.length;
      t.via = chain[0] as string;
    }
    const contents = await checkContents(targets, {
      cacheDir: opts.cacheDir,
      cooldownHours,
      onRead: (done, total) => step(`Reading recent tarballs: ${done} of ${total}`),
      ...(opts.http && { http: opts.http }),
    });
    warnings.push(...contents.warnings);
    contentChecked = contents.checked.length;
    for (const [id, found] of contents.signals) signals.set(id, [...(signals.get(id) ?? []), ...found]);
  }

  const cves = new Set([...osv.advisories.values()].flatMap((a) => a.cves));
  let intel: Intel | undefined;
  if (cves.size > 0) {
    step('Loading exploit data (CISA KEV, EPSS)');
    intel = await loadIntel(cves, {
      cacheDir: opts.cacheDir,
      ...(opts.offline && { offline: true }),
      ...(opts.kevUrls && { kevUrls: opts.kevUrls }),
      ...(opts.epssBaseUrl && { epssBaseUrl: opts.epssBaseUrl }),
      ...(opts.http && { http: opts.http }),
      now,
    });
    warnings.push(...intel.warnings);
  }

  // Every package: a tampered entry may not look like a registry package at all.
  const findings = buildFindings(pkgs, osv.byPackage, osv.advisories, intel, opts.failOn, signals);
  const failingAtFirst = findings.filter((f) => f.failing);
  if (opts.allowlist) warnings.push(...applyAllowlist(findings, opts.allowlist, opts.failOn, now()));
  warnings.push(...unjudged(findings, opts.failOn), ...noLongerFailing(findings, opts.failOn));
  const lines = findLines(text, findings.map((f) => ({ path: f.paths[0], urls: f.signals.flatMap((s) => s.url ?? []) })));
  const via = introducedBy(parsed, findings.map((f) => `${f.name}@${f.version}`), extraRoots);
  const paths = shortestPaths(parsed, findings.filter((f) => f.failing).map((f) => `${f.name}@${f.version}`), extraRoots);
  for (const [i, f] of findings.entries()) {
    const direct = via.get(`${f.name}@${f.version}`);
    if (direct) {
      f.introducedBy = direct.names;
      f.introducedByCount = direct.count;
    }
    const path = paths.get(`${f.name}@${f.version}`);
    if (path) f.introducedPath = path;
    const previous = facts.facts.get(`${f.name}@${f.version}`)?.previous?.version;
    if (previous !== undefined) f.previous = previous;
    const line = lines[i];
    if (line !== undefined) f.line = line;
  }
  const failing = findings.filter((f) => f.failing).length;
  const report: Report = {
    tool: 'deepwatch',
    version: VERSION,
    generatedAt: now().toISOString(),
    lockfile: opts.lockfile,
    failOn: opts.failOn,
    failed: failing > 0,
    summary: {
      packages: pkgs.length,
      checked: registry.length,
      notChecked: other.length,
      vulnerable: findings.filter((f) => f.advisories.length > 0).length,
      flagged: findings.filter((f) => f.signals.some((s) => !s.code.startsWith('lockfile-'))).length,
      lockfileIssues: findings.filter((f) => f.signals.some((s) => s.code.startsWith('lockfile-'))).length,
      contentChecked,
      failing,
      allowed: failingAtFirst.filter((f) => !f.failing).length,
    },
    warnings,
    findings,
  };
  if (intel) {
    report.intel = {
      kev: { version: intel.kev.version, released: intel.kev.released, fetchedAt: intel.fetchedAt.kev },
      epss: {
        scoreDate: intel.epss.scoreDate,
        ...(intel.epssPast && { pastScoreDate: intel.epssPast.scoreDate }),
        fetchedAt: intel.fetchedAt.epss,
      },
    };
  }
  return report;
}

async function readLockfile(path: string): Promise<string> {
  try {
    return await readFile(path, 'utf8');
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    throw new InputError(
      code === 'ENOENT' ? `lockfile not found: ${path}` : `cannot read ${path}: ${(err as Error).message}`,
    );
  }
}

