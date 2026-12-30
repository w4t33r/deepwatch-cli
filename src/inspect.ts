import { ACTION_LABELS, ACTION_MEANING, actionFor } from './actions.ts';
import { applyAllowlist, type AllowEntry } from './allowlist.ts';
import { addNpmMalware, askableAtNpmjs, isFromNpmjs, queryNpmMalware } from './advisories/npm.ts';
import { queryOsv } from './advisories/osv.ts';
import { checkContents, isPlain, wantsContentCheck } from './content/check.ts';
import { withoutPlaceholders } from './content/placeholder.ts';
import { paint } from './color.ts';
import { InputError, ServiceError } from './errors.ts';
import { readFile } from './files.ts';
import type { HttpOptions } from './http.ts';
import { loadIntel, type Intel } from './intel/cache.ts';
import { parseLockfile, rejectUnreadable } from './lockfile/index.ts';
import { splitNameSpec, webUrl } from './lockfile/spec.ts';
import { withConfigDependencies } from './lockfile/config-deps.ts';
import { binSignal, shadowedCommands } from './lockfile/bin.ts';
import type { Entry } from './lockfile/collect.ts';
import { committedModules } from './lockfile/committed.ts';
import { allowedRegistries, registryOfUser } from './lockfile/registries.ts';
import {
  calledWarning, copiesWarning, isUrlSignal, lockfileSignals, manifestDeps, normalizeBase, NPMJS_HOST, onRegistries, otherCopiesWarning, projectDeps, scopeOf,
} from './lockfile/tamper.ts';
import { checkConfusion } from './registry/confusion.ts';
import { checkScopeOwners } from './registry/owner.ts';
import { checkPublishedHashes } from './registry/published.ts';
import {
  asScanned,
  isNamedByNpmjs,
  latestVersion,
  lookup,
  nearbyVersions,
  packageExists,
  settle,
  shadowsOf,
  type PackageDocs,
  type ProvenanceSource,
  type RegistryFacts,
} from './registry/registry.ts';
import { hijackSignals } from './registry/signals.ts';
import { typosquatSignal } from './registry/typosquat.ts';
import { advisoryUrl, allowedText, badge, ratingText, signalText } from './report.ts';
import { renderAction, verdictLines, widthOf, type Style } from './terminal.ts';
import { buildFindings, noLongerFailing, unjudged, type FailOn, type Finding } from './score.ts';
import { clean, shellQuote } from './text.ts';
import { CONTENT_CODES, hijackText } from './tiers.ts';
import type { Env, LockedPackage, Signal } from './types.ts';
import { VERSION } from './version.ts';

/**
 * `deepwatch inspect <name[@version]>`: everything deepwatch can tell about one package
 * version, for deciding whether it was hijacked. The registry part has no age limits
 * (unlike a scan), but the hijack signals and the verdict are the ones a scan would give.
 */

export interface InspectOptions {
  /** `name@version`, e.g. `lodash@4.17.21` or `@scope/name@1.0.0`; `name` and `name@latest` for the latest version. */
  spec: string;
  failOn: FailOn;
  cacheDir: string;
  cooldownHours?: number;
  /**
   * The registry to ask. Default: the one that the user's npm settings give for the package's
   * scope or, without a version, for every package; else npmjs.
   */
  registry?: string;
  /** Registries that count as yours besides `registry`, as `--registry` of a scan. */
  registries?: readonly string[];
  /** Show this package's entries in a lockfile, and check them for tampering. */
  lockfile?: string;
  /** Accepted risk (`--allowlist`), as in a scan: only the entries for this version matter. */
  allowlist?: readonly AllowEntry[];
  /** Read the tarball when a scan would (`--no-content` turns it off). Default true. */
  content?: boolean;
  offline?: boolean;
  osvUrl?: string;
  kevUrls?: string[];
  epssBaseUrl?: string;
  http?: HttpOptions;
  now?: () => Date;
  env?: Env;
}

export interface Dependency {
  name: string;
  range: string;
}

export interface DependencyChanges {
  added: Dependency[];
  removed: Dependency[];
  changed: Array<{ name: string; from: string; to: string }>;
}

export interface Inspection {
  tool: 'deepwatch';
  version: string;
  generatedAt: string;
  package: { name: string; version: string; registry: string; tarball: string; page?: string };
  registry: {
    /** What the registry says about this version. */
    status: 'published' | 'removed' | 'unknown-package' | 'no-access' | 'not-found';
    uploadedAt?: string;
    publishedAt?: string;
    previous?: {
      version: string;
      publishedAt?: string;
      /** It came out within the cooldown before this version, which is judged as a first release as well. */
      recent?: boolean;
    };
    /** The only earlier version, which just reserves the name: this one is judged as a first release. */
    nameOnly?: string;
    /** Other versions published within 24 hours of this one: a takeover often publishes several. */
    nearby: Array<{ version: string; publishedAt: string }>;
    deprecated?: string;
    files?: { count?: number; bytes?: number; previousCount?: number; previousBytes?: number };
    installScripts: Record<string, string>;
    previousInstallScripts?: Record<string, string>;
    dependencies: DependencyChanges;
    provenance: {
      current: boolean;
      previous?: boolean;
      currentSource?: ProvenanceSource;
      previousSource?: ProvenanceSource;
    };
    /** No earlier version was published by this npm account (the account's name is not kept). */
    firstByPublisher?: boolean;
    /** The previous version was published by CI (trusted publishing), this one was not. */
    leftTrustedPublisher?: boolean;
    /** Days from the package's first version to this one. */
    packageDays?: number;
  };
  lockfile?: {
    path: string;
    copies: Array<{ path: string; resolved?: string; integrity?: string; dev: boolean; optional: boolean }>;
    signals: Signal[];
  };
  /** Whether the tarball was read; its signals are in `finding`. */
  contents: { checked: boolean; note?: string };
  /** Signals and advisories as a scan would report them; absent when nothing was found. */
  finding?: Finding;
  failOn: FailOn;
  failed: boolean;
  warnings: string[];
}

const NPMJS = 'https://registry.npmjs.org';

export async function inspect(opts: InspectOptions): Promise<Inspection> {
  const now = opts.now ?? (() => new Date());
  const { name, version: exact } = parseSpec(opts.spec);
  const env = opts.env ?? process.env;
  const users = opts.registry === undefined ? await registryOfUser(name, env, opts.lockfile) : undefined;
  // Without a version the question is what an install would take, so it goes where an install would ask.
  if (exact === undefined && users?.problem !== undefined) {
    throw new InputError(`${users.problem}; deepwatch cannot tell where ${name} comes from: pass --registry <url>`);
  }
  // With one, it is npmjs's package that is judged, also where the user has a mirror of it; not for a scope of the user's.
  const isAsked = exact === undefined || users?.isForScope === true;
  const registry = normalizeBase(opts.registry ?? (isAsked && users ? users.base : NPMJS));
  if (registry === undefined) throw new InputError(`--registry must be an http(s) URL`);
  const base = registry.replace(/\/$/, '');
  // Nobody named this registry on the command line, so a warning could be taken for a pass.
  const isOfSettings = opts.registry === undefined && base !== NPMJS;
  const version = exact ?? (await latestVersion(name, base, opts.http).catch((err: unknown) => {
    throw isOfSettings && err instanceof ServiceError && (err.status === 401 || err.status === 403) ? refused(name, base) : err;
  }));
  const id = `${name}@${version}`;
  const cooldownHours = opts.cooldownHours ?? 72;
  const warnings: string[] = [];
  const asked = base === NPMJS ? 'npmjs' : clean(new URL(base).host, 90);
  if (users?.problem !== undefined) {
    warnings.push(`${users.problem}: an install may take ${name} from elsewhere, and this looked at ${asked}. To look at another registry, pass --registry <url>`);
  } else if (users && !isAsked && normalizeBase(users.base) !== normalizeBase(NPMJS)) {
    warnings.push(`your npm settings take ${name} from ${clean(new URL(users.base).host, 90)}, and this looked at npmjs: --registry <url> asks yours`);
  }
  const pkg: LockedPackage = {
    name,
    version,
    source: 'registry',
    paths: [],
    dev: false,
    optional: false,
    hasInstallScript: false,
    resolved: `${base}/${name}/-/${name.slice(name.lastIndexOf('/') + 1)}-${version}.tgz`,
  };

  // The lockfile is only read, never fetched from: a tampered URL there is not requested.
  const own = opts.registries ?? (opts.registry === undefined ? [] : [opts.registry]);
  const lock = opts.lockfile
    ? await lockfileView(opts.lockfile, id, own, env, warnings, opts.http)
    : undefined;
  if (lock?.pkg) {
    Object.assign(pkg, { paths: lock.pkg.paths, dev: lock.pkg.dev, optional: lock.pkg.optional });
    if (lock.pkg.integrity) pkg.integrity = lock.pkg.integrity;
  }

  const http = opts.http && { http: opts.http };
  const registryOpts = { cacheDir: opts.cacheDir, now: now(), cooldownHours, ...(opts.content === false && { content: false }), ...http };
  // As the lockfile records it, unless that URL is not to be trusted. Only npmjs is asked.
  // Without a URL there, a registry from the user's settings is not one that the lockfile names.
  const isLocked = lock?.pkg?.resolved === undefined ? isOfSettings : !lock.signals.some(isUrlSignal);
  const locked = lock?.pkg && isLocked ? lock.pkg : pkg;
  // With a lockfile, those that a scan of it knows.
  const privateScopes = lock?.privateScopes ?? (users?.isForScope ? [scopeOf(name) as string] : []);
  const [fromOsv, found, confusion] = await Promise.all([
    queryOsv([{ name, version }], { ...(opts.osvUrl && { baseUrl: opts.osvUrl }), ...http }),
    lookupSafely(pkg, { ...registryOpts, deep: true }),
    checkConfusion([locked], { cacheDir: opts.cacheDir, privateScopes, ...http }),
  ]);
  if (found.facts === 'no-access' && isOfSettings) throw refused(name, base);
  const raw = typeof found.facts === 'object' ? found.facts : undefined;
  // Asked when a scan of this lockfile would ask, and warned about when it would warn.
  const rules = {
    privateScopes,
    privateDefault: (lock?.privateDefault ?? false) || base !== NPMJS,
    known: () => raw !== undefined && raw.neverPublished !== 'package',
  };
  const isAskable = !lock?.signals.some(isUrlSignal) || (lock.pkg !== undefined && isNamedByNpmjs(lock.pkg));
  const npmjs = askableAtNpmjs(isAskable ? [lock?.pkg ?? pkg] : [], rules);
  const npm = await queryNpmMalware(npmjs.ask, opts.http);
  const listed = addNpmMalware(fromOsv, npm);
  if (lock?.hasMirror && isAskable) {
    const published = await checkPublishedHashes(lock.entries, {
      cacheDir: opts.cacheDir, isPublic: (e) => isNamedByNpmjs(e) || isFromNpmjs(e, rules), ...http,
    });
    warnings.push(...published.warnings);
    const { signals } = lock;
    signals.push(...(published.signals.get(id) ?? []).filter((s) => !signals.some((b) => b.code === s.code)));
  }
  // As a scan does, after both malware sources.
  const { osv, warnings: placeholders } =
    opts.content === false || opts.offline || lock?.signals.some(isUrlSignal)
      ? { osv: listed, warnings: [] }
      : await withoutPlaceholders(listed, [locked], { ...http, ...(lock?.entries.length && { entries: lock.entries }) });
  warnings.push(...confusion.warnings, ...npmjs.warnings, ...npm.warnings, ...placeholders);
  const facts = raw && settle(raw, listed.byPackage.has(id));
  // The registry asked here is not the one that the lockfile takes the package from.
  const from = lock?.pkg?.resolved === undefined ? undefined : hostOf(lock.pkg.resolved);
  const elsewhere = from !== undefined && from !== hostOf(base) ? from : undefined;
  let status: Inspection['registry']['status'] = facts?.removed
    ? 'removed'
    : facts && !facts.neverPublished
      ? 'published'
      : 'not-found';
  if (found.facts === 'no-access') status = 'no-access';
  if ((status === 'removed' || status === 'not-found') && !(await packageExists(name, registryOpts, base))) {
    status = 'unknown-package';
  }
  // A version in a lockfile is not a typing mistake here: it is judged as a scan judges it.
  // A scan only warns about an unknown package when the lockfile names no registry.
  const judged = elsewhere === undefined && (facts?.neverPublished === 'package' ? from !== undefined : lock?.pkg !== undefined);
  if (elsewhere !== undefined) {
    // `--registry` also makes it trusted: no such advice about a URL that is not what it should be.
    const advice = lock?.signals.some(isUrlSignal)
      ? ''
      : `. If this is your registry, ask it with --registry ${shellQuote(`https://${elsewhere}`)}`;
    warnings.push(`the lockfile takes ${id} from ${clean(elsewhere, 90)}, so what ${base} says about it is not judged${advice}`);
  }
  if (status === 'unknown-package') {
    if (osv.advisories.size === 0 && !lock?.pkg) throw new InputError(`${base} has no package named ${name}, and OSV knows none`);
    warnings.push(`${base} has no package named ${name}`);
  }
  if (status === 'not-found' && facts?.neverPublished && !lock?.pkg) {
    throw new InputError(`${name} has no version ${version}, and ${base} has no record that it ever had`);
  }
  if (status === 'no-access') warnings.push(`${base} refused access to ${name}`);
  if (status === 'not-found') warnings.push(`${base} has ${name}, but not version ${version}`);

  const cves = new Set([...osv.advisories.values()].flatMap((a) => a.cves));
  let intel: Intel | undefined;
  if (cves.size > 0) {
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

  const unlisted = facts?.neverPublished === 'package' && !judged;
  const scanned = facts && elsewhere === undefined && !unlisted ? asScanned(facts, now(), cooldownHours) : undefined;
  const registrySignals = scanned ? hijackSignals(scanned, now(), cooldownHours) : [];
  // At any age, as a scan does from the lockfile.
  const bin = binSignal(
    elsewhere === undefined
      ? shadowsOf(name, found.docs?.versions[version])
      : shadowedCommands(name, (lock?.entries ?? []).flatMap((e) => e.bin ?? [])),
  );
  // A scan checks the names the project chose: here the one asked about, unless the
  // lockfile says it only came in through another package.
  const squat = lock?.pkg && !lock.direct.has(name) ? undefined : typosquatSignal(name);
  const signals: Signal[] = [
    ...(lock?.signals ?? []),
    ...(bin ? [bin] : []),
    ...(confusion.signals.get(id) ?? []),
    ...registrySignals.filter((s) => s.code !== 'bin-shadows-command'),
    ...(squat ? [squat] : []),
  ];
  // The same rule as a scan, so the verdict stays the same; a tampered lockfile URL is never fetched.
  let contents: Inspection['contents'] = { checked: false, note: 'turned off (--no-content)' };
  if (opts.content !== false) {
    if (scanned && wantsContentCheck(scanned)) {
      const target = { pkg, tarball: pkg.resolved as string, facts: scanned, plain: isPlain(scanned, registrySignals) };
      const found = await checkContents([target], {
        cacheDir: opts.cacheDir,
        cooldownHours,
        ...http,
      });
      warnings.push(...found.warnings);
      signals.push(...(found.signals.get(id) ?? []));
      contents = found.checked.length > 0 ? { checked: true } : { checked: false, note: 'could not be read' };
    } else {
      contents = { checked: false, note: 'not read: only versions uploaded within 30 days are' };
    }
  }
  const [finding] = buildFindings([pkg], osv.byPackage, osv.advisories, intel, opts.failOn, new Map([[id, signals]]));
  if (opts.allowlist) {
    const own = opts.allowlist.filter((e) => e.package === id);
    warnings.push(...applyAllowlist(finding ? [finding] : [], own, opts.failOn, now()));
  }
  if (finding) warnings.push(...unjudged([finding], opts.failOn), ...noLongerFailing([finding], opts.failOn));
  if (finding && scanned && facts?.previous) finding.previous = facts.previous.version;

  return {
    tool: 'deepwatch',
    version: VERSION,
    generatedAt: now().toISOString(),
    package: {
      name,
      version,
      registry: base,
      tarball: pkg.resolved as string,
      ...(base === NPMJS && { page: `https://www.npmjs.com/package/${name}/v/${encodeURIComponent(version)}` }),
    },
    registry: registryView(status, version, facts, found.docs),
    ...(lock && { lockfile: { path: opts.lockfile as string, copies: lock.copies, signals: lock.signals } }),
    contents,
    ...(finding && { finding }),
    failOn: opts.failOn,
    failed: finding?.failing ?? false,
    warnings,
  };
}

function refused(name: string, base: string): ServiceError {
  return new ServiceError(
    `${clean(new URL(base).host, 90)}, the registry in your npm settings, refused access to ${name}: deepwatch sends no credentials. ` +
      `If the package is from npmjs, pass --registry ${NPMJS}`,
  );
}

/** The host of an http(s) URL; npmjs has several names. */
function hostOf(url: string): string | undefined {
  const parsed = webUrl(url);
  if (parsed === undefined) return undefined;
  return NPMJS_HOST.test(parsed.host) ? new URL(NPMJS).host : parsed.host;
}

/** `name@version` with an exact version, or `name` and `name@latest`, which have none; anything else is an InputError. */
export function parseSpec(spec: string): { name: string; version?: string } {
  const text = spec.trim();
  const usage = `inspect takes one package as name@version, e.g. lodash@4.17.21, or its name for the latest version, got "${clean(spec, 80)}"`;
  const { name, spec: version } = splitNameSpec(text) ?? { name: text, spec: 'latest' };
  const validName = /^(@[a-z0-9][\w.~-]*\/)?[a-z0-9_~-][\w.~-]*$/i.test(name);
  const exactVersion = /^\d+\.\d+\.\d+([-+][0-9A-Za-z.+-]+)?$/.test(version);
  if (!validName || (!exactVersion && version !== 'latest')) throw new InputError(usage);
  if (!exactVersion) return { name };
  return { name, version };
}

async function lookupSafely(pkg: LockedPackage, opts: Parameters<typeof lookup>[2]): ReturnType<typeof lookup> {
  try {
    return await lookup(pkg, pkg.resolved as string, opts);
  } catch (err) {
    // The tarball answered, but the packument did not: report it like a scan does.
    if (err instanceof ServiceError && err.status !== undefined && err.status < 500) {
      return { facts: err.status === 401 || err.status === 403 ? 'no-access' : 'not-found' };
    }
    throw err;
  }
}

async function lockfileView(
  path: string,
  id: string,
  registries: readonly string[],
  env: Env,
  warnings: string[],
  http: HttpOptions | undefined,
) {
  rejectUnreadable(path);
  let text: string;
  try {
    text = await readFile(path, 'utf8');
  } catch (err) {
    throw new InputError(`cannot read ${path}: ${(err as Error).message}`);
  }
  const read = await withConfigDependencies(path, parseLockfile(path, text));
  warnings.push(...read.warnings);
  const config = await allowedRegistries(path, read, registries, env);
  warnings.push(...config.warnings);
  const manifest = await manifestDeps(path, warnings, read.folders, read.installer);
  warnings.push(...(await committedModules(path, read, manifest.workspaces)));
  const { specs, direct, own } = projectDeps(read, manifest);
  const parsed = onRegistries(read, specs, config.registries, config.rules);
  // Also by what the lockfile calls it: its URL then installs something else, or another version.
  const isCalled = (e: Entry) => e.called !== undefined && `${e.called.name}@${e.called.version}` === id;
  const entries = parsed.entries.filter((e) => `${e.name}@${e.version}` === id || isCalled(e));
  if (entries.length === 0) warnings.push(`${id} is not in ${path}`);
  const several = copiesWarning(entries);
  if (several !== undefined) warnings.push(several);
  const others = otherCopiesWarning(entries);
  if (others !== undefined) warnings.push(others);
  const called = calledWarning(entries);
  if (called !== undefined) warnings.push(called);
  const signals = lockfileSignals(parsed.entries, specs, config.registries, direct, config.rules, own);
  const ids = new Set([id, ...entries.map((e) => `${e.name}@${e.version}`)]);
  const owners = await checkScopeOwners(entries, config.rules, { ...(http && { http }) });
  return {
    pkg: parsed.packages.find((p) => `${p.name}@${p.version}` === id),
    entries,
    copies: entries.map((e) => ({
      path: e.path,
      ...(e.resolved !== undefined && { resolved: e.resolved }),
      ...(e.integrity !== undefined && { integrity: e.integrity }),
      dev: e.dev,
      optional: e.optional,
    })),
    direct: new Set([...parsed.directNames, ...manifest.names]),
    privateScopes: config.privateScopes,
    privateDefault: config.privateDefault,
    hasMirror: config.hasMirror,
    // Signals need the whole lockfile: whether integrity is recorded is judged across it.
    signals: [
      ...[...ids].flatMap((one) => signals.get(one) ?? []),
      ...(owners.get(id) ?? []),
    ],
  };
}

function registryView(
  status: Inspection['registry']['status'],
  version: string,
  facts: RegistryFacts | undefined,
  docs: PackageDocs | undefined,
): Inspection['registry'] {
  const view: Inspection['registry'] = {
    status,
    nearby: [],
    installScripts: docs?.scripts.current ?? {},
    dependencies: { added: [], removed: [], changed: [] },
    provenance: { current: facts?.current?.provenance ?? false },
  };
  if (!facts || !docs) return facts?.uploadedAt ? { ...view, uploadedAt: facts.uploadedAt } : view;
  const prev = facts.previous?.version;
  const time = isObject(docs.full) && isObject(docs.full['time']) ? docs.full['time'] : {};
  if (facts.uploadedAt) view.uploadedAt = facts.uploadedAt;
  if (facts.publishedAt) view.publishedAt = facts.publishedAt;
  if (prev) {
    const at = time[prev];
    view.previous = { version: prev, ...(typeof at === 'string' && { publishedAt: at }), ...(facts.unsettled && { recent: true }) };
  }
  if (facts.publishedAt) view.nearby = nearbyVersions(time, version);
  const raw = (v: string | undefined) => (v !== undefined && isObject(docs.versions[v]) ? docs.versions[v] : {});
  const current = raw(version);
  if (typeof current['deprecated'] === 'string') view.deprecated = current['deprecated'];
  const dist = (r: Record<string, unknown>) => (isObject(r['dist']) ? r['dist'] : {});
  const num = (value: unknown) => (typeof value === 'number' ? value : undefined);
  const files = {
    count: num(dist(current)['fileCount']),
    bytes: num(dist(current)['unpackedSize']),
    previousCount: num(dist(raw(prev))['fileCount']),
    previousBytes: num(dist(raw(prev))['unpackedSize']),
  };
  view.files = Object.fromEntries(Object.entries(files).filter(([, v]) => v !== undefined));
  if (facts.nameOnly !== undefined) view.nameOnly = facts.nameOnly;
  if (docs.scripts.previous) view.previousInstallScripts = docs.scripts.previous;
  if (prev) view.dependencies = diffDependencies(dependencies(raw(prev)), dependencies(current));
  view.provenance = {
    current: facts.current?.provenance ?? false,
    ...(facts.previous && { previous: facts.previous.provenance }),
    ...(facts.current?.provenanceSource && { currentSource: facts.current.provenanceSource }),
    ...(facts.previous?.provenanceSource && { previousSource: facts.previous.provenanceSource }),
  };
  if (facts.newPublisher) view.firstByPublisher = true;
  if (facts.leftTrustedPublisher) view.leftTrustedPublisher = true;
  if (facts.packageDays !== undefined) view.packageDays = facts.packageDays;
  return view;
}

function dependencies(raw: Record<string, unknown>): Map<string, string> {
  const out = new Map<string, string>();
  for (const field of ['dependencies', 'optionalDependencies']) {
    const deps = raw[field];
    if (!isObject(deps)) continue;
    for (const [name, range] of Object.entries(deps)) out.set(name, String(range));
  }
  return out;
}

function diffDependencies(before: Map<string, string>, after: Map<string, string>): DependencyChanges {
  const added = [...after].filter(([n]) => !before.has(n)).map(([name, range]) => ({ name, range }));
  const removed = [...before].filter(([n]) => !after.has(n)).map(([name, range]) => ({ name, range }));
  const changed = [...after]
    .filter(([n, r]) => before.has(n) && before.get(n) !== r)
    .map(([name, to]) => ({ name, from: before.get(name) as string, to }));
  return { added, removed, changed };
}

/** The inspection as text, in sections; every string from outside is made safe to print. */
export function renderInspection(i: Inspection, style: Style = {}): string {
  const c = paint(style.color ?? false);
  const r = i.registry;
  const out: string[] = [
    c.bold(clean(`${i.package.name}@${i.package.version}`)),
    ...row('page', i.package.page ?? i.package.tarball),
  ];

  out.push('', c.bold('Registry'));
  const status: Record<Inspection['registry']['status'], string> = {
    published: 'published',
    removed: 'removed from the registry (npm removes malware this way)',
    'unknown-package': 'no package of this name on the registry',
    'no-access': 'the registry refused access',
    'not-found': 'the registry has the package, but not this version',
  };
  if (r.status !== 'published') out.push(...row('status', status[r.status]));
  if (r.publishedAt ?? r.uploadedAt) {
    const at = (r.publishedAt ?? r.uploadedAt) as string;
    out.push(...row(r.publishedAt ? 'published' : 'uploaded', `${when(at)}, ${age(at, i.generatedAt)} ago`));
  }
  if (r.nameOnly !== undefined) {
    out.push(...row('previous', `none: compared as a first release, ${r.nameOnly} only reserves the name`));
  }
  if (r.previous) {
    const at = r.previous.publishedAt ? `, ${when(r.previous.publishedAt)}` : '';
    const recent = r.previous.recent ? '; as recent as this one, so judged as a first release too' : '';
    out.push(...row('previous', `${r.previous.version}${at}${recent}`));
  }
  if (r.publishedAt) {
    const nearby = r.nearby.map((n) => `${n.version} (${when(n.publishedAt)})`).join(', ');
    const text = r.nearby.length === 0
      ? 'no other version within 24 h'
      : `${r.nearby.length} other version(s) within 24 h: ${nearby}`;
    out.push(...row('nearby', text));
  }
  if (r.deprecated) out.push(...row('deprecated', r.deprecated));
  if (r.files && (r.files.bytes !== undefined || r.files.count !== undefined)) {
    const size = (bytes?: number, count?: number) =>
      [bytes !== undefined ? bytesText(bytes) : undefined, count !== undefined ? `${count} files` : undefined]
        .filter(Boolean)
        .join(' in ');
    const before = r.previous && (r.files.previousBytes !== undefined || r.files.previousCount !== undefined)
      ? ` (${r.previous.version}: ${size(r.files.previousBytes, r.files.previousCount)})`
      : '';
    out.push(...row('size', `${size(r.files.bytes, r.files.count)}${before}`));
  }
  if (r.status === 'published') {
    const scripts = Object.entries(r.installScripts).map(([hook, cmd]) => `${hook}: ${cmd}`);
    out.push(...row('scripts', scripts.length > 0 ? scripts : ['no install script']));
    if (r.previous && r.previousInstallScripts) {
      const before = Object.entries(r.previousInstallScripts).map(([hook, cmd]) => `${hook}: ${cmd}`);
      out.push(...row(`(${r.previous.version})`, before));
    }
    if (r.previous) {
      const d = r.dependencies;
      const changes = [
        ...d.added.map((x) => `+ ${x.name} ${x.range}`),
        ...d.removed.map((x) => `- ${x.name} ${x.range}`),
        ...d.changed.map((x) => `~ ${x.name} ${x.from} -> ${x.to}`),
      ];
      out.push(...row('dependencies', changes.length > 0 ? changes : [`no change since ${r.previous.version}`]));
    }
    const source = (has: boolean | undefined, s: ProvenanceSource | undefined) =>
      !has ? 'none' : s ? `${s.repository} (${s.workflow})` : 'yes (source unreadable)';
    const before = r.previous
      ? `; ${r.previous.version}: ${source(r.provenance.previous, r.provenance.previousSource)}`
      : '';
    out.push(...row('provenance', `${source(r.provenance.current, r.provenance.currentSource)}${before}`));
    out.push(
      ...row(
        'publisher',
        [
          r.firstByPublisher ? 'first release by this npm account' : 'no sign of a new npm account',
          ...(r.leftTrustedPublisher ? ['with a personal token, while CI published the previous version'] : []),
        ].join(', '),
      ),
    );
  }

  out.push('', c.bold('Advisories'));
  const advisories = i.finding?.advisories ?? [];
  if (advisories.length === 0) out.push('  none known to OSV');
  for (const a of advisories) {
    const head = `${a.id}${a.malicious ? ' MALWARE' : ''}`;
    out.push(`  ${clean(head)}: ${clean(a.summary ?? '', 100)}`);
    out.push(`    ${clean(advisoryUrl(a))}`);
    if (!a.malicious || a.source !== undefined) out.push(`    ${clean(ratingText(a))}`);
  }

  out.push('', c.bold('Contents'));
  if (!i.contents.checked) out.push(`  ${i.contents.note ?? 'not read'}`);
  else {
    const found = (i.finding?.signals ?? []).filter((s) => CONTENT_CODES.has(s.code));
    out.push(...(found.length > 0
      ? found.map((s) => `  ${clean(signalText(s), 220)}`)
      : ['  no new capability in install-time code, no new executable or obfuscated file']));
  }

  if (i.lockfile) {
    out.push('', `${c.bold('Lockfile')} ${clean(i.lockfile.path)}`);
    if (i.lockfile.copies.length === 0) out.push('  not in this lockfile');
    for (const copy of i.lockfile.copies) {
      const flags = [copy.dev ? 'dev' : '', copy.optional ? 'optional' : ''].filter(Boolean).join(', ');
      out.push(`  ${clean(copy.path, 100)}${flags ? ` (${flags})` : ''}`);
      out.push(`    ${clean(copy.resolved ?? 'no URL recorded', 140)}`);
      out.push(`    ${clean(copy.integrity ?? 'no integrity hash', 140)}`);
    }
  }

  out.push('', `${c.bold('Hijack signals')}${i.finding?.hijack ? `  ${hijackText(i.finding.hijack, i.finding.signals)}` : ''}`);
  const why = i.finding?.signals ?? [];
  out.push(...(why.length > 0 ? why.map((s) => `  ${clean(signalText(s))}`) : ['  no signal of a takeover']));
  for (const text of i.finding ? allowedText(i.finding) : []) out.push(`  ${text}`);
  if (i.finding?.failing) {
    const action = actionFor(i.finding, { lockfile: i.lockfile?.path ?? 'package-lock.json', failOn: i.failOn, generatedAt: i.generatedAt });
    const color = action.kind === 'hijack' || action.kind === 'advisory' ? c.yellow : c.red;
    out.push(
      '',
      `${color(c.bold(`✖ ${ACTION_LABELS[action.kind]}`))}  ${ACTION_MEANING[action.kind]}`,
      '',
      ...renderAction(action, { c, width: widthOf(style) }),
    );
  }
  const id = clean(`${i.package.name}@${i.package.version}`);
  const verdict = `${id} ${i.failed ? 'blocks an install' : 'does not block an install'}${i.finding ? ` (${badge(i.finding)})` : ''}`;
  out.push('', ...verdictLines(i, verdict, c, widthOf(style)));
  return `${out.join('\n')}\n`;
}

/** The verdict on one line: stderr with `--json -`. */
export function inspectSummary(i: Inspection, color = false): string {
  const c = paint(color);
  const verdict = i.failed ? c.bold(c.red('FAIL')) : c.green('PASS');
  const pkg = clean(`${i.package.name}@${i.package.version}`);
  return `${pkg}: ${i.finding ? badge(i.finding) : 'nothing found'}, at --fail-on ${i.failOn}: ${verdict}`;
}

function row(label: string, value: string | readonly string[]): string[] {
  const items = typeof value === 'string' ? [value] : value;
  return items.map((item, n) => `  ${(n === 0 ? label : '').padEnd(13)} ${clean(item, 200)}`);
}

/** `2026-12-21 08:26 UTC`. */
function when(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? clean(iso, 40) : `${d.toISOString().slice(0, 16).replace('T', ' ')} UTC`;
}

function age(iso: string, nowIso: string): string {
  const ms = Date.parse(nowIso) - Date.parse(iso);
  if (Number.isNaN(ms)) return '?';
  const hours = ms / 3_600_000;
  if (hours < 1) return `${Math.max(1, Math.round(ms / 60_000))} min`;
  if (hours < 48) return `${Math.round(hours)} h`;
  return `${Math.round(hours / 24)} days`;
}

function bytesText(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${Math.round(n / 1024)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
