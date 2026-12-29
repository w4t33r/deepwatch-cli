import { fixedVersions, isAffected } from './advisories/osv.ts';
import { bestCvss, type Cvss } from './advisories/cvss.ts';
import type { Advisory, GhsaSeverity } from './advisories/types.ts';
import { InputError } from './errors.ts';
import type { Intel } from './intel/cache.ts';
import { enrichCve, type CveIntel } from './intel/enrich.ts';
import { compareVersions, nearestFix } from './semver.ts';
import { clean } from './text.ts';
import { hijackOf, hijackRank, hijackScore, isSuspect, type Hijack } from './tiers.ts';
import type { LockedPackage, Signal } from './types.ts';

export interface RatedAdvisory {
  id: string;
  summary?: string;
  /** The level GitHub gives it; its numbers are in `cvss`. */
  severity?: GhsaSeverity;
  cves: string[];
  malicious: boolean;
  /** `github`: GitHub's database, which npm serves, calls it malware and OSV does not. Absent for OSV. */
  source?: 'github';
  /** Lowest version above the installed one that fixes this advisory. */
  fix?: string;
  /** Absent when the advisory has no CVSS vector: "no data", not a low score. */
  cvss?: Cvss;
  /** The strongest KEV and EPSS data among the advisory's CVEs. */
  kev?: CveIntel['kev'];
  epss?: CveIntel['epss'];
  epssDelta30d?: number;
}

/** One advisory or signal of a finding that the allowlist accepts. */
export interface Allowed {
  /** Advisory id or signal code. */
  id: string;
  reason: string;
  /** The last day it holds, `YYYY-MM-DD`. */
  expires: string;
  /** For a signal about a lockfile URL. */
  url?: string;
}

export interface Finding {
  name: string;
  version: string;
  dev: boolean;
  paths: string[];
  /** Highest CVSS score among the advisories; absent when none has one. */
  cvss?: number;
  /** Highest EPSS probability (0..1) among the advisories; absent when none has one. */
  epss?: number;
  /** Lockfile problems and registry hijack signals (new install script, fresh release, ...). */
  signals: Signal[];
  /** What the signals say together (tiers.ts); absent when none of them counts. */
  hijack?: Hijack;
  /** @deprecated Sum of the signal points, capped at 100. Decides nothing since 0.6.0, and goes in 0.7.0: use `hijack`. */
  hijackScore: number;
  malicious: boolean;
  kev: boolean;
  /** One version that fixes every advisory, if each has a fix. */
  fix?: string;
  /** The version before this one on the registry, when the registry check compared them. */
  previous?: string;
  /** 1-based line in the lockfile, best effort: the URL a lockfile signal is about, or the entry. */
  line?: number;
  /**
   * The project's direct dependencies (`name@version`) this package comes in through, at
   * most 5; a direct dependency lists itself. Absent when the lockfile gives no graph.
   */
  introducedBy?: string[];
  /** How many direct dependencies it comes in through, all of them. */
  introducedByCount?: number;
  /**
   * For a failing finding, the shortest chain that brings it in: `name@version` from a
   * direct dependency down to this package.
   */
  introducedPath?: string[];
  /** What the allowlist accepts: it stays in the finding, and `failing` does not count it. */
  allowed?: Allowed[];
  failing: boolean;
  /** Most serious first. */
  advisories: RatedAdvisory[];
}

/** `cvss:7` and `epss:0.1` also fail on everything that `suspect` does. */
export type FailOn = 'none' | 'malware' | 'kev' | 'suspect' | `cvss:${number}` | `epss:${number}`;

/** `--fail-on`: none | malware | kev | suspect | cvss:<0.1-10> | epss:<0-1>. */
export function parseFailOn(value: string): FailOn {
  if (value === 'none' || value === 'malware' || value === 'kev' || value === 'suspect') return value;
  const [, metric, number] = /^(cvss|epss):(\d+(?:\.\d+)?)$/.exec(value) ?? [];
  const min = Number(number);
  if (metric === 'cvss' && min > 0 && min <= 10) return `cvss:${min}`;
  if (metric === 'epss' && min > 0 && min <= 1) return `epss:${min}`;
  const old = /^\d+$/.test(value) ? ' (the 0-100 score is gone: vulnerabilities are rated by CVSS and EPSS)' : '';
  throw new InputError(
    `--fail-on must be none, malware, kev, suspect, cvss:<number up to 10> or epss:<number up to 1>, got "${value}"${old}`,
  );
}

/** The metric and the number of a `cvss:` or `epss:` policy. */
export function limitOf(failOn: FailOn): { metric: 'cvss' | 'epss'; min: number } | undefined {
  const [metric, min] = failOn.split(':');
  return (metric === 'cvss' || metric === 'epss') && min !== undefined ? { metric, min: Number(min) } : undefined;
}

export function isFailing(
  f: Pick<Finding, 'malicious' | 'kev' | 'hijack'> & { advisories: readonly RatedAdvisory[] },
  failOn: FailOn,
): boolean {
  if (failOn === 'none') return false;
  if (f.malicious) return true;
  if (failOn === 'malware') return false;
  if (f.kev) return true;
  if (failOn === 'kev') return false;
  if (isSuspect(f.hijack)) return true;
  return f.advisories.some((a) => meetsLimit(a, failOn));
}

/** Whether an advisory is at or above the number of a `cvss:` or `epss:` policy. */
export function meetsLimit(a: RatedAdvisory, failOn: FailOn): boolean {
  const limit = limitOf(failOn);
  return limit !== undefined && (limit.metric === 'cvss' ? severityOf(a) : (a.epss?.epss ?? 0)) >= limit.min;
}

/** The CVSS scores that each GHSA level stands for. */
const LEVELS: Record<GhsaSeverity, readonly [min: number, max: number]> = {
  CRITICAL: [9, 10],
  HIGH: [7, 8.9],
  MODERATE: [4, 6.9],
  LOW: [0.1, 3.9],
};

/** The CVSS score, or without one the lowest that its GHSA level stands for; 0 when there is neither. */
export function severityOf(a: Pick<RatedAdvisory, 'cvss' | 'severity'>): number {
  return a.cvss?.score ?? (a.severity ? LEVELS[a.severity][0] : 0);
}

/**
 * A warning about the advisories that a `cvss:` or `epss:` policy could not judge, because
 * the number it needs does not exist: missing data must not look like a low number.
 */
export function unjudged(findings: readonly Finding[], failOn: FailOn): string[] {
  const limit = limitOf(failOn);
  if (!limit) return [];
  const missing = findings.filter((f) => !f.failing).flatMap((f) =>
    remaining(f).advisories
      .filter((a) => {
        if (limit.metric === 'epss') return a.epss === undefined;
        return a.cvss === undefined && (a.severity === undefined || LEVELS[a.severity][1] >= limit.min);
      })
      .map((a) => `${a.id} (${f.name}@${f.version})`),
  );
  if (missing.length === 0) return [];
  const shown = missing.slice(0, 5).map((m) => clean(m, 120)).join(', ');
  const more = missing.length > 5 ? ` and ${missing.length - 5} more` : '';
  return [`no ${limit.metric.toUpperCase()} score, so --fail-on ${failOn} could not judge: ${shown}${more}`];
}

/** The score from which `suspect` failed before 0.6.0. */
const OLD_LIMIT = 50;

/**
 * Until `hijackScore` goes, a warning about the packages it would have failed and the
 * signals do not: a policy must not let more through than before without saying so.
 */
export function noLongerFailing(findings: readonly Finding[], failOn: FailOn): string[] {
  if (failOn === 'none' || failOn === 'malware' || failOn === 'kev') return [];
  const passed = findings.filter((f) => !f.failing && remaining(f).hijackScore >= OLD_LIMIT).map((f) => `${f.name}@${f.version}`);
  if (passed.length === 0) return [];
  const shown = passed.slice(0, 5).map((p) => clean(p, 120)).join(', ');
  const more = passed.length > 5 ? ` and ${passed.length - 5} more` : '';
  return [
    `before 0.6.0, --fail-on ${failOn} also failed on ${shown}${more}: their signals are now only reported, ` +
      'because their strength decides and not the sum of their points',
  ];
}

/**
 * What the public sources say about one advisory for one installed package: CVSS (how bad),
 * EPSS (how likely to be exploited) and CISA KEV (already exploited). They answer different
 * questions, so they stay apart and are never summed into a number of our own.
 */
export function rateAdvisory(
  adv: Advisory,
  pkg: Pick<LockedPackage, 'name' | 'version'>,
  intel: Intel | undefined,
): RatedAdvisory {
  const out: RatedAdvisory = { id: adv.id, cves: adv.cves, malicious: adv.malicious };
  if (adv.source !== undefined) out.source = adv.source;
  RATED.set(out, { adv, name: pkg.name });
  if (adv.summary !== undefined) out.summary = adv.summary;
  if (adv.severity !== undefined) out.severity = adv.severity;
  const fix = nearestFix(pkg.version, fixedVersions(adv, pkg.name));
  if (fix !== undefined) out.fix = fix;
  // For malware these are numbers about a vulnerability that is not one.
  if (adv.malicious) return out;

  const cvss = bestCvss(adv.cvss);
  if (cvss) out.cvss = cvss;
  const known = intel ? adv.cves.map((cve) => enrichCve(cve, intel)) : [];
  const kev = known.find((s) => s.kev?.knownRansomware)?.kev ?? known.find((s) => s.kev)?.kev;
  if (kev) out.kev = kev;
  const top = known
    .filter((s) => s.epss !== undefined)
    .sort((a, b) => (b.epss?.epss ?? 0) - (a.epss?.epss ?? 0))[0];
  if (top?.epss) {
    out.epss = top.epss;
    if (top.epssDelta30d !== undefined) out.epssDelta30d = top.epssDelta30d;
  }
  return out;
}

/**
 * Every package that has advisories or signals, most serious first: malware, KEV, then the
 * hijack signals, CVSS and EPSS, each one only deciding between equals of the one before.
 * `signals` maps `name@version` to its lockfile and registry signals.
 */
export function buildFindings(
  pkgs: readonly LockedPackage[],
  byPackage: ReadonlyMap<string, readonly string[]>,
  advisories: ReadonlyMap<string, Advisory>,
  intel: Intel | undefined,
  failOn: FailOn,
  signals: ReadonlyMap<string, readonly Signal[]> = new Map(),
): Finding[] {
  const findings: Finding[] = [];
  for (const pkg of pkgs) {
    const id = `${pkg.name}@${pkg.version}`;
    const rated = (byPackage.get(id) ?? [])
      .map((advId) => advisories.get(advId))
      .filter((a): a is Advisory => a !== undefined)
      .map((a) => rateAdvisory(a, pkg, intel))
      .sort((a, b) => bySeriousness(ofAdvisory(a), ofAdvisory(b)) || compare(a.id, b.id));
    const pkgSignals = [...(signals.get(id) ?? [])];
    if (rated.length === 0 && pkgSignals.length === 0) continue;

    const finding: Finding = {
      name: pkg.name,
      version: pkg.version,
      dev: pkg.dev,
      paths: pkg.paths,
      ...totals(rated, pkgSignals),
      failing: false,
    };
    finding.failing = isFailing(finding, failOn);
    findings.push(finding);
  }
  return findings.sort(
    (a, b) => bySeriousness(ofFinding(a), ofFinding(b)) || compare(a.name, b.name) || compare(a.version, b.version),
  );
}

function ofAdvisory(a: RatedAdvisory): number[] {
  return [Number(a.malicious), Number(a.kev !== undefined), severityOf(a), a.epss?.epss ?? 0];
}

function ofFinding(f: Finding): number[] {
  const severity = Math.max(0, ...f.advisories.filter((a) => !a.malicious).map(severityOf));
  return [Number(f.malicious), Number(f.kev), ...hijackRank(f.signals), severity, f.epss ?? 0];
}

/** Compares number by number, the higher first. */
export function bySeriousness(a: readonly number[], b: readonly number[]): number {
  for (const [i, x] of a.entries()) if (x !== b[i]) return (b[i] as number) - x;
  return 0;
}

/** The part of a finding that follows from its advisories and signals. */
function totals(
  advisories: RatedAdvisory[],
  signals: Signal[],
): Pick<Finding, 'cvss' | 'epss' | 'signals' | 'hijack' | 'hijackScore' | 'malicious' | 'kev' | 'fix' | 'advisories'> {
  const hijack = hijackOf(signals);
  const fix = advisories.length > 0 ? fixForAll(advisories) : undefined;
  const cvss = advisories.flatMap((a) => a.cvss?.score ?? []);
  const epss = advisories.flatMap((a) => a.epss?.epss ?? []);
  return {
    ...(cvss.length > 0 && { cvss: Math.max(...cvss) }),
    ...(epss.length > 0 && { epss: Math.max(...epss) }),
    signals,
    ...(hijack && { hijack }),
    hijackScore: hijackScore(signals),
    malicious: advisories.some((a) => a.malicious),
    kev: advisories.some((a) => a.kev !== undefined),
    ...(fix !== undefined && { fix }),
    advisories,
  };
}

/** The finding without what the allowlist accepts: what the verdict and the advice are about. */
export function remaining(f: Finding): Finding {
  const { allowed, hijack: _hijack, fix: _fix, cvss: _cvss, epss: _epss, ...rest } = f;
  if (!allowed) return f;
  const kept = (id: string, url?: string) => !allowed.some((a) => a.id === id && a.url === url);
  return {
    ...rest,
    ...totals(f.advisories.filter((a) => kept(a.id)), f.signals.filter((s) => kept(s.code, s.url))),
  };
}

/** The advisory behind a rating and the package it is about: its ranges are not in the report. */
const RATED = new WeakMap<RatedAdvisory, { adv: Advisory; name: string }>();

/**
 * The lowest of the per-advisory fixes that no advisory affects, if every advisory has one
 * (malware never does). A later range of one may hold the version that fixes another.
 */
function fixForAll(rated: readonly RatedAdvisory[]): string | undefined {
  const own = rated.flatMap((a) => a.fix ?? []);
  if (own.length < rated.length) return undefined;
  const highest = own.reduce((a, b) => ((compareVersions(b, a) ?? 0) > 0 ? b : a), own[0] as string);
  const known = rated.flatMap((a) => RATED.get(a) ?? []);
  return known
    .flatMap(({ adv, name }) => fixedVersions(adv, name))
    .filter((v) => (compareVersions(v, highest) ?? -1) >= 0)
    .sort((a, b) => compareVersions(a, b) ?? 0)
    .find((v) => !known.some(({ adv, name }) => isAffected(adv, name, v)));
}

function compare(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}
