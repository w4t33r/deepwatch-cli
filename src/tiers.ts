import type { Signal, SignalCode, SignalGroup, Strength } from './types.ts';

/**
 * How much each signal says, and what a set of them adds up to. No public standard rates
 * how much a release looks like a takeover, so this is a rule of deepwatch, made to be
 * read: facts that are independent of each other count together, and the same fact seen
 * twice does not.
 *
 * - `conclusive`: a fact that cannot be right; fails alone;
 * - `sufficient`: code that looks like malware, which is a strong suspicion and no proof; fails alone too;
 * - `strong`: honest releases almost never show it; fails with any other signal that counts,
 *   except that growth (the group) does not confirm one about the contents: a big release has
 *   new code. It explains no new install script and no lost provenance;
 * - `weak`: honest releases do show it; fails with a weak signal of another group;
 * - `timing`: when it was published. Only confirms a strong signal: a fresh release, after
 *   a long silence, next to others, is one fact and not three;
 * - `info`: shown, and counts for nothing.
 *
 * CVSS, EPSS and KEV are not part of this (score.ts).
 */
type Tier = { points: number } & (
  | { strength: 'weak'; group: SignalGroup }
  | { strength: Exclude<Strength, 'weak'> }
);

/** Every signal has one entry: leaving one out is a type error. `points` only fill `hijackScore`, until 0.7.0. */
export const TIERS: Record<SignalCode, Tier> = {
  removed: { strength: 'conclusive', points: 60 },
  // Not a sign of a takeover: an entry that cannot be right.
  'never-published': { strength: 'conclusive', points: 60 },
  'bin-shadows-command': { strength: 'conclusive', points: 60 },
  'manifest-mismatch': { strength: 'conclusive', points: 50 },
  'content-integrity-mismatch': { strength: 'conclusive', points: 60 },
  'ambiguous-archive': { strength: 'conclusive', points: 60 },
  'lockfile-url-mismatch': { strength: 'conclusive', points: 60 },
  'lockfile-foreign-host': { strength: 'conclusive', points: 60 },
  'lockfile-undeclared-url': { strength: 'conclusive', points: 60 },
  'lockfile-name-mismatch': { strength: 'conclusive', points: 60 },
  'lockfile-hash-conflict': { strength: 'conclusive', points: 60 },

  // Past the cooldown there is often nothing else to confirm what the contents show.
  'install-capability-added': { strength: 'sufficient', points: 40 },
  'risky-build-file': { strength: 'sufficient', points: 40 },
  'runtime-capability-added': { strength: 'sufficient', points: 30 },
  'obfuscated-code': { strength: 'sufficient', points: 30 },
  // Strong where an honest bundle can look the same (runtime.ts).
  'disguised-file': { strength: 'sufficient', points: 30 },

  'new-install-script': { strength: 'strong', points: 40 },
  'risky-install-script': { strength: 'strong', points: 30 },
  'remote-dependency': { strength: 'strong', points: 40 },
  'public-name-clash': { strength: 'strong', points: 40 },
  'provenance-dropped': { strength: 'strong', points: 30 },
  'trusted-publisher-dropped': { strength: 'strong', points: 30 },

  'provenance-source-changed': { strength: 'weak', group: 'provenance', points: 30 },
  'new-publisher': { strength: 'weak', group: 'publisher', points: 25 },
  'new-dependency': { strength: 'weak', group: 'dependency', points: 25 },
  // A legitimate package with a name like a popular one (wouter, tslog) must not fail on each release.
  typosquat: { strength: 'weak', group: 'name', points: 25 },
  // A young package grows: one fact, and not two. `new-dependency` can join them (registry/signals.ts).
  'new-package': { strength: 'weak', group: 'growth', points: 15 },
  'size-jump': { strength: 'weak', group: 'growth', points: 25 },
  'new-binary': { strength: 'weak', group: 'binary', points: 25 },
  'lockfile-http': { strength: 'weak', group: 'transport', points: 30 },
  'lockfile-no-integrity': { strength: 'weak', group: 'integrity', points: 20 },

  fresh: { strength: 'timing', points: 20 },
  'dormant-revived': { strength: 'timing', points: 20 },
  'publish-burst': { strength: 'timing', points: 15 },
};

/** The signals of the content check: what is in the package, not how it was published. */
export const CONTENT_CODES: ReadonlySet<SignalCode> = new Set<SignalCode>([
  'manifest-mismatch',
  'install-capability-added',
  'obfuscated-code',
  'risky-build-file',
  'runtime-capability-added',
  'disguised-file',
  'new-binary',
  'content-integrity-mismatch',
  'ambiguous-archive',
]);

/**
 * A signal with the strength of its code. `over` is for a case of it that says
 * less or something else than usual, for its points, and for the URL of a lockfile signal.
 */
export function signal(
  code: SignalCode,
  text: string,
  over: ({ strength?: 'sufficient' | 'strong' | 'info'; group?: SignalGroup } | { strength: 'weak'; group: SignalGroup }) & { points?: number; url?: string } = {},
): Signal {
  const tier = TIERS[code];
  const strength = over.strength ?? tier.strength;
  const group = over.group ?? ('group' in tier ? tier.group : undefined);
  return {
    code,
    text,
    strength,
    ...(strength === 'weak' && group !== undefined && { group }),
    points: over.points ?? tier.points,
    ...(over.url !== undefined && { url: over.url }),
  };
}

export type HijackLevel = 'conclusive' | 'suspect' | 'review';

/** What the signals of a package say together. */
export interface Hijack {
  /** `conclusive` and `suspect` fail `--fail-on suspect`; `review` is only reported. */
  level: HijackLevel;
  /** The signals that decide the level; for `review`, those that count but are not enough. */
  because: SignalCode[];
}

/** The level of a set of signals; undefined when none of them counts. */
export function hijackOf(signals: readonly Signal[]): Hijack | undefined {
  const of = (...strengths: Strength[]) => signals.filter((s) => strengths.includes(s.strength));
  const result = (level: HijackLevel, list: readonly Signal[]): Hijack => ({ level, because: [...new Set(list.map((s) => s.code))] });
  const conclusive = of('conclusive');
  if (conclusive.length > 0) return result('conclusive', conclusive);
  const counted = of('sufficient', 'strong', 'weak', 'timing');
  if (counted.length === 0) return undefined;
  const sufficient = of('sufficient');
  if (sufficient.length > 0) return result('suspect', sufficient);
  // Two copies of a package can give one code twice: that is still one signal.
  const strong = of('strong');
  const onlyContents = strong.every((s) => CONTENT_CODES.has(s.code));
  const confirming = onlyContents ? counted.filter((s) => s.group !== 'growth') : counted;
  if (strong.length > 0 && new Set(confirming.map((s) => s.code)).size > 1) return result('suspect', confirming);
  const weak = of('weak');
  if (new Set(weak.map((s) => s.group)).size > 1) return result('suspect', weak);
  return result('review', counted);
}

/** Whether a level fails `--fail-on suspect` and the policies that include it. */
export function isSuspect(hijack: Hijack | undefined): boolean {
  return hijack !== undefined && hijack.level !== 'review';
}

/** To order by how suspicious signals are, the first number deciding first. */
export function hijackRank(signals: readonly Signal[]): number[] {
  const level = hijackOf(signals)?.level;
  const count = (strength: Strength) => signals.filter((s) => s.strength === strength).length;
  return [
    level === 'conclusive' ? 3 : level === 'suspect' ? 2 : level === 'review' ? 1 : 0,
    count('conclusive'), count('sufficient'), count('strong'), count('weak'), count('timing'),
  ];
}

/** The rule that decided, in words. */
export function hijackText(hijack: Hijack, signals: readonly Signal[]): string {
  if (hijack.level === 'conclusive') return 'one signal is enough';
  if (hijack.level === 'review') return 'signals to review';
  if (signals.some((s) => s.strength === 'sufficient')) return 'suspicious code, not proven malware';
  return signals.some((s) => s.strength === 'strong') ? 'a strong signal and another one' : 'weak signals of different kinds';
}

/** @deprecated The sum of the points, capped at 100. Decides nothing, and goes in 0.7.0. */
export function hijackScore(signals: readonly Signal[]): number {
  return Math.min(100, signals.reduce((sum, s) => sum + s.points, 0));
}
