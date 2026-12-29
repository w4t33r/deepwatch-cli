import { binSignal } from '../lockfile/bin.ts';
import { isBreakingBump } from '../semver.ts';
import { clean } from '../text.ts';
import { signal } from '../tiers.ts';
import type { Signal } from '../types.ts';
import type { ProvenanceSource, RegistryFacts } from './registry.ts';

/** A release after this many days without one counts as a revival. */
const DORMANT_DAYS = 365;
/** A package whose first version is younger than this is new. */
const NEW_PACKAGE_DAYS = 30;
/** Other release versions within 24 hours that make a burst. */
const BURST_MIN = 2;

/** A size jump counts from this ratio and this many added bytes. */
const SIZE_RATIO = 5;
const SIZE_MIN_GROWTH = 100_000;
const SCRIPT_PREVIEW = 60;
/** New dependencies named in the text; the rest are counted. */
const NAMES_SHOWN = 3;

/**
 * Hijack signals for one installed version, judged against the previous version.
 * Each signal is something a takeover tends to change and a normal release rarely does.
 * No discount for dev dependencies: CI installs them and runs their scripts.
 */
export function hijackSignals(facts: RegistryFacts, now: Date, cooldownHours: number): Signal[] {
  const [first, ...rest] = signalsOf(facts, now, cooldownHours);
  if (first === undefined) return [];
  if (facts.nameOnly === undefined) return [first, ...rest];
  const why = `compared as a first release, ${clean(facts.nameOnly, 40)} only reserves the name`;
  return [{ ...first, text: `${first.text} (${why})` }, ...rest];
}

function signalsOf(facts: RegistryFacts, now: Date, cooldownHours: number): Signal[] {
  const signals: Signal[] = [];
  if (facts.removed) {
    signals.push(signal('removed', 'version removed from the npm registry'));
    return signals;
  }
  if (facts.neverPublished) {
    signals.push(signal(
      'never-published',
      facts.neverPublished === 'package'
        ? 'no package of this name on npm'
        : 'npm has no such version, and no record that it ever had',
    ));
    return signals;
  }

  if (facts.publishedAt) {
    const ageMs = now.getTime() - Date.parse(facts.publishedAt);
    if (ageMs >= 0 && ageMs < cooldownHours * 3_600_000) {
      signals.push(signal('fresh', `published ${formatAge(ageMs)} ago`));
    }
  }

  const { current, previous } = facts;
  if (!current) return [...signals, ...laterSignals(facts)];

  const added = !previous?.hasInstallScript;
  if (current.hasInstallScript && (added || facts.unsettled)) {
    const hooks = Object.entries(facts.newScripts ?? {});
    const what =
      hooks.length === 0
        ? 'an implicit build step (binding.gyp)'
        : hooks.map(([hook, cmd]) => `${hook} "${preview(cmd)}"`).join(', ');
    const text = !previous
      ? 'install script in a first release'
      : added
        ? 'new install script'
        : `install script, and only versions as recent as ${previous.version} to compare with`;
    signals.push(signal('new-install-script', `${text}: ${what}`));
  }

  // An earlier release says what is usual, and so do the prereleases since then.
  const proven = previous?.provenance ? previous.version : facts.provenancePrerelease;
  const byCi = previous && facts.leftTrustedPublisher ? previous.version : facts.trustedPrerelease;
  if (proven !== undefined && !current.provenance) {
    signals.push(signal('provenance-dropped', `no provenance (${proven} had it)`));
  } else if (byCi !== undefined) {
    // Not both: without CI there is no provenance either.
    signals.push(signal('trusted-publisher-dropped', `published with a personal token (CI published ${byCi})`));
  }

  const builtFrom = current.provenanceSource;
  const before = previous?.provenanceSource;
  if (previous && builtFrom && before && (!sameRepository(builtFrom, before) || builtFrom.workflow !== before.workflow)) {
    const text = `built from ${source(builtFrom)}; ${previous.version} came from ${source(before)}${repositoryNote(builtFrom, before)}`;
    signals.push(signal('provenance-source-changed', text));
  } else if (previous && builtFrom && before) {
    const odd = oddBuild(builtFrom, current.version, before, previous.version);
    if (odd !== undefined) {
      signals.push(signal('provenance-source-changed', `built ${odd} of ${source(builtFrom)}; ${previous.version} was not`));
    }
  }

  if (facts.newPublisher) {
    signals.push(signal('new-publisher', 'first release by this npm account'));
  }

  // The registry never sees such code, and npm runs its `prepare` script (@tanstack, May 2026).
  const remote = previous
    ? (current.remoteDependencies ?? []).filter((d) => !previous.remoteDependencies?.includes(d))
    : [];
  if (previous && remote.length > 0) {
    signals.push(signal('remote-dependency', `new dependency from git or a URL since ${previous.version}: ${named(remote)}`));
  }

  // Event-stream 3.3.6 added flatmap-stream. Honest releases add one too, breaking ones
  // more often, so the signal is weak.
  // The version right before counts too: 2.0.1 may add one a day after 2.0.0, when the
  // comparison is with 1.9.0. The one that is not a breaking step away says more.
  const additions = [previous, facts.skipped].flatMap((before) => {
    const added = before ? (current.dependencies ?? []).filter((d) => !before.dependencies?.includes(d) && !remote.includes(d)) : [];
    return before && added.length > 0 ? [{ before, added, breaking: isBreakingBump(before.version, current.version) !== false }] : [];
  });
  const addition = additions.find((a) => !a.breaking) ?? additions[0];
  if (addition) {
    signals.push(signal(
      'new-dependency',
      `new dependency since ${addition.before.version}: ${named(addition.added)}`,
      {
        // Ordinary in a breaking release and in a young package. In a patch or minor release
        // of an older one it is a fact of its own.
        ...((addition.breaking || isNewPackage(facts)) && { group: 'growth' }),
        // The old score never counted these, and `noLongerFailing` compares with it.
        ...(addition.breaking && { points: 0 }),
      },
    ));
  }

  const bin = binSignal(current.shadows ?? []);
  if (bin) signals.push(bin);

  const sizeBefore = previous?.unpackedSize;
  const size = current.unpackedSize;
  if (sizeBefore && size && size / sizeBefore >= SIZE_RATIO && size - sizeBefore >= SIZE_MIN_GROWTH) {
    signals.push(signal('size-jump', `size x${Math.round(size / sizeBefore)} (${formatBytes(sizeBefore)} -> ${formatBytes(size)})`));
  }
  return [...signals, ...laterSignals(facts)];
}

/** Within the cooldown only: later, `packageDays` is not known (registry.ts). */
function isNewPackage(facts: RegistryFacts): facts is RegistryFacts & { packageDays: number } {
  return facts.packageDays !== undefined && facts.packageDays < NEW_PACKAGE_DAYS;
}

/** Signals added in 0.3.0, after the earlier ones so their order in reports stays. */
function laterSignals(facts: RegistryFacts): Signal[] {
  const signals: Signal[] = [];
  if (facts.dormantDays !== undefined && facts.dormantDays > DORMANT_DAYS) {
    signals.push(signal('dormant-revived', `first release in ${formatDays(facts.dormantDays)}`));
  }

  // Attackers register the package they are about to add as a dependency, sometimes with a
  // clean first version (easy-day-js, June 2026). A new package also publishes often.
  if (isNewPackage(facts)) {
    signals.push(signal(
      'new-package',
      facts.packageDays === 0
        ? 'the package itself is new: first published the same day'
        : `the package itself is new: first published ${facts.packageDays} day${facts.packageDays === 1 ? '' : 's'} earlier`,
    ));
  } else if (facts.burst !== undefined && facts.burst >= BURST_MIN) {
    signals.push(signal('publish-burst', `${facts.burst} other versions published within 24 h`));
  }

  // A risky command the previous version had too is shown, but does not count: it is not
  // what changed, and counting it would fail every fresh release of such a package.
  const risky = facts.riskyScripts ?? [];
  if (risky.length > 0) {
    const describe = (r: (typeof risky)[number]) =>
      `${clean(r.hook, 20)} "${preview(r.command)}" (${r.why}${r.unchanged ? `, unchanged since ${clean(r.unchanged, 40)}` : ''})`;
    const known = !facts.unsettled && risky.every((r) => r.unchanged !== undefined);
    signals.push(
      signal('risky-install-script', `install script ${risky.map(describe).join(', ')}`, known ? { strength: 'info', points: 0 } : {}),
    );
  }

  return signals;
}

function named(names: readonly string[]): string {
  const more = names.length - NAMES_SHOWN;
  return `${names.slice(0, NAMES_SHOWN).map((d) => clean(d, 40)).join(', ')}${more > 0 ? ` and ${more} more` : ''}`;
}

/** Script text comes from whoever published the package: make it safe to print, and short. */
export function preview(text: string): string {
  return clean(text, SCRIPT_PREVIEW);
}

/** Events that somebody without write access to the repository can cause. */
const OUTSIDER_EVENTS = /^(?:pull_request_target|issue_comment|issues|discussion|discussion_comment|fork|watch)$/;
const RELEASE_BRANCH =
  /^(?:main|master|trunk|develop|dev|default|next|latest|stable|canary|beta|alpha|rc|v?\d+(?:\.(?:\d+|x))*)$|release|maint|hotfix|backport|changeset|publish|deploy/i;

/**
 * What is unusual about where a build ran, when the previous one was ordinary: started by
 * an event that outsiders can cause, or from a branch that is no release branch, as in
 * takeovers that push a short-lived branch and get valid provenance for it. Maintenance
 * branches are common (`7.x`, `sdk-58`): a name with the version's major number is one.
 */
function oddBuild(now: ProvenanceSource, version: string, before: ProvenanceSource, previous: string): string | undefined {
  const outsider = (s: ProvenanceSource) => s.event !== undefined && OUTSIDER_EVENTS.test(s.event);
  if (outsider(now) && !outsider(before)) return `on ${clean(now.event as string, 40)}, which outsiders can trigger,`;
  if (now.ref === undefined || before.ref === undefined || now.ref === before.ref) return undefined;
  const odd = (ref: string, v: string) => {
    if (!ref.startsWith('refs/heads/')) return false;
    const branch = ref.slice('refs/heads/'.length);
    return !RELEASE_BRANCH.test(branch) && !branch.split(/\D+/).includes(v.split('.')[0] as string);
  };
  return odd(now.ref, version) && !odd(before.ref, previous)
    ? `from branch ${clean(now.ref.slice('refs/heads/'.length), 60)}`
    : undefined;
}

/**
 * GitHub's id decides when both builds have one: a renamed repository is still the same
 * (prisma/prisma, now prisma/orm), and a deleted name that somebody registered again is not.
 * A repository that went to another owner counts as changed: somebody else controls it now.
 * Without ids, only the name can tell.
 */
function sameRepository(a: ProvenanceSource, b: ProvenanceSource): boolean {
  if (a.repositoryId === undefined || b.repositoryId === undefined) return a.repository === b.repository;
  return host(a) === host(b) && a.repositoryId === b.repositoryId && sameOwner(a, b);
}

/** What the two names do not show. */
function repositoryNote(now: ProvenanceSource, before: ProvenanceSource): string {
  if (now.repositoryId === undefined || before.repositoryId === undefined || host(now) !== host(before)) return '';
  if (now.repositoryId !== before.repositoryId) {
    return now.repository === before.repository ? ', another repository that had the same name' : '';
  }
  return sameOwner(now, before) ? '' : ', the same repository under another owner';
}

function sameOwner(a: ProvenanceSource, b: ProvenanceSource): boolean {
  if (a.ownerId !== undefined && b.ownerId !== undefined) return a.ownerId === b.ownerId;
  return owner(a) === owner(b);
}

function owner(s: ProvenanceSource): string {
  return s.repository.slice(0, s.repository.lastIndexOf('/'));
}

function host(s: ProvenanceSource): string {
  return s.repository.slice(0, s.repository.indexOf('/'));
}

function source(s: { repository: string; workflow: string }): string {
  return `${clean(s.repository, 60)} (${clean(s.workflow, 60)})`;
}

function formatAge(ms: number): string {
  const hours = ms / 3_600_000;
  if (hours < 1) return `${Math.max(1, Math.round(ms / 60_000))} min`;
  if (hours < 48) return `${Math.round(hours)} h`;
  return `${Math.round(hours / 24)} days`;
}

function formatDays(days: number): string {
  return days >= 730 ? `${Math.floor(days / 365)} years` : `${Math.round(days / 30)} months`;
}

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${Math.round(n / 1024)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}
