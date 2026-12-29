import { isUrlSignal } from './lockfile/tamper.ts';
import { advisoryUrl, ratingText } from './report.ts';
import type { Report } from './scan.ts';
import { meetsLimit, remaining, type Finding, type RatedAdvisory } from './score.ts';
import { clean } from './text.ts';
import { hijackOf, isSuspect } from './tiers.ts';
import type { Signal } from './types.ts';

/** What a failing finding is, most serious first: the order of the action block. */
export type ActionKind = 'malware' | 'tampered' | 'hijack' | 'missing' | 'kev' | 'advisory';

export const ACTION_LABELS: Record<ActionKind, string> = {
  malware: 'MALWARE',
  tampered: 'LOCKFILE',
  hijack: 'HIJACK?',
  missing: 'NOT ON NPM',
  kev: 'EXPLOITED',
  advisory: 'VULNERABLE',
};

/** What each kind means, for a reader who has not seen the README. */
export const ACTION_MEANING: Record<ActionKind, string> = {
  malware: 'known malicious code, or a version taken off npm',
  tampered: 'the lockfile fetches something the project did not ask for',
  hijack: 'looks like a takeover, no advisory confirms it yet',
  missing: 'npm never had it: a typing mistake, or a lockfile merged or edited wrongly',
  kev: 'a vulnerability attackers already use',
  advisory: 'known vulnerabilities',
};

/** What to do about one failing package. Every string is safe to print. */
export interface Action {
  kind: ActionKind;
  /** `name@version`, with ` (dev)` for a dev-only package. */
  pkg: string;
  /** Where it sits in the lockfile: an install path or a lockfile key. */
  at: string;
  /** How it gets in: "a direct dependency", or the direct dependencies it comes through. */
  via?: string;
  /** The evidence: signals and advisories, with links. */
  why: string[];
  /** What to do, in order. Commands quote what came from outside. */
  steps: string[];
  /** The commands some steps end with, to show them on a line of their own. */
  commands: string[];
  /** The allowlist entry that a step ends with, also in `commands`; its reason is left empty. */
  allowEntry?: string;
  /** What it is about, without the parts the allowlist accepts. */
  finding: Finding;
}

const ORDER: readonly ActionKind[] = ['malware', 'tampered', 'hijack', 'missing', 'kev', 'advisory'];
const SUMMARY_MAX = 80;
/** Advisories described for one vulnerable package; the rest are counted. */
const SHOWN_MAX = 3;
/** How long a suggested allowlist entry holds. */
const ALLOW_DAYS = 7;

/** One action per failing finding, most serious kind first, then as in the report. */
export function planActions(report: Report): Action[] {
  return report.findings
    .filter((f) => f.failing)
    .map((f) => actionFor(f, report))
    .sort((a, b) => ORDER.indexOf(a.kind) - ORDER.indexOf(b.kind));
}

/**
 * Why a finding fails, in the order that decides what to do first: malware (an advisory, or
 * npm removed the version), a lockfile URL that is not what it should be, a version npm never
 * had (there is no release to compare or pin), a likely takeover, a KEV vulnerability, lockfile
 * and registry signals that are only enough together, and then a vulnerability.
 */
export function actionKind(finding: Finding): ActionKind {
  const f = remaining(finding);
  if (f.malicious || f.signals.some((s) => s.code === 'removed')) return 'malware';
  if (f.signals.some(isUrlSignal)) return 'tampered';
  if (f.signals.some((s) => s.code === 'never-published')) return 'missing';
  const registry = f.signals.filter((s) => !isLockfileSignal(s));
  if (isSuspect(hijackOf(registry))) return 'hijack';
  if (f.kev) return 'kev';
  if (isSuspect(f.hijack) || f.advisories.length === 0) {
    // What is left of the lockfile signals here is weak: a strong registry signal says more.
    return registry.length === f.signals.length || registry.some((s) => s.strength === 'strong') ? 'hijack' : 'tampered';
  }
  return 'advisory';
}

/** What to do about one finding (as if it failed) of a report: allowed parts left out. */
export function actionFor(finding: Finding, { lockfile, failOn, generatedAt }: Pick<Report, 'lockfile' | 'failOn' | 'generatedAt'>): Action {
  const f = remaining(finding);
  const kind = actionKind(f);
  const id = `${f.name}@${f.version}`;
  const parents = transitiveParents(f);
  const via = viaText(f);
  const base = {
    kind,
    pkg: clean(`${id}${f.dev ? ' (dev)' : ''}`, 80),
    at: clean(f.paths[0] ?? '-', 120),
    ...(via !== undefined && { via }),
    commands: [] as string[],
    finding: f,
  };
  /** For a transitive package: how to get the fix in through what pulls it in. */
  const forceFix = (fix: string, note = '') =>
    parents
      ? `Upgrade to ${clean(fix, 40)}${note}: upgrade ${parents} to a release that pulls it in, or force it with npm overrides, Yarn resolutions or pnpm.overrides.`
      : `Upgrade to ${clean(fix, 40)}.`;
  const registrySignals = f.signals.filter((s) => !isLockfileSignal(s));
  /** The signals of one side, and those of the other that it takes to fail. */
  const evidence = (own: (s: Signal) => boolean) =>
    f.signals.filter((s) => own(s) || (isSuspect(f.hijack) && f.hijack?.because.includes(s.code))).map((s) => clean(s.text));
  switch (kind) {
    case 'malware':
      return {
        ...base,
        why: [
          ...f.advisories.filter((a) => a.malicious).map(describe),
          ...registrySignals.filter((s) => s.code === 'removed').map((s) => clean(s.text)),
        ],
        steps: [
          f.fix
            ? `Do not install it. Upgrade to ${clean(f.fix, 40)}, or ${parents ? `drop ${parents}, which pulls it in` : 'drop the package that depends on it'}.`
            : `Do not install it. Remove it: ${parents ? `upgrade or drop ${parents}, which pulls it in` : isDirect(f) ? 'take it out of package.json' : 'upgrade or drop the package that depends on it'}.`,
          // Most removed versions were malware, but authors withdraw broken releases too.
          f.malicious
            ? 'Any machine or CI runner that installed it is compromised: rotate the tokens and keys it could read.'
            : 'npm removes malware this way, but no advisory says so here: the author may have withdrawn it. Until you know, treat a machine or CI runner that installed it as compromised, and rotate the tokens and keys it could read.',
        ],
      };
    case 'tampered': {
      const signals = f.signals.filter(isLockfileSignal);
      const url = signals.find((s) => s.url !== undefined)?.url;
      const search = url !== undefined && SAFE_URL.test(url) ? `-S ${shellQuote(url)} ` : '';
      const log = `git log -p ${search}-- ${shellQuote(lockfile)}`;
      const asker = signals.some((s) => s.code === 'lockfile-undeclared-url') ? claimedParent(f) : undefined;
      const foreign = foreignRegistry(f);
      return {
        ...base,
        commands: [log],
        why: [
          ...evidence(isLockfileSignal),
          ...(asker ? [`The lockfile says that ${asker} asks for it. Whoever changes the lockfile can write that too.`] : []),
        ],
        steps: [
          'Do not install from this lockfile: the entry fetches something the project did not ask for.',
          `Find the change: ${log}`,
          ...(asker
            ? [`Compare with the package.json that ${asker} has on the registry. If it asks for this same source and you trust it, accept the finding with --allowlist (package, code and URL).`]
            : []),
          ...(foreign
            ? [`Only if you know this registry and your project uses it on purpose, trust it: scan with --registry ${foreign}`]
            : []),
          `${foreign ? 'Otherwise' : 'Then'} regenerate the lockfile from package.json and review the diff.`,
        ],
      };
    }
    case 'hijack': {
      const prev = f.previous;
      const diff = prev && `npm diff ${shellQuote(`--diff=${f.name}@${prev}`)} ${shellQuote(`--diff=${id}`)}`;
      const look = `deepwatch inspect ${shellQuote(id)}`;
      const why = evidence((s) => !isLockfileSignal(s));
      if (prev && decides(f, 'provenance-dropped')) {
        const entry = allowEntry(id, 'provenance-dropped', generatedAt);
        const passes = f.signals.every((s) => s.code === 'provenance-dropped' || s.strength === 'timing' || s.strength === 'info');
        const keep = `Until then keep ${clean(prev, 40)} (npm overrides, Yarn resolutions, pnpm.overrides).`;
        return {
          ...base,
          commands: [...(diff ? [diff] : []), look, entry],
          allowEntry: entry,
          why: [
            ...why,
            `What is known: CI built and published ${clean(prev, 40)} with provenance, and this version has none.`,
            'What is not: a maintainer may have published it by hand, or somebody has a stolen token. The registry does not tell which.',
          ],
          steps: [
            passes
              ? `Wait: it no longer blocks once the release is older than the cooldown, if nothing else turns up. ${keep}`
              : `Wait until the release is older than the cooldown: a stolen token is often noticed by then. ${keep}`,
            ...(diff ? [`See what changed: ${diff}`] : []),
            `Look into it: ${look}`,
            `Or accept the risk for this version only: add this to the "allow" list of your --allowlist file, with your reason: ${entry}`,
          ],
        };
      }
      return {
        ...base,
        commands: [...(diff ? [diff] : []), look],
        why,
        steps: [
          prev
            ? `Hold it back: pin ${clean(prev, 40)} (npm overrides, Yarn resolutions, pnpm.overrides) until it is checked.`
            : 'Hold it back to the version before it until it is checked.',
          ...(diff ? [`See what changed: ${diff}`] : []),
          `Look into it: ${look}`,
          ...(registrySignals.some((s) => s.code === 'new-install-script')
            ? ['If it turns out to be malicious and was installed with install scripts on, rotate the tokens and keys it could read.']
            : []),
        ],
      };
    }
    case 'missing': {
      const log = `git log -p -- ${shellQuote(lockfile)}`;
      return {
        ...base,
        commands: [log],
        why: registrySignals.map((s) => clean(s.text)),
        steps: [
          `Do not install it: whoever publishes it first decides what you get. Check the name and the version${parents ? ` that ${parents} asks for` : isDirect(f) ? ' in package.json' : ''}.`,
          `Find the change: ${log}`,
          'Then regenerate the lockfile from package.json and review the diff.',
        ],
      };
    }
    case 'kev':
      return {
        ...base,
        why: f.advisories.filter((a) => a.kev).map(describe),
        steps: [
          f.fix
            ? parents
              ? forceFix(f.fix, ', it is exploited in the wild')
              : `Upgrade to ${clean(f.fix, 40)}: this vulnerability is exploited in the wild.`
            : 'No fixed version yet, and it is exploited in the wild: replace it, or keep what uses it away from untrusted input.',
        ],
      };
    case 'advisory': {
      // The ones that made it fail come first: with `epss:` they need not have the highest CVSS.
      const met = f.advisories.filter((a) => meetsLimit(a, failOn));
      const shown = (met.length > 0 ? met : f.advisories).slice(0, SHOWN_MAX);
      const rest = f.advisories.length - shown.length;
      return {
        ...base,
        why: [
          ...shown.map(describe),
          ...(rest > 0 ? [`and ${rest} more ${rest === 1 ? 'advisory' : 'advisories'}`] : []),
          ...f.signals.map((s) => clean(s.text)),
        ],
        steps: [
          f.fix
            ? forceFix(f.fix)
            : 'No single version fixes every advisory: check each one for a fix or a workaround.',
        ],
      };
    }
  }
}

/** `GHSA-x (CVSS 7.5 HIGH, EPSS 0.1%): summary, https://osv.dev/vulnerability/GHSA-x`. */
function describe(a: RatedAdvisory): string {
  const id = clean(a.id, 60);
  const rating = a.malicious && a.source === undefined ? '' : ` (${ratingText(a)})`;
  const summary = a.summary ? `: ${clean(a.summary, SUMMARY_MAX)}` : '';
  return `${id}${rating}${summary}, ${advisoryUrl({ ...a, id })}`;
}

function isDirect(f: Finding): boolean {
  return f.introducedBy?.includes(`${f.name}@${f.version}`) === true;
}

/** The direct dependencies a transitive package comes through, as text; undefined if direct or unknown. */
function transitiveParents(f: Finding): string | undefined {
  if (!f.introducedBy || f.introducedBy.length === 0 || isDirect(f)) return undefined;
  const more = (f.introducedByCount ?? f.introducedBy.length) - f.introducedBy.length;
  return `${f.introducedBy.map((p) => clean(p, 80)).join(', ')}${more > 0 ? ` and ${more} more` : ''}`;
}

/**
 * The package that depends on this one, by the lockfile's own word, as text. Undefined for
 * several copies: the chain may lead to another one than the copy with the signal.
 */
function claimedParent(f: Finding): string | undefined {
  const parent = f.paths.length === 1 ? f.introducedPath?.at(-2) : undefined;
  return parent === undefined ? undefined : clean(parent, 80);
}

/**
 * The registry of a `lockfile-foreign-host` URL, as `--registry` takes it: what comes before
 * the package's path, or else the host. Always https, so that a plain `http://` still counts.
 */
function foreignRegistry(f: Finding): string | undefined {
  const url = f.signals.find((s) => s.code === 'lockfile-foreign-host')?.url;
  if (url === undefined || !SAFE_URL.test(url)) return undefined;
  const at = url.indexOf(`/${f.name}/-/`);
  return `https://${at > 0 ? url.slice(0, at) : url.split('/', 1)[0]}`;
}

function viaText(f: Finding): string | undefined {
  if (isDirect(f)) return 'a direct dependency';
  const parents = transitiveParents(f);
  return parents ? `comes in through ${parents}` : undefined;
}

function isLockfileSignal(s: Pick<Signal, 'code'>): boolean {
  return s.code.startsWith('lockfile-');
}

/** Whether the signals of a finding would not be enough without this one. */
function decides(f: Finding, code: Signal['code']): boolean {
  return f.signals.some((s) => s.code === code) && !isSuspect(hijackOf(f.signals.filter((s) => s.code !== code)));
}

/** An `--allowlist` entry to copy. An empty reason is refused there, so that somebody writes one. */
function allowEntry(id: string, code: Signal['code'], from: string): string {
  const expires = new Date(Date.parse(from) + ALLOW_DAYS * 86_400_000).toISOString().slice(0, 10);
  return JSON.stringify({ package: clean(id), ids: [code], reason: '', expires });
}

/** A URL that can go into a suggested shell command as is: no quotes, spaces or `$`. */
const SAFE_URL = /^[A-Za-z0-9._~:/@%+-]+$/;

/** Quote one argument for a POSIX shell; names and paths come from outside. */
export function shellQuote(arg: string): string {
  const text = clean(arg);
  return /^[A-Za-z0-9._~:/@%+=-]+$/.test(text) ? text : `'${text.replaceAll("'", `'\\''`)}'`;
}
