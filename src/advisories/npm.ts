import { ServiceError } from '../errors.ts';
import { fetchJson, type HttpOptions } from '../http.ts';
import { mapLimit } from '../pool.ts';
import { namesRegistry, tarballUrl } from '../registry/registry.ts';
import { compareVersions } from '../semver.ts';
import { clean } from '../text.ts';
import type { LockedPackage } from '../types.ts';
import { MALWARE_CWE, type OsvResult } from './osv.ts';
import type { Advisory } from './types.ts';

/**
 * A second opinion on malware: the bulk endpoint `npm audit` uses, which serves GitHub's
 * advisories. OSV copies those, but an hour or so later, and it withdrew some that GitHub
 * keeps. Only malware is read: for vulnerabilities OSV has the same advisories.
 *
 * npm does not document the endpoint as a public contract, so its answer is checked in
 * full, and a failure is a warning: OSV stays the source a verdict needs.
 */

export interface NpmMalware {
  /** `name@version` -> advisories that call it malware. */
  byPackage: Map<string, Advisory[]>;
  warnings: string[];
}

const NPMJS = 'https://registry.npmjs.org';
const ENDPOINT = `${NPMJS}/-/npm/v1/security/advisories/bulk`;
const NAMES_PER_REQUEST = 1000;
const ADVISORY_URL = /^https:\/\/github\.com\/advisories\/(GHSA(?:-[23456789cfghjmpqrvwx]{4}){3})$/;

export interface NpmjsRules {
  /** Scopes an .npmrc or .yarnrc.yml sends to a private registry (RegistryConfig.privateScopes). */
  privateScopes: readonly string[];
  /** Another registry than npmjs is configured for unscoped names (RegistryConfig.privateDefault). */
  privateDefault: boolean;
  /** Whether npmjs answered for this package (`name@version`). */
  known: (id: string) => boolean;
}

/**
 * Whether npmjs may be asked about a package: it comes from there. Without a URL in the
 * lockfile (pnpm, Yarn 2+, Bun) that takes two things: no other registry is configured, and
 * npmjs knows the package. Otherwise the name of a private package would leave the machine.
 * The caller leaves out packages whose URL is not what it should be, but not those that
 * `isNamedByNpmjs`.
 */
export function isFromNpmjs(p: Pick<LockedPackage, 'name' | 'version' | 'source' | 'resolved'>, rules: NpmjsRules): boolean {
  if (p.source !== 'registry') return false;
  const scope = p.name.startsWith('@') ? p.name.slice(0, p.name.indexOf('/')).toLowerCase() : undefined;
  if (scope !== undefined && rules.privateScopes.some((s) => s.toLowerCase() === scope)) return false;
  if (namesRegistry(p)) return tarballUrl(p).startsWith(`${NPMJS}/`);
  return !rules.privateDefault && rules.known(`${p.name}@${p.version}`);
}

/**
 * The packages npmjs may be asked about, and a warning for those that come from another
 * registry: for them this check does not run. A package npmjs does not have is not counted,
 * the registry check names it.
 */
export function askableAtNpmjs<T extends LockedPackage>(pkgs: readonly T[], rules: NpmjsRules): { ask: T[]; warnings: string[] } {
  const ask = pkgs.filter((p) => isFromNpmjs(p, rules));
  const elsewhere = pkgs.filter((p) => !isFromNpmjs(p, { ...rules, known: () => true })).length;
  if (elsewhere === 0) return { ask, warnings: [] };
  const why = 'the project uses another registry for them, or registry settings that deepwatch cannot read (OSV was asked)';
  return { ask, warnings: [`npm's own malware list was not asked about ${elsewhere} package(s): ${why}`] };
}

export async function queryNpmMalware(
  pkgs: ReadonlyArray<{ name: string; version: string }>,
  http?: HttpOptions,
): Promise<NpmMalware> {
  const versions = new Map<string, Set<string>>();
  for (const { name, version } of pkgs) versions.set(name, (versions.get(name) ?? new Set()).add(version));
  const names = [...versions.keys()].sort();
  const chunks: string[][] = [];
  for (let at = 0; at < names.length; at += NAMES_PER_REQUEST) chunks.push(names.slice(at, at + NAMES_PER_REQUEST));

  const byPackage = new Map<string, Advisory[]>();
  const problems = new Set<string>();
  const unread: string[] = [];
  let notAsked = 0;
  await mapLimit(chunks, 2, async (chunk) => {
    let entries: Entry[];
    try {
      const body = JSON.stringify(Object.fromEntries(chunk.map((n) => [n, [...(versions.get(n) as Set<string>)]])));
      const init = { method: 'POST', headers: { 'content-type': 'application/json' }, body };
      entries = readAnswer(await fetchJson(ENDPOINT, init, http), new Set(chunk));
    } catch (err) {
      if (!(err instanceof ServiceError)) throw err;
      problems.add(clean(err.message.replace(`${ENDPOINT}: `, ''), 120));
      notAsked += chunk.length;
      return;
    }
    for (const { name, range, advisory } of entries) {
      for (const version of versions.get(name) as Set<string>) {
        // npm answers for the versions asked about, but the verdict must not rest on that.
        const hit = inRange(version, range);
        if (hit === undefined) unread.push(`${name}@${version} (${advisory.id}, "${clean(range, 40)}")`);
        if (hit !== true) continue;
        const id = `${name}@${version}`;
        const list = byPackage.get(id) ?? [];
        if (!list.some((a) => a.id === advisory.id)) byPackage.set(id, [...list, advisory]);
      }
    }
  });

  const warnings: string[] = [];
  if (notAsked > 0) {
    warnings.push(
      `npm's own malware list was not checked for ${notAsked} package(s), only OSV: ${[...problems].join('; ')}`,
    );
  }
  if (unread.length > 0) {
    warnings.push(`npm lists malware for versions deepwatch cannot read, check by hand: ${unread.sort().join(', ')}`);
  }
  return { byPackage, warnings };
}

/**
 * OSV's result with the packages added that only npm calls malware. A package OSV already
 * knows as malware stays as it is, so the same advisory is not listed twice.
 */
export function addNpmMalware(osv: OsvResult, npm: NpmMalware): OsvResult {
  const advisories = new Map(osv.advisories);
  const byPackage = new Map(osv.byPackage);
  for (const [id, found] of npm.byPackage) {
    const known = byPackage.get(id) ?? [];
    if (known.some((key) => advisories.get(key)?.malicious)) continue;
    // Keys of their own: OSV may list the same advisory, not as malware, for another package.
    const added = found.map((a) => {
      const key = `npm:${a.id}`;
      advisories.set(key, a);
      return key;
    });
    byPackage.set(id, [...known.filter((key) => !found.some((a) => a.id === key)), ...added]);
  }
  return { advisories, byPackage };
}

interface Entry {
  name: string;
  range: string;
  advisory: Advisory;
}

/** The malware in an answer. Anything in it that is not as expected makes all of it a ServiceError. */
function readAnswer(answer: unknown, asked: ReadonlySet<string>): Entry[] {
  const bad = (what: string) => new ServiceError(`${ENDPOINT}: unexpected answer (${what})`);
  if (!isObject(answer)) throw bad('not an object');
  const entries: Entry[] = [];
  for (const [name, list] of Object.entries(answer)) {
    if (!asked.has(name)) throw bad('a package that was not asked about');
    if (!Array.isArray(list)) throw bad('advisories are not a list');
    for (const raw of list) {
      if (!isObject(raw)) throw bad('an advisory is not an object');
      const { url, title, vulnerable_versions: range, cwe } = raw;
      const id = typeof url === 'string' ? ADVISORY_URL.exec(url)?.[1] : undefined;
      if (id === undefined) throw bad('an advisory without a GitHub id');
      if (typeof range !== 'string') throw bad(`${id} has no versions`);
      if (!Array.isArray(cwe) || !cwe.every((c) => typeof c === 'string')) throw bad(`${id} has no CWE list`);
      if (!cwe.includes(MALWARE_CWE)) continue;
      const advisory: Advisory = {
        id,
        aliases: [],
        cves: [],
        cvss: [],
        cwes: cwe,
        malicious: true,
        npm: [],
        source: 'github',
      };
      if (typeof title === 'string') advisory.summary = title;
      entries.push({ name, range, advisory });
    }
  }
  return entries;
}

/** Whether a version is in a range like `>=1.0.0 <1.2.3 || =2.0.0`; undefined when it cannot be read. */
export function inRange(version: string, range: string): boolean | undefined {
  let result: boolean | undefined = false;
  for (const part of range.split('||')) {
    const hit = inPart(version, part.trim());
    if (hit === true) return true;
    if (hit === undefined) result = undefined;
  }
  return result;
}

function inPart(version: string, part: string): boolean | undefined {
  if (part === '*') return true;
  const tokens = part.replace(/([<>=])\s+/g, '$1').split(/[\s,]+/).filter((t) => t !== '');
  if (tokens.length === 0) return undefined;
  let inside = true;
  for (const token of tokens) {
    const m = /^(<=|>=|<|>|=)?(\d.*)$/.exec(token);
    if (!m) return undefined;
    const [, op = '=', bound = ''] = m;
    // `>=0` is how "every version" is written: prereleases of 0.0.0 are meant too.
    if (bound === '0' && (op === '>=' || op === '>')) continue;
    const order = compareVersions(version, bound);
    if (order === undefined) return undefined;
    const ok = op === '<' ? order < 0 : op === '<=' ? order <= 0 : op === '>' ? order > 0 : op === '>=' ? order >= 0 : order === 0;
    inside &&= ok;
  }
  return inside;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
