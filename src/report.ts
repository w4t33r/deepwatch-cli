import { paint } from './color.ts';
import type { Finding, RatedAdvisory } from './score.ts';
import type { Report } from './scan.ts';
import { clean } from './text.ts';
import { hijackText } from './tiers.ts';
import type { Signal } from './types.ts';

/** A rise of the EPSS probability in 30 days that is worth a mention. */
const EPSS_RISING = 0.05;

/** The verdict and the counts on one line: stderr with `--json -`, and the GitHub step summary. */
export function summaryLine(report: Report, color = false): string {
  const c = paint(color);
  const s = report.summary;
  const parts = [
    `${s.checked} package(s) checked`,
    ...(s.notChecked > 0 ? [`${s.notChecked} not checked`] : []),
    `${s.vulnerable} with advisories`,
    `${s.flagged} with hijack signals`,
    ...(s.lockfileIssues > 0 ? [`${s.lockfileIssues} with lockfile problems`] : []),
    ...(s.allowed > 0 ? [`${s.allowed} allowed`] : []),
    `${s.failing} at --fail-on ${report.failOn}`,
  ];
  return `${parts.join(', ')}: ${report.failed ? c.bold(c.red('FAIL')) : c.green('PASS')}`;
}

const CSV_HEADER = [
  'failing',
  'package',
  'version',
  'dev',
  'malicious',
  'kev',
  'max_cvss',
  'max_epss',
  'severity',
  'fix',
  'advisories',
  'hijack_score',
  'signals',
  'introduced_by',
  'allowed',
  'hijack_level',
];

/** One row per flagged package; advisory ids and signals are joined with "; ". */
export function renderCsv(report: Report): string {
  const rows = report.findings.map((f) => {
    const severity = f.advisories.find((a) => a.severity)?.severity ?? '';
    return [
      f.failing,
      f.name,
      f.version,
      f.dev,
      f.malicious,
      f.kev,
      f.cvss ?? '',
      f.epss ?? '',
      severity,
      f.fix ?? '',
      f.advisories.map((a) => a.id).join('; '),
      f.hijackScore,
      formatSignals(f.signals),
      (f.introducedBy ?? []).join('; '),
      allowedText(f).join('; '),
      f.hijack?.level ?? '',
    ].map((v) => csvCell(String(v)));
  });
  return [CSV_HEADER, ...rows].map((r) => r.join(',')).join('\r\n') + '\r\n';
}

/** `allowed until 2027-03-01 (template() is not used): GHSA-..., fresh`, one text per reason. */
export function allowedText(f: Finding): string[] {
  const groups = new Map<string, Set<string>>();
  for (const { id, reason, expires } of f.allowed ?? []) {
    const why = `(${clean(reason, 120)})`;
    const key = `allowed until ${expires} ${why}`;
    groups.set(key, (groups.get(key) ?? new Set()).add(id));
  }
  return [...groups].map(([key, ids]) => `${key}: ${[...ids].map((id) => clean(id, 60)).join(', ')}`);
}

/** `published 3 h ago [timing]; new install script: ... [strong]`. */
export function formatSignals(signals: readonly Signal[]): string {
  return signals.map(signalText).join('; ');
}

/** `published 3 h ago [timing]`; one that does not count has no strength. */
export function signalText(s: Pick<Signal, 'text' | 'strength'>): string {
  return s.strength === 'info' ? s.text : `${s.text} [${s.strength}]`;
}

/** `CVSS 7.5 HIGH, EPSS 0.12%, in CISA KEV since 2021-12-10`; missing numbers are named. */
export function ratingText(a: RatedAdvisory): string {
  if (a.malicious) return a.source === 'github' ? 'malware according to GitHub, not OSV' : 'malware';
  const delta = a.epssDelta30d ?? 0;
  return [
    a.cvss ? cvssText(a.cvss.score, a.cvss.nomenclature) : a.severity ? `${a.severity} (no CVSS score)` : 'no CVSS score',
    a.epss
      ? `EPSS ${percent(a.epss.epss)}${delta >= EPSS_RISING ? ` (up from ${percent(a.epss.epss - delta)} in 30 days)` : ''}`
      : 'no EPSS score',
    ...(a.kev ? [`in CISA KEV since ${clean(a.kev.dateAdded, 20)}${a.kev.knownRansomware ? ', used by ransomware' : ''}`] : []),
  ].join(', ');
}

/** The page of an advisory, at the database that has it. */
export function advisoryUrl(a: Pick<RatedAdvisory, 'id' | 'source'>): string {
  const base = a.source === 'github' ? 'https://github.com/advisories' : 'https://osv.dev/vulnerability';
  return `${base}/${encodeURIComponent(a.id)}`;
}

/** `CVSS 7.5 HIGH`, with the rating the CVSS specification gives the number; `CVSS-B 9.3 CRITICAL` for 4.0. */
export function cvssText(score: number, name = 'CVSS'): string {
  const word = score >= 9 ? 'CRITICAL' : score >= 7 ? 'HIGH' : score >= 4 ? 'MEDIUM' : score > 0 ? 'LOW' : 'NONE';
  return `${name} ${score.toFixed(1)} ${word}`;
}

/** The highest CVSS score of a finding, named like the advisory it comes from. */
export function topCvssText(f: Finding): string | undefined {
  if (f.cvss === undefined) return undefined;
  return cvssText(f.cvss, f.advisories.find((a) => a.cvss?.score === f.cvss)?.cvss?.nomenclature);
}

/** A probability from 0 to 1 as `0.12%` or `94%`. */
export function percent(p: number): string {
  const n = p * 100;
  return n >= 10 ? `${Math.round(n)}%` : n > 0 && n < 0.01 ? '<0.01%' : `${Number(n.toPrecision(2))}%`;
}

/** What a finding is about in a few words: `malware`, `CVSS 9.8 CRITICAL, signals to review`. */
export function badge(f: Finding): string {
  const level = f.advisories.find((a) => a.severity)?.severity;
  return [
    ...(f.malicious ? ['malware'] : []),
    ...(f.kev ? ['in CISA KEV'] : []),
    ...(f.malicious ? [] : f.cvss !== undefined ? [topCvssText(f) as string] : level ? [level] : f.advisories.length > 0 ? ['vulnerable'] : []),
    ...(f.hijack ? [hijackText(f.hijack, f.signals)] : []),
  ].join(', ') || 'nothing found';
}

/**
 * Quote when needed. Package names and advisory text come from outside: control and bidi
 * characters are dropped, and a leading =, +, - or @ is prefixed with ' so a spreadsheet
 * does not run it as a formula.
 */
function csvCell(value: string): string {
  const text = clean(value);
  const safe = /^[=+\-@]/.test(text) ? `'${text}` : text;
  return /[",\r\n]/.test(safe) ? `"${safe.replaceAll('"', '""')}"` : safe;
}
