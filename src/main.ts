import { existsSync } from 'node:fs';
import { appendFile, writeFile } from 'node:fs/promises';
import { parseArgs } from 'node:util';

import { loadAllowlist } from './allowlist.ts';
import { defaultCacheDir, OLD_CACHE_DIR } from './cache-dir.ts';
import { InputError, ServiceError } from './errors.ts';
import type { HttpOptions } from './http.ts';
import { loadIntel } from './intel/cache.ts';
import { lockfileAt } from './lockfile/index.ts';
import { paint } from './color.ts';
import { annotations, stepSummary } from './github.ts';
import { inspect, inspectSummary, renderInspection } from './inspect.ts';
import { renderCsv, summaryLine } from './report.ts';
import { toSarif } from './sarif.ts';
import { openRepository, repositoryName, type Repository } from './repository.ts';
import { scan, type Report } from './scan.ts';
import { parseFailOn } from './score.ts';
import { renderReport, type Style } from './terminal.ts';
import { clean, jsonWithoutCommands, withoutCommands, withoutCredentials } from './text.ts';
import type { Env } from './types.ts';
import { VERSION } from './version.ts';

/** Exit codes: the CI contract. */
export const EXIT = { pass: 0, fail: 1, error: 2 } as const;

export interface Io {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  /** Whether each stream gets ANSI colors (see useColor). Default: neither. */
  color?: { stdout: boolean; stderr: boolean };
  /** Columns of the terminal stdout is; undefined when it is not one. */
  width?: number;
  /** Shows what is going on until the next call; undefined clears it. Only on a terminal. */
  progress?: (text: string | undefined) => void;
}

/** Overrides for tests: network stand-ins and fixed time. */
export interface Deps {
  http?: HttpOptions;
  kevUrls?: string[];
  epssBaseUrl?: string;
  now?: () => Date;
  /** Stands in for process.env. */
  env?: Env;
}

export const USAGE = `Usage:
  deepwatch scan [lockfile] [options]   check a lockfile, or the one in a folder (default: the
                                        current folder)
  deepwatch scan https://github.com/<owner>/<repo> [options]
                                        check a public repository without a clone: the
                                        lockfile at the top of its default branch
  deepwatch inspect <name[@version]> [options]
                                        look into one package: its registry history,
                                        advisories and hijack signals; without a
                                        version, or with @latest, the latest one
  deepwatch update [--cache-dir <dir>]  download KEV and EPSS into the cache
  deepwatch --version                   print the version

Options for scan:
  --fail-on <policy>   exit 1 when a finding meets it:
                         malware   malware only
                         kev       malware or a KEV vulnerability
                         suspect   kev, or signs of a takeover or a tampered
                                   lockfile that are enough together (default)
                         cvss:7    suspect, or a vulnerability with CVSS 7 or more
                         epss:0.1  suspect, or one with an EPSS probability of 10%
                                   or more
                         none      never
  --cooldown <hours>   a release younger than this counts as fresh: whole hours,
                       1 to 720. Default: 72
  --registry <url>     a registry of yours that packages may come from, besides npmjs
                       and your own npm settings; needed for one that only a file
                       of the project names (repeatable)
  --allowlist <file>   accepted risk: findings listed there with a reason and a last
                       day do not fail the scan (malware always does)
  --verbose            list every finding, with its advisories and signals
  --json <file>        write the full report as JSON; "-" prints it to stdout
  --csv <file>         write one row per flagged package as CSV
  --sarif <file>       write the findings as SARIF, for GitHub code scanning
  --offline            take KEV and EPSS from the cache only (OSV, npm's
                       advisories and the registry are still queried)
  --no-content         do not download the tarballs of recent versions to
                       read their contents (they are never run either way)
  --cache-dir <dir>    cache folder (KEV, EPSS, registry). Default: deepwatch in the
                       cache folder of the user, such as ~/.cache/deepwatch
  --no-github          in GitHub Actions, no annotations and no step summary
                       (they are on there; --github turns them on elsewhere)
  --osv-url <url>      OSV API base URL. Default: https://api.osv.dev

Options for inspect: --fail-on, --cooldown, --allowlist, --json, --offline,
--no-content, --cache-dir and --osv-url as for scan, and:
  --lockfile <file>    also show the package's entries in this lockfile, checked
                       for tampering
  --registry <url>     the registry to ask (the first, if repeated); each one also
                       counts as yours. Default: https://registry.npmjs.org, or
                       the one that your own npm settings name for the package's
                       scope or, without a version, for every package

Exit codes: 0 pass, 1 findings at --fail-on, 2 error (no verdict).
`;

/** The output inside main: `annotation` is for the `::error ...` lines of github.ts, which a runner has to understand. */
type Out = Io & { annotation: (line: string) => void };

export async function main(argv: readonly string[], given: Io, deps: Deps = {}): Promise<number> {
  // Whatever is printed, an error or a key of the lockfile included, goes through here or writeOutput.
  // What a CI runner would take for a command goes too; only github.ts makes some on purpose.
  const io: Out = {
    ...given,
    stdout: (text) => given.stdout(withoutCommands(withoutCredentials(text))),
    stderr: (text) => given.stderr(withoutCommands(withoutCredentials(text))),
    annotation: (line) => given.stderr(`::${withoutCommands(withoutCredentials(line.slice(2)))}\n`),
  };
  const [command, ...rest] = argv;
  try {
    switch (command) {
      case 'scan':
        if (hasHelp(rest)) return printUsage(io);
        return await runScan(rest, io, deps);
      case 'update':
        if (hasHelp(rest)) return printUsage(io);
        return await runUpdate(rest, io, deps);
      case 'inspect':
        if (hasHelp(rest)) return printUsage(io);
        return await runInspect(rest, io, deps);
      case 'version':
      case '--version':
      case '-v':
        io.stdout(`${VERSION}\n`);
        return EXIT.pass;
      case undefined:
      case 'help':
      case '--help':
      case '-h':
        io.stdout(USAGE);
        return command === undefined ? EXIT.error : EXIT.pass;
      default:
        io.stderr(`deepwatch: unknown command "${command}"\n\n${USAGE}`);
        return EXIT.error;
    }
  } catch (err) {
    if (isUsageError(err)) {
      io.stderr(`deepwatch: ${(err as Error).message}\n\n${USAGE}`);
    } else if (err instanceof InputError || err instanceof ServiceError) {
      // Messages can quote the lockfile or a service: print them safely.
      io.stderr(`deepwatch: ${clean(err.message)}\n`);
    } else {
      io.stderr(`deepwatch: unexpected error: ${(err as Error).stack ?? String(err)}\n`);
    }
    return EXIT.error;
  }
}

/** Whether `--help` or `-h` is among a subcommand's options. After `--` it is a file name: the help would pass unchecked. */
function hasHelp(args: readonly string[]): boolean {
  const end = args.indexOf('--');
  const options = end === -1 ? args : args.slice(0, end);
  return options.includes('--help') || options.includes('-h');
}

/** Prints the top-level usage text, the same as a bare `--help`. */
function printUsage(io: Io): number {
  io.stdout(USAGE);
  return EXIT.pass;
}

async function runScan(args: readonly string[], io: Out, deps: Deps): Promise<number> {
  const { values, positionals } = parseArgs({
    args: [...args],
    allowPositionals: true,
    allowNegative: true,
    options: {
      github: { type: 'boolean' },
      verbose: { type: 'boolean', default: false },
      'fail-on': { type: 'string', default: 'suspect' },
      cooldown: { type: 'string', default: '72' },
      registry: { type: 'string', multiple: true },
      json: { type: 'string' },
      csv: { type: 'string' },
      sarif: { type: 'string' },
      offline: { type: 'boolean', default: false },
      content: { type: 'boolean', default: true },
      'cache-dir': { type: 'string' },
      'osv-url': { type: 'string' },
      allowlist: { type: 'string' },
    },
  });
  if (positionals.length > 1) throw new InputError('scan takes one lockfile');
  const cooldownHours = parseCooldown(values.cooldown);

  const { progress } = io;
  const place = positionals[0] ?? process.cwd();
  const name = repositoryName(place);
  if (name) progress?.('Asking GitHub for the files of the repository');
  const repository = name && (await openRepository(name, deps.http).finally(() => progress?.(undefined)));
  const scanAt = async (path: string) => scan({
    lockfile: await lockfileAt(path),
    ...(progress && { onProgress: progress }),
    failOn: parseFailOn(values['fail-on']),
    cooldownHours,
    registries: values.registry ?? [],
    env: deps.env ?? process.env,
    cacheDir: cacheDirOf(values['cache-dir'], io, deps),
    offline: values.offline,
    content: values.content,
    ...(values['osv-url'] && { osvUrl: values['osv-url'] }),
    ...(values.allowlist !== undefined && { allowlist: await loadAllowlist(values.allowlist) }),
    ...(deps.kevUrls && { kevUrls: deps.kevUrls }),
    ...(deps.epssBaseUrl && { epssBaseUrl: deps.epssBaseUrl }),
    ...(deps.http && { http: deps.http }),
    ...(deps.now && { now: deps.now }),
  });
  const report = await (repository ? scanRepository(repository, scanAt) : scanAt(place)).finally(() => progress?.(undefined));

  const warn = paint(io.color?.stderr ?? false).yellow('warning:');
  for (const w of report.warnings) io.stderr(`${warn} ${clean(w)}\n`);
  const json = publicJson(report);
  if (values.json === '-') {
    io.stdout(json);
    io.stderr(`${summaryLine(report, io.color?.stderr ?? false)}\n`);
  } else {
    io.stdout(renderReport(report, { ...styleOf(io), verbose: values.verbose }));
    if (values.json) await writeOutput(values.json, json);
  }
  if (values.csv) await writeOutput(values.csv, withoutCommands(renderCsv(report)));
  const env = deps.env ?? process.env;
  if (values.sarif) {
    const { sarif, leftOut } = toSarif(report, env['GITHUB_WORKSPACE'] ?? process.cwd(), process.cwd());
    await writeOutput(values.sarif, publicJson(sarif));
    if (leftOut > 0) io.stderr(`${warn} ${leftOut} finding(s) did not fit in the SARIF file: see the JSON report\n`);
  }
  if (values.github ?? env['GITHUB_ACTIONS'] === 'true') await reportToGithub(report, io, env);
  return report.failed ? EXIT.fail : EXIT.pass;
}

/** The same scan of files that GitHub has. Paths are written as the repository has them, the lockfile as its page. */
async function scanRepository(repository: Repository, scanAt: (path: string) => Promise<Report>): Promise<Report> {
  try {
    const report = await repository.run(() => scanAt(repository.root));
    return { ...report, lockfile: repository.urlOf(report.lockfile), warnings: report.warnings.map((w) => repository.readable(w)) };
  } catch (err) {
    if (err instanceof InputError) throw new InputError(repository.readable(err.message));
    throw err;
  }
}

/**
 * Annotations go to stderr (the runner reads workflow commands from both streams, and
 * stdout may hold the JSON report); the summary is appended to $GITHUB_STEP_SUMMARY. A
 * summary that cannot be written is a warning: it changes neither verdict nor exit code.
 */
async function reportToGithub(report: Report, io: Out, env: Env): Promise<void> {
  const cwd = process.cwd();
  const { lines, leftOut } = annotations(report, env['GITHUB_WORKSPACE'] ?? cwd, cwd);
  for (const line of lines) io.annotation(line);
  const file = env['GITHUB_STEP_SUMMARY'];
  if (!file) return;
  try {
    await appendFile(file, withoutCredentials(stepSummary(report, leftOut)));
  } catch (err) {
    io.stderr(`warning: cannot write the GitHub step summary: ${clean((err as Error).message)}\n`);
  }
}

async function runInspect(args: readonly string[], io: Io, deps: Deps): Promise<number> {
  const { values, positionals } = parseArgs({
    args: [...args],
    allowPositionals: true,
    allowNegative: true,
    options: {
      'fail-on': { type: 'string', default: 'suspect' },
      cooldown: { type: 'string', default: '72' },
      registry: { type: 'string', multiple: true },
      lockfile: { type: 'string' },
      json: { type: 'string' },
      offline: { type: 'boolean', default: false },
      content: { type: 'boolean', default: true },
      'cache-dir': { type: 'string' },
      'osv-url': { type: 'string' },
      allowlist: { type: 'string' },
    },
  });
  if (positionals.length !== 1) {
    throw new InputError('inspect takes one package as name@version, e.g. lodash@4.17.21, or its name for the latest version');
  }
  if (values.lockfile !== undefined && repositoryName(values.lockfile)) throw new InputError('--lockfile takes a file on this disk, not an address');
  io.progress?.(`Looking up ${positionals[0] as string}`);
  const result = await inspect({
    spec: positionals[0] as string,
    failOn: parseFailOn(values['fail-on']),
    cooldownHours: parseCooldown(values.cooldown),
    cacheDir: cacheDirOf(values['cache-dir'], io, deps),
    offline: values.offline,
    content: values.content,
    env: deps.env ?? process.env,
    ...(values.registry?.[0] !== undefined && { registry: values.registry[0], registries: values.registry }),
    ...(values.lockfile && { lockfile: await lockfileAt(values.lockfile) }),
    ...(values['osv-url'] && { osvUrl: values['osv-url'] }),
    ...(values.allowlist !== undefined && { allowlist: await loadAllowlist(values.allowlist) }),
    ...(deps.kevUrls && { kevUrls: deps.kevUrls }),
    ...(deps.epssBaseUrl && { epssBaseUrl: deps.epssBaseUrl }),
    ...(deps.http && { http: deps.http }),
    ...(deps.now && { now: deps.now }),
  }).finally(() => io.progress?.(undefined));
  const warn = paint(io.color?.stderr ?? false).yellow('warning:');
  for (const w of result.warnings) io.stderr(`${warn} ${clean(w)}\n`);
  const json = publicJson(result);
  if (values.json === '-') {
    io.stdout(json);
    io.stderr(`${inspectSummary(result, io.color?.stderr ?? false)}\n`);
  } else {
    io.stdout(renderInspection(result, styleOf(io)));
    if (values.json) await writeOutput(values.json, json);
  }
  return result.failed ? EXIT.fail : EXIT.pass;
}

/** `--cache-dir`, or the user's cache folder: with a word about a cache left where it used to be. */
function cacheDirOf(option: string | undefined, io: Io, deps: Deps): string {
  if (option !== undefined) return option;
  const dir = defaultCacheDir(deps.env ?? process.env);
  if (existsSync(OLD_CACHE_DIR)) {
    const warn = paint(io.color?.stderr ?? false).yellow('warning:');
    io.stderr(
      `${warn} ${OLD_CACHE_DIR} in this folder is no longer used: the cache is now ${dir}. ` +
        `Delete the old one, cache the new folder in CI, or pass --cache-dir\n`,
    );
  }
  return dir;
}

function styleOf(io: Io): Style {
  return { color: io.color?.stdout ?? false, ...(io.width !== undefined && { width: io.width }) };
}

function parseCooldown(value: string): number {
  const hours = Number(value);
  if (!/^\d+$/.test(value) || hours < 1 || hours > 24 * 30) {
    throw new InputError(`--cooldown must be whole hours from 1 to 720, got "${value}"`);
  }
  return hours;
}

async function runUpdate(args: readonly string[], io: Io, deps: Deps): Promise<number> {
  const { values } = parseArgs({
    args: [...args],
    options: { 'cache-dir': { type: 'string' } },
  });
  const cacheDir = cacheDirOf(values['cache-dir'], io, deps);
  const intel = await loadIntel(new Set(), {
    cacheDir,
    force: true,
    ...(deps.kevUrls && { kevUrls: deps.kevUrls }),
    ...(deps.epssBaseUrl && { epssBaseUrl: deps.epssBaseUrl }),
    ...(deps.http && { http: deps.http }),
    ...(deps.now && { now: deps.now }),
  });
  for (const w of intel.warnings) io.stderr(`warning: ${w}\n`);
  if (!intel.downloaded.kev || !intel.downloaded.epss) {
    io.stderr('deepwatch: update failed: the cache was not refreshed\n');
    return EXIT.error;
  }
  const past = intel.epssPast ? `, trend from ${intel.epssPast.scoreDate}` : ', no trend data';
  io.stdout(
    `KEV ${intel.kev.version} (${intel.kev.entries.size} CVEs), ` +
      `EPSS ${intel.epss.scoreDate} (${intel.epss.rows} CVEs${past}) -> ${cacheDir}\n`,
  );
  return EXIT.pass;
}

async function writeOutput(path: string, text: string): Promise<void> {
  try {
    await writeFile(path, withoutCredentials(text));
  } catch (err) {
    throw new InputError(`cannot write ${path}: ${(err as Error).message}`);
  }
}

function isUsageError(err: unknown): boolean {
  const code = (err as NodeJS.ErrnoException | undefined)?.code;
  return typeof code === 'string' && code.startsWith('ERR_PARSE_ARGS');
}

/**
 * Credentials go from each text on its own: in the finished JSON nothing tells where a URL ends.
 * Commands to a CI runner go from files as well: a later step may print them.
 */
function publicJson(value: unknown): string {
  const json = JSON.stringify(value, (_, v: unknown) => (typeof v === 'string' ? withoutCredentials(v) : v), 2);
  return `${jsonWithoutCommands(json)}\n`;
}
