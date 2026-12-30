# Options

These are the options of `scan`. [`inspect`](inspect.md#inspect-a-package) has all of them but
`--no-github`, `--verbose`, `--csv` and `--sarif`, and `--lockfile` of its own; `update` has only
`--cache-dir`.

| Option | Meaning |
| --- | --- |
| `--fail-on <policy>` | `suspect` (default: malware, KEV, or [signals that are enough together](hijack-signals.md#what-fails)), `kev`, `malware`, `none`, or `suspect` plus a limit for vulnerabilities: `cvss:7` (CVSS 7 or more), `epss:0.1` (EPSS 10% or more) |
| `--cooldown <hours>` | a release younger than this counts as fresh, default `72`; whole hours from 1 to 720 |
| `--no-github` | no annotations and no step summary in GitHub Actions (`--github`: annotations elsewhere) |
| `--registry <url>` | a registry of yours that packages may come from, besides npmjs and those in your own npm settings; repeatable. One that only a file of the project names needs it, also when a variable of yours leads to that file ([which registries are trusted](lockfile-checks.md#which-registries-are-trusted)) |
| `--allowlist <file>` | accepted risk: listed findings do not fail the scan until a date (see [Accepted risk](accepted-risk.md#accepted-risk)) |
| `--verbose` | list every finding, with its advisories and signals |
| `--json <file>` | full [report](json-report.md#json-report); `-` prints it to stdout |
| `--csv <file>` | one row per flagged package |
| `--sarif <file>` | findings for GitHub code scanning (see [Code scanning](ci.md#code-scanning)) |
| `--offline` | KEV and EPSS from the cache only; OSV, npm's advisories and the registry are still queried |
| `--no-content` | do not download the tarballs of recent versions to read their contents |
| `--cache-dir <dir>` | cache for KEV, EPSS and registry facts, default the user's cache folder (see [Data sources and cache](data-sources.md#data-sources-and-cache)) |
| `--osv-url <url>` | OSV API base, default `https://api.osv.dev`; npm's advisories are asked either way |

Exit codes: `0` pass, `1` at least one finding meets `--fail-on`, `2` error (bad
input, a service down, bad arguments): no verdict, never a silent pass.

## Reading the report

The report of `scan` reads from top to bottom, and the end is what stays on screen: what was
checked, what does not block, what does (the most serious kind last), and the verdict.

`Does not block` has one row per package: what is known about it (see [Vulnerability
ratings](ratings.md#vulnerability-ratings) and [Hijack
signals](hijack-signals.md#hijack-signals)). `fixed in` is one version that closes every advisory
of the package. Without `--verbose` it stops after 15 rows and says how many are left; accepted
risk is always shown. `--verbose` also lists every advisory with its rating and the strength of
every signal. Packages from git, local files or plain URLs outside the registry are not checked
for advisories (an advisory for a registry name does not apply to them) and are listed in a
warning; a plain URL that the project did not ask for is a [lockfile
problem](lockfile-checks.md#lockfile-checks).

Packages that meet `--fail-on` are grouped by kind: `MALWARE` (an advisory, or a version npm
removed), `LOCKFILE` (an entry that fetches something else; with the `git log` command that
finds the change), `HIJACK?` (a likely takeover; pin the previous version and `npm diff`
against it), `NOT ON NPM` (npm never had this version or package), `EXPLOITED` (in CISA KEV)
and `VULNERABLE`. Advice that holds for the whole
group is given once below it. Commands are on a line of their own and quote what came from
the lockfile, so they are safe to paste. `where` is the line in the lockfile, and the direct
dependencies of the project that a package comes in through (or that it is one), from the
lockfile's dependency graph, so the advice says which of your own dependencies to upgrade,
or to override the package in. The JSON report has them as `introducedBy` (at most 5, with
`introducedByCount`), the CSV as `introduced_by`. For a failing package the JSON also has
`introducedPath`, the shortest chain from a direct dependency down to it. Yarn 1 records no
roots of its own: there they come from the `package.json` next to the lockfile.

In a terminal, a line shows what the scan is doing, and the output is colored and fits the
window (at most 100 columns). For a script, use [`--json`](json-report.md#json-report): this text
may change. `NO_COLOR` turns colors off; `FORCE_COLOR=1` turns them on where there is no terminal,
as in CI logs (`FORCE_COLOR=0` turns them off).

## Lockfiles

| Lockfile | Versions | Dev / optional |
| --- | --- | --- |
| `package-lock.json`, `npm-shrinkwrap.json` | lockfileVersion 2 and 3 (npm 7+), 4 (npm 12, with patches or manifest extensions) | from the lockfile |
| `pnpm-lock.yaml` | lockfileVersion 13 (pnpm 12 with `lockfile.format: v13`, pnpm 13), 9 (pnpm 9+) and 6 (pnpm 8) | from the graph (13, 9), from the lockfile (6) |
| `yarn.lock` | Yarn 1 and Yarn 2+ | not recorded: all treated as production, with a warning |
| `bun.lock` | lockfileVersion 0-3 (Bun 1.2+) | from the graph |

Without an argument, `scan` uses the lockfile in the current folder; given a folder, the
one in it. It stops with exit code `2` if there is none, or if there are lockfiles of two
package managers. The same goes for an `npm-shrinkwrap.json` and a `package-lock.json` with
different contents, also when you name one of them: npm 11 and older install from the first,
npm 12 from the second. The binary `bun.lockb`
is not read: `bun install --save-text-lockfile --frozen-lockfile --lockfile-only`
writes `bun.lock` next to it. pnpm 7 and older (lockfileVersion 5) are not supported.

The YAML of `pnpm-lock.yaml` and Yarn 2+ is read by a strict parser of the subset those tools
write: anchors, tags, duplicate keys or odd indentation stop the scan with exit code `2` rather
than risk a package going unread. The same goes for the JSON that pnpm writes in
lockfileVersion 13. Three more are refused because the package manager does not write them: a
`bun.lock` with line breaks other than LF and CRLF, a
`package-lock.json` with a backslash in a key or with a download for a folder of the project, and
a `pnpm-lock.yaml` that names a package without having all of its entries (`packages` and, from
version 9, `snapshots`).
When the file holds two documents (pnpm itself and `configDependencies` first, then the
project), both are scanned. `configDependencies` that only `pnpm-workspace.yaml` or the
package.json names are checked as well, because pnpm 10 does not write them into the lockfile; a
range or a tag there that the lockfile does not have is exit code `2`.

A runtime that pnpm installs (Node.js, Bun or Deno, from `devEngines.runtime`) is not an npm
package: it is listed as not checked, and flagged when the lockfile downloads it from
anywhere but the official release of that version.

### A repository on GitHub

Instead of a path, `scan` takes `https://github.com/<owner>/<repo>`: the lockfile at the top of
the default branch, as of its last commit. The result is that of a scan of a clone, or exit code
`2`, and the settings of the repository are trusted as little. Only the packages are checked, not
the project's own code. In the JSON report, `lockfile` is then the page of the file at that
commit.

Another branch, a folder in the repository, a private repository and other hosts need a clone. So
does a repository that cannot be judged from here; the scan then ends with exit code `2`, never
with a pass:

- GitHub cannot list all its files;
- a file that a check opens is a link, in a submodule or in Git LFS, or its name differs from
  another one in case only;
- its settings or its lockfile name a folder or a file outside of it (a usual cache in your home
  folder, such as `~/.npm`, is fine);
- git would write other text into a clone than GitHub has (`working-tree-encoding`, or `ident` for
  a file that a check opens).

GitHub answers about 60 questions an hour without a login, and a scan has two. deepwatch sends no
token, so it cannot raise that.
