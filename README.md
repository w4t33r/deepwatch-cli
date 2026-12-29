# deepwatch

[![npm](https://img.shields.io/npm/v/deepwatch-cli)](https://www.npmjs.com/package/deepwatch-cli)
[![CI](https://github.com/w4t33r/deepwatch-cli/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/w4t33r/deepwatch-cli/actions/workflows/ci.yml)
[![license](https://img.shields.io/npm/l/deepwatch-cli)](LICENSE)

Checks your lockfile **before** you install: what to fix first, and which package looks like
it was just hijacked. For npm, pnpm, Yarn and Bun.

```sh
npx deepwatch-cli@0.5.2 scan
```

Vulnerability scanners know what someone has already reported. A package taken over an hour
ago has no advisory yet, so deepwatch also looks at the release itself:

- **Known problems:** malware and vulnerabilities from OSV, and malware from npm's own
  advisories, rated by [CVSS, EPSS and CISA KEV](#vulnerability-ratings).
- **Hijacked releases:** a [new install script, another publisher, lost provenance](#hijack-signals)
  and more, compared with the version before.
- **What is inside:** the [contents of suspicious tarballs](#package-contents), such as code that
  starts reading tokens or hides a payload.
- **A tampered lockfile:** [entries that fetch something else](#lockfile-checks) than what the
  project asked for.
- **Lookalikes:** [typosquats](#typosquatting) and [dependency confusion](#dependency-confusion).

It never installs or runs a dependency. It reads the lockfile and registry metadata, and only
for a version that already looks suspicious does it download the tarball, to read it in
memory. Exit code `1` stops the build, and every finding says why and what to do.

deepwatch is young (0.x): the report format may still change between minor versions.

**Contents:** [Install](#install) · [Usage](#usage) · [Lockfiles](#lockfiles) ·
[Options](#options) · [Vulnerability ratings](#vulnerability-ratings) ·
[Hijack signals](#hijack-signals) · [Package contents](#package-contents) ·
[Accepted risk](#accepted-risk) · [Inspect a package](#inspect-a-package) ·
[Lockfile checks](#lockfile-checks) · [In CI](#in-ci) ·
[Data sources and cache](#data-sources-and-cache) · [Contributing](#contributing)

## Install

Requires Node.js 24 or newer. No runtime dependencies, no install scripts.

```sh
npx deepwatch-cli@0.5.2 scan          # run once, without installing
npm install -g deepwatch-cli          # or install the `deepwatch` command
```

The npm package is `deepwatch-cli` (npm refuses the bare name `deepwatch` as too close
to an existing package); it installs the command `deepwatch` (and the alias
`deepwatch-cli`, so `npx deepwatch-cli` works).

Pin the exact version in CI (`deepwatch-cli@0.5.2`, not `@latest`): a scanner
for hijacked packages should not itself be pulled in at whatever version is newest.

## Usage

```sh
deepwatch scan                          # the lockfile in the current folder
deepwatch scan path/to/pnpm-lock.yaml --json report.json --csv report.csv
deepwatch scan --fail-on cvss:7         # also fail on vulnerabilities with CVSS 7 or more
deepwatch inspect ua-parser-js@0.7.29   # look into one package version
deepwatch update                        # refresh the KEV/EPSS cache
deepwatch --version
```

```
deepwatch 0.5.2  package-lock.json

  ✔ Lockfile    6 packages, no sign of tampering
  ✖ Advisories  4 packages with known problems: 2 with malware
  ✖ Registry    2 packages with something unusual: 2 removed by npm
  ! Not checked 1 package from git, files or URLs (see the warning)

Does not block  2 packages, most serious first
  minimist@1.2.5  vulnerability, CVSS 9.8 CRITICAL, EPSS 4.6%, fixed in 1.2.6
  lodash@4.17.20  4 vulnerabilities, up to CVSS 8.1 HIGH and EPSS 21%, fixed in 4.18.0

✖ MALWARE  2 packages: known malicious code, or a version taken off npm

  flatmap-stream@0.1.1 (dev)
    where  package-lock.json:16, comes in through event-stream@3.3.6
    why    GHSA-9x64-5r7x-2q53: Malicious Package in flatmap-stream,
           https://osv.dev/vulnerability/GHSA-9x64-5r7x-2q53
           version removed from the npm registry
    do     Do not install it. Remove it: upgrade or drop event-stream@3.3.6, which pulls it in.

  ua-parser-js@0.7.29
    ...

  For all 2
    Any machine or CI runner that installed it is compromised: rotate the tokens and keys it could
    read.

✖ FAIL  2 of 6 packages block this install; 1 not checked
        --fail-on suspect blocks malware, exploited vulnerabilities and likely takeovers
```

It reads from top to bottom, and the end is what stays on screen: what was checked, what
does not block, what does (the most serious kind last), and the verdict.

`Does not block` has one row per package: what is known about it (see
[Vulnerability ratings](#vulnerability-ratings) and [Hijack signals](#hijack-signals)). `fixed in`
is one version that closes every advisory of the package. Without `--verbose` it stops
after 15 rows and says how many are left; accepted risk is always shown. `--verbose` also
lists every advisory with its rating and the strength of every signal. Packages from git,
local files or plain URLs are not checked for advisories (an advisory for a registry name
does not apply to them) and are listed in a warning; a plain URL that the project did not
ask for is a [lockfile problem](#lockfile-checks).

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
window (at most 100 columns). For a script, use `--json`: this text may change. `NO_COLOR`
turns colors off; `FORCE_COLOR=1` turns them on where there is no terminal, as in CI
logs (`FORCE_COLOR=0` turns them off).

## Lockfiles

| Lockfile | Versions | Dev / optional |
| --- | --- | --- |
| `package-lock.json`, `npm-shrinkwrap.json` | lockfileVersion 2 and 3 (npm 7+), 4 (npm 12, with patches or manifest extensions) | from the lockfile |
| `pnpm-lock.yaml` | lockfileVersion 9 (pnpm 9+) and 6 (pnpm 8) | from the graph (9), from the lockfile (6) |
| `yarn.lock` | Yarn 1 and Yarn 2+ | not recorded: all treated as production, with a warning |
| `bun.lock` | lockfileVersion 0-3 (Bun 1.2+) | from the graph |

Without an argument, `scan` uses the lockfile in the current folder; given a folder, the
one in it. It stops with exit code `2` if there is none, or if there are lockfiles of two
package managers. The binary `bun.lockb`
is not read: `bun install --save-text-lockfile --frozen-lockfile --lockfile-only`
writes `bun.lock` next to it. pnpm 7 and older (lockfileVersion 5) are not supported.

The YAML of `pnpm-lock.yaml` and Yarn 2+ is read by a strict parser of the subset
those tools write: anchors, tags, duplicate keys or odd indentation stop the scan
with exit code `2` rather than risk a package going unread.

## Options

| Option | Meaning |
| --- | --- |
| `--fail-on <policy>` | `suspect` (default: malware, KEV, or [signals that are enough together](#what-fails)), `kev`, `malware`, `none`, or `suspect` plus a limit for vulnerabilities: `cvss:7` (CVSS 7 or more), `epss:0.1` (EPSS 10% or more) |
| `--cooldown <hours>` | a release younger than this counts as fresh, default `72` |
| `--no-github` | no annotations and no step summary in GitHub Actions (`--github`: annotations elsewhere) |
| `--registry <url>` | a registry that lockfile URLs may point to, besides npmjs and the `.npmrc` and `.yarnrc.yml` settings; repeatable |
| `--allowlist <file>` | accepted risk: listed findings do not fail the scan until a date (see [Accepted risk](#accepted-risk)) |
| `--verbose` | list every finding, with its advisories and signals |
| `--json <file>` | full report; `-` prints it to stdout |
| `--csv <file>` | one row per flagged package |
| `--sarif <file>` | findings for GitHub code scanning (see [Code scanning](#code-scanning)) |
| `--offline` | KEV and EPSS from the cache only; OSV, npm's advisories and the registry are still queried |
| `--no-content` | do not download suspicious tarballs to compare their contents |
| `--cache-dir <dir>` | cache for KEV, EPSS and registry facts, default the user's cache folder (see [Data sources and cache](#data-sources-and-cache)) |
| `--osv-url <url>` | OSV API base, default `https://api.osv.dev`; npm's advisories are asked either way |

Exit codes: `0` pass, `1` at least one finding meets `--fail-on`, `2` error (bad
input, a service down, bad arguments): no verdict, never a silent pass.

## Vulnerability ratings

A known vulnerability is rated by three public sources, shown side by side and never
summed into a number of our own, because they answer different questions:

| Source | Question | Shown as |
| --- | --- | --- |
| [CVSS](https://www.first.org/cvss/) (FIRST) | How bad is it if someone uses it? | `CVSS 7.5 HIGH`: 0-10, with the rating the standard gives it (LOW from 0.1, MEDIUM from 4, HIGH from 7, CRITICAL from 9) |
| [EPSS](https://www.first.org/epss/) (FIRST) | How likely is it to be exploited in the next 30 days? | `EPSS 0.12%`, with `up from ...` when it rose by 5 percentage points or more in 30 days |
| [KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (CISA) | Do attackers already use it? | `in CISA KEV since ...` |

The CVSS score is computed from the advisory's vector: the base score for 3.0 and 3.1, and
for 4.0 with its threat metric, as GitHub does. A 4.0 score is shown under the name the standard
gives it: `CVSS-B` for the base score, `CVSS-BT` when the vector has the threat metric (in the
JSON as `nomenclature`). With both, 4.0 counts. A package shows the
highest CVSS and the highest EPSS of its advisories, which may come from different ones;
`--verbose` and the JSON report list each advisory.

Findings are ordered by malware, KEV, hijack signals, CVSS and then EPSS. By default only
malware, KEV and likely takeovers fail a scan. To fail on more, pick one limit:
`--fail-on cvss:7` or `--fail-on epss:0.1` (a probability of 10%). Both also fail on
everything the default does. A dev-only package is marked `(dev)` and treated like any
other: `npm ci` installs it in CI, and dev tools run on developer machines.

Missing data is shown as missing, never as low risk. Without a CVSS vector, `cvss:` uses
the lowest score that GitHub's level stands for (HIGH is 7). An advisory that a limit has
no number for is named in a warning. Malware (a `MAL-` advisory or CWE-506) has no rating
and always fails, except with `--fail-on none`.

Malware is looked up in two places. OSV is asked about every registry package. npm's bulk
advisory endpoint, which `npm audit` uses and which serves GitHub's advisories, is asked as
well, because OSV copies those later and has withdrawn some that GitHub keeps. Only its malware
is read. A package that only GitHub calls malware fails like any other malware, and the report
says `malware according to GitHub, not OSV`. In the JSON report, that advisory has
`"source": "github"`; an advisory without `source` comes from OSV.

Only packages from npmjs are asked about there: not those from another registry, from a scope
that `.npmrc` or `.yarnrc.yml` sends elsewhere, or with a URL that failed the [lockfile
checks](#lockfile-checks). A lockfile without URLs (pnpm, Yarn 2+, Bun) does not say where a
package comes from, so nothing is asked for it when another default registry is configured,
when a registry setting cannot be read, or when npmjs does not have it. A warning says how many
packages were not asked about because they come from another registry. If the endpoint fails or
answers something unexpected, a warning says for how many packages only OSV was checked.

OSV or GitHub may list every version of a name as malware, npm's empty placeholder
(`fs@0.0.1-security`) included. deepwatch reads the tarball of such a version, and when it is
npm's own and holds no code, a warning replaces the malware finding. Every copy in the
lockfile has to come from npm's registry and have the hash of that tarball. It stays malware
with `--no-content` or `--offline`, and in a Yarn 2+ lockfile, which records no such hash.

## Hijack signals

Advisories only cover what someone has already reported. A package taken over an
hour ago has none yet, so deepwatch also compares each installed version with the
version before it on the registry, and looks for what a takeover tends to change.
A takeover often publishes twice, and the second release looks just like the first. So
a version within the cooldown is compared with the last one that came out at least a
cooldown before it (with the version right before, if there is none), and `npm diff` and
the version to pin name that one too. Past the cooldown it is the version right before:
telling when each one came out takes the full packument, which is only read within it.
A release is always compared with an earlier release, and with a prerelease only when
there is no other: nightly builds often come from another workflow. Only a dropped provenance or
trusted publisher is also looked for in the prereleases between the two (`2.0.0-rc.2` for `2.0.0`).

| Signal | Strength |
| --- | --- |
| The version was removed from the npm registry (npm removes malware) | conclusive |
| npm has no such version and no record that it ever had, or no package of this name: a typing mistake or a badly merged lockfile. A version that OSV knows, or of a package npm replaced with a `-security` placeholder, counts as removed | conclusive |
| A new `preinstall` / `install` / `postinstall` the previous version did not have | strong |
| An install command that pipes a download into a shell, downloads a file, runs PowerShell, opens `/dev/tcp`, decodes base64, or runs inline code that reaches out (`node -e` with `https`, `child_process`, `process.env`, ...), or runs or installs a package that is not in the lockfile (`npx`, `pnpm dlx`, `npm install <name>`), new or changed since the previous version | strong |
| No provenance, while the previous version had it | strong |
| Provenance names another repository or workflow than the previous version's, a branch that does not look like a release branch, or an event that outsiders can trigger (`pull_request_target`, `issue_comment`) | weak: provenance |
| Published with a personal token, while CI published the previous version (npm trusted publishing; within the cooldown, and not together with missing provenance) | strong |
| A new dependency from git or a URL instead of the registry (not counted as a new dependency as well) | strong |
| The first release by an npm account that published no earlier version (within the cooldown) | weak: publisher |
| A new dependency | weak: dependency; in a breaking release, or together with a new package (last row), growth |
| Unpacked size grew 5x or more, and by at least 100 KB | weak: growth |
| Published less than `--cooldown` hours ago (default 72) | timing |
| The first release of the package in more than a year (within the cooldown) | timing |
| Two or more other release versions published within 24 hours of it (within the cooldown) | timing |
| Installs a command named like one that scripts expect from the system or the package manager (`node`, `npm`, `git`, `curl`, ...): `node_modules/.bin` comes first in the PATH of `npm run`, so its file runs instead | conclusive |
| The package itself first appeared less than 30 days before this version (within the cooldown; then a burst does not count) | weak: growth |

### What fails

No public standard rates how much a release looks like a takeover, so this is a rule of
deepwatch, not comparable to CVSS. It goes by what the signals say together, not by a sum:

| Strength | What it means | `--fail-on suspect` fails when |
| --- | --- | --- |
| conclusive | the entry or the package cannot be right | it is there |
| sufficient | the code looks like malware: a strong suspicion, not proof | it is there |
| strong | honest releases almost never show it, or it is what a stolen token looks like | any other signal of this table is there too |
| weak | honest releases show it now and then | a weak signal of another kind is there too: the table names the kind after the colon |
| timing | when the version was published | never by itself: it only confirms a strong signal |

So a new install script fails in a release within the cooldown, and a new dependency fails
when the publisher is new too. A strong or weak signal that nothing confirms is reported and
does not fail, and three signs of when a version came out are one fact, not three. So are the
signs of a young package that grows: it is new, it gets larger, it gets dependencies.

How often that stops an honest release, on real releases judged as if scanned an hour after they
were published (nobody checked each of them by hand):

| Releases | Fail | With the sum of points before 0.6.0 |
| --- | --- | --- |
| 3,780 of popular packages | 0.8% | 2.8% |
| 1,448 of little-used packages | 2.4% | 5.2% |
| 1,703 first versions of new packages | 3.9% | 11.9% |

The JSON report has the level of each finding as `hijack` (`conclusive`, `suspect` or `review`,
and `because`: the signals that decided), and each signal has its `strength`. `hijackScore` and
`points` are still there, decide nothing and go in 0.7.0.

**Lost provenance** fails in a release within the cooldown. CI built and published the version
before with provenance, and this one has none: a maintainer may have published it by hand, or
somebody has a stolen token, and the registry does not tell which. Wait until the release is
older than the cooldown, compare it with the version before, or accept the risk for that one
version: the report prints the entry for the [allowlist](#accepted-risk), and you add the reason.

A revival counts the time since the package last published any version, so a backport
to an old release line is not one; coa 2.0.3 came three years after 2.0.2, with a new
install script. The install command check reads only the command in `package.json`,
for every recent version with an install script, not only new ones; a risky command the
previous version had verbatim is shown and does not count, so a package that has always
installed that way does not fail on every fresh release, while a hook rewritten into a
payload still does. Dev dependencies get no
discount here: CI installs them and runs their install scripts. The text of a new
install script is shown with control characters stripped, so it cannot inject
terminal escape sequences.

A publisher that is a trusted publisher (OIDC from a CI workflow) does not count as a
new account: moving to it is a hardening. The provenance repository and workflow are
read from the attestation the registry links to, and so are the branch, the event and GitHub's ids of
the repository and its owner, which tell a renamed repository from another one; deepwatch does not verify its
signature (npm does that when the version is published).

Cost: one `HEAD` request per package. Only versions uploaded in the last 30 days get
the abbreviated packument for the comparison, plus both attestations when both
versions have provenance, and their own manifest when they have an install script; only uploads within the cooldown get the full packument for
an exact publish time and the publishers. Results are cached by tarball URL, except
for versions within the cooldown, which are looked up on every scan. A cached version
costs one `HEAD` a day, to notice that npm removed it, and is judged by its age today:
the cache never changes the verdict of a scan, except that a removal can go unnoticed
for up to a day. Packages are checked on the registry they were resolved from; a private
registry that refuses access is listed in a warning, not flagged. pnpm, Yarn 2+ and
Bun do not record the registry of a package, so npmjs is assumed: when npmjs has
no package of that name at all (a private package), that is a warning too, and only
a missing version of a package npmjs knows is flagged. Only the fields
above are kept: dependency names, the provenance repository and workflow, and whether
the publisher is new, but never maintainer or publisher names and e-mails.

## Package contents

Metadata shows a takeover only when it changes something visible: a new install
script, a new publisher. Malware added to an install script the package already had
changes none of that. So for each version that a scan reads closely, deepwatch also
downloads its tarball and the previous version's, and compares what they contain. A
version is read closely when it was uploaded in the last 30 days and has a hijack
signal or an install script: usually a handful of packages. At most 20 are read per
run (the rest are named in a warning), and a tarball over 32 MB is skipped.

| Problem | Strength |
| --- | --- |
| The tarball does not match the lockfile's integrity hash | conclusive |
| The `package.json` inside the tarball has install scripts or dependencies the registry metadata does not show (npm runs the tarball's scripts) | conclusive |
| Code run at install time newly reads tokens or credentials (`.npmrc`, `NPM_TOKEN`, `~/.ssh`, all of `process.env`), evaluates decoded code, writes editor or AI agent settings that run commands (`.claude/settings`, `.vscode/tasks.json`), deletes its own file, or starts to both run commands and use the network, or to both read the host or user name and use the network | sufficient |
| A `binding.gyp` with a payload: a command that hides its output and prints a made-up file name, Python that reaches for the system, or text spelled in character codes | sufficient |
| Code that runs when the package is loaded newly does one of the things below | sufficient or strong, see there |
| A new `.js` file that is not JavaScript source: a compiled program, binary data, or a script written as thousands of character codes next to `eval` | strong |
| A new or changed file with obfuscated code: javascript-obfuscator names (`_0x1a2b`), code pushed out of sight behind 150 or more spaces (at the start of a line, only a long line), or 16 or more invisible Unicode characters in a row | sufficient |
| A new executable (ELF, Mach-O, Windows PE) not named `.js`, unless it takes the place of one that differs only in the version number in its name | weak: binary |

Code run at install time is what the install hooks name (`node install.js`,
`sh setup.sh`, inline `node -e`, another script through `npm run`), and every file of the
package that this code loads or starts, all the way down. A package with a `binding.gyp`
needs no install script: npm builds it with node-gyp (npm 12 only when allowed), and
reading that file already runs the commands in it. deepwatch follows those too, unless
`package.json` has `"gypfile": false`. Scripts in other languages (Python, Ruby,
TypeScript) are searched as text. When a hook names a file that
is not in the package or is a compiled program, or its code loads more than 2,000 files,
a warning says so. The checks compare it with the previous version, so a package that
has always downloaded its binary at install time (esbuild, sharp) is not flagged, while
one that starts reading `~/.npmrc` is. A first release is judged on its own: what counts there is
reading credentials, evaluating decoded code, editor settings and self-deletion. Each finding names the file and line.
Obfuscated code fails `--fail-on suspect` even without an install script: it runs as soon as
something loads the package. A sufficient signal is a strong suspicion, not proof of malware:
look at the file and line it names, and if it is harmless, [accept it](#accepted-risk) for that version.

npm 12 no longer runs install scripts by default, so attackers put the payload into code
that runs on `import`. Any package may use the network, so for that code deepwatch looks
only for what an honest release rarely starts doing, in new and changed `.js` files, and
only counts what no file of the previous version did:

- runs decoded or downloaded code (`eval(atob(...))`, `new Function('require', ...)`,
  `.then(eval)`, `eval(res.data)`, `Function.constructor(...)`,
  `base64 --decode` in a shell command);
- starts a Node process that outlives it (`detached`);
- reads tokens or credentials;
- contacts an address malware uses: Telegram bots, webhook.site, raw pastes and gists,
  IPFS, tunnels, public blockchain nodes, a bare public IP address, the Bun download;
- sends requests to a domain that the previous version did not mention, when the address
  is written in the call (`fetch("https://...")`);
- hides a name: a host or a module such as `child_process` put together from string pieces,
  or a URL kept in base64;
- writes editor or AI agent settings that run commands, or ships such a file (a
  `.claude/settings.local.json` in the package's own folder with nothing but a list of permissions is not one);
- deletes itself.

A first release has nothing to compare with, so only decoded code, those addresses,
hidden names and self-deletion count there. Any of those four alone is sufficient, and so
are two different things of the list at once: they fail also after the cooldown. Another one
alone is strong, because honest tools do that too. On the
latest releases of 909 popular packages none of these rules fires.

Tarballs are read in memory: nothing is extracted to disk, paths cannot point outside
the package, and a gzip bomb or an archive with too many entries is refused with a
warning. A download that fails is a warning too, never a pass in disguise: the report
says which packages were not read. `--no-content` turns the check off.

## Accepted risk

A finding the team has looked at and lives with for now goes into a JSON file, passed as
`--allowlist <file>` to `scan` or `inspect`:

```json
{
  "allow": [
    {
      "package": "lodash@4.17.20",
      "ids": ["GHSA-35jh-r3h4-6jhm"],
      "reason": "template() is not used",
      "expires": "2027-03-01"
    }
  ]
}
```

Every field is required. `package` is one exact version, and `ids` are advisory ids, CVEs
or signal codes from the JSON report, so anything new about the same version still fails.
`expires` is the last day the entry holds (UTC). A signal about a lockfile URL also needs
`"url"`, exactly as the report gives it: the entry must not cover the next URL someone
puts there.

What is allowed stays in the report, with its rating, reason and date; only the verdict and
the advice leave it out. An entry that has expired or matches nothing is a warning,
and a mistake in the file stops the scan with exit code `2`. Malware and versions that npm
removed or never had cannot be allowed.

The file is never picked up by itself: a repository could otherwise allow its own
findings. A pull request can still edit a file your CI passes, so have changes to it
reviewed (`CODEOWNERS`), as with the lockfile.

## Inspect a package

`deepwatch inspect <name@version>` looks into one version, for deciding whether it was
hijacked, before adding it or after a scan flagged it:

```
ua-parser-js@0.7.29
  page          https://www.npmjs.com/package/ua-parser-js/v/0.7.29

Registry
  status        removed from the registry (npm removes malware this way)
  published     2021-10-22 12:15 UTC, 1886 days ago
  previous      0.7.28, 2021-04-10 14:42 UTC
  nearby        5 other version(s) within 24 h: 0.8.0 (2021-10-22 12:16 UTC), 1.0.0 (2021-10-22 12:16 UTC), ...

Advisories
  GHSA-pjwm-rvh2-c87w MALWARE: Embedded malware in ua-parser-js
  ...
```

For a published version it shows the publish time and the previous version's, other
versions published within 24 hours (a takeover often publishes several at once), size
and file count against the previous version, install scripts in full, dependencies
added, removed or with a new range, the provenance repository and workflow of both
versions, whether the publisher is a new npm account (the name is not shown), and any
deprecation. Then the advisories with their ratings, the hijack signals and, if it fails, what to do.

Unlike a scan, these registry facts have no age limits, but the verdict and the exit code
are the ones a scan would give, typosquatting and dependency confusion included (the
latter with `--registry <url>` or a `--lockfile` that names the private registry):
`inspect` exits `1` when the version meets `--fail-on`. With `--lockfile <file>` it also
lists the package's entries in that lockfile and checks them for tampering; a URL from
the lockfile is never requested. `--registry <url>` asks another registry than npmjs.
`--json`, `--offline`, `--cache-dir`, `--cooldown` and `--osv-url` work as for `scan`.

## Lockfile checks

A lockfile is easy to change in a pull request and hard to review: a `resolved` URL
that points somewhere else looks like any other line, and `npm ci` installs from it.
deepwatch checks every copy of every package in the lockfile, offline:

| Problem | Strength |
| --- | --- |
| The URL is on a registry but names another package or version (`registry.npmjs.org/@evil/lodash/-/lodash-4.17.21.tgz` for lodash) | conclusive |
| A registry-shaped URL on a host that is not a configured registry | conclusive |
| A plain URL, a git repository or a local tarball that no package.json of the project asks for | conclusive |
| Another package installed in place of a direct dependency (the project asks for `lodash@^4`, the entry is `evil`) | conclusive |
| The URL uses plain `http://` | weak: transport |
| No integrity hash, in a lockfile that records them for other packages | weak: integrity |

Each of the first four fails `--fail-on suspect` alone ([what fails](#what-fails)).
A URL with one of those problems is never requested, not even for the registry check.
The JSON report gives every signal a stable `code`, such as `lockfile-url-mismatch`.

Configured registries are npmjs and yarnpkg; the `registry` and `@scope:registry`
settings of the `.npmrc` next to the lockfile and of the user config npm reads
(`$npm_config_userconfig`, which npm and npx set); for a `yarn.lock`, `npmRegistryServer`
in the `.yarnrc.yml` next to it, also under `npmScopes`; `$npm_config_registry`; and every
`--registry <url>`. A registry that only a file of the project names is trusted with a
warning, because a change to the lockfile can change that file as well; `--registry <url>`
confirms it. No public mirror is trusted by default: the report prints the option to add, such as
`--registry https://registry.npmmirror.com`, for a registry that you do use. On npmjs and yarnpkg a tarball path must be exactly
`<name>/-/<name without its scope>-<version>.tgz`. Other registries shape their URLs
their own way (Artifactory, GitHub Packages), so there the path must name the package
and the version.

What the project asks for comes from the `package.json` next to the lockfile and those of
its workspaces, with their `overrides` and `resolutions`, and from the overrides and
catalogs in `pnpm-workspace.yaml` and `.yarnrc.yml`. A lockfile repeats these specs, but
not every package manager compares the two, so the copy counts only when there is no
`package.json` next to the lockfile. Nor do they check that the entry matches: npm 11,
pnpm 9, Yarn 1 and Bun install a git repository or a tarball that an edited entry points
to, and every one of them, npm 12, pnpm 12 and Yarn 4 included, installs another package
under the name of the one asked for. The dependency specs that a dependency's entry
claims are only written in the lockfile, so they are not trusted: a registry package that depends on a plain URL is flagged too,
which is also how some malware fetches its payload from outside the registry. The report names
the package that the lockfile says asks for it, so that you can compare with what that package has
on the registry.

Yarn 2+ records neither tarball URLs nor npm integrity hashes, so only the checks of the
source and of the name apply to it. Yarn 1 records no roots, but there the tarball URL must
name the package. A git repository is compared by host and path, not by commit, and local
folders are only named in a warning: their files are in the repository. Text from the lockfile, the
registry and advisories is printed without control, zero-width or bidi characters.

## Typosquatting

The names the project itself depends on (its lockfile root, workspaces and
`package.json`), and the names a release newly added as dependencies, are compared
offline with about 7,900 popular npm names: the 5,000 most downloaded and the ones most
packages depend on, from [npm-high-impact](https://github.com/wooorm/npm-high-impact)
(MIT). A popular name itself is never flagged.

| Looks like a popular package because | Strength |
| --- | --- |
| Only separators differ (`crossenv`, `babelcli`) | weak: name |
| A popular name with `js` or `node` around it (`nodemailer-js`, `node-lodash`) | weak: name |
| Letters that look alike (`rnocha`, `1odash`) | weak: name |
| One letter off, for names of 6 letters or more (`mongose`, `expres`); a trailing `s` or digit added is not counted | weak: name |

Measured on the 15,000 high-impact packages outside the list (all legitimate), 0.62%
are flagged; of 38 known typosquats (the 2017 crossenv campaign and others), 27 are
caught, and most of the rest imitate names that are not npm packages (ffmpeg, opencv).
A typosquat does not fail `--fail-on suspect` alone, nor in a fresh release, unless the package itself is new too: some
legitimate packages have names close to popular ones (`wouter`, `tslog`), and they must
not fail on each of their releases. With a new install script, a new publisher or code
that newly reads credentials, it does.

## Dependency confusion

A package from a private registry whose name is free, or taken, on public npmjs is a
dependency confusion risk: an install that misses the private registry setting (a new
CI runner, a developer machine, `npm install` without the lockfile) takes the public
package. For every package the lockfile records on a registry other than npmjs,
deepwatch asks npmjs:

| Finding | Strength |
| --- | --- |
| npmjs has a package of the same name but not this version: the text says whether its latest is higher | strong |
| The package's scope is sent to a private registry by an `.npmrc`, yet npmjs has this very version | strong |
| Either of the two for a package from GitHub Packages (`npm.pkg.github.com`), when the versions an install from npmjs could get were built from a repository of the GitHub account the scope names | weak: name |
| An unscoped name nobody owns on npmjs | warning: claim it, or move it under a scope you own |

A proxy registry (Artifactory, Verdaccio) that mirrors npmjs serves public packages too:
when npmjs has the same version, the package is taken as a mirror and remembered in
`confusion.json`. A proxy that has already served a public package under an unscoped
internal name looks just like such a mirror, and is not caught; mapping internal scopes
to the private registry in `.npmrc` closes that gap.

Many organizations publish to GitHub Packages and to npmjs. deepwatch reads the provenance of the
locked version on npmjs, its latest, and the highest release and prerelease that `~`, `^` and any
range would take, on every scan; every other version from the locked one up must have provenance
too. The account comes only from there, never from a package.json; without provenance, or when
it cannot be read, the finding stays strong. Known limits: deepwatch does not verify the signature
(npm does when a version is published), and an account name that was given up can be taken by
somebody else. These findings alone do not fail
`--fail-on suspect`: the lockfile still pins the private URL.

## In CI

Run deepwatch before installing dependencies, from an empty folder outside the project, and keep
the KEV/EPSS cache between runs:

```sh
set -e                                           # stop at the first command that fails
project="$PWD"
cd "$(mktemp -d)"
npx --yes deepwatch-cli@0.5.2 update             # once a day, or when the cache is empty
npx --yes deepwatch-cli@0.5.2 scan "$project" --offline --json "$project/report.json"
cd "$project"
npm ci                                           # only runs if the scan passed
```

Inside the project, `npx` follows the project's own npm settings and installed packages, so the
project would have a say in which scanner runs. With a folder as argument, `scan` finds the
lockfile in it. `--yes` lets `npx` download deepwatch without asking.

In GitHub Actions:

```yaml
- uses: actions/checkout@v7
- uses: actions/setup-node@v7
  with:
    node-version: '24'
- uses: actions/cache@v6
  with:
    path: ~/.cache/deepwatch
    key: deepwatch-${{ github.run_id }}
    restore-keys: deepwatch-
- run: npx --yes deepwatch-cli@0.5.2 scan "$GITHUB_WORKSPACE" --json "$GITHUB_WORKSPACE/report.json"
  working-directory: ${{ runner.temp }}   # outside the project, see above
- run: npm ci
```

With `--offline` a scan never waits on cisa.gov or the EPSS host; a missing cache
fails the step with exit code `2` instead of passing it unchecked.

In GitHub Actions (`GITHUB_ACTIONS=true`) deepwatch also reports where a pull request
shows it:

- an annotation per finding, on its line of the lockfile (for a tampered entry, the
  line with the URL): an error with what to do for each one that meets `--fail-on`, a
  warning for the rest, at most 10 of each (GitHub's limit for a step);
- a step summary (`$GITHUB_STEP_SUMMARY`): the verdict, `ACTION REQUIRED`, a diagram of
  how each failing package gets into the project (at most 10, the shortest way to each),
  the findings and the warnings.

Annotations go to stderr, so `--json -` stays valid JSON. Text from the lockfile, the
registry and advisories is escaped: it cannot start a workflow command or put links,
images or HTML in the summary. `--no-github` turns both off; `--github` turns the
annotations on outside GitHub Actions.

### Code scanning

`--sarif <file>` writes the findings as SARIF 2.1.0. GitHub shows them in the Security tab
and on the pull request, and follows each one until it is fixed:

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v7
  - uses: actions/setup-node@v7
    with:
      node-version: '24'
  - run: npx --yes deepwatch-cli@0.5.2 scan "$GITHUB_WORKSPACE" --sarif "$GITHUB_WORKSPACE/deepwatch.sarif"
    working-directory: ${{ runner.temp }}
  - uses: github/codeql-action/upload-sarif@v4
    if: always() && hashFiles('deepwatch.sarif') != ''
    with:
      sarif_file: deepwatch.sarif
```

`always()` uploads the file when the scan fails, too; a scan that ends with exit code `2`
writes none. An alert is one problem of one package: an advisory, or a signal. It is an
error when it meets `--fail-on` and a warning otherwise. Registry signals that add up to
less than 50 are left out, since they come and go with every release, and so is what the
allowlist accepts. Private repositories need GitHub Code Security for code scanning; the
annotations and the step summary work without it.

## Data sources and cache

| Data | Source | Notes |
| --- | --- | --- |
| Advisories | [OSV](https://osv.dev) API | `querybatch`, then details per advisory |
| Malware, second source | npm's bulk advisory endpoint (GitHub's advisories) | names and versions of packages from npmjs, up to 1,000 names per request; not cached |
| Exploited in the wild | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) JSON | falls back to the `cisagov/kev-data` mirror |
| Exploit probability | [EPSS](https://www.first.org/epss/) daily CSV | today's file and the one from 30 days earlier, for the trend |
| Hijack signals | npm registry metadata | tarball `HEAD`, abbreviated and full packument, provenance attestations, cached in `registry.json` |
| Package contents | the tarballs of suspicious versions and of the version before each | verdicts cached in `content.json` |

The cache is `$XDG_CACHE_HOME/deepwatch` or `~/.cache/deepwatch` on Linux,
`~/Library/Caches/deepwatch` on macOS and `%LOCALAPPDATA%\deepwatch\Cache` on Windows.
deepwatch trusts what it finds there, so with `--cache-dir` do not point it at a folder
that a pull request can change: a committed cache could call a malicious version checked.

KEV and EPSS (about 8 MB) are re-downloaded after 24 hours. A download is checked before
it replaces the cache; if it fails, the old cache is used and the report says so.
KEV/EPSS are loaded only when an advisory has a CVE, so a clean lockfile needs no cache
at all.

## What leaves your machine

deepwatch has no server of its own and sends no telemetry. A scan asks these services:

| Who | What it learns | Why |
| --- | --- | --- |
| [OSV](https://osv.dev) (`api.osv.dev`) | the name and version of **every** registry package in the lockfile, dev dependencies and packages from a private registry included, on every scan; then the ids of the advisories found | known vulnerabilities and malware |
| The registry each package was resolved from | the names and versions of its own packages: a `HEAD` request per tarball, at most once a day for versions older than the cooldown, and metadata for recent ones | removed versions, hijack signals |
| The same registry | which versions looked suspicious: deepwatch downloads the tarball and the previous version's, unless you pass `--no-content` | package contents |
| npmjs, about packages from a private registry | the name and version, and if npmjs does not have that version, the name again. A version that npmjs has too is not asked about again, unless `.npmrc` sends its scope to the private registry | dependency confusion |
| npmjs, its bulk advisory endpoint | the names and versions of the packages from npmjs, on every scan, up to 1,000 names per request. Never a package from another registry or from a scope that `.npmrc` or `.yarnrc.yml` sends elsewhere | malware that OSV does not list |
| CISA (or its GitHub mirror) and the EPSS host | nothing about your project: the same complete files for everyone, and only when an advisory has a CVE | exploited vulnerabilities, exploit probability |

- pnpm, Yarn 2+ and Bun lockfiles usually do not say which registry a package came from, so
  npmjs is asked about it, private packages included.
- `registry.yarnpkg.com` is an alias of npmjs: deepwatch asks npmjs instead.
- Not sent: the lockfile itself, its path, the name of your project, and the credentials in
  `.npmrc`. deepwatch reads only registry addresses from that file.
- Dependencies from git, a folder or a plain URL are not looked up anywhere. A lockfile URL
  that is not what it should be (see [Lockfile checks](#lockfile-checks)) is never requested,
  but OSV is still asked about that name and version. npm's advisories are not.
- `deepwatch inspect` asks the same services about its one package, and always reads that
  package's full metadata. `deepwatch update` only downloads the KEV and EPSS files.

**`--offline` does not stop the requests about your packages.** It takes KEV and EPSS from
the cache, and stops with exit code `2` when a scan needs them and they are not there. OSV,
npm's advisories and the registries are still asked.

**`--osv-url <url>`** sends all OSV requests to your own mirror instead, and nothing to
`api.osv.dev`. The mirror has to answer `POST /v1/querybatch` and `GET /v1/vulns/{id}` the way
OSV does. npm's advisories are still asked, and no option turns off the questions to npmjs about
packages from a private registry.

## Versions and releases

Versions follow [semver](https://semver.org/); changes are listed in
[CHANGELOG.md](CHANGELOG.md). Before 1.0.0, a minor version may change what the hijack
signals weigh, the report format or the `--fail-on` policies; a patch version does not. The JSON
report records the `version` that produced it.

## Contributing

Bug reports, false alarms, missed attacks and pull requests are welcome:
[CONTRIBUTING.md](CONTRIBUTING.md) says how to set the project up, where things are and what a
new check needs. Report security problems in deepwatch itself privately, as
[SECURITY.md](SECURITY.md) describes.

## License

[MIT](LICENSE)
