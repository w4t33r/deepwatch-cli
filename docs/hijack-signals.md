# Hijack signals

Advisories only cover what someone has already reported. A package taken over an hour ago has none
yet, so deepwatch also compares each installed version with the version before it on the registry,
and looks for what a takeover tends to change. A takeover often publishes twice, and the second
release looks just like the first. So a version within the cooldown is compared with the last one
that came out at least a cooldown before it, and `npm diff` and the version to pin name that one
too. If there is none, it is compared with the version right before, which may come from the same
hands: an install script, a risky install command and the package contents then also count as they
do in a first release. Past the cooldown it is the version right before, because telling when each
one came out takes the full packument. The exception is a version right before that already has
the same change (no provenance, an install script, a risky install command, a dependency from
outside the registry): if it came out less than a cooldown earlier, the comparison is with an
older one here as well. The [package contents](#package-contents) follow the rule for the cooldown
at any age. A release is always compared with an earlier release, and with a prerelease only when
there is no other: nightly builds often come from another workflow. Only a dropped provenance or
trusted publisher is also looked for in the prereleases between the two (`2.0.0-rc.2` for
`2.0.0`).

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

## What fails

No public standard rates how much a release looks like a takeover, so this is a rule of
deepwatch, not comparable to CVSS. It goes by what the signals say together, not by a sum:

| Strength | What it means | `--fail-on suspect` fails when |
| --- | --- | --- |
| conclusive | the entry or the package cannot be right | it is there |
| sufficient | the code looks like malware: a strong suspicion, not proof | it is there |
| strong | honest releases almost never show it, or it is what a stolen token looks like | any other signal is there too; growth does not count when the strong one is about the [contents](#package-contents) |
| weak | honest releases show it now and then | a weak signal of another kind is there too: the table names the kind after the colon |
| timing | when the version was published | never by itself: it only confirms a strong signal |

So a new install script fails in a release within the cooldown, and a new dependency fails when
the publisher is new too. A strong or weak signal that nothing confirms is reported and does not
fail, and three signs of when a version came out are one fact, not three. So are the signs of a
package that grows: it is new, it gets larger, a breaking release brings new dependencies. They do
not confirm a strong signal about the contents either, because a big release has new code. They do
confirm a new install script or lost provenance, which growth does not explain.

How often that stops an honest release, on real releases judged as if scanned an hour and five days
after they were published. None of them is known to be malicious, but nobody checked each one by
hand:

| Releases | Judged | Fail after an hour | Fail on day 5 |
| --- | --- | --- | --- |
| of popular packages | 3,779 | 0.8% | 0.03% |
| of little-used packages | 1,436 | 2.4% | 0.8% |
| first versions of new packages | 1,703 | 4.2% | 1.5% |
| with an install script | 175 | 7.4% | 4.6% |

The [JSON report](json-report.md#finding) has the level of each finding as `hijack` (`conclusive`,
`suspect` or `review`, and `because`: the signals that decided), and each signal has its `strength`.
`hijackScore` and `points` are still there, decide nothing and go in 0.7.0.

**Lost provenance** fails in a release within the cooldown. CI built and published the version
before with provenance, and this one has none: a maintainer may have published it by hand, or
somebody has a stolen token, and the registry does not tell which. Wait until the release is older
than the cooldown, compare it with the version before, or accept the risk for that one version:
the report prints the entry for the [allowlist](accepted-risk.md#accepted-risk), and you add the
reason.

A revival counts the time since the package last published any version, so a backport to an old
release line is not one; coa 2.0.3 came three years after 2.0.2, with a new install script. When
the only earlier versions are an empty `0.0.0` or `0.0.0-…` that reserves the name, the release is
compared as a first release, and the report says so. deepwatch reads that version's tarball to see
it is empty: at most 16 KB, with no dependencies, no install script and no code but an empty
export or a short message. It is compared with as usual if it holds more, has provenance, was not
published by the same npm account as this release (a CI workflow does not tell whose it is), or
was not read (`--no-content`). The install command check reads only the command in `package.json`,
for every recent version with an install script, not only new ones; a risky command the previous
version had verbatim is shown and does not count, so a package that has always installed that way
does not fail on every fresh release, while a hook rewritten into a payload still does. Dev
dependencies get no discount here: CI installs them and runs their install scripts. The text of a
new install script is shown with control characters stripped, so it cannot inject terminal escape
sequences.

A publisher that is a trusted publisher (OIDC from a CI workflow) does not count as a new account:
moving to it is a hardening. The provenance repository and workflow are read from the attestation
the registry links to, and so are the branch, the event and GitHub's ids of the repository and its
owner, which tell a renamed repository from another one; deepwatch does not verify its signature
(npm does that when the version is published).

Cost: one `HEAD` request per package. Only versions uploaded in the last 30 days get the
abbreviated packument for the comparison, plus both attestations when both versions have
provenance, and their own manifest when they have an install script; uploads within the cooldown
get the full packument for an exact publish time and the publishers. An older one gets it only
when the version right before has the same change and came out shortly before it, which takes one
more `HEAD` to see. Results are cached by tarball URL, except for versions within the cooldown,
which are looked up on every scan. A cached version costs one `HEAD` a day, to notice that npm
removed it, and is judged by its age today: the cache never changes the verdict of a scan, except
that a removal can go unnoticed for up to a day. Packages are checked on the registry they were
resolved from; a private registry that refuses access is listed in a warning, not flagged. pnpm,
Yarn 2+ and Bun do not record the registry of a package, so npmjs is assumed: when npmjs has no
package of that name at all (a private package), that is a warning too, and only a missing version
of a package npmjs knows is flagged. Only the fields above are kept: dependency names, the
provenance repository and workflow, and whether the publisher is new, but never maintainer or
publisher names and e-mails.

## Package contents

Metadata shows a takeover only when it changes something visible: a new install
script, a new publisher. Malware added to an install script the package already had
changes none of that. So deepwatch downloads the tarball of each version uploaded in the
last 30 days. When it contains something suspicious, deepwatch also downloads an earlier
version and compares the two: the highest one below that came out at least a cooldown before,
since the version right before may be part of the same takeover. If that one cannot be read, it
tries two older ones.

| Versions | Read per run | Size of the tarball |
| --- | --- | --- |
| With a hijack signal or an install script | up to 100 | up to 32 MB |
| Other recent ones | up to 500 | up to 2 MB, or 32 MB when the earlier version was under 2 MB or there is none |

When there are more, the packages nearest to your project are read first, and your direct
dependencies take turns, so that one of them cannot use up the limit with the packages it brings.
A warning says how many versions were not read or not compared, and why. Verdicts are cached, so
the next scan downloads only what is new.

| Problem | Strength |
| --- | --- |
| The tarball does not match the lockfile's integrity hash | conclusive |
| The tarball is damaged, or built so that tools can read different files from it (no packer writes such archives) | conclusive |
| Two different files have names that differ in case only: Windows and macOS install just one of them. Documentation that nothing in the package loads does not count | sufficient: Linux keeps both |
| The `package.json` inside the tarball has install scripts or dependencies the registry metadata does not show (npm runs the tarball's scripts) | conclusive |
| Code run at install time newly reads tokens or credentials (`.npmrc`, `NPM_TOKEN`, `~/.ssh`, all of `process.env`), evaluates decoded code, writes editor or AI agent settings that run commands (`.claude/settings`, `.vscode/tasks.json`), deletes its own file, or starts to both run commands and use the network, or to both read the host or user name and use the network | sufficient |
| A `binding.gyp` with a payload: a command that hides its output and prints a made-up file name, Python that reaches for the system, or text spelled in character codes | sufficient |
| Code that runs when the package is loaded newly does one of the things below | sufficient or strong, see there |
| A new `.js` file that is not JavaScript source: a compiled program, binary data, or a script written as thousands of character codes next to `eval` | sufficient; strong when an honest file can look the same: the data is still valid text, or the numbers are not given to `eval` itself |
| A new or changed file with obfuscated code: javascript-obfuscator names (`_0x1a2b`), code pushed out of sight behind 150 or more spaces (at the start of a line, only a long line), or 16 or more invisible Unicode characters in a row | sufficient |
| A new executable (ELF, Mach-O, Windows PE) not named `.js`, unless it takes the place of one that differs only in the version number in its name | weak: binary |

Code run at install time is the install command itself, what it names (`node install.js`,
`sh setup.sh`, inline `node -e`, another script through `npm run`, a package in a folder of the
package that it installs), and every file of the package that this code loads or starts, all the
way down. HTTP client packages, DNS lookups, raw connections and programs such as `curl`, `ssh`
and `git clone` count as using the network. A package with a `binding.gyp` needs no install
script: npm builds it with node-gyp (npm 12 only when allowed), and reading that file already runs
the commands in it. deepwatch follows those too, unless `package.json` has `"gypfile": false`.
What Node or Bun loads before the script (`--import`, `--require`, `NODE_OPTIONS`) counts as well,
also as code in a `data:` URL.
Scripts in other languages (Python, Ruby, TypeScript) are searched as text. When a hook names a
file that is not in the package or is a compiled program, when it gives an interpreter code that
comes from somewhere else, when a `binding.gyp` computes its text, or when its code loads more than
2,000 files, a warning says so. The
checks compare it with the previous version, so a package that has always downloaded its binary at
install time (esbuild, sharp) is not flagged, while one that starts reading `~/.npmrc` is. A first
release is judged on its own: what counts there is reading credentials, evaluating decoded code,
editor settings and self-deletion. Each finding names the file and line. Obfuscated code fails
`--fail-on suspect` even without an install script: it runs as soon as something loads the
package. A sufficient signal is a strong suspicion, not proof of malware: look at the file and
line it names, and if it is harmless, [accept it](accepted-risk.md#accepted-risk) for that
version.

npm 12 no longer runs install scripts by default, so attackers put the payload into code that runs
on `import`. Any package may use the network, so for that code deepwatch looks only for what an
honest release rarely starts doing, in new and changed files, and only counts what no code of the
previous version did. Code is every `.js`, `.cjs` and `.mjs` file, and every file with another
name that Node would run: one that `main`, `bin`, `exports` or `imports` names, or a `require` or
`import` with a fixed name. A name put together at run time cannot always be read. deepwatch then
looks at the files of the package that it may mean, but only for the things of the list that count
alone (see below) and that no file of the previous version did. Above 2,000 files with other
names, a warning says so. The list:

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
  or a URL kept in base64, when the previous version did not hide the same name;
- writes editor or AI agent settings that run commands, or ships such a file (a
  `.claude/settings.local.json` in the package's own folder with nothing but a list of permissions
  is not one);
- deletes itself.

A first release has nothing to compare with, so only decoded code, those addresses, hidden names
and self-deletion count there. Any of those four alone is sufficient, and so are two different
things of the list at once: they fail also after the cooldown. Another one alone is strong,
because honest tools do that too. Of the 3,764 releases of popular packages whose contents were
read for the rates in [What fails](#what-fails), three show one of these, each as a single strong
signal: they fail within the cooldown and pass after it.

Tarballs are read in memory: nothing is extracted to disk, paths cannot point outside
the package, and a gzip bomb or an archive with too many entries is refused with a
warning. A download that fails is a warning too, never a pass in disguise: the report
says which packages were not read. `--no-content` turns the check off.
