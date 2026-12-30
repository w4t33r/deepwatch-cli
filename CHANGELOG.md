# Changelog

All notable changes to deepwatch. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Before 1.0.0, a minor version may change
what the hijack signals weigh, the report format or exit-code policies; a patch version does not.

## [Unreleased]

## [0.6.4] - 2026-12-30

When you update: package contents are read anew, so the first scan takes longer. Some project
settings and lockfiles that passed with 0.6.3 now end the scan with exit code 2; the message says
what to change or confirm.

### Security

- A settings file that a variable or another setting names (npm's user config, global config or
  prefix, pnpm's own files) counts as the project's when it is in the checkout, up to the folder
  with `.git`. If it names a registry for every package, the scan ends with exit code 2 until
  `--registry` confirms that registry. With `HOME`, `LOCALAPPDATA` or `APPDATA` in the checkout it
  is a warning.
- A registry that reaches deepwatch in a variable does not count as yours when a `.env` file of the
  project sets that variable, or when deepwatch runs in a package.json script and the project's own
  settings name the registry. One for every package ends the scan with exit code 2 until
  `--registry` confirms it, except with Yarn.
- `pnpm-workspace.yaml` is read for lockfiles of npm and Bun as well, and has to be readable as a
  whole for all three: a file that deepwatch cannot read, a setting at the top level that is not
  written as pnpm writes its own, or a `userconfig` or `globalconfig` ends the scan with exit
  code 2.
- `.yarnrc` is read for lockfiles of npm, pnpm and Bun as well. A registry other than npmjs and
  yarnpkg in it ends the scan with exit code 2 until `--registry` confirms it.
- A lockfile in a form that its package manager does not write, or that two readers may understand
  differently, ends the scan with exit code 2. Before, a package of such a file, or the address it
  comes from, could be left out of the scan: scan again after the update.
- A package.json that starts with a byte order mark is read, as the package managers read it. One
  that cannot be read, in the project or a workspace, ends the scan with exit code 2. With pnpm the
  same goes for `package.yaml` and for `package.json5`, which has to be plain JSON. With Bun,
  comments and trailing commas in package.json are read, as Bun reads them.
- Files of a package are read up to the limit for the whole package. An install script that is too
  long for that is named in a warning.
- More of what a `binding.gyp` starts during an install is followed, included files of any name as
  well. A file that computes its text, or takes a whole command from a variable, is named in a
  warning.
- Modules that Node, Bun, tsx and ts-node load before a script are followed when they are a file of
  the package, a name from its `package.json` or code in the option itself, also when a settings
  file in the package names them. One that cannot be resolved is named in a warning, unless it
  belongs to a dependency.
- A package without `exports` that loads its own files by the package's name is followed there.

### Changed

- The published JavaScript has no comments any more. deepwatch describes attack patterns in them,
  and a malware scanner had taken versions 0.5.0 to 0.6.3 for malware because of that. The comments
  are still in the source. Every build now also runs deepwatch's own contents check on the package.

### Fixed

- The settings that pnpm 11 and 12 keep for a user (`PNPM_CONFIG_*` variables, `config.yaml`,
  `auth.ini`) are read, so a registry that you name there counts as yours.
- A scan of a lockfile with thousands of findings no longer takes minutes to say which dependencies
  bring them in and on which lines they are.
- JSON output writes control, zero-width and bidi characters as `\u` escapes, so that a terminal
  does not act on them; the values are the same. An annotation leaves out a lockfile path with such
  characters.

## [0.6.3] - 2026-12-30

When you update: package contents and registry facts are read anew, so the first scan takes longer.

### Security

- When your own npm settings take one scope from GitHub Packages or from gitlab.com's address for
  all groups, only that scope is trusted there. Before, packages of every other account on it were
  too. `actions/setup-node` with `registry-url: https://npm.pkg.github.com` makes such settings. A
  project that sends every package there ends the scan with exit code 2 unless `--registry`
  confirms it, also when you have a scope of your own there.
- When your own npm settings take a scope from a private registry and the project sends it to
  GitHub Packages, its packages from there fail the scan, and a warning names the two settings.
  Before, the project was believed.
- pnpm's `configDependencies`, which pnpm installs before everything else, are checked like every
  other package, also when only the settings name them and the lockfile does not. A version range
  or a tag that the lockfile does not have ends the scan with exit code 2. Before, a scan said
  nothing about such packages.
- With a pnpm lockfile, the project's `.npmrc` is read the way pnpm reads it, and one that sends
  pnpm to another settings file ends the scan with exit code 2. Before, packages could then come
  from a registry that deepwatch did not know of.
- Settings in `pnpm-workspace.yaml` that make pnpm 10 or 11 leave the scanned lockfile or take
  another registry are found in more spellings.
- A local tarball in a `bun.lock` that no package.json asks for could be taken for a package from
  the registry, and the scan then passed with a warning. It fails the scan now.

### Added

- `deepwatch scan https://github.com/<owner>/<repo>` checks a public repository without a clone:
  the lockfile at the top of its default branch, by the same rules. The report names the commit.
  Only the packages are checked, not the project's own code. See
  [A repository on GitHub](https://github.com/w4t33r/deepwatch-cli/blob/main/docs/options.md#a-repository-on-github).
  (#67)
- `deepwatch inspect <name>` and `<name>@latest` look into the version that the registry's
  `latest` tag stands for. See
  [Inspect a package](https://github.com/w4t33r/deepwatch-cli/blob/main/docs/inspect.md#inspect-a-package).
  (#53)
- The contents check reads install commands themselves, not only the files they run, and follows
  more of what they start: scripts named through options and variables of the interpreter,
  packages in a folder of the package, and files that a command copies into place.
- In code that runs at install, DNS lookups, raw connections, HTTP client packages and programs
  such as `ssh` and `git clone` count as network access. More credential files and more addresses
  that only collect data are known.
- When code loads a file by a name that cannot be read, the contents check looks at the files that
  it may mean.
- A warning when an install command gives an interpreter code that deepwatch cannot read.
- If a Yarn 1 project brings an
  [offline mirror](https://github.com/w4t33r/deepwatch-cli/blob/main/docs/lockfile-checks.md#files-that-the-repository-brings)
  with files in it, the hashes in `yarn.lock` are compared with those that npmjs publishes. A
  difference is `lockfile-hash-conflict` and fails. Without an answer from npmjs the scan ends
  with exit code 2, and a warning names the packages that cannot be compared.
- A warning when a `node_modules` is in the repository: deepwatch checks the versions at the
  registry, not those files, and an install may keep them. A folder that was only installed gives
  no warning.
- A page about the
  [JSON report](https://github.com/w4t33r/deepwatch-cli/blob/main/docs/json-report.md#json-report):
  every field of `scan --json` and `inspect --json`, and every signal code.
- An example for
  [GitLab CI](https://github.com/w4t33r/deepwatch-cli/blob/main/docs/ci.md#gitlab-ci), with the cache and
  the JSON report as an artifact. It was not run on GitLab yet.

### Changed

- The warning about a committed `.yarn/cache` names the command with which Yarn checks it:
  `yarn install --immutable --check-cache`.

### Fixed

- A very long install command, or a very long line in a shell script, no longer holds a scan up or
  ends it.
- Text inside a JSX element is no longer taken for a comment.
- A `registry` in the project's `.npmrc` that has npmjs as the default of a variable no longer
  ends the scan of a pnpm lockfile with exit code 2.
- A `prefix` in the project's `.npmrc` that leads into a checkout in another place (`/app/x`) is
  looked for in the scanned project.
- A scan trusts the registries in your own `~/.npmrc`, in the global npmrc and in
  `npm_config_@scope:registry` variables, also when it is not started through npm or npx. Before,
  packages from there failed as `lockfile-foreign-host` unless `--registry` was given.
- A registry line in your own `.npmrc` that npm does not read, below a `[section]` or with capital
  letters, no longer makes that registry trusted. A warning names it.
- `inspect` asks the registry that your own npm settings name for the package's scope, and judges
  the package there instead of one of the same name on npmjs. If that registry refuses access, it
  ends with exit code 2. Where your settings name a registry for every package,
  `inspect <name@version>` still looks at npmjs, and now says so.
- A Bun project with a local tarball no longer ends with exit code 2 (`unknown resolution`): the
  tarball is compared with those that a package.json asks for, as for npm and pnpm.
- `scan` and `inspect --lockfile` warn when a package that was checked also has a copy that is not
  from the registry.
- Workspace patterns in a package.json no longer hang a scan: one that takes minutes to compare is
  skipped, and at most 200 are followed, both with a warning.

## [0.6.2] - 2026-12-30

### Security

- A project's `.npmrc` that makes npm read settings from another file (`userconfig`,
  `globalconfig`, a `prefix` whose folder has npm settings) ends the scan with exit code 2 in every
  spelling. Before, some were missed, and packages without a URL in `package-lock.json` could then
  come from a registry that deepwatch did not know of.
- On Windows, a scan no longer opens network paths (`\\server\share`) that settings of the scanned
  project name.

## [0.6.1] - 2026-12-30

When you update: package contents and registry facts are read anew, so the first scan takes longer.

### Security

- An address in a Yarn 1 or pnpm lockfile that the installer takes for a path on the registry (one
  without `https://`, or with control characters) is a finding, also when a package.json of the
  project has the same text. Before, such an entry was only named in a warning, and the package that
  gets installed was not checked.
- npm's `scope` setting is followed: a `package-lock.json` entry without a URL that npm would take
  from the registry of that scope fails, unless you have confirmed that registry.

### Added

- deepwatch as a [GitHub Action](https://github.com/w4t33r/deepwatch-cli/blob/main/docs/github-action.md#github-action):
  one step after the checkout, without Node to set up and without `npx`. Pin the commit of a release.

### Changed

- Settings of the project that make a plain install take other versions than the lockfile has
  (`package-lock=false`, `shrinkwrap=false`, pnpm's `lockfile: false`) give a warning that names the
  install command to use. So does `shared-workspace-lockfile=false`, with which each package of a
  pnpm workspace has a lockfile of its own.
- An `npm-shrinkwrap.json` without a `package-lock.json` gives a warning, because npm 12 does not
  read it.
- Scanning the lockfile in a folder that a root further up lists as a workspace gives a warning that
  names the root's lockfile: npm, pnpm, Yarn 1 and Bun install from that one.

### Fixed

- A change that a package made in two releases shortly after each other (no provenance, a new
  install script, a dependency from outside the registry, a risky install command) is also reported
  when the second one is older than the cooldown. Some releases that 0.6.0 passed can fail now,
  until 30 days after they were published, as the first of the two already did: 2 of 7,095 releases
  of an ordinary sample on day 5, and 16 of 1,140 releases that came out within 73 hours of the one
  before.
- Files are looked up as Windows and macOS do as well, where `x.js` and `X.JS` are one name, and two
  different files with such names in one tarball are reported (`ambiguous-archive`).
- A second lockfile whose name is written in another case (`Package-Lock.json`) is seen on Windows
  and macOS.
- On a registry other than npmjs, a tarball URL in the lockfile names a package only if name and
  version stand where that registry puts them.
- A new address in a package is found however many known ones the file asks for before it.
- Very long settings, lockfile addresses and package files no longer hang a scan.
- `inspect` no longer compares a version that npm took down with one that came out after it.
- A comment that names a credentials file is no longer taken for code when a regular expression
  stands behind `return` earlier in the file.
- `.yarnrc`: a value that is a lone `-` (`version-git-message -`) no longer stops the scan.
- `deepwatch scan -- -h` takes `-h` for a file name, not for the help.

## [0.6.0] - 2026-12-29

When you update:

- A private registry that only a file of the project names must be confirmed: pass `--registry <url>`,
  or name it in your own npm settings.
- A fresh release that lost its provenance fails until it is older than the cooldown or you accept the
  risk in the `--allowlist`.
- Some settings files of a project are now an error (exit 2), such as a cache folder in the project with
  files in it, and so are two npm lockfiles with different contents. The message says what to do; the
  list is under "Changed".
- Releases and their contents are checked anew, without the cached results of 0.5, so the first scan
  takes longer.

### Security

- A hash with options in the lockfile's integrity (`sha512-...?x`) is compared too, and so is every
  hash of the strongest algorithm, as npm does.
- A tarball URL on npmjs is always checked as the package that it names, whatever the lockfile
  calls the entry and however the URL is written. One that names no package is a finding, and so
  is an address that cannot be read. A URL that the project asks for on a registry given with
  `--registry` is checked in Yarn 2+ and Bun lockfiles as well. The report uses the name in the
  URL, so an `--allowlist` entry or a dismissed alert for the other name no longer matches.
- A local tarball in the lockfile must be exactly the one that a package.json of the project asks
  for, and a URL must have the same query. An alias (`npm:other@1`) in overrides or resolutions
  only explains the package it names. A folder outside the project that nothing asks for is
  flagged like an undeclared tarball.
- A local tarball in a Yarn 1 or pnpm lockfile whose name does not end in `.tgz`, `.tar.gz` or
  `.tar` is a finding, also when the project asks for it: rename the file.
- Copies of one version with different hashes are a finding of their own (`lockfile-hash-conflict`,
  conclusive). A warning names copies from several registries that have no hash to compare.
- `user:password@` in the URLs of a lockfile or `package.json` no longer reaches the report,
  an error or a cache. Errors no longer quote the text of a lockfile that is not valid JSON,
  the query of a URL, or an unusable `--registry` value.
- Text from a lockfile, the registry or an advisory is written so that a CI runner (GitHub Actions,
  Azure Pipelines) does not take it for a command, in the log and in the report files (JSON, SARIF,
  CSV). In JSON and SARIF the values stay the same; in the log and in CSV such text gets a space.
- An npm package counts as bundled in another one only if that package's entry lists it, or lists a
  package that needs it. All others are checked like any package.
- Package tarballs are read the way npm reads them. An archive that is damaged, or built so
  that tools can read different files from it, is a finding (`ambiguous-archive`, conclusive). A
  damaged one was only a warning before, and still is when it may be a download that broke
  off: the lockfile has no hash to compare.
- Scripts that an install script starts (`sh`, Python and others, alone or in a command) are read
  as part of the install code.
- `install-capability-added` also sees an install script that starts to download with another
  program (`curl`, `wget`, PowerShell) and not only with Node's own modules.

### Changed

- **A registry that only a file of the project names is no longer trusted.** If your project sets
  a private registry or a mirror in `.npmrc`, `.yarnrc.yml`, `pnpm-workspace.yaml` or `bunfig.toml`,
  pass it once where deepwatch runs, for example in CI: `--registry https://npm.example.com`.
  Without it, a registry for every package is an error (exit 2) whose message prints the option to
  add, and a scope's packages from there fail with `lockfile-foreign-host`. A registry in your own
  npm settings or in `$npm_config_registry` needs no option, nor do npmjs and yarnpkg, a scope on JSR, or
  a scope on GitHub Packages whose packages npmjs does not have or has from the same owner. See
  [which registries are trusted](https://github.com/w4t33r/deepwatch-cli/blob/main/docs/lockfile-checks.md#which-registries-are-trusted).
- Settings files of the project that set a proxy and also turn TLS checks off or bring their own
  certificate authority are an error (exit 2): set them in your own npm settings or environment
  instead. Either one alone, a registry over `http://` and a pnpmfile give a warning.
- A setting of the project that puts the package manager's cache or store in a folder of the project
  is an error (exit 2) when that folder has files in it, and a warning when it is missing or empty: scan
  before the install and before a cache is restored. An offline mirror of Yarn 1 and `.yarn/cache` are a
  warning, and `.yarn/cache` together with `checksumBehavior: ignore` is an error.
- An `npm-shrinkwrap.json` and a `package-lock.json` in one folder with different contents are an error
  (exit 2), because npm 11 and npm 12 install from different ones: delete the one you do not use.
- A `.corepack.env` in the project that changes where the package manager comes from is an error (exit 2).
- A `.yarnrc` with a line that is not one whole setting, which Yarn 1 can read in more than one way, and a
  settings file in UTF-16 are an error (exit 2).
- A `.yarnrc` in the project that makes Yarn 1 install in another folder (`cwd`), or that has one option
  inside another, is an error (exit 2).
- Settings of the project that make Yarn 1 or pnpm install from something else than the scanned lockfile
  (`no-lockfile`, `lockfile-dir`, `git-branch-lockfile`) are an error (exit 2).
- `inspect --lockfile` no longer judges a package by another registry's history than the one the
  lockfile takes it from.
- **The hijack signals decide by their strength, no longer by a sum of points.** Each one is
  conclusive (fails alone), sufficient (code that looks like malware: fails alone too), strong
  (fails with any other), weak (fails with a weak one of another kind) or timing (only confirms a
  strong one); the documentation has the [rule and the tables](https://github.com/w4t33r/deepwatch-cli/blob/main/docs/hijack-signals.md#what-fails). On 3,779
  releases of popular packages this fails 0.8% within an hour of publishing, instead of 2.8% with the
  points (measured earlier on the same releases).
- A release within the cooldown without provenance, when the version before had it, still fails.
  The report now says what is known and what is not, and prints the `--allowlist` entry that
  accepts the risk for that one version; the reason is left for you to write.
- What the [package contents](https://github.com/w4t33r/deepwatch-cli/blob/main/docs/hijack-signals.md#package-contents) show fails without a second signal, also
  after the cooldown: obfuscated code, a payload in `binding.gyp`, install-time code that newly does
  what malware does, and code that on import newly runs decoded code, contacts an address malware
  uses, hides a name, deletes itself, or does two suspicious things at once. It is a strong suspicion and not
  proof, the report says so, and `--allowlist` can accept it. A new executable alone still does not fail.
- A `.js` file that is not JavaScript source fails alone when no honest file looks like it: a compiled
  program, compressed or encrypted data, or thousands of character codes given to `eval`. Tables of
  numbers in a bundle that also uses `eval` or `Function` need a second signal (`disguised-file`).
- `new-dependency` also covers breaking releases. It is weak: a new dependency alone does not fail.
- `new-package`, `size-jump` and, in a breaking release or a new package, `new-dependency` count as
  one fact, because every young package grows. It does not confirm a strong signal about
  the contents: a new major version with new dependencies and new code does not fail for that once
  the cooldown is over.
- `public-name-clash` is weak for a package from GitHub Packages whose versions on npmjs were built,
  by their provenance, from a repository of the same GitHub account.
- Findings and the versions whose contents are read are ordered by that strength.
- The text report, annotations, step summary and CSV `signals` show `[strong]` instead of `+40`.
- For a git or URL source that the project did not ask for (`lockfile-undeclared-url`), the report
  names the package that the lockfile says asks for it, and how to check that. It still fails.
- For a lockfile URL on a registry that deepwatch was not told about (`lockfile-foreign-host`), the
  report prints the `--registry` option that trusts it, if you do use that registry.
- `pnpm-lock.yaml`: a runtime (`node@runtime:24.0.0`) is flagged (`lockfile-undeclared-url`) unless
  every download is the official release of exactly that version.
- A CVSS 4.0 score is shown as `CVSS-B` or, with the threat metric, `CVSS-BT`, as the standard
  asks. The JSON has it as `nomenclature` in `cvss`. The scores and `--fail-on cvss:` are the same.

### Added

- The [contents](https://github.com/w4t33r/deepwatch-cli/blob/main/docs/hijack-signals.md#package-contents) of every version uploaded within 30 days are read, not
  only of those with a hijack signal or an install script. The first scan of a project downloads
  more: up to 500 such versions of up to 2 MB each. `--no-content` turns the check off.
- A warning when no earlier version could be read to compare the contents with. The comparison now
  uses a version from before the cooldown also when the release itself is older than that.
- The check of [package contents](https://github.com/w4t33r/deepwatch-cli/blob/main/docs/hijack-signals.md#package-contents) follows what a package loads (`main`,
  `bin`, `exports`, `imports`, and `require` or `import` with a fixed name) and reads those files
  whatever their name is.
- A second source for malware: npm's bulk advisory endpoint, which `npm audit` uses and which
  serves GitHub's advisories. It is asked in addition to OSV, in `scan` and `inspect`, and only
  about packages from npmjs. A package that only GitHub calls malware fails the scan, marked
  `malware according to GitHub, not OSV`; its advisory has `"source": "github"` in the JSON
  report. If the endpoint fails, or some packages come from another registry and are not asked
  about, a warning says so.
- `pnpm-lock.yaml` with lockfileVersion 13, which pnpm 12 writes with `lockfile.format: v13` and
  pnpm 13 by default. It was refused (exit 2) before.
- Code that runs on import and evaluates the answer of a server (`eval(res.data)`,
  `eval(await res.text())`) or builds code through `Function.constructor` counts as running
  downloaded code (`runtime-capability-added`, sufficient, first releases included).
- Code that runs on import is also checked for hidden names: a host or a module name put
  together from string pieces, or a URL kept in base64 (`runtime-capability-added`,
  sufficient, first releases included). Each name is compared with those the previous version
  hid.
- `package-lock.json` with `lockfileVersion` 4, which npm 12 writes for a project with patches or
  manifest extensions. A warning names the patched packages: the patch files are not checked.
- `install-capability-added` also covers an install script that newly both reads the host or user
  name and uses the network. One that already did, like an install counter, is not flagged.
- JSON: `hijack` on a finding (`level`: `conclusive`, `suspect` or `review`; `because`: the codes
  that decided), and `strength` and, for a weak one, `group` on a signal. CSV: `hijack_level`, the
  last column.

### Deprecated

- JSON `hijackScore` and `points`, and CSV `hijack_score`: still filled in, but they decide
  nothing, and go in 0.7.0.

### Migration

- A script that compares `hijackScore` with 50: use `hijack.level` (`conclusive` and `suspect` are
  what `--fail-on suspect` fails on), or just `failing` and the exit code.
- `--fail-on suspect`, `cvss:<n>` and `epss:<n>` keep their names, and what they fail on changes.
  Until 0.7.0 a warning names each package that the old score would have failed and that is now
  only reported.
- `--fail-on` has taken no plain number since the 0-100 risk score went: `--fail-on 50` is an
  error (exit code 2), as before. There is no option to set a limit on `hijackScore`.
- An `--allowlist` stays valid. The verdict is worked out again from the signals it leaves.

### Fixed

- Lockfile entries of pnpm and Yarn 1 whose source is not written as the package manager writes it are
  judged by what gets installed. They fail, or the lockfile is refused (exit 2), instead of being
  only listed as not from the registry.
- A package name that npm does not allow, or a version in a Yarn 2+ lockfile that is not exact, is
  refused (exit 2): what gets installed could be another package than the one looked up.
- Packages that a Yarn 1 lockfile takes from an offline mirror are checked like any other.
- A comment with a colon after a list item in a YAML file (`- pug # used by: vue`) no longer stops
  the scan with exit code 2.
- The version recommended as a fix for several advisories could itself be affected by one of them.
- `public-name-clash` is also found for a scope that `.npmrc` sends to the private registry only
  since an earlier scan cached the package as a mirror of npmjs.
- A JSON answer over 256 MB is refused (exit 2) instead of read into memory.
- `scan` and `inspect --lockfile` tell a version or package that npm never had from a removed
  one, as `inspect` does. It still fails `--fail-on suspect`, as `NOT ON NPM` with the new
  signal `never-published`, but is no longer called malware with the advice to rotate
  tokens (#66).
- A `.claude/settings*.json` in the package's own folder that only lists permissions, which
  people publish by mistake, no longer counts as settings that run commands
  (`runtime-capability-added`). A hook added to such a file that an earlier version already
  had is now reported, and so are settings in a folder written with other capitals.
- A version with only equally recent ones to compare with is judged as a first release as well:
  its install script and contents count even when the version right before has the same.
- A release whose only earlier versions are an empty `0.0.0` or `0.0.0-…` that reserves the name,
  from the same npm account, is compared as a first release, and the report says so. Every dependency and the whole size
  counted as new before. `inspect --json` names the empty version as `registry.nameOnly`.
- npm's empty placeholder packages (`fs@0.0.1-security`, `http@0.0.1-security`) are no longer
  reported as malware when OSV lists every version of the name. The tarball is read first: it
  must be npm's own, with no code at all. A warning names the package and the advisory. In a
  Yarn 2+ lockfile, which has no hash of the tarball, it is still reported.
- An executable with the version in its name (`lib/sharp-linux-x64-0.35.6.node`) no longer
  counts as `new-binary` on every release. One that comes next to the old ones still does.
- A release is compared with the release before it, not with a prerelease in between, which is
  often built or packed in another way: playwright 1.66.0 looked like it changed its workflow,
  and @openai/codex 0.174.0 like it added dependencies. Whether provenance or the trusted
  publisher was dropped is also checked against the prereleases in between.
- A GitHub repository that was renamed, or whose owner was, is no longer reported as
  `provenance-source-changed`: the attestation records the ids of both, which stay the same.
  A repository that went to another owner still is, and a new one under the old name is now.
  Nor is a workflow that npm's first provenance format wrote with the repository and branch
  around its path.
- `install-capability-added` no longer takes a mention of `.npmrc` or a token in a comment for
  reading credentials, unless something at install starts other programs.

## [0.5.2] - 2026-12-29

### Security

- `pnpm-lock.yaml` and `yarn.lock` are refused (exit 2) when they use YAML that deepwatch would
  read differently than pnpm and Yarn do. Package managers do not write such files.
- Lockfile entries are read the way the package manager installs them. Several forms that
  package managers accept but do not write themselves made a scan look at another version or URL
  than the one installed. They are now checked as installed, or refused (exit 2).
- With a `package.json` next to the lockfile, only the URLs, git repositories and aliases that
  the project's `package.json` files, overrides and catalogs name count as asked for. What the
  lockfile repeats of them is no longer trusted: not every package manager checks it.
- `scan package-lock.json` is refused (exit 2) when an `npm-shrinkwrap.json` is next to it,
  because npm installs from that one.
- Warnings no longer print values from `.npmrc` or an unreadable `package.json`: a registry
  setting that is not a URL was shown with its variables filled in, which could put a token
  into a CI log.

### Added

- Warnings for what a scan does not check: folders installed as packages (`file:vendor/x`, npm
  links that are not workspaces), and a lockfile in which no package has an integrity hash.
- A warning that names the registries trusted only because the project's own `.npmrc` or
  `.yarnrc.yml` lists them. `--registry <url>` confirms one.
- For a `yarn.lock`, the registries in the `.yarnrc.yml` next to it (`npmRegistryServer`,
  also under `npmScopes`) are configured registries, as those in `.npmrc` are. A package of
  such a scope that is on npmjs too now gets `public-name-clash`.

### Changed

- `lockfile-name-mismatch` covers every entry of a `yarn.lock`, not only direct dependencies.
- A package that Yarn 2+ patches is checked under its own name, also when it is installed under
  another one (`typescript` as a patched `@typescript/typescript6`).

### Fixed

- The advice for a version removed from npm no longer states that every machine with it is
  compromised when no advisory calls it malware: authors withdraw broken releases too. It
  still fails the scan. The advice for a new install script no longer says that it ran.

### Known limits

- `pnpm-lock.yaml` with `lockfileVersion` 13, which pnpm 12 writes only when asked to, is
  still refused (exit 2). Support is planned for 0.6.0.

## [0.5.1] - 2026-12-29

### Fixed

- `scan package.json` says that it is not a lockfile and which file to pass, instead of
  complaining about the `lockfileVersion` of `package-lock.json` (#68).
- `--help`/`-h` after `scan`, `update` or `inspect` now prints the usage and exits 0,
  instead of failing with "Unknown option '--help'" (exit code 2).
- `inspect` with a version that was never published (a typing mistake) says so and exits 2,
  instead of calling it malware that npm removed. A version that OSV knows, or a package npm
  replaced with a `-security` placeholder, is still reported as removed (#59).
- `scan <folder>` and `inspect --lockfile <folder>` use the lockfile in that folder, instead
  of failing with `EISDIR` (#60).

## [0.5.0] - 2026-12-22

### Added

- `--sarif <file>`: the findings as SARIF 2.1.0 for GitHub code scanning, one alert per
  advisory or signal of a package.
- `--allowlist <file>` for `scan` and `inspect`: accepted risk, as exact versions with the
  advisories or signals it is about, a reason and a last day. It stays in the report
  (`allowed`), and does not fail the scan. Malware cannot be allowed.
- The GitHub step summary draws how each failing package gets into the project: a Mermaid
  diagram, which GitHub renders itself, with the shortest chain from a direct dependency.
  The JSON report has the chain as `introducedPath`.
- `binding.gyp` is read: npm builds a package that has one without any install script, and
  the commands in the file run then, as in the Phantom Gyp worm of June 2026. The code they
  start is checked like any install script, and a payload in the file itself is the new
  signal `risky-build-file` (+40).
- Install-time code that starts writing editor or AI agent settings which run commands, or
  deletes its own file, counts for `install-capability-added` (+40).
- `risky-install-script` (+30) also covers a hook that runs or installs a package that is
  not in the lockfile (`npx`, `pnpm dlx`, `bunx`, `npm install <name>`).
- `runtime-capability-added` (+30, two kinds or more +50): code that runs when the package is
  loaded starts doing what malware does, such as running decoded code, reading tokens or
  sending requests to a new domain. npm 12 does not run install scripts by default, and
  several takeovers of 2026 work this way; @solana/web3.js 1.95.7 (2024) did too.
- `trusted-publisher-dropped` (+30): CI published the previous version, and a personal token
  this one.
- `remote-dependency` (+40): a release adds a dependency from git or a URL, whose code the
  registry never sees, as in the @tanstack takeover of May 2026.
- `bin-shadows-command` (+60): a package installs a command named `node`, `npm`, `git` or the
  like, which `npm run` then starts instead of the real one. No install script is needed.
  Checked offline for npm, Bun and Yarn 2+ lockfiles, and through the registry for recent
  versions in pnpm and Yarn 1 ones.
- `new-package` (+15): the package first appeared less than 30 days before this version.
  `publish-burst` does not count for such a package.
- `disguised-file` (+30): a new `.js` file that is a program, binary data or a script written
  as character codes.

### Changed

- **Breaking:** vulnerabilities are rated by CVSS, EPSS and CISA KEV, side by side, instead of
  a 0-100 score of our own that summed them. `--fail-on <1-100>` is gone (exit code `2`, so
  that no pipeline passes by mistake): use `--fail-on cvss:7` or `--fail-on epss:0.1`, which
  also fail on what `suspect` does. The other policies decide as before.
- **Breaking:** the JSON report has `cvss` and `epss` for a finding, and `cvss` (score, version,
  vector) for an advisory, in place of `score` and `reasons`. The CSV has `max_cvss`, and no
  `score` and `reasons`. `hijackScore` and the signals keep their points.
- A dev-only package no longer counts half: it is marked, and its ratings are shown as they are.
- SARIF `security-severity` of an advisory is its CVSS score; one in CISA KEV is tagged `cisa-kev`.
- The output of `scan` is easier to follow: what was checked, what does not block, what does
  (grouped by kind, with shared advice given once and commands on their own line), and the
  verdict in one sentence with the rule it follows. It fits the terminal, and a line on
  stderr shows progress there. `--verbose` lists every finding with its advisories and signals.
- Code hidden from a reader counts as obfuscated (`obfuscated-code`, +30): code that
  follows 150 or more spaces on its line (after nothing but indentation, only a long line), as in the @react-native-aria takeover of June
  2025, and data in runs of invisible Unicode characters, as in @aifabrix/miso-client
  4.7.2. Both passed at 20 to 40 points.
- Install scripts in Python, Ruby, Perl, PHP, Deno and tsx are searched as text, and named
  in a warning when they are not in the package. They were skipped without a word.
- `provenance-source-changed` also fires for a build from an unusual branch, or one started by
  an event that outsiders can trigger. Valid provenance does not prove a clean release.
- The cache formats are version 5 (content) and 7 (registry): cached versions are read again.

### Fixed

- A scan no longer ends with exit code 2 when npm serves a broken provenance attestation, as
  it does for chart.js 4.6.2 (`OK` instead of JSON). A warning says that the provenance of
  that package was not compared.

## [0.4.0] - 2026-12-22

### Added

- Lockfile checks for a git repository or a local tarball that the project did not ask for
  (`lockfile-undeclared-url`, +60) and for another package in place of a direct dependency
  (`lockfile-name-mismatch`, +60). Package managers install such an entry even from a
  frozen lockfile. A dependency that itself depends on a git repository is flagged too, as
  one that depends on a plain URL already was.
- The project's `workspaces` folders, `overrides`, `resolutions` and `pnpm.overrides` count
  as what it asks for.

### Changed

- The cache is now in the user's cache folder (`~/.cache/deepwatch` on Linux) instead of
  `.deepwatch-cache` in the scanned one, where a pull request could commit a cache that
  hides a malicious version. In CI, change the path of the cache step, or pass
  `--cache-dir`. A leftover `.deepwatch-cache` is reported and not read.
- Newly obfuscated code is worth 30 points instead of 25, so with a fresh release it
  fails `--fail-on suspect`: a takeover that adds no install script used to pass at 45.
- The content check follows install code all the way: through `npm run`, `cd`, `node .`,
  preloaded modules, inline code, shell scripts, scripts started from code, and requires
  at any depth (up to 2,000 files). A NUL byte or megabytes of padding no longer hide a
  file. A shell script that starts to download counts too. What cannot be read is named
  in a warning. The content cache format is version 2.

### Fixed

- A connection lost while a response is read is retried, where it ended the scan with
  exit code 2. `Retry-After` is respected, up to 30 seconds.
- A scan of a large lockfile no longer searches the whole package list for each package.
- `inspect` now checks for typosquatting and dependency confusion, as a scan does. It
  could pass a version that a scan fails.
- pnpm: a URL written as the `version` of a direct dependency counted as asked for by the
  project, though pnpm does not compare it with `package.json`. Only the specifier counts.
- An alias of a package whose name starts with `v` or a digit (`npm:vue@3`) was read as a
  version range, and `npm:latest` in a Yarn 2+ lockfile as a package named `latest`.
- The second release of a takeover was compared with the first, so it showed nothing new
  and passed, and the advice was to pin the first one. A version within the cooldown is
  now compared with the last version published at least a cooldown before it, for every
  signal and for the content check.
- The registry cache no longer changes a verdict. Signals read while a version was fresh
  (a new publisher, a publish burst) stayed with it for good, and a version that npm
  removed after it was cached was never reported. Versions within the cooldown are now
  looked up on every scan, cached ones are judged by their age today, and each gets a
  `HEAD` request a day. The registry cache format is version 4.

## [0.3.0] - 2026-12-21

### Added

- Hijack signals: an install command that fetches and runs something, decodes a payload
  or runs inline code that reaches out (+30 when new or changed since the previous
  version, shown with no points when it is not); the first release in more
  than a year (+20); two or more other release versions within 24 hours (+15). The
  last two are looked up within the cooldown.
- A content check of suspicious versions: for a version uploaded in the last 30 days
  with a hijack signal or an install script, the tarball and the previous version's are
  downloaded (never run or extracted to disk) and compared. Signals: a tarball that does
  not match the lockfile integrity (+60), a `package.json` inside that disagrees with
  the registry metadata (+50), install-time code that newly reads credentials,
  evaluates decoded code or starts to run commands and use the network (+40), newly
  obfuscated code (+25), a new executable (+25). At most 20 packages per run.
  `--no-content` turns it off; `summary.contentChecked` counts the packages read, and
  `inspect` shows a Contents section.
- Dependency confusion: a package from a private registry whose name npmjs also has, at
  another version (+40), or at this very version while its scope is sent to the private
  registry by an `.npmrc` (+40). Unscoped private names nobody owns on npmjs are
  listed in a warning. Mirrored public packages are remembered in `confusion.json`.
- Typosquatting (+25): the project's own dependency names and newly added ones that
  differ from a popular package only by separators, by a `js`/`node` affix, by
  look-alike letters or by one letter (6+ letters). Offline, against about 7,900
  popular names from npm-high-impact; 0.62% of legitimate high-impact packages are
  flagged.

- Each finding names the project's direct dependencies it comes in through
  (`introducedBy`, at most 5, and `introducedByCount`), from the lockfile's dependency
  graph in every format; a direct dependency names itself. The action block shows it as
  `via`, and the advice says which direct dependency to upgrade, or to override the
  package in. CSV has a new last column, `introduced_by`.

### Fixed

- `npm:4.3.4` in a Yarn 2+ lockfile is a range, not an alias: the package keeps its name.

### Changed

- The install commands of every version uploaded in the last 30 days with an install
  script are read (one request each, cached), not only new ones.
- The registry cache format is version 3: cached registry facts are fetched once more.

## [0.2.0] - 2026-12-21

### Added

- Lockfile checks, on every copy of every package and offline: a `resolved` URL that
  names another package or version, a registry-shaped URL on a host that is not a
  configured registry, or a plain URL the project did not ask for (+60 each); plain
  http (+30); a missing integrity hash in a lockfile that records them (+20).
- `--registry <url>`, repeatable. The `registry` and `@scope:registry` settings of the
  `.npmrc` next to the lockfile and of `$npm_config_userconfig`, and
  `$npm_config_registry`, are read too.
- Each signal in the JSON report has a stable `code`, and the summary counts
  `lockfileIssues`.
- `ACTION REQUIRED` below the table: for each package that meets `--fail-on`, most
  serious first, where it is in the lockfile, the evidence with advisory links, and
  what to do (with a safely quoted `git log -S` or `npm diff` command where it helps).
  Findings record the `previous` version, and lockfile URL signals their `url`.
- Colors in a terminal: failing rows, the action block and the verdict. `NO_COLOR` and
  `FORCE_COLOR` are honored.
- `deepwatch inspect <name@version>`: one version's registry history with no age limit
  (publish times, versions published within 24 hours, size, install scripts in full,
  dependency changes, provenance of both versions, a new publisher, deprecation), its
  advisories and its score, with the exit code of a scan. `--lockfile` adds its entries
  in a lockfile, checked for tampering. `HIJACK?` advice now points to it.
- In GitHub Actions: an annotation per finding on its lockfile line (errors with what
  to do for failing ones, warnings for the rest, at most 10 of each), and a Markdown
  step summary. `--no-github` turns them off, `--github` turns annotations on
  elsewhere. Findings record their lockfile `line`.
- Hijack signals: a new dependency in a patch or minor release (+25), the first release
  by an npm account that published no earlier version (+25, within the cooldown; a
  trusted publisher does not count), provenance from another repository or workflow
  than the previous version (+30). Only a yes/no is kept about the publisher, never a
  name.

### Changed

- A tampered lockfile entry now fails `--fail-on suspect`. Before, a package resolved to
  another URL passed with a "not checked" warning, or was checked as if it were the
  package it claimed to be.
- A URL with a lockfile problem is not requested by the registry check.
- The registry cache format is version 2: cached registry facts are fetched once more.
- Text from the lockfile, the registry and advisories is printed without control,
  zero-width or bidi characters: in the table, the CSV, warnings and errors.

### Fixed

- Package metadata links to the renamed repository, w4t33r/deepwatch-cli.
- The GitHub Actions example in the README checks out the repository first.

## [0.1.0] - 2026-12-20

First release.

### Added

- `deepwatch scan` for `package-lock.json` / `npm-shrinkwrap.json` (v2, v3),
  `pnpm-lock.yaml` (v6, v9, two-document pnpm 11+ files), `yarn.lock` (Yarn 1 and
  2+) and `bun.lock`; without an argument it finds the lockfile in the current folder.
- Advisories from OSV, with malware detection.
- CISA KEV and EPSS with a 30-day trend, cached for 24 hours; `deepwatch update`
  and `--offline` for CI.
- Registry hijack signals: removed version, new install script, dropped provenance,
  size jump, fresh release (`--cooldown`).
- A 0-100 score with a reason for every point; `--fail-on` policies `suspect`
  (default), `kev`, `malware`, `none` or a score.
- Table, JSON (`--json`) and CSV (`--csv`) output; exit codes 0 pass, 1 fail,
  2 error.
- `deepwatch --version`, and the version in the JSON report.

[Unreleased]: https://github.com/w4t33r/deepwatch-cli/compare/v0.6.4...HEAD
[0.6.4]: https://github.com/w4t33r/deepwatch-cli/compare/v0.6.3...v0.6.4
[0.6.3]: https://github.com/w4t33r/deepwatch-cli/compare/v0.6.2...v0.6.3
[0.6.2]: https://github.com/w4t33r/deepwatch-cli/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/w4t33r/deepwatch-cli/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/w4t33r/deepwatch-cli/compare/v0.5.2...v0.6.0
[0.5.2]: https://github.com/w4t33r/deepwatch-cli/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/w4t33r/deepwatch-cli/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/w4t33r/deepwatch-cli/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/w4t33r/deepwatch-cli/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/w4t33r/deepwatch-cli/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/w4t33r/deepwatch-cli/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/w4t33r/deepwatch-cli/releases/tag/v0.1.0
