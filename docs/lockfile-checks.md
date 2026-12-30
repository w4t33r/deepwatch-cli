# Lockfile checks

A lockfile is easy to change in a pull request and hard to review: a `resolved` URL
that points somewhere else looks like any other line, and `npm ci` installs from it.
deepwatch checks every copy of every package in the lockfile, offline (only the comparison with an offline
mirror asks npmjs):

| Problem | Strength |
| --- | --- |
| The URL is on a registry but names another package or version (`registry.npmjs.org/@evil/lodash/-/lodash-4.17.21.tgz` for lodash) | conclusive |
| A registry-shaped URL on a host that is [not a trusted registry](#which-registries-are-trusted), or no URL and the project sends the package to one | conclusive |
| A plain URL, a git repository, a local tarball or a folder outside the project that no package.json of the project asks for | conclusive |
| A `pnpm-lock.yaml` entry that names its source in a way pnpm does not write, or a file name in a Yarn 1 lockfile that is not this package's in an offline mirror | conclusive |
| Another package installed in place of a direct dependency (the project asks for `lodash@^4`, the entry is `evil`) | conclusive |
| Copies of one version with different hashes | conclusive |
| A hash that npmjs does not publish for this version, when the project brings an [offline mirror](#files-that-the-repository-brings) of Yarn 1 | conclusive |
| The URL uses plain `http://` | weak: transport |
| No integrity hash, in a lockfile that records them for other packages | weak: integrity |

Each of the first seven fails `--fail-on suspect` alone ([what fails](hijack-signals.md#what-fails)).
A URL with one of the first four problems is never requested, not even for the registry check.
The JSON report gives every signal a stable [`code`](json-report.md#signal-codes), such as
`lockfile-url-mismatch`.

When copies of one version come from several registries and record no hashes to compare, only the
first copy is checked at its registry, and a warning names the package. A warning also names a
package that has another copy from elsewhere, which was not checked.

A package that comes inside another package's tarball has neither URL nor hash in an npm lockfile.
It counts as bundled only if the entry of the other package lists it in `bundleDependencies`, or
if a package listed there needs it.

On npmjs and yarnpkg a tarball path must be exactly
`<name>/-/<name without its scope>-<version>.tgz`. Other registries shape their URLs their own way
(Artifactory, GitHub Packages), so there the path must name the package and the version, where
such a registry puts them. A path without `/-/` can be read in more than one way: deepwatch looks
for the name and version of the entry in it, and cannot tell whether the server reads the folder
in front of them as part of the name.

A URL on npmjs or yarnpkg is checked as the package that it names, in every format, even when the
lockfile or the project calls it something else: the report uses the name in the URL, and says
what the lockfile calls it. The same goes for the other host names of npmjs when a package.json of
the project asks for the URL. A URL there that names no package is a problem, whoever asks for it.

In a Yarn 1 or pnpm lockfile, an address must be a full `http(s)://` URL, a git repository or a
local file: `file:`, and for Yarn 1 also `./`, `../` and `/`. Anything else is a problem, whoever
asks for it, because these installers join it to the registry's URL. So is a local tarball there
whose name does not end in `.tgz`, `.tar.gz` or `.tar`: if the file is yours, rename it.

## Which registries are trusted

npmjs and yarnpkg, every `--registry <url>`, `$npm_config_registry` (for Yarn 2+ also
`$YARN_NPM_REGISTRY_SERVER`), and the registries in your own npm settings: the `npm_config_*`
variables, your `.npmrc` (`$npm_config_userconfig`, which `actions/setup-node` with `registry-url`
sets, otherwise `~/.npmrc`) and the global npmrc. For a pnpm lockfile also the settings that
pnpm 11 and 12 keep for you: the `PNPM_CONFIG_*` variables, and `config.yaml` and `auth.ini` in
your pnpm folder. If one of your files cannot be read, a warning says so and its registries are
not trusted. No public mirror is trusted by default.

A settings file in the scanned repository counts as the project's, not as yours, whoever names it
and also through a link:

| The file is in the repository | Result |
| --- | --- |
| a variable or another setting leads to it: `npm_config_userconfig`, `npm_config_globalconfig`, `npm_config_prefix`, for pnpm also `PNPM_CONFIG_NPMRC_AUTH_FILE`, `PNPM_CONFIG_USERCONFIG`, `PNPM_CONFIG_HOME` and `XDG_CONFIG_HOME` | the same rules as for the project's own files, in the table below |
| it is there because your home folder is (`HOME`, `APPDATA`, `LOCALAPPDATA`) | a warning, and its registries are not trusted |

The repository goes up to the folder with `.git`. Without one, it is the folder of the lockfile,
`$GITHUB_WORKSPACE` and the folder that npm calls the project. A relative path counts from the
folder of the lockfile and from the one that deepwatch runs in.

If the registry in such a file is yours, `--registry <url>` settles it, also where your own
settings would have come first.

A registry that your settings name for one scope is trusted as a host, for other scopes as well.
The exception are addresses where everybody can publish under a scope of their own: GitHub
Packages, JSR, and `https://gitlab.com/api/v4/packages/npm/`. A scope of yours on them is trusted
for that scope only. The address of one group or project on gitlab.com is trusted as you write it.
Lockfiles have the address of the project there, so pass
`--registry https://gitlab.com/api/v4/projects/<id>/packages/npm/` for each project that your
packages come from. `--registry https://npm.pkg.github.com` trusts every scope there.

A line of your `.npmrc` that npm does not read, below a `[section]` or with capital letters
(`Registry=`), confirms nothing, and a warning says so. Nor does an `npm_config_@scope:registry`
or `PNPM_CONFIG_*` variable that a `.env` file of the project sets, or a registry in your settings
that is filled in from such a variable. For npm, pnpm and Bun, a registry for every package that
comes from there is an error (exit `2`) until `--registry` confirms it, also when it is
`$npm_config_registry` itself. The `.env` files count from the folder of the lockfile up to the
top of the repository.

A registry that only a file of the project names is not trusted, because whoever changes the
lockfile can change that file as well:

| The project's files send | Result |
| --- | --- |
| every package to npmjs or yarnpkg | fine |
| every package to another registry | exit `2`, also for GitHub Packages and gitlab.com when you have a scope of your own there: the lockfile then does not say where packages come from. The message names the file and the setting, and prints the `--registry` option that confirms the registry |
| every package to another registry, with Yarn 1 | Yarn 1 keeps to the hosts in its lockfile, so a URL there on that registry fails |
| a scope to another registry | the packages of that scope that come from there fail (`lockfile-foreign-host`), also when the lockfile has no URL |
| a scope to another registry, and npm's `scope` setting names that scope | with npm, every package without a URL and without a registry of its own fails as well: npm takes them from there |
| a scope to GitHub Packages | trusted for that scope, if npmjs has no package of that name, has this version with the same hash, or [has it from the same GitHub account](#dependency-confusion); otherwise it fails, as a package that npmjs has without provenance does: `--registry https://npm.pkg.github.com` confirms the registry. It also fails when your own settings take that scope from a private registry; a warning names the two settings |
| `@jsr` to JSR (`npm.jsr.io`) | trusted for that scope |

So with a private registry, pass it once in CI:
`deepwatch scan --registry https://npm.example.com`. The host is enough. If other people have
registries on the same host, as on `pkgs.dev.azure.com`, add the path.

A registry for every package in your own settings has one more effect: for a lockfile without
URLs, npm's own malware list is not asked, because the names may be private, and a warning says
so. OSV is still asked.

Only the files that the lockfile's package manager reads count: `.npmrc` for npm, pnpm, Bun and
Yarn 1 (for pnpm also in the workspace's folder and in each package's); `pnpm-workspace.yaml` for
pnpm, and its `registry` also for npm and Bun, because pnpm 10 hands it to the scripts it runs;
`bunfig.toml` and the `.env` files that Bun loads (`.env`, `.env.local`, `.env.production`
and so on) for Bun; `.yarnrc` for Yarn 1, and also for npm, pnpm and Bun, because Yarn 1 hands its
settings to the scripts it runs; `.yarnrc.yml` for Yarn 2+, also in the folders above up
to the root of the repository, with variables from `.env.yarn` and the files that
`injectEnvironmentFiles` names. A setting there that names a registry but cannot be read for sure
is an error too (exit `2`): a variable that is not set, a file in UTF-16, a `.yarnrc` in which a
line is not one whole setting (Yarn can read that in more than one way), an `.npmrc` for npm or
pnpm that sets `userconfig`, `globalconfig` or a `prefix` whose folder has npm settings, or, for
pnpm, names another settings file in any other way, or a package from a registry with a prefix of
its own in `pnpm-workspace.yaml`. With Yarn 1, a file that cannot be read as text is a warning, and its
registries are not trusted. A setting of pnpm or Bun that may name a registry and that deepwatch
does not know is a warning.

For a lockfile of pnpm, npm or Bun, a `pnpm-workspace.yaml` must be one that deepwatch can read as a
whole: YAML without anchors, aliases, tags and tabs, in which every setting at the top level is
written as pnpm writes its own (letters and digits, like `storeDir`). Any other file, or one that
sets `userconfig` or `globalconfig`, is an error (exit `2`), also with `--registry`.

In a package.json script, package managers hand the project's own settings on as variables such as
`$npm_config_registry`. There, a registry that an `.npmrc`, a `.yarnrc` or a `pnpm-workspace.yaml`
of the project names still counts as the project's: an error for every lockfile but Yarn's, until
`--registry` confirms it.

The same files can set a proxy, which then sees every download while the URLs stay those of npmjs.
Together with TLS checks turned off (`strict-ssl=false`), an own certificate authority (`cafile`)
or a registry over `http://`, that is an error (exit `2`); a proxy or weaker TLS alone is a
warning, and so is npmjs or yarnpkg over `http://`. If you need both, set them in your own npm
settings or in the environment.

On Windows, deepwatch opens no network path (`\\server\share`) that these files name. Where npm
or Yarn would read settings there, that is an error (exit `2`).

They can also put the package manager's cache or store in a folder of the project (`cache`,
`store-dir`, `storeDir`, `cache-folder`, `cacheFolder`, `globalFolder`, `BUN_INSTALL_CACHE_DIR`
and so on). Packages are then installed from the files there, whatever the registry has, so a
folder with files in it is an error (exit `2`), and one that is missing or empty a warning. If
your install creates the folder, scan before the install and before a cache is restored; or set
the folder in your own settings or environment, not in the project. A folder outside the project
is fine. [Files that the repository brings](#files-that-the-repository-brings) has the rules for
an offline mirror of Yarn 1 and for `.yarn/cache`.

A `.corepack.env` that names another registry, changes the keys of the signature check, allows any
URL or takes corepack's home folder from the project is an error (exit `2`), because another
package manager could run than `package.json` names. A home folder there that is still empty, and
`COREPACK_ENABLE_PROJECT_SPEC=0` or `COREPACK_ENABLE_STRICT=0`, are a warning.

A `.yarnrc` that makes Yarn 1 install in another folder (`cwd`) is an error (exit `2`), because
Yarn would use the lockfile there; a `cwd` that leads to the scanned folder itself is fine. An
option inside another one is an error too. So are the other settings of the project that make the
package manager install from something else than the scanned lockfile: `no-lockfile` of Yarn 1, a
setting of pnpm that leads to a lockfile in another folder (`lockfile-dir`) or makes pnpm install
newer versions than the lockfile has, and pnpm's lockfiles for git branches
(`git-branch-lockfile`, `merge-git-branch-lockfiles`) once there is one next to the scanned file.

Settings that only a plain install follows (`package-lock=false`, `shrinkwrap=false`, pnpm's
`lockfile: false`) are a warning: use `npm ci` or `pnpm install --frozen-lockfile`. In CI always
use the strict install: a plain one also resolves again when the lockfile does not fit
package.json. Two more warnings: with `shared-workspace-lockfile=false` each package of a pnpm
workspace has a lockfile of its own, so scan those too; and npm 12 does not read an
`npm-shrinkwrap.json`, so rename one that has no `package-lock.json` next to it.

If a package.json or pnpm-workspace.yaml further up in the checkout lists the scanned folder as a
workspace, npm, pnpm, Yarn 1 and Bun use the lockfile there. deepwatch says so and names the
lockfile to scan; a list that it cannot read is a warning too. It does not look above the
checkout.

A `.pnpmfile.cjs` or `.pnpmfile.mjs` is named in a warning: it is code that can change what pnpm
installs, and deepwatch does not read it.

## Files that the repository brings

deepwatch checks versions at the registry. An install can also take files that are in the
repository, and those are not what was checked:

- **An offline mirror of Yarn 1** (`yarn-offline-mirror`) in the project: Yarn compares its files
  only with `yarn.lock`, where a hash can be changed together with the file. So deepwatch compares
  the hashes of `yarn.lock` with those that npmjs publishes, and a difference fails
  (`lockfile-hash-conflict`). If npmjs does not answer, the scan ends with exit code `2`. A
  warning names what cannot be compared: entries without a hash, which Yarn does not check at all,
  packages from another registry, versions for which npmjs has only an older kind of hash, and
  packages from git or a URL. A mirror in the project counts whoever names it, also your own
  `.yarnrc`, `.npmrc` or environment.
- **`.yarn/cache` of Yarn 2+** with packages in it is a warning: Yarn compares those files with
  the lockfile, but does not notice when a file and its hash were changed together.
  `yarn install --immutable --check-cache` does. With `checksumBehavior: ignore` Yarn does not compare them
  either, and a filled `.yarn/cache` is an error (exit `2`). With no packages there, `ignore` is a
  warning, as `checksumBehavior: update` always is.
- **A `node_modules` that is in git** is a warning: an install may keep the files in it. A folder
  that was only installed gives none. deepwatch looks next to the lockfile, in the project's
  folders and in every folder above them up to the top of the checkout, and reads git's own list
  of files (`.git/index`). Without that list, or in a form of it that is not read here, the
  warning says that it cannot tell, if there is a `node_modules`. Not covered: a `node_modules`
  below a source folder (`src/node_modules`), which Node uses for the code there, and files that a
  workflow adds after the checkout.

## What the project asks for

What the project asks for comes from the `package.json` next to the lockfile and those of its
workspaces, with their `overrides` and `resolutions`, and from the overrides and catalogs in
`pnpm-workspace.yaml` and `.yarnrc.yml`. A lockfile repeats these specs, but not every package
manager compares the two, so the copy counts only when there is no `package.json` next to the
lockfile. One that is there and cannot be read ends the scan with exit code 2, in a workspace as
well. With pnpm, `package.json5` (plain JSON only) and `package.yaml` count in its place, as they
do for pnpm; with Bun, package.json may have comments and trailing commas.

Nor do package managers check that the entry matches: npm 11, pnpm 9, Yarn 1 and Bun install a git
repository or a tarball that an edited entry points to, and every one of them, npm 12, pnpm 12 and
Yarn 4 included, installs another package under the name of the one asked for. The dependency
specs that a dependency's entry claims are only written in the lockfile, so they are not trusted:
a registry package that depends on a plain URL is flagged too, which is also how some malware
fetches its payload from outside the registry. The report names the package that the lockfile says
asks for it, so that you can compare with what that package has on the registry.

Yarn 2+ records neither tarball URLs nor npm integrity hashes, so only the checks of the
source and of the name apply to it. Yarn 1 records no roots, but there the tarball URL must
name the package. A git repository is compared by host and path, not by commit, and local
folders are only named in a warning: their files are in the repository. Text from the lockfile, the
registry and advisories is printed without control, zero-width or bidi characters.

At most 200 different patterns in `workspaces` of a package.json are followed, and none that takes
long to compare. A warning says so, because the dependencies of the other folders are then not known.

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

Measured on the 15,000 high-impact packages outside the list (all legitimate), 0.62% are flagged;
of 38 known typosquats (the 2017 crossenv campaign and others), 27 were caught when the rule was
written, and most of the rest imitate names that are not npm packages (ffmpeg, opencv). A
typosquat does not fail `--fail-on suspect` alone, nor in a fresh release, unless the package
itself is new too: some legitimate packages have names close to popular ones (`wouter`, `tslog`),
and they must not fail on each of their releases. With a new install script, a new publisher or
code that newly reads credentials, it does.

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
