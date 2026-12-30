# deepwatch

[![npm](https://img.shields.io/npm/v/deepwatch-cli)](https://www.npmjs.com/package/deepwatch-cli)
[![CI](https://github.com/w4t33r/deepwatch-cli/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/w4t33r/deepwatch-cli/actions/workflows/ci.yml)
[![license](https://img.shields.io/npm/l/deepwatch-cli)](LICENSE)

Checks your lockfile **before** you install: what to fix first, and which package looks like
it was just hijacked. For npm, pnpm, Yarn and Bun.

```sh
npx deepwatch-cli@0.6.4 scan
```

Vulnerability scanners know what someone has already reported. A package taken over an hour
ago has no advisory yet, so deepwatch also looks at the release itself:

- **Known problems:** malware and vulnerabilities from OSV, and malware from npm's own
  advisories, rated by [CVSS, EPSS and CISA KEV](https://github.com/w4t33r/deepwatch-cli/blob/main/docs/ratings.md#vulnerability-ratings).
- **Hijacked releases:** a [new install script, another publisher, lost provenance](https://github.com/w4t33r/deepwatch-cli/blob/main/docs/hijack-signals.md#hijack-signals)
  and more, compared with the version before.
- **What is inside:** the [contents of recent releases](https://github.com/w4t33r/deepwatch-cli/blob/main/docs/hijack-signals.md#package-contents), such as code that
  starts reading tokens or hides a payload.
- **A tampered lockfile:** [entries that fetch something else](https://github.com/w4t33r/deepwatch-cli/blob/main/docs/lockfile-checks.md#lockfile-checks) than what the
  project asked for.
- **Lookalikes:** [typosquats](https://github.com/w4t33r/deepwatch-cli/blob/main/docs/lockfile-checks.md#typosquatting) and [dependency confusion](https://github.com/w4t33r/deepwatch-cli/blob/main/docs/lockfile-checks.md#dependency-confusion).

It never installs or runs a dependency. It reads the lockfile and registry metadata, and
downloads the tarballs only of versions uploaded in the last 30 days, to read them in
memory. Exit code `1` stops the build, and every finding says why and what to do.

deepwatch is young (0.x): the report format may still change between minor versions.

## Install

Requires Node.js 24 or newer. No runtime dependencies, no install scripts.

```sh
npx deepwatch-cli@0.6.4 scan          # run once, without installing
npm install -g deepwatch-cli          # or install the `deepwatch` command
```

The npm package is `deepwatch-cli` (npm refuses the bare name `deepwatch` as too close
to an existing package); it installs the command `deepwatch` (and the alias
`deepwatch-cli`, so `npx deepwatch-cli` works).

Pin the exact version in CI (`deepwatch-cli@0.6.4`, not `@latest`): a scanner
for hijacked packages should not itself be pulled in at whatever version is newest.

## Usage

```sh
deepwatch scan                          # the lockfile in the current folder
deepwatch scan path/to/pnpm-lock.yaml --json report.json --csv report.csv
deepwatch scan https://github.com/<owner>/<repo>   # a public repository, before you clone it
deepwatch scan --fail-on cvss:7         # also fail on vulnerabilities with CVSS 7 or more
deepwatch inspect ua-parser-js@0.7.29   # look into one package version
deepwatch inspect ua-parser-js          # its latest version, before you add it
deepwatch update                        # refresh the KEV/EPSS cache
deepwatch --version
```

```
deepwatch 0.6.4  package-lock.json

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

The last lines say what to do. [Reading the report](https://github.com/w4t33r/deepwatch-cli/blob/main/docs/options.md#reading-the-report) explains the
rest.

It reads `package-lock.json` and `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock` and
`bun.lock`: see the [versions](https://github.com/w4t33r/deepwatch-cli/blob/main/docs/options.md#lockfiles).

## What fails

With the default, `--fail-on suspect`, the exit code is `1` when a package is known malware, has
a vulnerability that attackers already use (CISA KEV), or has signs of a takeover or a tampered
lockfile that are enough together. Each such signal has a
[strength](https://github.com/w4t33r/deepwatch-cli/blob/main/docs/hijack-signals.md#what-fails):

- **conclusive** fails alone: npm removed the version or never had it, or the lockfile entry
  fetches something else than the project asked for;
- **sufficient** fails alone too: the code looks like malware, a strong suspicion and not proof;
- **strong** fails with any other signal: a new install script in a release of today. That the package
  grew does not count when the strong signal is about its code;
- **weak** fails with a weak signal of another kind: a new dependency from a new publisher;
- **timing**, when the version was published, only confirms a strong signal.

Other vulnerabilities are reported and do not fail. To fail on them too, set a limit:
`--fail-on cvss:7` or `--fail-on epss:0.1`. A finding you looked at can be
[accepted](https://github.com/w4t33r/deepwatch-cli/blob/main/docs/accepted-risk.md#accepted-risk) until a date, with a reason; malware and versions that npm
removed or never had cannot.

Exit code `0` is a pass, and `2` an error: there is no verdict, and never a silent pass.

A pass means that deepwatch found nothing, not that a package is safe. It reads code and never
runs it, so code that is hidden well enough can get past it.

## In CI

Scan before you install, from a folder outside the project, so that the project has no say in
which scanner runs. In GitHub Actions:

```yaml
- uses: actions/checkout@v7
- uses: actions/setup-node@v7
  with:
    node-version: '24'
- run: npx --yes deepwatch-cli@0.6.4 scan "$GITHUB_WORKSPACE"
  working-directory: ${{ runner.temp }}
- run: npm ci
```

Or as one step after the checkout, without Node to set up:

```yaml
- uses: w4t33r/deepwatch-cli@<commit SHA>   # v0.6.4
```

[GitHub Action](https://github.com/w4t33r/deepwatch-cli/blob/main/docs/github-action.md#github-action) has its inputs, and says why to pin the commit.

Findings show up as annotations on the lockfile and in the step summary. Scan the main branch
[every day](https://github.com/w4t33r/deepwatch-cli/blob/main/docs/ci.md#daily-scan) too: a version is often called malware only after it was merged.
[More on CI](https://github.com/w4t33r/deepwatch-cli/blob/main/docs/ci.md#in-ci): other systems, the cache, and GitHub code scanning.

## Documentation

<!-- The ids are the sections this page once had: published versions still link to them. -->

- <a id="options"></a><a id="lockfiles"></a>[Options, lockfiles and the report](https://github.com/w4t33r/deepwatch-cli/blob/main/docs/options.md#options): every option, the lockfile versions, how to read the output
- <a id="vulnerability-ratings"></a>[Vulnerability ratings](https://github.com/w4t33r/deepwatch-cli/blob/main/docs/ratings.md#vulnerability-ratings): CVSS, EPSS and KEV, and where malware is looked up
- <a id="hijack-signals"></a><a id="package-contents"></a>[Hijack signals and package contents](https://github.com/w4t33r/deepwatch-cli/blob/main/docs/hijack-signals.md#hijack-signals): what a takeover looks like, and what fails
- <a id="lockfile-checks"></a><a id="typosquatting"></a><a id="dependency-confusion"></a>[Lockfile checks](https://github.com/w4t33r/deepwatch-cli/blob/main/docs/lockfile-checks.md#lockfile-checks): tampered entries, registries, typosquats, dependency confusion
- <a id="accepted-risk"></a>[Accepted risk](https://github.com/w4t33r/deepwatch-cli/blob/main/docs/accepted-risk.md#accepted-risk): the `--allowlist` file
- <a id="inspect-a-package"></a>[Inspect a package](https://github.com/w4t33r/deepwatch-cli/blob/main/docs/inspect.md#inspect-a-package): `deepwatch inspect`
- <a id="daily-scan"></a><a id="code-scanning"></a>[In CI](https://github.com/w4t33r/deepwatch-cli/blob/main/docs/ci.md#in-ci): caching, annotations, GitLab, the daily scan, code scanning
- [JSON report](https://github.com/w4t33r/deepwatch-cli/blob/main/docs/json-report.md#json-report): every field of `--json`, for scripts
- [GitHub Action](https://github.com/w4t33r/deepwatch-cli/blob/main/docs/github-action.md#github-action): deepwatch as a step of a workflow, its inputs and rules
- <a id="data-sources-and-cache"></a>[Data sources and cache](https://github.com/w4t33r/deepwatch-cli/blob/main/docs/data-sources.md#data-sources-and-cache): what is downloaded and kept
- <a id="what-leaves-your-machine"></a>[What leaves your machine](https://github.com/w4t33r/deepwatch-cli/blob/main/docs/what-leaves-your-machine.md#what-leaves-your-machine): who learns what about your project
- [Architecture](https://github.com/w4t33r/deepwatch-cli/blob/main/docs/architecture.md#architecture): how deepwatch is built, in three diagrams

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
