# JSON report

`--json <file>` writes the full report of `scan` or `inspect` for scripts; `--json -` prints it to
stdout, where nothing else is printed then. The text output may change at any time. The fields here
change only with a minor version (0.7.0), as long as deepwatch is below 1.0, and the
[changelog](../CHANGELOG.md) names each change. A new field can come with it, so ignore those you do
not know.

```sh
deepwatch scan --json report.json
jq -r '.findings[] | select(.failing) | "\(.name)@\(.version)"' report.json
```

- **Look at the exit code first.** With exit code `2` there is no verdict, and usually no report: a
  file from an earlier run is then still there. Delete it before the scan, or check `generatedAt`.
- **A field that is absent means "no data" or "does not apply"**, never a low risk. No field is ever
  `null`. Below, *always* means that the field is there in every report.
- **Read `warnings`.** They name what could not be checked, also when the scan passes.
- **Texts come from outside**: names, URLs and summaries are written by whoever made the package or
  the lockfile. Credentials in URLs are removed, but quote or escape the texts before they go into a
  shell, a page or a log.

Times are ISO 8601 in UTC (`2026-12-20T13:00:00.000Z`), and days are `YYYY-MM-DD`.

## Report of a scan

| Field | Type | When | Meaning |
| --- | --- | --- | --- |
| `tool` | string | always | `deepwatch` |
| `version` | string | always | the deepwatch version that made the report |
| `generatedAt` | string | always | when the scan ended |
| `lockfile` | string | always | path of the lockfile, as given or as found in the folder. For a [repository on GitHub](options.md#a-repository-on-github), the page of the file at the commit that was read |
| `failOn` | string | always | the [`--fail-on`](options.md#options) policy: `none`, `malware`, `kev`, `suspect`, `cvss:<n>` or `epss:<n>` |
| `failed` | boolean | always | at least one finding meets `failOn`: the exit code is `1` |
| `summary.packages` | number | always | different packages (`name@version`) in the lockfile |
| `summary.checked` | number | always | of these, the ones from a registry, which advisories are looked up for |
| `summary.notChecked` | number | always | the others (git, file, URL): advisories for a registry name do not apply to them |
| `summary.vulnerable` | number | always | packages with at least one advisory, malware included |
| `summary.flagged` | number | always | packages with at least one signal that is not about the lockfile |
| `summary.lockfileIssues` | number | always | packages with a signal about their lockfile entry (`lockfile-...`) |
| `summary.contentChecked` | number | always | packages whose [contents](hijack-signals.md#package-contents) were read, or were read in an earlier scan |
| `summary.failing` | number | always | findings that meet `failOn` |
| `summary.allowed` | number | always | findings that would, without the [allowlist](accepted-risk.md#accepted-risk) |
| `intel.kev.version` | string | with `intel` | version of the CISA KEV catalog. `intel` itself is absent when no advisory has a CVE: nothing was looked up then |
| `intel.kev.released` | string | with `intel` | when CISA released it |
| `intel.kev.fetchedAt` | string | with `intel` | when it was downloaded |
| `intel.epss.scoreDate` | string | with `intel` | the day the EPSS scores are for |
| `intel.epss.pastScoreDate` | string | the older scores could be loaded | the day they are compared with, about 30 days earlier |
| `intel.epss.fetchedAt` | string | with `intel` | when they were downloaded |
| `warnings` | string[] | always | what could not be checked, or needs a look; can be empty |
| `findings` | [finding](#finding)[] | always | the packages with an advisory or a signal, most serious first. A package without either is not listed |

A shortened example: the report also had two findings with malware, and lodash three more advisories.

```json
{
  "tool": "deepwatch",
  "version": "0.6.3",
  "generatedAt": "2026-12-20T13:00:00.000Z",
  "lockfile": "package-lock.json",
  "failOn": "suspect",
  "failed": true,
  "summary": {
    "packages": 5,
    "checked": 4,
    "notChecked": 1,
    "vulnerable": 3,
    "flagged": 0,
    "lockfileIssues": 0,
    "contentChecked": 0,
    "failing": 2,
    "allowed": 0
  },
  "warnings": [
    "1 package(s) not from the registry were not checked: from-git@1.0.0 (git)"
  ],
  "findings": [
    {
      "name": "lodash",
      "version": "4.17.20",
      "dev": false,
      "paths": ["node_modules/lodash"],
      "cvss": 8.1,
      "epss": 0.20608,
      "signals": [],
      "hijackScore": 0,
      "malicious": false,
      "kev": false,
      "fix": "4.18.0",
      "advisories": [
        {
          "id": "GHSA-35jh-r3h4-6jhm",
          "cves": ["CVE-2021-23337"],
          "malicious": false,
          "summary": "Command Injection in lodash",
          "severity": "HIGH",
          "fix": "4.17.21",
          "cvss": {
            "score": 7.2,
            "version": "3.1",
            "vector": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"
          },
          "epss": { "epss": 0.20608, "percentile": 0.97642 },
          "epssDelta30d": 0.10608
        }
      ],
      "failing": false,
      "line": 8
    }
  ],
  "intel": {
    "kev": {
      "version": "2026.12.18",
      "released": "2026-12-18T19:46:51.5617Z",
      "fetchedAt": "2026-12-20T13:00:00.000Z"
    },
    "epss": {
      "scoreDate": "2026-12-20",
      "pastScoreDate": "2026-11-20",
      "fetchedAt": "2026-12-20T13:00:00.000Z"
    }
  }
}
```

## Finding

One package, `name@version`, with everything found about it.

| Field | Type | When | Meaning |
| --- | --- | --- | --- |
| `name` | string | always | the real name: for an npm alias the package it stands for |
| `version` | string | always | the exact version |
| `dev` | boolean | always | every copy is only a dev dependency. Always `false` for Yarn, which does not record it |
| `paths` | string[] | always | where the lockfile has it, one per copy, in the words of that lockfile (`node_modules/a/node_modules/b`), or `configDependencies/<name>` for a package that only the settings of pnpm name. Empty in `inspect` without `--lockfile` |
| `failing` | boolean | always | it meets `failOn`, and the allowlist does not accept what does |
| `malicious` | boolean | always | an advisory calls it malware |
| `kev` | boolean | always | an advisory is in [CISA KEV](ratings.md#vulnerability-ratings): exploited in the wild |
| `cvss` | number | an advisory has a CVSS score | the highest one, 0 to 10 |
| `epss` | number | an advisory has an EPSS score | the highest one, 0 to 1 |
| `advisories` | [advisory](#advisory)[] | always | most serious first; can be empty |
| `fix` | string | every advisory has a fix | one version that fixes them all |
| `signals` | [signal](#signal)[] | always | what a takeover or a tampered lockfile tends to show; can be empty |
| `hijack.level` | string | a signal counts | what the signals say [together](hijack-signals.md#what-fails): `conclusive` and `suspect` fail `--fail-on suspect`, `review` is only reported |
| `hijack.because` | string[] | a signal counts | codes of the signals that decided the level |
| `hijackScore` | number | always | the sum of `points`, at most 100. It decides nothing and goes in 0.7.0: use `hijack.level` |
| `previous` | string | the release was compared with an earlier one | that version, the one to go back to |
| `line` | number | `scan` only, when it was found | line in the lockfile, from 1: of the URL that a signal is about, or of the entry |
| `introducedBy` | string[] | `scan` only, when the lockfile tells | the direct dependencies (`name@version`) it comes in through, at most 5. A direct dependency names itself |
| `introducedByCount` | number | with `introducedBy` | how many there are in all |
| `introducedPath` | string[] | `scan` only, for a failing finding, when the lockfile tells | the shortest chain from a direct dependency down to this package |
| `allowed` | [allowed](#allowed)[] | the allowlist accepts a part of it | what it accepts. That stays in the other fields; only `failing` leaves it out |

### Advisory

| Field | Type | When | Meaning |
| --- | --- | --- | --- |
| `id` | string | always | id in OSV or at GitHub: `GHSA-...`, `MAL-...` |
| `summary` | string | the advisory has one | its title |
| `severity` | string | GitHub rated it | GitHub's level: `LOW`, `MODERATE`, `HIGH` or `CRITICAL` |
| `cves` | string[] | always | its CVE ids; can be empty |
| `malicious` | boolean | always | it is about malware, not a vulnerability. Then there is no `cvss`, `epss` or `kev` |
| `source` | string | not from OSV | `github`: GitHub calls it malware and [OSV does not](ratings.md#vulnerability-ratings) |
| `fix` | string | there is a fixed version | the lowest version above this one that fixes it |
| `cvss.score` | number | it has a CVSS vector | the score, 0 to 10 |
| `cvss.version` | string | with `cvss` | `3.0`, `3.1` or `4.0` |
| `cvss.nomenclature` | string | with a 4.0 vector | what the score covers: `CVSS-B` (base) or `CVSS-BT` (base and threat) |
| `cvss.vector` | string | with `cvss` | the vector that the score is computed from |
| `kev.cve` | string | CISA lists one of its CVEs | that CVE |
| `kev.dateAdded` | string | with `kev` | the day it entered the catalog |
| `kev.dueDate` | string | CISA set one | the deadline for US federal agencies |
| `kev.knownRansomware` | boolean | with `kev` | known to be used in ransomware attacks. `false` means not known |
| `kev.name` | string | CISA gave one | name of the vulnerability in the catalog |
| `epss.epss` | number | EPSS scores one of its CVEs | probability of exploitation in the next 30 days, 0 to 1; the highest among its CVEs |
| `epss.percentile` | number | with `epss` | share of all scored CVEs with a lower score, 0 to 1 |
| `epssDelta30d` | number | the CVE had a score then, too | `epss.epss` now minus about 30 days ago; below 0 when it fell |

### Signal

| Field | Type | When | Meaning |
| --- | --- | --- | --- |
| `code` | string | always | what it is, one of the [codes](#signal-codes). Use this in a script |
| `text` | string | always | the details in words. The wording may change |
| `strength` | string | always | how much it [says](hijack-signals.md#what-fails): `conclusive`, `sufficient`, `strong`, `weak`, `timing`, or `info`, which is shown and does not count |
| `group` | string | `strength` is `weak` | what a weak signal is about; two of one group are one piece of evidence: `provenance`, `publisher`, `dependency`, `name`, `growth`, `binary`, `transport` or `integrity` |
| `points` | number | always | adds to `hijackScore`, decides nothing and goes in 0.7.0: use `strength` |
| `url` | string | a signal about a URL or source in the lockfile | what the lockfile has there, a URL as `host/path`: for the `url` of an allowlist entry, or to search the history of the lockfile |

### Allowed

| Field | Type | When | Meaning |
| --- | --- | --- | --- |
| `id` | string | always | id of the accepted advisory, or code of the signal |
| `reason` | string | always | the reason in the [allowlist](accepted-risk.md#accepted-risk) |
| `expires` | string | always | the last day it holds |
| `url` | string | the signal has one | the URL that is accepted |

## Signal codes

The codes do not change, so a script can compare them. How strong each one is, and when it is
looked for, is on the page that the heading links to.

| Code | [Hijack signals](hijack-signals.md#hijack-signals) |
| --- | --- |
| `removed` | the version was removed from the npm registry |
| `never-published` | npm never had this version, or no package of this name |
| `fresh` | younger than the cooldown |
| `new-install-script` | an install script that the version before did not have |
| `risky-install-script` | an install command that looks like a payload |
| `provenance-dropped` | no provenance, while the version before had it |
| `provenance-source-changed` | built from another repository, workflow, branch or event |
| `trusted-publisher-dropped` | published with a personal token, while CI published the version before |
| `new-publisher` | the first release by an npm account |
| `new-dependency` | a new dependency |
| `remote-dependency` | a new dependency from git or a URL |
| `size-jump` | much larger than the version before |
| `new-package` | the package itself is new |
| `dormant-revived` | the first release in more than a year |
| `publish-burst` | several other versions within 24 hours |
| `bin-shadows-command` | installs a command named like one of the system or the package manager |

| Code | [Package contents](hijack-signals.md#package-contents) |
| --- | --- |
| `manifest-mismatch` | the tarball has install scripts or dependencies that the registry does not show |
| `install-capability-added` | code that runs at install time can do something new, such as reading tokens |
| `runtime-capability-added` | the same for code that runs when the package is loaded |
| `obfuscated-code` | new obfuscated code |
| `risky-build-file` | a build file that runs a hidden command |
| `disguised-file` | a file that is not what its name says |
| `new-binary` | a new executable file |
| `content-integrity-mismatch` | the tarball does not match the integrity in the lockfile |
| `ambiguous-archive` | tools can read the tarball in different ways |

| Code | [Lockfile checks](lockfile-checks.md#lockfile-checks) |
| --- | --- |
| `lockfile-url-mismatch` | the URL is for another package or version |
| `lockfile-foreign-host` | the URL is on a registry that is not trusted |
| `lockfile-undeclared-url` | a URL, git repository or file that no package.json asks for, or an address that cannot be read |
| `lockfile-name-mismatch` | another package in place of a direct dependency |
| `lockfile-hash-conflict` | copies of one version with different hashes, or a hash that npmjs does not publish for it, with an [offline mirror](lockfile-checks.md#files-that-the-repository-brings) |
| `lockfile-http` | the URL uses plain `http://` |
| `lockfile-no-integrity` | no integrity hash |
| `typosquat` | the [name](lockfile-checks.md#typosquatting) looks like a popular package |
| `public-name-clash` | the name of a private package is [taken on npmjs](lockfile-checks.md#dependency-confusion) |

## Report of inspect

`deepwatch inspect <name[@version]> --json <file>` describes one version. `registry` shows its history
[without age limits](inspect.md#inspect-a-package); `finding`, `failOn` and `failed` say what a scan
would.

| Field | Type | When | Meaning |
| --- | --- | --- | --- |
| `tool` | string | always | `deepwatch` |
| `version` | string | always | the deepwatch version that made the report |
| `generatedAt` | string | always | when the inspection ended |
| `package.name` | string | always | the package asked about |
| `package.version` | string | always | its version; without one in the command, the one that the `latest` tag stands for |
| `package.registry` | string | always | the registry asked: npmjs, the one of `--registry`, or the one your own npm settings name |
| `package.tarball` | string | always | URL of its tarball there |
| `package.page` | string | the registry is npmjs | its page on npmjs.com |
| `registry.status` | string | always | `published`; `removed` (npm removes malware this way); `not-found`: the registry has the package but not this version; `unknown-package`: no package of this name; `no-access`: the registry refused |
| `registry.uploadedAt` | string | the registry gives a date | when the tarball was last uploaded. An old one may have been uploaded again |
| `registry.publishedAt` | string | the registry knows it | when the version was published |
| `registry.previous.version` | string | there is an earlier version to compare with | that version |
| `registry.previous.publishedAt` | string | the registry knows it | when that one was published |
| `registry.previous.recent` | boolean | only when `true` | it came out within the cooldown before this version, which is therefore judged as a first release as well |
| `registry.nameOnly` | string | the only earlier version just reserves the name | that version; this one is judged as a first release |
| `registry.nearby[].version` | string | always | other versions published within 24 hours of this one; `nearby` can be empty |
| `registry.nearby[].publishedAt` | string | always | when that one was published |
| `registry.deprecated` | string | the version is deprecated | the message |
| `registry.files.count` | number | the registry gives it | number of files. `files` itself is absent when the registry has no data about the version |
| `registry.files.bytes` | number | the registry gives it | unpacked size |
| `registry.files.previousCount` | number | the registry gives it | the same for the previous version |
| `registry.files.previousBytes` | number | the registry gives it | the same for the previous version |
| `registry.installScripts` | object | always | install scripts by hook: `{"postinstall": "node setup.js"}`. Empty when there are none, or no data: see `registry.status` |
| `registry.previousInstallScripts` | object | the previous version was read | the same for it |
| `registry.dependencies.added[].name` | string | always | a dependency that the previous version did not have; `added`, `removed` and `changed` can be empty |
| `registry.dependencies.added[].range` | string | always | its version range |
| `registry.dependencies.removed[].name` | string | always | a dependency that is gone |
| `registry.dependencies.removed[].range` | string | always | the range it had |
| `registry.dependencies.changed[].name` | string | always | a dependency with another range |
| `registry.dependencies.changed[].from` | string | always | the range before |
| `registry.dependencies.changed[].to` | string | always | the range now |
| `registry.provenance.current` | boolean | always | this version has provenance; `false` as well when there is no data |
| `registry.provenance.previous` | boolean | there is a previous version | that one has it |
| `registry.provenance.currentSource` | [build source](#build-source) | it was read | what this version was built from |
| `registry.provenance.previousSource` | [build source](#build-source) | it was read | the same for the previous version |
| `registry.firstByPublisher` | boolean | only when `true` | the npm account published no earlier version. Its name is not in the report |
| `registry.leftTrustedPublisher` | boolean | only when `true` | CI published the previous version, and a personal token this one |
| `registry.packageDays` | number | the registry knows it | days from the first version of the package to this one |
| `lockfile.path` | string | with `--lockfile` | that lockfile |
| `lockfile.copies[].path` | string | with `--lockfile` | where the lockfile has the package. `copies` is empty when it does not |
| `lockfile.copies[].resolved` | string | the lockfile records it | the URL |
| `lockfile.copies[].integrity` | string | the lockfile records it | the hash |
| `lockfile.copies[].dev` | boolean | with `--lockfile` | only a dev dependency |
| `lockfile.copies[].optional` | boolean | with `--lockfile` | only an optional dependency |
| `lockfile.signals` | [signal](#signal)[] | with `--lockfile` | signals about these entries; they are in `finding` too |
| `contents.checked` | boolean | always | the [contents](hijack-signals.md#package-contents) were read; what was found is in `finding.signals` |
| `contents.note` | string | `checked` is `false` | why not |
| `finding` | [finding](#finding) | there is an advisory or a signal | what a scan would report |
| `failOn` | string | always | the policy: `none`, `malware`, `kev`, `suspect`, `cvss:<n>` or `epss:<n>` |
| `failed` | boolean | always | the version meets it: the exit code is `1` |
| `warnings` | string[] | always | what could not be checked, or needs a look; can be empty |

A shortened example, for an invented package that looks like a takeover (three more signals are left
out):

```json
{
  "tool": "deepwatch",
  "version": "0.6.3",
  "generatedAt": "2026-12-20T12:00:00.000Z",
  "package": {
    "name": "lib",
    "version": "1.0.1",
    "registry": "https://registry.npmjs.org",
    "tarball": "https://registry.npmjs.org/lib/-/lib-1.0.1.tgz",
    "page": "https://www.npmjs.com/package/lib/v/1.0.1"
  },
  "registry": {
    "status": "published",
    "nearby": [{ "version": "2.0.0", "publishedAt": "2026-12-20T10:00:00.000Z" }],
    "installScripts": { "postinstall": "node steal.js" },
    "dependencies": {
      "added": [{ "name": "helper", "range": "^0.0.1" }],
      "removed": [],
      "changed": [{ "name": "a", "from": "^1.0.0", "to": "^1.1.0" }]
    },
    "provenance": { "current": false, "previous": false },
    "uploadedAt": "2026-12-20T09:00:00.000Z",
    "publishedAt": "2026-12-20T09:00:00.000Z",
    "previous": { "version": "1.0.0", "publishedAt": "2026-01-01T00:00:00.000Z" },
    "files": { "count": 6, "bytes": 12000, "previousCount": 5, "previousBytes": 10000 },
    "firstByPublisher": true,
    "packageDays": 2545
  },
  "contents": { "checked": false, "note": "could not be read" },
  "finding": {
    "name": "lib",
    "version": "1.0.1",
    "dev": false,
    "paths": [],
    "signals": [
      {
        "code": "new-install-script",
        "text": "new install script: postinstall \"node steal.js\"",
        "strength": "strong",
        "points": 40
      },
      {
        "code": "new-publisher",
        "text": "first release by this npm account",
        "strength": "weak",
        "group": "publisher",
        "points": 25
      }
    ],
    "hijack": { "level": "suspect", "because": ["new-install-script", "new-publisher"] },
    "hijackScore": 100,
    "malicious": false,
    "kev": false,
    "advisories": [],
    "failing": true,
    "previous": "1.0.0"
  },
  "failOn": "suspect",
  "failed": true,
  "warnings": ["content check skipped for 1 package(s): lib@1.0.1 (HTTP 404)"]
}
```

### Build source

What the provenance of a version names.

| Field | Type | When | Meaning |
| --- | --- | --- | --- |
| `repository` | string | always | `host/owner/repo`, in lower case |
| `workflow` | string | always | path of the workflow file |
| `ref` | string | the provenance has it | the branch or tag: `refs/tags/v1.2.3` |
| `event` | string | the provenance has it | what started the workflow: `push` |
| `repositoryId` | string | the provenance has it | GitHub's number for the repository, which a rename keeps |
| `ownerId` | string | the provenance has it | GitHub's number for its owner |
