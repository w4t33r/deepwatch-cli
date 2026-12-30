# Architecture

How deepwatch is built, for people who want to change it. The diagrams follow the
[C4 model](https://c4model.com/): level 1 shows deepwatch and what it talks to, level 3 the parts
of its code. Level 2 is left out, because there is only one program. [CLAUDE.md](../CLAUDE.md)
has the details and the reasons, file by file.

## Level 1: context

```mermaid
flowchart LR
  person["Developer or CI job"] -->|"runs scan, inspect, update"| deepwatch["deepwatch"]
  project[("Lockfile, package.json, package manager settings")] -->|"is read by"| deepwatch
  deepwatch -->|"report, exit code 0, 1 or 2"| person
  deepwatch -->|"names and versions"| osv["OSV: advisories"]
  deepwatch -->|"names and versions, downloads tarballs"| npm["npm registry"]
  deepwatch -->|"names and versions of its own packages"| private["Private registry"]
  deepwatch -->|"downloads KEV"| kev["CISA KEV"]
  deepwatch -->|"downloads EPSS"| epss["EPSS"]
  deepwatch -->|"only when given an address: owner, repository, file names"| github["GitHub"]
  deepwatch <-->|"verdicts, KEV and EPSS"| cache[("Cache folder of the user")]
```

deepwatch never installs or runs a package. [What leaves your
machine](what-leaves-your-machine.md) says exactly who learns what.

## Level 3: components

An arrow means "imports". Between the three groups arrows only go down: a source knows nothing of
the verdict, and neither knows the commands. `test/docs.test.ts` compares this diagram with the
imports in `src/`, and allows no cycle.

```mermaid
flowchart TD
  subgraph command["Command"]
    main
    inspect
    output
    scan
  end
  subgraph judging["Judging"]
    content
    judge
  end
  subgraph sources["Sources"]
    advisories
    registry
    intel
    lockfile
    reader
    repository
  end
  main --> repository
  main --> scan
  main --> inspect
  main --> output
  main --> judge
  main --> lockfile
  main --> intel
  inspect --> output
  inspect --> judge
  inspect --> content
  inspect --> advisories
  inspect --> registry
  inspect --> lockfile
  inspect --> intel
  output --> scan
  output --> judge
  output --> lockfile
  scan --> judge
  scan --> content
  scan --> advisories
  scan --> registry
  scan --> lockfile
  scan --> intel
  content --> judge
  content --> advisories
  content --> registry
  content --> reader
  content --> lockfile
  judge --> advisories
  judge --> intel
  judge --> lockfile
  advisories --> registry
  registry --> reader
  registry --> lockfile
```

| Component | Files in `src/` | What it does |
| --- | --- | --- |
| main | `cli.ts`, `main.ts` | arguments, exit codes, files written |
| repository | `repository.ts` | a public repository on GitHub in place of a folder: the file list of one commit, and the files a check opens. `files.ts` puts it there |
| scan | `scan.ts` | the steps of a scan, and its report |
| inspect | `inspect.ts` | the same checks for one version |
| output | `actions.ts`, `color.ts`, `github.ts`, `report.ts`, `sarif.ts`, `terminal.ts` | the advice, and every format it is written in |
| judge | `allowlist.ts`, `score.ts` | rates advisories, decides what fails, applies accepted risk |
| lockfile | `lockfile/` | one parser per format, the dependency graph, the tampering checks (`tamper.ts`), and what the project's settings change: trusted registries (`registries.ts`, `registry-files.ts`), proxy and TLS (`network.ts`), caches, stores and corepack (`storage.ts`), and a `node_modules` in git (`committed.ts`, `git-index.ts`) |
| advisories | `advisories/` | OSV, npm's malware list, CVSS |
| intel | `intel/` | CISA KEV and EPSS, with their cache |
| registry | `registry/` | hijack signals from npm metadata, typosquats, dependency confusion (`confusion.ts`), who owns a GitHub Packages scope (`owner.ts`), the published hashes for an offline mirror (`published.ts`) |
| content | `content/` | judges what the tarballs of recent versions contain, against an earlier version |
| reader | `content/comments.ts`, `content/gyp.ts`, `content/install-code.ts`, `content/loaded.ts`, `content/modules.ts`, `content/name-only.ts`, `content/runtime.ts`, `content/tar.ts`, `content/words.ts` | reads a tarball in memory, and follows the code that install hooks and imports run. No network, no verdict |
| base | `cache-dir.ts`, `errors.ts`, `files.ts`, `http.ts`, `pool.ts`, `semver.ts`, `text.ts`, `tiers.ts`, `types.ts`, `version.ts` | small helpers, and the strength of each signal (`tiers.ts`). They import nothing but each other. Everything may use them, so their arrows are left out |

## The steps of a scan

```mermaid
flowchart TD
  parse["Parse the lockfile into packages"] --> tamper["Check the lockfile itself, offline"]
  tamper -->|"URLs that are not to be requested"| ask
  subgraph ask["Ask, at the same time"]
    osv["OSV: advisories"]
    releases["Registry: when and how each version was released"]
    confusion["npmjs: private names that are public too"]
  end
  ask --> npm["npm's malware list, for packages from npmjs"]
  npm --> placeholders["Clear npm's empty placeholders"]
  placeholders --> signals["Derive hijack signals and typosquats"]
  signals --> tarballs["Read the tarballs of recent versions"]
  tarballs --> cve{"Does an advisory have a CVE?"}
  cve -->|"yes"| exploited["Load KEV and EPSS"]
  cve -->|"no"| judge
  exploited --> judge["Rate, apply accepted risk, decide what fails"]
  judge --> report["Report and exit code"]
```

Every check adds to one map of signals per `name@version`, and only the last step judges them. A
check that could not run is a warning or exit code `2`, never a silent pass.
