# What leaves your machine

deepwatch has no server of its own and sends no telemetry. A scan asks these services:

| Who | What it learns | Why |
| --- | --- | --- |
| [OSV](https://osv.dev) (`api.osv.dev`) | the name and version of **every** registry package in the lockfile, dev dependencies and packages from a private registry included, on every scan; then the ids of the advisories found | known vulnerabilities and malware |
| The registry each package was resolved from | the names and versions of its own packages: a `HEAD` request per tarball, at most once a day for versions older than the cooldown, and metadata for recent ones | removed versions, hijack signals |
| The same registry | which recent versions you use, and in which of them deepwatch found something to compare: it downloads the tarballs of versions uploaded within 30 days, and then an earlier version's, unless you pass `--no-content` | package contents |
| npmjs, about packages from a private registry | the name and version, and if npmjs does not have that version, the name again. A version that npmjs has too is not asked about again, unless `.npmrc` sends its scope to the private registry | dependency confusion |
| npmjs, about a scope that only the project sends to GitHub Packages | the names of its packages, on every scan | whose scope it is |
| npmjs, when the project brings an [offline mirror](lockfile-checks.md#files-that-the-repository-brings) of Yarn 1 | the name and version of each package from npmjs, once: the answers are cached | whether the hashes in `yarn.lock` are the published ones |
| npmjs, its bulk advisory endpoint | the names and versions of the packages from npmjs, on every scan, up to 1,000 names per request. Never a package from another registry or from a scope that a settings file sends elsewhere | malware that OSV does not list |
| GitHub (`api.github.com`, `raw.githubusercontent.com`), only for `scan https://github.com/...` | owner and name of the repository, and the names of the files that are read there: its lockfile, settings files, `package.json` files and every `.gitattributes`. No token is sent, also when one is in the environment | the files of the repository, which are not written to disk |
| CISA (or its GitHub mirror) and the EPSS host | nothing about your project: the same complete files for everyone, and only when an advisory has a CVE | exploited vulnerabilities, exploit probability |

- pnpm, Yarn 2+ and Bun lockfiles usually do not say which registry a package came from, so
  npmjs is asked about it, private packages included.
- `registry.yarnpkg.com` is an alias of npmjs: deepwatch asks npmjs instead.
- Not sent: the lockfile itself, its path, the name of your project, and the credentials in
  `.npmrc` and other settings files. From those files deepwatch uses only what decides where
  packages come from: registries, proxy and TLS settings, cache folders and hooks.
- Dependencies from git, a folder or a plain URL are not looked up anywhere. A lockfile URL that
  is not what it should be (see [Lockfile checks](lockfile-checks.md#lockfile-checks)) is never
  requested, but OSV is still asked about that name and version. npm's advisories are not.
- `deepwatch inspect` asks the same services about its one package, and always reads that
  package's full metadata. Which registry it asks follows your own npm settings
  ([which registry is asked](inspect.md#which-registry-is-asked)). OSV learns the name and version
  in every case, and npmjs is asked about a package from a private registry as well, for
  dependency confusion, as in a scan. `deepwatch update` only downloads the KEV and EPSS files.

**`--offline` does not stop the requests about your packages.** It takes KEV and EPSS from
the cache, and stops with exit code `2` when a scan needs them and they are not there. OSV,
npm's advisories and the registries are still asked.

**`--osv-url <url>`** sends all OSV requests to your own mirror instead, and nothing to
`api.osv.dev`. The mirror has to answer `POST /v1/querybatch` and `GET /v1/vulns/{id}` the way
OSV does. npm's advisories are still asked, and no option turns off the questions to npmjs about
packages from a private registry.
