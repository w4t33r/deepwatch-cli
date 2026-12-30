# Data sources and cache

| Data | Source | Notes |
| --- | --- | --- |
| Advisories | [OSV](https://osv.dev) API | `querybatch`, then details per advisory |
| Malware, second source | npm's bulk advisory endpoint (GitHub's advisories) | names and versions of packages from npmjs, up to 1,000 names per request; not cached |
| Exploited in the wild | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) JSON | falls back to the `cisagov/kev-data` mirror |
| Exploit probability | [EPSS](https://www.first.org/epss/) daily CSV | today's file and the one from 30 days earlier, for the trend |
| Hijack signals | npm registry metadata | tarball `HEAD`, abbreviated and full packument, provenance attestations, cached in `registry.json` |
| Dependency confusion | npmjs metadata | only for packages from another registry; versions that npmjs has too are remembered in `confusion.json` |
| Published hashes | npmjs metadata | only with an [offline mirror](lockfile-checks.md#files-that-the-repository-brings) of Yarn 1 in the project; cached in `published.json` |
| A repository on GitHub | `api.github.com`, `raw.githubusercontent.com` | only for `scan https://github.com/...`; not cached |
| Package contents | the tarballs of versions uploaded within 30 days, and of an earlier version where there is something to compare | verdicts cached in `content.json` |

The cache is `$XDG_CACHE_HOME/deepwatch` or `~/.cache/deepwatch` on Linux,
`~/Library/Caches/deepwatch` on macOS and `%LOCALAPPDATA%\deepwatch\Cache` on Windows.
deepwatch trusts what it finds there, so with `--cache-dir` do not point it at a folder
that a pull request can change: a committed cache could call a malicious version checked.

KEV and EPSS (about 8 MB) are re-downloaded after 24 hours. A download is checked before
it replaces the cache; if it fails, the old cache is used and the report says so.
KEV/EPSS are loaded only when an advisory has a CVE, so a clean lockfile needs no cache
at all.
