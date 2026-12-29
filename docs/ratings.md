# Vulnerability ratings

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

Only packages from npmjs are asked about there: not those from another registry, from a scope that
a settings file sends elsewhere, or with a URL that failed the [lockfile
checks](lockfile-checks.md#lockfile-checks). A lockfile without URLs (pnpm, Yarn 2+, Bun) does not
say where a package comes from, so nothing is asked for it when another default registry is
configured, when a registry setting cannot be read, or when npmjs does not have it. A warning says
how many packages were not asked about because they come from another registry. If the endpoint
fails or answers something unexpected, a warning says for how many packages only OSV was checked.

OSV or GitHub may list every version of a name as malware, npm's empty placeholder
(`fs@0.0.1-security`) included. deepwatch reads the tarball of such a version, and when it is
npm's own and holds no code, a warning replaces the malware finding. Every copy in the
lockfile has to come from npm's registry and have the hash of that tarball. It stays malware
with `--no-content` or `--offline`, and in a Yarn 2+ lockfile, which records no such hash.
