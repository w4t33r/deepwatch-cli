# In CI

Run deepwatch before installing dependencies, from an empty folder outside the project, and keep
the KEV/EPSS cache between runs:

```sh
set -e                                           # stop at the first command that fails
project="$PWD"
cd "$(mktemp -d)"
npx --yes deepwatch-cli@0.6.1 update             # once a day, or when the cache is empty
npx --yes deepwatch-cli@0.6.1 scan "$project" --offline --json "$project/report.json"
cd "$project"
npm ci                                           # only runs if the scan passed
```

Inside the project, `npx` follows the project's own npm settings and installed packages, so the
project would have a say in which scanner runs. An empty folder inside the checkout is not enough,
because `npx` looks for a project in the folders above as well. In GitHub Actions use
`runner.temp`, as below; `mktemp -d` is the weaker form on a machine that other people use too,
because they can write to the folder above it.

Run the scan before you restore a cache of packages: when the project's settings put that cache
in a folder of the project, a scan with files there ends with exit code `2` ([caches and
stores](lockfile-checks.md#which-registries-are-trusted)).

With a folder as argument, `scan` finds the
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
- run: npx --yes deepwatch-cli@0.6.1 scan "$GITHUB_WORKSPACE" --json "$GITHUB_WORKSPACE/report.json"
  working-directory: ${{ runner.temp }}   # outside the project, see above
- run: npm ci
```

The [GitHub Action](github-action.md#github-action) does the same in one step, without a cache.

With a private registry that only a file of the project names, such as its `.npmrc`, the scan ends
with exit code `2` until you confirm it: add `--registry https://npm.example.com` ([which
registries are trusted](lockfile-checks.md#which-registries-are-trusted)).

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

Annotations go to stderr, so `--json -` stays valid JSON. Text from the lockfile, the registry and
advisories is escaped: it cannot start a workflow command, there or in the log, or put links,
images or HTML in the summary. `--no-github` turns both off; `--github` turns the annotations on
outside GitHub Actions.

## Daily scan

A version is often called malware, or removed from npm, only days after it was merged. A scan
of pull requests does not see that, so scan the main branch every day as well:

```yaml
on:
  schedule:
    - cron: '23 5 * * *'   # every day at 05:23 UTC, on the default branch
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-node@v7
        with:
          node-version: '24'
      - run: npx --yes deepwatch-cli@0.6.1 scan "$GITHUB_WORKSPACE"
        working-directory: ${{ runner.temp }}
```

When the scan fails, GitHub notifies the person who last changed the `cron` line, if they have
notifications for Actions on. In a public repository it stops scheduled workflows after 60 days
without activity.

## Code scanning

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
  - run: npx --yes deepwatch-cli@0.6.1 scan "$GITHUB_WORKSPACE" --sarif "$GITHUB_WORKSPACE/deepwatch.sarif"
    working-directory: ${{ runner.temp }}
  - uses: github/codeql-action/upload-sarif@v4
    if: always() && hashFiles('deepwatch.sarif') != ''
    with:
      sarif_file: deepwatch.sarif
```

`always()` uploads the file when the scan fails, too; a scan that ends with exit code `2` writes
none. An alert is one problem of one package: an advisory, or a signal. It is an error when it
meets `--fail-on` and a warning otherwise. Signals that are not [enough
together](hijack-signals.md#what-fails) are left out, since they come and go with every release
(level `review` in the JSON report); those about the lockfile itself are always there. What the
allowlist accepts is left out too. Private repositories need GitHub Code Security for code
scanning; the annotations and the step summary work without it.
