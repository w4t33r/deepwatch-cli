# GitHub Action

The scan as one step, without Node to set up and without `npx`:

```yaml
permissions:
  contents: read
steps:
  - uses: actions/checkout@v7
    with:
      persist-credentials: false
  - uses: w4t33r/deepwatch-cli@<commit SHA>   # v0.6.1
  - run: npm ci
```

Put it right after the checkout, before any step that runs code of the project or restores a
cache of packages: such a step could change the environment, the files of the action or what gets
installed. The runner starts deepwatch with its own Node 24, and no file of the project changes
which code runs.

Pin the full commit SHA, which is on the page of each
[release](https://github.com/w4t33r/deepwatch-cli/releases); the command below prints it too. A
tag can be moved, a commit cannot, and it covers everything that runs, because deepwatch has no
dependencies. Dependabot can update it. There is no moving `v0` tag: whoever could move it would
change your scanner.

```sh
git ls-remote https://github.com/w4t33r/deepwatch-cli refs/tags/v0.6.1
```

The action is new: before 1.0 its address (`owner/repository`) may still change, and the changelog
would announce it.

## Inputs

All inputs are optional and named after the [options](options.md#options); paths start at the root
of the repository:

| Input | Meaning |
| --- | --- |
| `lockfile` | the lockfile or its folder, default the root of the repository |
| `fail-on` | what fails the step, default `suspect` |
| `registry` | your own registries that packages may come from, besides npmjs, one per line. One that only a file of the project names is [not trusted](lockfile-checks.md#which-registries-are-trusted) without this |
| `allowlist` | file with [accepted risks](accepted-risk.md#accepted-risk) |
| `sarif` | write the findings here, for [code scanning](ci.md#code-scanning) |
| `json` | write the full report here |

`sarif` and `json` must be files in the workspace. A path that leads outside it, or through a link,
is an error before the scan starts.

## Rules

The step fails on a finding that meets `fail-on`, and also when there is no verdict: an unknown or
wrong input, a private registry that is not confirmed, or a service that is down. The log starts
with the version of deepwatch.

- **Not with `pull_request_target`:** do not check out the pull request in a workflow with that
  trigger. It runs with the secrets and the rights of your repository, and the `npm ci` after the
  scan runs the pull request's own scripts. Use `pull_request`.
- **Allowlist:** a pull request can edit the file, just like the workflow. Require a review for
  both (`CODEOWNERS`). Where pull requests cannot edit the workflow, check out the base branch
  into a second folder and take the allowlist from there.
- **No cache:** each run downloads KEV and EPSS again when an advisory has a CVE, a few seconds. A
  cache holds verdicts, and other jobs could write to it. The price is that a project with a CVE
  gets no verdict while the EPSS host is down; if that matters more, use the [command
  line](ci.md#in-ci) with a cache.
