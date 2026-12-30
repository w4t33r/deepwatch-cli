# Inspect a package

`deepwatch inspect <name[@version]>` looks into one version, for deciding whether it was hijacked,
before adding it or after a scan flagged it:

```
ua-parser-js@0.7.29
  page          https://www.npmjs.com/package/ua-parser-js/v/0.7.29

Registry
  status        removed from the registry (npm removes malware this way)
  published     2021-10-22 12:15 UTC, 1886 days ago
  previous      0.7.28, 2021-04-10 14:42 UTC
  nearby        5 other version(s) within 24 h: 0.8.0 (2021-10-22 12:16 UTC), 1.0.0 (2021-10-22 12:16 UTC), ...

Advisories
  GHSA-pjwm-rvh2-c87w MALWARE: Embedded malware in ua-parser-js
  ...
```

For a published version it shows the publish time and the previous version's, other versions
published within 24 hours (a takeover often publishes several at once), size and file count
against the previous version, install scripts in full, dependencies added, removed or with a new
range, the provenance repository and workflow of both versions, whether the publisher is a new npm
account (the name is not shown), and any deprecation. Then the advisories with their ratings, the
hijack signals and, if it fails, what to do.

Unlike a scan, these registry facts have no age limits, but the verdict and the exit code are the
ones a scan would give, typosquatting and dependency confusion included (the latter with
`--registry <url>`, a `--lockfile` that names the private registry, or your own npm settings):
`inspect` exits `1` when the version meets `--fail-on`. With `--lockfile <file>` it also lists the
package's entries in that lockfile and checks them for tampering; a URL from the lockfile is never
requested. `--registry <url>` asks [another registry](#which-registry-is-asked) and confirms it as
for a scan; repeat it to confirm others. When the lockfile takes the package from another registry
than the one asked, a warning says so and the history of the registry asked is not judged.
`--allowlist`, `--json`, `--offline`, `--no-content`, `--cache-dir`, `--cooldown` and `--osv-url`
work as for `scan`; the JSON has [fields of its own](json-report.md#report-of-inspect).

## Without a version

Without a version, or with `@latest`, `inspect` looks into the version that the registry's
`latest` tag stands for, which an install without a version takes, and names it in the first line.
It is an error (exit `2`) when there is no such tag, when the registry does not have the package,
and when npm took the package down (`latest` is then the empty `0.0.1-security`). A range such as
`^1.0.0` is an error too.

## Which registry is asked

npmjs, unless `--registry <url>` or your own npm settings name another one: the `npm_config_*`
variables, your `.npmrc` and the global npmrc.

| Your own npm settings | `inspect <name>` | `inspect <name@version>` |
| --- | --- | --- |
| send the package's scope to a registry | that registry | that registry |
| send every package to a registry | that registry | npmjs, with a warning |
| cannot be read, or the project's `.npmrc` says something else | exit `2` | the registry of your scope or npmjs, with a warning |

`--registry <url>` goes before all of them, so pass it when deepwatch says that it cannot tell
where a package comes from. deepwatch sends no credentials: a registry in your settings that
refuses access is an error (exit `2`). A registry that only a file of the project names is never
asked.
