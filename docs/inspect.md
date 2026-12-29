# Inspect a package

`deepwatch inspect <name@version>` looks into one version, for deciding whether it was
hijacked, before adding it or after a scan flagged it:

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
`--registry <url>` or a `--lockfile` that names the private registry): `inspect` exits `1` when
the version meets `--fail-on`. With `--lockfile <file>` it also lists the package's entries in
that lockfile and checks them for tampering; a URL from the lockfile is never requested.
`--registry <url>` asks another registry than npmjs, and confirms it as for a scan; repeat it to
confirm others. When the lockfile takes the package from another registry than the one asked, a
warning says so and the history of the registry asked is not judged. `--json`, `--offline`,
`--cache-dir`, `--cooldown` and `--osv-url` work as for `scan`.
