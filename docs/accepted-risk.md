# Accepted risk

A finding the team has looked at and lives with for now goes into a JSON file, passed as
`--allowlist <file>` to `scan` or `inspect`:

```json
{
  "allow": [
    {
      "package": "lodash@4.17.20",
      "ids": ["GHSA-35jh-r3h4-6jhm"],
      "reason": "template() is not used",
      "expires": "2027-03-01"
    }
  ]
}
```

Every field is required. `package` is one exact version, and `ids` are advisory ids, CVEs
or [signal codes](json-report.md#signal-codes) from the JSON report, so anything new about the same
version still fails. `expires` is the last day the entry holds (UTC). A signal about a lockfile URL
also needs `"url"`, exactly as the report gives it: the entry must not cover the next URL someone
puts there.

What is allowed stays in the report, with its rating, reason and date; only the verdict and
the advice leave it out. An entry that has expired or matches nothing is a warning,
and a mistake in the file stops the scan with exit code `2`. Malware and versions that npm
removed or never had cannot be allowed.

The file is never picked up by itself: a repository could otherwise allow its own
findings. A pull request can still edit a file your CI passes, so have changes to it
reviewed (`CODEOWNERS`), as with the lockfile.
