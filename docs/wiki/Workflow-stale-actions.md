# stale-actions

**What it does.** Lists SHA-pinned third-party actions whose `# vX.Y.Z` version comment is behind the repository's
latest GitHub release, prints a Markdown table (names and counts only, no secrets or tokens), and writes it to the
GitHub job summary without failing by default (`fail-on-stale: false`). It is read-only and holds only `contents: read`
plus the job's own read-only token for GitHub API lookups.

**Why it exists.** Pinning actions to full commit SHAs stops mutable-tag drift, but makes it easy to miss when an
upstream action has moved ahead. This workflow gives a scheduled or on-demand visibility report without turning every
pull request red during Dependabot's cooldown window. It is opt-in; nothing existing changes.

## What it scans and reports

Files scanned: `.github/workflows/*.yml|yaml` and `.github/actions/**/action.yml|yaml` (symlinks, non-regular files,
and escapes outside the checkout root are refused). Local `./` references, `docker://` references, non-SHA pins, and
SHA pins without a version comment are skipped.

Each unique `owner/repo` is queried once through the GitHub Releases REST API (`/repos/{owner}/{repo}/releases/latest`,
10 s timeout per request, up to 2 retries on transient 5xx or network errors, 1 MiB response cap, 200 lookups and 120 s
total deadline). Repositories with no published GitHub Release (HTTP 404) or a non-semver release tag are listed as
skipped rather than behind.

Exit codes follow [Exit codes](Exit-codes.md):

- `0`: scan and lookups completed cleanly, and either nothing is behind or `fail-on-stale` is `false`.
- `1`: scan and all lookups completed cleanly, at least one SHA-pinned action is behind its latest release, and `fail-on-stale` is `true`.
- `2`: scan error (no workflow files, symlink, FIFO, oversize or unreadable file), summary write error, or any
  unverified API lookup (network error, timeout, 401/403/429/5xx, refused redirect, malformed response, or budget
  exhausted). Takes precedence over `1` so an incomplete run is never masked as stale-only.

## A minimal caller

```yaml
on:
  schedule:
    - cron: "17 6 * * 1"
  workflow_dispatch:

permissions: {}

jobs:
  stale-actions:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/stale-actions.yml@<sha> # vX.Y.Z
    permissions:
      contents: read
```

## Running it locally

The script is `scripts/stale_actions.py`, standard library only. `GITHUB_TOKEN=... python3 -I scripts/stale_actions.py`
runs the same report locally (`--fail-on-stale` turns stale findings into exit `1`, and `--summary PATH` appends the
Markdown table to a file). The workflow carries a byte-identical copy because a reusable workflow cannot read files from
its own repository; `tests/test_stale_actions.py` fails if the copy differs.

<!-- inputs -->

## What it refuses to do

It never writes to the repository, never uses GraphQL, never sends `GITHUB_TOKEN` anywhere except
`https://api.github.com`, never follows HTTP redirects, never follows symlinks or opens non-regular files, and never
exits `0` when a scan error or API lookup failure leaves the repository unverified.
