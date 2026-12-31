# require-linked-issue

**What it does.** Fails a pull request that does not link a tracked issue in its title or body. It reads the pull request
metadata from the event payload through environment variables, checks out no repository code and holds no token. Calls made by
any other event print a notice and succeed as a no-op.

**Why it exists.** Tracked project work starts from an issue ("no hidden work"). A local habit or pull request template comment
cannot enforce that rule on every contribution, while a reusable check gives every calling repository the same visible result
that feeds `CI green`.

## Accepted links

Outside HTML comments, fenced code blocks and inline code spans, the check accepts:

- GitHub closing keywords (`Close`, `Closes`, `Closed`, `Fix`, `Fixes`, `Fixed`, `Resolve`, `Resolves`, `Resolved`) and
  reference keywords (`Ref`, `Refs`, `Reference`, `References`, `Part of`), with an optional colon, followed by:
  - same-repository shorthand: `#164`
  - cross-repository shorthand: `owner/repo#164`
  - full GitHub issue URL: `https://github.com/owner/repo/issues/164` (pull request URLs under `/pull/` are rejected)
- Uppercase Jira issue keys (`KEY-123`, 2 to 10 uppercase alphanumeric characters starting with a letter, followed by a positive
  integer) when `allow-jira` is `true` (the default). Well-known uppercase technical identifiers such as `UTF-8`, `SHA-256`,
  `CWE-79` and `RFC-9110` are excluded so they cannot satisfy the check by accident.

Self-references to the pull request itself (`#<PR_NUMBER>`, `owner/repo#<PR_NUMBER>`, or the matching GitHub issue URL for the
same repository and pull request number) are ignored.

## Exemptions

- `exempt-authors` takes a comma-separated list of bot logins (for example `dependabot[bot],renovate[bot]`). Exemption applies
  **only** when GitHub reports `github.event.pull_request.user.type == 'Bot'`, comparing logins case-insensitively with or
  without the `[bot]` suffix. A human account is never exempted even if listed.
- `exempt-repos` takes a comma-separated list of exact `owner/repo` names matched case-insensitively against
  `github.repository`.

## A minimal caller

Include `edited` in `pull_request.types` so updating a pull request description to add an issue link re-runs the check without
pushing a new commit:

```yaml
on:
  pull_request:
    types: [opened, edited, reopened, synchronize]

permissions: {}

jobs:
  linked-issue:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/require-linked-issue.yml@<sha> # vX.Y.Z
    permissions: {}
    with:
      exempt-authors: "dependabot[bot]"
```

## Security boundaries and hostile inputs

All pull request fields (`PR_TITLE`, `PR_BODY`, `PR_NUMBER`, `PR_AUTHOR`, `PR_AUTHOR_TYPE`, `PR_REPO`) and workflow inputs
reach Python exclusively through environment variables; nothing is interpolated into a shell script.

Input lengths are bounded (`PR_TITLE` up to 1,024 characters, `PR_BODY` up to 131,072 characters, configuration inputs up to
4,096 characters and 100 entries) and malformed configuration or event metadata fails closed with exit code `2` before any
exemption is applied. HTML comments, fenced code blocks (including blockquoted fences) and inline code spans are stripped in
linear `O(N)` time so template placeholders or code examples cannot satisfy the check and adversarial backtick runs cannot
trigger quadratic backtracking. Annotations never print raw untrusted pull request bodies or titles, and escape `%`, CR, LF,
control characters and Unicode bidirectional overrides.

`scripts/check_linked_issue.py` is the stdlib-only source; `.github/workflows/require-linked-issue.yml` carries it byte for
byte because a reusable workflow cannot read a file from its own pinned commit.

<!-- inputs -->

## What it refuses to do

It never checks out or executes pull request code, never holds a token or reads a secret, never interpolates event fields into
shell source, never lets a human account bypass the check via `exempt-authors`, never accepts links hidden inside HTML
comments or code spans, never counts a pull request's self-reference as a linked issue, and never fails open on malformed or
oversized inputs.
