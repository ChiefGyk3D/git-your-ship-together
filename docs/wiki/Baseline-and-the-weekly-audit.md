# The baseline and the weekly audit

**What this is.** [BASELINE.md](../../BASELINE.md) is the list of repository
settings no workflow file can set, and `scripts/audit_baseline.py` is the script
that reads each repository's settings from the GitHub API and says PASS, FAIL or
UNKNOWN for every line. `.github/workflows/audit.yml` runs it every Monday at 07:00
UTC. Perfect workflows in a repository with an open default branch are a locked
door in an open wall; the baseline is the wall.

## Why it exists

Workflows can be reviewed in a pull request. Branch protection, the Actions
allow-list and secret scanning cannot: they are switches in a settings page, and a
switch nobody checks drifts. The audit exists so that drift is a red job on Monday
and not something somebody remembers to look at. By default (with no explicit
repository arguments), it auto-enumerates every non-fork, non-archived, non-empty
repository across the configured owners at run time and prints the difference
against [`baseline/repos.txt`](../../baseline/repos.txt) so missing or stale
inventory entries are visible immediately. Pass `--static-list` to audit only
`baseline/repos.txt`.

The design rule that matters most: **UNKNOWN is never PASS.** A check the token could
not make (a 403, a 404 on an endpoint) is reported UNKNOWN and turns the run red.
"We could not check" and "it is fine" are different answers, and the exit code tells
them apart: 0 all passed, 1 at least one FAIL, 2 no FAIL but at least one UNKNOWN
(see [Exit codes](Exit-codes.md) for the shared convention and its exceptions).

## What it requires, and why each line

The threat the baseline is written against is a secret leaving a CI job: through code
running beside it, through a person with write access, or through being stored where
it can be read back. Each section closes one of those.

| Section | Requirement | Why | Check ids |
|---|---|---|---|
| People | Only the owner can push (under an organization, the owners are its `role=admin` members, so only a direct or outside collaborator with write fails); everyone else contributes from a fork | A fork's run never receives a secret | `collaborators` |
| Default branch | Pull request required, stale approvals dismissed, no force push, bypass allowance or deletion, and the **`CI green` gate of every shared CI workflow the repository calls** required (`ci / CI green`, `shell / CI green`, ...) | One required name per language; a job added later is covered | `required-check`, `pull-request-required`, `history-protected`, `force-push-bypasses` |
| Approval count | **Zero** | GitHub does not let an author approve their own pull request, so one required approval on a single-maintainer repository never produces a review; it only teaches overriding as administrator. Zero keeps the pull request and the green check required | part of `pull-request-required` |
| Auto-merge | Allowed | A Dependabot bump has cleared cooldown, gate and pull request by the time it is mergeable; the click adds nothing | `auto-merge-enabled` |
| Tags | `v*` tags immutable by ruleset | Callers pin SHAs, but Dependabot follows tags and zizmor compares a pin to the tag its comment names. A moved tag is the one way a pin and its comment disagree with no commit to show | `tag-ruleset` |
| Secrets | Doppler is the only store; the identity is scoped; no `secrets: inherit`; no GitHub Actions secrets | See [Secrets](Secrets-Doppler-and-OIDC.md) | `doppler-identity`, `workflows-pinned`, `repository-secrets` |
| Workflows | Every action pinned to a SHA with a version comment; every reference to these workflows names its tag; no untrusted steps before the SAFO Action (only SHA-pinned `step-security/harden-runner` in callers, and only a type-exact parsed match against the checked-in `sync` preamble in this repository's `workflow_call`-only `project-sync.yml`) and no `actions/checkout` in a `pull_request_target` workflow; Dependabot configured with a cooldown of at least 7 days on every ecosystem (the value is read, not just the key), with the `uv` ecosystem for a universal uv lock; dependency manifests (`requirements*.txt`, `pyproject.toml`, `package.json`, `Dockerfile`/`Containerfile`) pinned to exact versions, digests, or a verified sibling lockfile | A new release is held a week in case it is compromised; the cooldown never delays a security update. Caller lint stops untrusted pre-SAFO steps and `pull_request_target` checkouts before review. A universal lock updated by `pip` drops marker-gated lines and then fails `--require-hashes` on part of the matrix. `dependencies-pinned` catches unpinned packages and image tags while failing closed to UNKNOWN on symlinks, oversized or malformed manifests, and truncated trees. Start from [`examples/dependabot-template.yml`](../../examples/dependabot-template.yml) | `workflows-pinned`, `uses-shared-workflows`, `dependabot-config`, `dependabot-ecosystem`, `dependencies-pinned` |
| Caller inputs | Keep egress blocking, scan failures, non-root checks, signing and the Doppler gate enabled | [Workflow requirements](../../BASELINE.md#4-workflows) list the inputs the audit checks | `caller-opt-outs` |
| Actions settings | `GITHUB_TOKEN` read-only and unable to approve pull requests; every outside contributor's run needs approval; only GitHub-owned actions plus the named list in `baseline/selected-actions.json` may run | The pins say which commit runs; this says which actions may run at all. A pull request adding one outside the list fails at workflow start | `workflow-token-read-only`, `fork-pr-approval`, `actions-allowlist` |
| Scanning | Secret scanning, push protection, Dependabot security updates, private vulnerability reporting on; `.githooks/pre-commit` present and byte-identical to the shared gitleaks hook; open Dependabot and code-scanning alerts within `baseline/severity-policy.yaml` age bounds | Push protection stops a known credential shape at push time, before gitleaks sees it. The hook stops it earlier, at commit time, but only in a checkout that enabled it with `git config core.hooksPath .githooks`; push protection and the CI scan are the two that always run, which is why the hook is checked for presence and not relied on. `open-alerts` fails on overdue Critical or High alerts (counts only) and reports UNKNOWN if either alert feed is unreadable | `secret-scanning`, `push-protection`, `dependabot-security-updates`, `private-vulnerability-reporting`, `pre-commit-hook`, `open-alerts` |
| Security policy | Every repository has a `SECURITY.md` copied from `baseline/SECURITY.template.md`, with its latest supported tag and project-specific scope | OpenSSF Scorecard's SecurityPolicy check looks for a security policy; the private reporting link must point to an enabled repository setting | |
| Agent worktrees | Every repository ignores `.claude/worktrees/` in `.gitignore` (`scripts/new-repo.sh` adds it automatically) and shared CI rejects mode-160000 gitlinks under `.claude/` via `claude-gitlink-check` (`require-claude-worktrees-ignore: true` enforces the `.gitignore` entry in CI) | Prevents `git add -A` from staging nested agent worktrees as broken embedded repositories | |
| Risk exceptions | Every ignored advisory is in the register, for that repository, unexpired | An exception cannot be taken quietly or forgotten | `risk-exceptions`, `trivyignore` |
| Fleet scope | Live enumeration across configured owners completes without truncation, API refusal, or malformed pagination | New or unlisted repositories are audited automatically and logged against `baseline/repos.txt` instead of drifting unseen | `repository-enumeration` |

Copy the security template to the root of each calling repository, then fill
in its owner and repository name, latest tagged release, and project-specific
scope bullets. If there is no tagged release yet, say so instead of claiming a
supported version. The upstream-project boundary and reporting expectations in
the template apply to every repository.

Each settings section of BASELINE.md carries the `gh api` command that sets it,
and `scripts/new-repo.sh` applies all of them.

**Lessons the allow-list taught.** An action used from a subdirectory
(`snyk/actions/setup`, `github/codeql-action/init`) needs the subdirectory form of the
pattern as well as the repository form; the repository form alone left a security run
in `startup_failure` with no annotation to say why. A composite action's own `uses:`
lines count: `aquasecurity/trivy-action` calls `aquasecurity/setup-trivy`, and without
that entry every release job failed at start. Read an action's `action.yml` for nested
`uses:` before listing it.

**Deliberately not required yet:** signed commits and tags. The maintainer's laptop signs
with a registered SSH key and verifies; cloud sessions and other machines still commit
unsigned, so a rule would only block them.

## The risk register

`baseline/risk-register.yaml` holds every advisory a pipeline is told to ignore. Taking
an exception is three steps, in this order:

1. **Enter it in the register**: the advisory id and aliases, the package and range, the
   repositories allowed to except it, which check names it, why it is accepted rather
   than fixed, what limits the exposure meanwhile, the date accepted, a `review_by` at
   most 90 days out, and an owner.
2. **Name it in the caller**, with a comment pointing at the entry (`pip-audit-extra-args:
   --ignore-vuln <id>`, `dependency-review-allow-ghsas: <id>` or, for the post-release rescan,
   `rescan-ignore-advisories: <id>` with `trivy` in the entry's `where`).
3. **Run the audit.** `risk-exceptions` fails on an ignored advisory that is not
   registered, is registered for another repository, or whose review date has passed.

The `trivyignore` check covers root and nested `.trivyignore` files.
Each file must list at least one advisory. Every ID or alias needs an
unexpired entry covering that repository and naming `trivy` in `where`.

`tests/test_risk_register.py` checks the file's shape and fails the day an entry expires,
`scripts/gen_openvex.py` generates deterministic OpenVEX v0.2.0 JSON from the register
(defaulting `--where` to `trivy` so non-Trivy exceptions never suppress Trivy findings,
deriving `@id` from caller `--repo`/`--document-id` or a neutral `urn:openvex:sha256:...`
URI, and failing closed on malformed YAML, invalid URIs, missing justifications, or
expired entries) for Trivy and release attestations, and the audit's `register-issues`
job opens one issue per entry within 21 days of its review date, reusing an open one so a
renewal never opens a second.

## The severity policy

[`baseline/severity-policy.yaml`](../../baseline/severity-policy.yaml) sets the maximum
age in days for open GitHub Dependabot and code-scanning alerts by severity (`critical`:
7, `high`: 30, `medium`: 90, `low`: `null`). Both `scripts/audit_baseline.py`
(`open-alerts`) and SAFO read the same file. `open-alerts` fails (exit 1) when any open
Critical or High alert exceeds its bound, reports counts only (no advisory IDs, package
names, rule descriptions, or file paths), and fails closed to UNKNOWN (exit 2) when
either endpoint is unreadable, truncated, or malformed (taking precedence over partial
alert counts). It is separate from
`baseline/risk-register.yaml`: a pipeline risk-register entry does not exempt an open
GitHub alert; fix or formally dismiss the alert in GitHub so it is no longer `state=open`.

## The credential rotation schedule

`baseline/credential-schedule.yaml` tracks non-secret rotation metadata for shared
credentials (store, project, config, owner, last rotation date, due date, and cadence).
No secret values or key prefixes are ever stored in the file.

`scripts/credential_schedule.py` validates the schedule and is run by `audit.yml` to open
or update one reminder issue per credential due within `warn_days_before` days (21 by
default), reusing an existing trusted bot issue by marker so weekly runs never spam
duplicates. `tests/test_credential_schedule.py` tests the schema, cadence checks,
symlink-ancestor refusal, and issue-update behavior offline against a stub `gh`.

## How to read a red run

Open the job summary. Each repository lists its checks as `PASS`, `FAIL` or `UNKNOWN` with
a one-line reason, and the last line counts them.

- **FAIL** names the setting that drifted. Fix it in the repository using the command in
  BASELINE.md, or, if the baseline was wrong, change the baseline in the same pull request
  that changes the check.
- **UNKNOWN** is a check the token could not make, almost always an expired or under-scoped
  token (a 403 or 404 in the reason). Fix the token, not the check.
- A run that fails **before** the report, at the Doppler step, is a setup problem; the notice
  above it names the missing input.

Run it yourself with your own `gh auth login`:

```sh
python scripts/audit_baseline.py                  # live-enumerate owners from baseline/repos.txt and print diff
python scripts/audit_baseline.py --owner ChiefGyk3D --owner Renegade-Penguin
python scripts/audit_baseline.py --static-list    # audit only baseline/repos.txt (no live enumeration)
python scripts/audit_baseline.py owner/repo       # just this one
python scripts/audit_baseline.py --expiring 21    # register entries due within 21 days; no token
```

## How the audit itself runs

The `audit` job runs only from `main` or the schedule, with harden-runner in `block` mode and
five hosts allowed. It reads with **GitHub App installation tokens**, one per owner (the user
account and the organization), minted for the run and revoked when it ends; no personal access
token is used. The App's key, `AUDIT_APP_PRIVATE_KEY`, is fetched from Doppler over OIDC from a
**separate project** (`audit`), not the shared `ci` config, because the App can read the settings
of every repository and every caller reads `ci`. An owner with no token is `UNKNOWN`, never read
with another owner's. The `register-issues` job holds only the
workflow's own `GITHUB_TOKEN` with `issues: write`. `tests/test_audit_baseline.py` feeds the
audit a passing repository and a broken one per criterion, so the audit that checks the fleet
is itself checked.
`tests/test_security_policy.py` holds the shared policy template and the baseline's
copy-and-fill instructions to the reporting and response terms every caller uses.

## The organization checks

On 2026-10-05 the Hammunition suite moved to the `Renegade-Penguin` organization, which
surfaced four gaps (issues #89, #95 and #98, fixed together; #90 is closed). Once per
organization per run the audit now prints four lines under `<org> (organization)`:

| Check | Verifies |
|---|---|
| `org-2fa-required` | The organization requires two-factor authentication |
| `org-new-repo-defaults` | Secret scanning, push protection, Dependabot alerts, Dependabot security updates and the dependency graph are on for new repositories (a transfer applies these over a repository's own settings) |
| `org-actions-policy` | Allowed actions are `selected` (or `all` only when every audited repository narrows it) and the default `GITHUB_TOKEN` permission is `read` |
| `org-owner-collaborators` | The organization's owners are readable, and there is at least one |

A repository under a user account has none of these rows. A field the token cannot read is
`UNKNOWN` and names the permission it needs.

- **#89, the audit reads organization repositories.** A GitHub App (read-only: Repository
  Administration, Contents, Variables, Secrets, Dependabot alerts, Code scanning alerts, Metadata;
  Organization Administration, Members) replaces
  the personal token. `audit.yml` mints one token per owner with `actions/create-github-app-token`.
- **#95, owners are not outsiders.** For an organization repository the collaborators check
  reads direct and outside collaborators and treats `role=admin` members as the owners.
- **#90, closed:** gitleaks failed on every pull request of an organization-owned repository
  because the action demands a licence for organizations and Doppler is never read on a pull
  request. Fixed by running the MIT binary pinned by sha256 (see
  [Security scanning explained](Security-scanning-explained.md)).

## What this refuses to do

It never counts UNKNOWN as PASS, never writes to a repository (the tokens are read-only),
never follows cross-host redirects or untrusted pagination links with an API token, and
never treats failed or truncated owner enumeration (`repository-enumeration`) as a clean pass.
