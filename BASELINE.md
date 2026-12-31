# Baseline: what every repository must meet

The minimum for a repository that calls these workflows. Each item says what
is required, why, and how it is checked. `scripts/audit_baseline.py` reads
every repository in `baseline/repos.txt` and reports PASS, FAIL or UNKNOWN per
item; UNKNOWN is a question the token could not ask and is never counted as a
pass. Run it from a machine whose `gh` is logged in as the owner:

```bash
python scripts/audit_baseline.py            # exit 1 on any FAIL, 2 on UNKNOWN
```

The threat this baseline is written against is a secret leaving a CI job. A
job can leak a secret in three ways: code that runs beside it (the repository's
own tests and their dependencies, a pull request's proposed changes, a
compromised action), a person with write access, or the secret being stored
somewhere it can be read back. Each item below closes one of those.

## 1. People

**Only the owner can push.** No collaborator holds write, maintain or admin.
Anyone else contributes by pull request from a fork, and a fork's workflow run
never receives a secret on `pull_request` (no OIDC token is minted for it, and the
Doppler step refuses it).

Checked: `collaborators` lists nobody but the owner with push permission.
Under an organization the repository's owner is the organization, not a
person, so the owners are the organization's owners (`role=admin` members),
who reach the repository through membership; the check looks at the direct and
outside collaborators and fails on any of them with push who is not one of
those owners. A real outside collaborator with write still fails.

## 2. The default branch, and the tags

**Protected, with one required check per language.** A pull request is
required, stale approvals are dismissed on new pushes, force pushes and
deletion are off, and the required status checks are the `CI green` gates of
every shared CI workflow the repository calls: `ci / CI green` for a job
named `ci` that uses `python-ci.yml`, `shell / CI green` for a job named
`shell` that uses `bash-ci.yml`, and so on, one caller job per language. Each
gate needs every other job in its workflow, so a job added later is covered
without editing the rule. The audit reads the caller's workflow files, derives
the set from every job whose `uses:` names a shared `*-ci.yml`, and fails on
any gate branch protection does not require. A repository that calls no
shared CI workflow is held to `ci / CI green`, so the expected name is still
stated.

**No approval count.** GitHub does not let an author approve their own pull
request, and these repositories have one person with write access, so a count
of one never produces a review: it only blocks the merge until the owner
overrides it as an administrator, which teaches the habit of overriding. Zero
keeps the pull request and the green check required and lets a Dependabot bump
merge on its own once `ci / CI green` passes. Any review that is given is
still dismissed by a new push.

The `force-push-bypasses` check reads branch protection rules through GraphQL.
Each rule must disallow force pushes and have zero `bypassForcePushAllowances`. The REST
setting alone does not establish that.

Checked: `required-check`, `pull-request-required`, `history-protected`,
`force-push-bypasses`.

Set with:

```bash
gh api -X PUT repos/OWNER/REPO/branches/main/protection --input - <<'JSON'
{"required_status_checks": {"strict": false, "checks": [{"context": "ci / CI green"}]},
 "enforce_admins": false,
 "required_pull_request_reviews": {"required_approving_review_count": 0, "dismiss_stale_reviews": true},
 "restrictions": null, "required_linear_history": false,
 "allow_force_pushes": false, "allow_deletions": false, "required_conversation_resolution": false}
JSON
```

**Auto-merge is allowed.** A Dependabot bump has already cleared three
gates by the time it is mergeable: the seven-day cooldown in
`dependabot.yml`, `ci / CI green`, and the required pull request. The click
that follows adds nothing, so `dependabot-auto-merge.yml` queues the merge
and GitHub performs it when the checks pass. Without this setting the
workflow's `gh pr merge --auto` fails and the bumps pile up.

Checked: `auto-merge-enabled`.

**Version tags are immutable.** A ruleset on `refs/tags/v*` forbids deleting,
moving and force-pushing a tag. Callers pin commit SHAs, so a moved tag
changes nothing about what runs, but Dependabot follows tags and zizmor
compares a pin against the tag its comment names: a tag moved onto another
commit is the one way a pin and its comment can come to disagree with no
commit anywhere to show for it. A version cut by mistake is superseded by the
next number, not deleted and reused; that is what this rule makes the only
option. Lifting it for a genuine mistake is a deliberate edit to the ruleset.

Checked: `tag-ruleset`.

Set with:

```bash
gh api -X PATCH repos/OWNER/REPO -F allow_auto_merge=true
gh api -X POST repos/OWNER/REPO/rulesets --input - <<'JSON'
{"name": "Version tags are immutable", "target": "tag", "enforcement": "active",
 "conditions": {"ref_name": {"include": ["refs/tags/v*"], "exclude": []}},
 "rules": [{"type": "deletion"}, {"type": "non_fast_forward"}, {"type": "update"}]}
JSON
```

## 3. Secrets never live in GitHub

**Doppler is the only store.** CI reads the `ci` config of the `ci` project,
shared by every repository and separate from every runtime project. It holds
only the names the pipelines use (`DOCKERHUB_USERNAME`, `DOCKERHUB_TOKEN`,
`SNYK_TOKEN`; Codecov authenticates with the
job's own OIDC token and stores nothing) and never a runtime credential.
Every value in that config is exported into every CI job, so a runtime token
placed there would be a CI secret in every repository.

**The identity is scoped.** One Doppler Service Account per repository, Viewer
on the `ci` project's `ci` environment and nothing else; one OIDC identity on
it, so Doppler's log says which repository fetched. The
identity's subject must not match a pull request's token (`repo:OWNER/REPO:pull_request`).
List `repo:OWNER/REPO:ref:refs/heads/main` and the immutable form
`repo:OWNER@<owner-id>/REPO@<repo-id>:ref:refs/heads/main`, each with its
`:ref:refs/tags/*` twin: GitHub sends the immutable form from repositories
created from mid-2026 and the plain form from older ones (the repository's
`actions/oidc/customization/sub` setting says which). The identity's UUID lives
in the repository variable `DOPPLER_IDENTITY_ID`; it is an identifier, not a
secret.

**The default Doppler gate allows three events** (#238). A `schedule` run
qualifies without a ref check. A `push` or `workflow_dispatch` qualifies only
on the default branch or a tag matching `vMAJOR.MINOR.PATCH` with three
numeric components. The gate skips every other event, including
`pull_request` and `pull_request_target`, and posts a notice.

For version tags, the gate also checks whether the tagged commit belongs
to the default branch's history. It rejects a tag proven outside that
history. If the check cannot run or Git returns an error, the gate posts a
notice and relies on the tag name alone. The tag ruleset above blocks
deleting, moving and force-pushing a version tag but allows creation.
The Doppler identity's subject list still applies.

Setting `doppler-trusted-refs-only` to `false` disables the event and ref
checks. The step still skips a `pull_request` from a fork. With the gate
off, a `pull_request_target` run can fetch secrets, so it must never check
out or run pull request code. `tests/test_doppler_gate.py` covers the gate.

**No job that runs on a pull request holds an OIDC token, apart from one whose
steps are pinned actions only** (the release job's pull-request
build, whose Dockerfile runs inside containers that never see the runner's
token request). In particular the job that runs the repository's own tests has
no `id-token`; Codecov uploads happen in a separate job that never runs on a
pull request. `tests/test_workflows.py` enforces this.

**`secrets: inherit` is never used.** A caller passes `DOPPLER_TOKEN` by name,
and it may be unset.

The `repository-secrets` check requires zero GitHub Actions repository
secrets. The audit App needs repository **Secrets: read** to check the count.
The report excludes secret names and values.

Checked: `doppler-identity` (the variable exists and is a UUID; a repository
whose workflows never read `DOPPLER_IDENTITY_ID` has nothing to set and passes) and
`workflows-pinned` (no `secrets: inherit`). The Doppler side is checked by
hand: `doppler secrets --project P --config ci --only-names` must list only
CI names, and the identity's subject must be the tight form.

## 4. Workflows

**Every action is pinned to a commit SHA** with a version comment, and every
reference to this repository's workflows names its tag in a `# vX.Y.Z` comment
so zizmor's online audit can confirm the two agree. Dependabot moves the pins,
with a seven-day cooldown so a freshly cut release is not adopted the hour it
appears. The `workflows-pinned` check also runs two fail-closed caller-lint
rules: any caller job invoking the SAFO Action
(`ChiefGyk3D/scrum-around-and-find-out`) may run only SHA-pinned
`step-security/harden-runner` before it (flagging `run:` steps,
`actions/checkout`, or other actions; this repository's own
`workflow_call`-only `project-sync.yml` wrapper is accepted only when its
`sync` job preamble matches the parsed YAML structure and types of the
checked-in, contract-tested `.github/workflows/project-sync.yml`), and any workflow triggered by
`pull_request_target` fails if any job runs `actions/checkout` (directly or
through a called reusable workflow); unreadable or malformed workflow YAML or
unverifiable `pull_request_target` callees report `UNKNOWN`.

**Every job runs under harden-runner in `block` mode** for the CI and release
workflows, with the measured allow-list the shared workflows carry as their
default and `extra-allowed-endpoints` for a host only that repository
reaches; the security workflow's list carries the Snyk hosts from Snyk's
documentation, corrected by any `domain not allowed` line. Every job starts from
`contents: read`, and widens per job with a reason recorded in
`tests/test_workflows.py`'s `ALLOWED_WRITES`.

The `caller-opt-outs` check reads literal inputs on jobs that call reusable
workflows. Files over 256 KiB yield UNKNOWN. It rejects `audit` for `egress-policy` or
`egress-policy-secretless`, `true` for `continue-on-error` or any
`*-continue-on-error` input, and zero for `trivy-exit-code`. It also flags
`require-non-root: false`, `allow-unsigned-publish: true`,
`doppler-trusted-refs-only: false` and `skip-secret-scan-in-site-packages: true`.

**Containers a job starts are outside harden-runner's view.** The `distro`
job runs a distribution's official image as root in a throwaway container to
execute the caller's own install and test commands. The container shares the
job's network namespace, so the egress block still applies to it. Nothing from
a pull request's fork can reach it, because its inputs are the caller's
workflow file. StepSecurity's "unmonitored container" finding on these jobs is
accepted for that reason.

**Commands reach the shell as environment variables**, never by template
expansion into `run:`.

**Ignore `.claude/worktrees/` in `.gitignore` and reject `.claude/` gitlinks.**
An agent worktree under `.claude/worktrees/` looks like a nested repository, so
`git add -A` records it as a mode-160000 gitlink. Every repository's `.gitignore`
lists `.claude/worktrees/` (`scripts/new-repo.sh` adds it automatically when
missing), and the shared language CI workflows (`python-ci.yml`, `bash-ci.yml`,
`tofu-ci.yml`, `node-ci.yml`, `arduino-ci.yml`) run `scripts/check-claude-gitlinks.sh`
by default (`claude-gitlink-check: true`) right after checkout. Set
`require-claude-worktrees-ignore: true` to enforce the `.gitignore` entry in CI
as well.

**Dependabot bumps merge themselves up to a size.** Every repository calls
`dependabot-auto-merge.yml` from a `pull_request` workflow. Its default
`max-update-type: minor` leaves a major bump, and any pull request whose
update type Dependabot did not report, open for a person. The job checks
nothing out, so the write it holds never runs beside proposed code.

**A universal uv lock is updated by the `uv` ecosystem.** A lock compiled by
`uv pip compile --universal` is updated by Dependabot's `uv` ecosystem, never
`pip`, because pip re-resolves it for one interpreter and drops the
marker-gated lines. The bump then fails `pip install --require-hashes` on part
of the Python matrix. The `uv` ecosystem runs `uv pip compile` again and keeps
`--universal`, `--python-version` and `--generate-hashes` from the lock's
header. A repository whose root `requirements.txt` or `requirements-dev.txt`
carries that header, with a `pip` entry for `/` in `dependabot.yml` or no
`dependabot.yml` at all, fails.

**Dependabot holds a new release for seven days.** The owner rule is to pin
every dependency and hold a new release at least 7 days before merging it, in
case it was compromised, and the `cooldown` of `dependabot.yml` is how that is
enforced. `dependabot-config` reads the value, not just the key: it fails when
the file is missing, when an update entry for any ecosystem has no `cooldown`,
when `default-days` is absent or under 7, or when a `semver-*-days` override
is under 7. The cooldown applies to version updates only, so it never delays a
Dependabot security update. The file must also say `version: 2`, and every
update entry needs a `package-ecosystem` of the right shape (lower-case name,
not checked against GitHub's list, which grows). The contents answer must be
a whole regular file at that path, so a symlink, submodule or truncated read
is UNKNOWN. A cooldown may not exempt anything: a non-empty `exclude` fails, and
`include` must be absent or exactly `["*"]`. The same ecosystem and directory
twice in one file fails, because GitHub rejects it. An ecosystem name outside
the `KNOWN_ECOSYSTEMS` constant in `scripts/audit_baseline.py` (add a name there
when GitHub adds one) is a note beside the PASS, never a failure, so a stale
list cannot fail a good repository. Every update entry needs exactly one of `directory` (a non-empty path) or
`directories` (a non-empty list of distinct, non-empty paths); neither, both,
or a malformed value fails. An HTTP error body is read through a 64 KiB cap
and any failure reading it is a fixed message naming only the exception class.
`Retry-After` is read as ASCII seconds or an HTTP date, anything else uses the
normal wait. Every file the audit reads through the Contents API (workflows, the
shared hook, the requirements locks, `dependabot.yml`) goes through one strict
decoder: a regular file at the requested path, base64, an integer `size` that
equals the strictly decoded length, and UTF-8 text. Anything else is UNKNOWN,
never an exception. An unexpected exception inside one check is UNKNOWN for
that check alone (the report names only the exception class, never its text),
and one inside a repository's audit is UNKNOWN for that repository, so the
next repository is still audited; `KeyboardInterrupt` and `SystemExit` still
stop the run. The ecosystem check reads `dependabot.yml` through the same
strict loader as the cooldown check and looks at both `directory` and
`directories`, so a flow list, a multiline list or a flow mapping cannot hide
a `pip` entry for `/`; a file that cannot be parsed is UNKNOWN. An error body whose `message` is not a string reads as
`malformed HTTP error`. Time is bounded by real wall clock, not only by the socket
timeout: each request (connect, headers and body) runs under a POSIX interval
timer (`SIGALRM`, as `scripts/check_pr_title.py` does for its regular
expression) that interrupts a read even when a peer keeps dripping bytes. That
needs Linux (or another POSIX system) and the main thread, which the audit
uses. The timer is borrowed politely: the previous handler and the previous
timer (its remaining time and interval) are put back, and an earlier deadline
that is still ahead stays the one that fires, so a host's own `SIGALRM`
deadline and nested uses survive. Off the main thread there is no safe way to
interrupt a read, so `github_fetcher` refuses to start a request there and
answers `request deadline unavailable off the main thread` (UNKNOWN), never an
unbounded request. Where `SIGALRM` is missing altogether the per-chunk clock
check is the only bound. `main()` clears the audit and repository limits in a
`finally`, so an interrupted run leaves no stale deadline behind for the next
library call.
The limits: 60 seconds per request (body read included), 180 seconds per
repository (retries and their waits included), and 45 minutes for the run
(`--deadline-minutes` changes it; it must be a finite number from 1 to 720);
past a deadline the remaining calls are not
made and the checks report UNKNOWN. The contents answer must carry an integer
`size` equal to the strictly decoded length. A transport failure (DNS, TLS,
reset, timeout) is UNKNOWN, not a crash; timeouts, 429 and 500, 502, 503 and
504 are tried up to three times with short waits and a `Retry-After` capped at
ten seconds. The audit's API calls refuse every redirect, so the token never
follows one to another host. `examples/dependabot-template.yml` is the starting
point (GitHub Actions, pip, docker, npm and gomod).

**Dependency manifests are pinned.** `dependencies-pinned` walks the repository
tree, fetches every recognized dependency manifest and lockfile at
`?ref=<default_branch>`, and verifies each Contents API response's blob `sha`
and decoded `size` against the tree snapshot:
- `requirements*.txt` and `requirements/*.txt`: every requirement uses an exact
  `==` or `===` pin without wildcards, a 40-hex commit-SHA HTTPS `git+https://`
  reference, a SHA-256-hashed `https://` archive URL, or a local path confined
  inside the repository; remote `-r`/`-c` includes and `-r` includes outside
  checked requirements manifests fail.
- `pyproject.toml`: `[project].dependencies`, `[project.optional-dependencies]`,
  `[dependency-groups]` and `[tool.poetry]` dependencies must be exact-pinned
  (or use a repository-confined non-symlink local `path`) unless every unpinned
  version-range dependency is pinned in a fetched, parsed, snapshot-verified
  sibling lockfile (`uv.lock`, `poetry.lock`, `pdm.lock`, `Pipfile.lock`, or a
  pinned `requirements.txt` / `requirements-lock.txt`) in the same directory;
  unpinned direct URLs and VCS refs fail even beside a lockfile, and discovered
  sibling lockfiles are validated even when `pyproject.toml` already uses exact
  pins (`[build-system].requires`, `requires-python` and Poetry's `python`
  constraint are not flagged).
- `package.json`: `dependencies`, `devDependencies` and `optionalDependencies`
  must use exact SemVer versions (no `^`, `~`, `*`, `x`, ranges or `latest`),
  exact `npm:` aliases, 40-hex git SHAs, or repository-confined non-symlink
  `file:` paths.
- `Dockerfile` and `Containerfile` (including `Dockerfile.*`, `Dockerfile-*`,
  `Containerfile.*`, `Containerfile-*`, `*.dockerfile` and `*.containerfile`):
  every external image in `FROM`, `COPY --from=` and `RUN --mount=...,from=`
  (including `ONBUILD` triggers) must be pinned by literal `@sha256:` digest
  (`scratch` and previously defined build stages pass for non-`ONBUILD`
  instructions; build-time `$ARG` variables in image references fail).
Repositories with no recognized dependency manifests pass. Missing tree
metadata (`type`, `mode`, `size`, `sha`), duplicate tree paths, directory,
symlink or submodule entries at manifest or lockfile paths, empty lockfiles,
blob `sha` or decoded `size` mismatches since the tree snapshot, manifests over
512 KiB (or lockfiles over 2 MiB), more than 100 manifests or lockfiles, NUL
bytes, duplicate JSON keys, deep JSON nesting (>32), truncated trees, and
malformed manifests or lockfiles report `UNKNOWN`, never `PASS`. URLs, query
strings, and untrusted API error bodies are excluded or redacted so credentials
never appear in audit logs.

Checked: `workflows-pinned`, `uses-shared-workflows`, `dependabot-config`,
`dependabot-ecosystem`, `dependencies-pinned`. The
harden-runner, permissions and injection rules are properties of the shared
workflows themselves and are tested here on every commit.

## 5. Actions settings

**`GITHUB_TOKEN` defaults to read-only and cannot approve pull requests**
(Settings → Actions → General → Workflow permissions).

**Every outside contributor's workflow run needs approval**, not only a
first-time contributor's (Settings → Actions → General → Fork pull request
workflows). A fork's run holds no secret either way; this keeps a stranger's
code from consuming runner minutes or probing the workflows unattended.

**Only GitHub-owned actions and a named list of third-party ones may run**
(Settings → Actions → General → Actions permissions → "Allow OWNER, and
select non-OWNER, actions and reusable workflows"). The pins in the workflow
files say which commit of an action runs; this setting says which actions may
run at all, so a pull request that adds one outside the list fails at workflow
start whatever its pin says. Marketplace "verified creator" is not a list and
stays off. An action used from a subdirectory of its repository (Snyk's
`snyk/actions/setup`, CodeQL's `github/codeql-action/init`) needs the
subdirectory form of the pattern as well as the repository form; the
repository form alone left a security run in `startup_failure` with no
annotation to say why. A composite action's own `uses:` lines count too:
`aquasecurity/trivy-action` calls `aquasecurity/setup-trivy`, and without
that entry every release job failed at start until it was added. Before
adding an action, read its `action.yml` for nested `uses:` and list those.

Checked: `workflow-token-read-only`, `fork-pr-approval`, `actions-allowlist`
(allowed_actions is `selected`, GitHub-owned on, verified creators off, at
least one pattern).

Set with:

```bash
gh api -X PUT repos/OWNER/REPO/actions/permissions/workflow \
  -f default_workflow_permissions=read -F can_approve_pull_request_reviews=false
gh api -X PUT repos/OWNER/REPO/actions/permissions/fork-pr-contributor-approval \
  -f approval_policy=all_external_contributors
gh api -X PUT repos/OWNER/REPO/actions/permissions -F enabled=true -f allowed_actions=selected
gh api -X PUT repos/OWNER/REPO/actions/permissions/selected-actions \
  --input baseline/selected-actions.json
```

`baseline/selected-actions.json` lists the third-party actions and limits
the ChiefGyk3D patterns to `ChiefGyk3D/git-your-ship-together/*` for shared
workflows and `ChiefGyk3D/scrum-around-and-find-out/*` for project sync.
The separate `ChiefGyk3D/scrum-around-and-find-out@*` entry covers the
root action pinned in `project-sync.yml`.
When a shared workflow needs a new action, update that file and apply it
to every calling repository.

## 6. Scanning

**Secret scanning with push protection**, **Dependabot security updates** and
**private vulnerability reporting** are on. Push protection refuses a commit
carrying a known credential shape before gitleaks ever runs; gitleaks then
scans the full history on every pull request through `security.yml`. The
byte-identical `.githooks/pre-commit` is also present in every repository;
`scripts/new-repo.sh` installs it and documents how to enable it per checkout.

**Every repository has a `SECURITY.md`.** OpenSSF Scorecard's SecurityPolicy
check looks for one. Copy `baseline/SECURITY.template.md` to the repository
root, replace `<OWNER>/<REPO>` and `<version>` with that repository's latest
tagged release, and replace the scope placeholder with bullets naming that
project's maintained components. If it has no tagged release yet, say so
instead of claiming a version is supported. Keep the upstream-project boundary
in the template. The private-reporting link works only when private
vulnerability reporting is enabled below.

**Open security alerts stay within their age bounds.** [`baseline/severity-policy.yaml`](baseline/severity-policy.yaml)
defines the maximum age in days for open GitHub Dependabot and code-scanning
alerts by severity (`critical`: 7 days, `high`: 30 days, `medium`: 90 days,
`low`: `null`, meaning no hard bound); SAFO reads the same file. The
`open-alerts` check queries open Dependabot alerts and open code-scanning alerts
with bounded pagination, fails (exit 1) if any open Critical or High alert is
older than its configured bound, and reports **counts only** (no advisory IDs,
package names, rule descriptions, or file paths). If either endpoint cannot be
read, is truncated, or returns malformed timestamps or payloads, the check
reports UNKNOWN (exit 2), taking precedence over partial alert counts. The audit App needs repository **Dependabot alerts:
read** and **Code scanning alerts: read**. This policy is separate from
`baseline/risk-register.yaml` (which covers CI scanner ignores for `pip-audit`,
`dependency-review`, and `trivy`): a risk-register entry does not exempt an open
GitHub security alert; fix the alert or formally dismiss it in GitHub so it is
no longer `state=open`.

Checked: `secret-scanning`, `push-protection`, `dependabot-security-updates`,
`private-vulnerability-reporting`, `pre-commit-hook`, `open-alerts`.

Set with:

```bash
gh api -X PATCH repos/OWNER/REPO \
  -f 'security_and_analysis[secret_scanning][status]=enabled' \
  -f 'security_and_analysis[secret_scanning_push_protection][status]=enabled'
gh api -X PUT repos/OWNER/REPO/private-vulnerability-reporting
gh api -X PUT repos/OWNER/REPO/automated-security-fixes
```

## 7. Risk exceptions are registered

**An advisory a pipeline ignores is written down, with a reason and an expiry.**
Two inputs of `security.yml` let a caller skip an advisory: `pip-audit-extra-args:
--ignore-vuln <id>` and `dependency-review-allow-ghsas: <id>`. The usual case is
an advisory with no fixed release yet. Each ID a caller names must have an
entry in [`baseline/risk-register.yaml`](baseline/risk-register.yaml) for that
repository: the affected package, why it is accepted rather than fixed, what
limits the exposure meanwhile, the date it was accepted, a `review_by` date at
most 90 days out, and an owner. An exception that is not in the register, is
registered for another repository, or whose review date has passed, fails the
audit. `tests/test_risk_register.py` checks the file's shape and dates.

The `trivyignore` check reads every `.trivyignore` at the repository root
and in subdirectories. Each ID or alias needs a current entry for that
repository with `trivy` in `where`. A file without advisory IDs or an
entry past its `review_by` date fails the check.

Checked: `risk-exceptions`, `trivyignore`.

## 8. What is deliberately not required yet

- **Signed commits and tags.** The laptop signs with a registered SSH key
  and its commits and tags verify. The rule is not on yet because the cloud
  sessions and the other machines still commit unsigned, and a rule would
  block them; it goes on when they sign too (roadmap item 14).

## Organizations

When a repository's owner is an organization, three things that decide its
posture live on the organization, and the audit reads the organization once per
run (not once per repository), under the heading `<org> (organization)`. A
repository under a user account has none of these lines.

- **`org-2fa-required`**: the organization requires two-factor authentication
  of its members (`two_factor_requirement_enabled`). Set under Settings,
  Authentication security.
- **`org-new-repo-defaults`**: secret scanning, push protection, Dependabot
  alerts, Dependabot security updates and the dependency graph are all on for
  new repositories (the five `*_enabled_for_new_repositories` fields). A
  repository transferred in takes these over its own settings: the 2026-10-05
  transfer of five repositories into Renegade-Penguin turned secret scanning
  and push protection off on all five because the organization's defaults were
  off. GitHub marks these fields as superseded by code security
  configurations; while it still returns them the audit reads them, and if it
  stops, the check goes UNKNOWN rather than quietly passing.
- **`org-actions-policy`**: the organization allows `selected` actions only (or
  `all`, but only when every audited repository of that organization narrows it
  itself, which `actions-allowlist` proves), and its default `GITHUB_TOKEN`
  permission is `read`.
- **`org-owner-collaborators`**: the organization's owners can be read, and
  there is at least one. This is the owner set the `collaborators` check holds
  the repositories to (see section 1); if it cannot be read, `collaborators` is
  UNKNOWN too.

A check the token could not read is UNKNOWN and names the permission it
needed: the organization endpoints need the App's **Organization
administration: read** (2FA, defaults, Actions policy) and **Members: read**
(the owner list). See the README, "The weekly audit", for the permission list.

## How the audit runs

The checks above are read from the GitHub API by `scripts/audit_baseline.py`,
which `.github/workflows/audit.yml` runs every Monday at 07:00 UTC over every
repository in `baseline/repos.txt`, with read-only GitHub App installation
tokens minted for the run, one per owner (the user account and the
organization). The App's private key is held in its own Doppler project
(`audit`), never in the shared `ci` config; no personal access token is used.
Each organization found is audited once as well. A FAIL or an
UNKNOWN makes the run red, and the same workflow opens an issue here for any
risk-register entry within 21 days of its `review_by`. Setup and the App's
permissions are in the README's "The weekly audit".

## Adding a repository

`scripts/new-repo.sh OWNER/NAME` does all of it: the caller files with one
CI job per language, the pull request, every setting above, and the follow-up
command to add the repository to `baseline/repos.txt` without leaving
uncommitted edits in the GYST checkout. Doppler is omitted unless the
repository needs it (`--doppler`, `--doppler-identity`, Pages deploy, or
detected use), in which case it prints the dashboard steps for a person. Then
run the audit until it is clean. A repository that is not in the
list is not covered by the baseline. For its security policy, copy
`baseline/SECURITY.template.md` into the repository as `SECURITY.md` and fill
in the repository name, latest supported tag and project-specific scope before
the pull request is merged.
