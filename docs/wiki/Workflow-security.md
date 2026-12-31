# security

**What it does.** The repository's security scans in one workflow: CodeQL (the `actions` language included by default),
gitleaks over the full history, a dependency audit, dependency review on pull requests, a full-tree Python dependency
license audit, Semgrep, optional Snyk Code and Snyk Open Source, and optional OpenSSF Scorecard. Results land in the
Security tab as SARIF. What each scan catches, where it reports and how to dismiss a finding honestly is on
[Security scanning explained](Security-scanning-explained.md); this page is the reference for calling it.

**Why it exists.** The threat is a secret or a compromise leaving a CI job, and the ways in differ, so there is one scan per
class. Only one job is Python-shaped, and only by default: the dependency audit runs pip-audit when
`pip-audit-requirements` names one or more files and whatever `audit-command` names otherwise. A shell-only repository therefore calls
it with `codeql-languages: actions` and `pip-audit-requirements: ""` and changes nothing else.

## Jobs and trust boundaries

| Job | Holds | Runs on |
|---|---|---|
| Classify changes | `contents: read`, `pull-requests: read` | Pull requests only, when `skip-docs-only: true` |
| Advanced Security setting | `{}` | Every event (never skips) |
| CodeQL | `contents: read`, `security-events: write` | Every event (skips on docs-only PRs when `skip-docs-only: true`) |
| Secret scan (gitleaks) | `contents: read`, `security-events: write` | Every event (never skips on docs-only PRs). No `id-token`, no Doppler, no secret |
| Dependency audit | `contents: read` | Every event (skips on docs-only PRs when `skip-docs-only: true`) |
| Dependency review | `contents: read`, `pull-requests: write` | Pull requests only (skips on docs-only PRs when `skip-docs-only: true`) |
| License audit | `contents: read` | Every event when `license-audit: true` and `pip-audit-requirements` is non-empty (skips on docs-only PRs when `skip-docs-only: true`) |
| Semgrep | `contents: read`, `security-events: write` | Every event, with its own egress policy and list (skips on docs-only PRs when `skip-docs-only: true`) |
| Snyk | `contents: read`, `security-events: write`, `id-token: write` | Never on a pull request; the weekly schedule and manual runs by default |
| Scorecard | `contents: read`, `security-events: write`, `id-token: write` | The default branch (push or schedule) only |
| Security green (`security-gate`) | `{}` | Every event (`if: always()`); explicit gate that never skips and fails closed |

Snyk and Scorecard are the only jobs with an OIDC grant, and neither runs on a pull request. gitleaks lost its `id-token`
and its Doppler fetch in issue #90: the licence-gated action was replaced with the MIT binary, pinned by sha256 and checked
with `sha256sum -c` before extraction, and a canary step plants an AWS-shaped key in a scratch repository and fails the job
unless the same invocation exits 1 on it. A `.gitleaks.toml` at the repository root is honoured. `gitleaks-scope` (`pr-commits` by default, `all-refs` as the opt-in) scopes a pull request's
scan to its own commits plus the tree; pushes and schedules always scan every ref. See
[Security scanning explained](Security-scanning-explained.md) for the table and what it does not cover.

A pull request's tree scan can only match a `file:rule:line` ignore entry, not the commit-bound form
(`commit:file:rule:line`) gitleaks writes for a history finding; the job warns about such entries by line number, file and rule
(never the commit or a value) and the README's "Migrating `.gitleaksignore` entries" says how to move them.

When a gitleaks history or working-tree scan finds a secret shape, the separate reporting step runs `scripts/gitleaks_findings.py`, which reads the scan's redacted JSON reports and lists at most 100 findings in the job log and job summary using only the rule id, file, start line and entropy, plus the short commit id for history findings. Control characters are escaped; matched text, secret values and other content fields are not printed. The redacted JSON reports are also available for 5 days in the `gitleaks-findings` artifact, even when `gitleaks-upload-sarif: false` or `advanced-security: false` makes code scanning unavailable.

When Semgrep finds an issue, a separate post-scan step runs `scripts/semgrep_findings.py`, which lists at most 100 findings in the job log and job summary using only the rule id, file, start line and severity and writes the safe retained JSON. Control characters are escaped, and matched code, messages and snippets are never printed. A redacted JSON report containing only those four fields for at most 100 findings is retained for 5 days in the `semgrep-findings` artifact, even when the scan fails or `advanced-security: false` makes code scanning unavailable. The raw `semgrep.sarif` stays local to the job except for the existing code scanning upload when enabled. These reporting steps do not mask or replace the scan's exit code.

The `license-audit` job closes the gap left by `dependency-review` (which checks only newly added pull-request dependencies): it validates every file in `pip-audit-requirements`, requires exact index-resolved `name==version` requirements with per-requirement `--hash` pins (refusing direct URLs, source archive URLs, VCS or local paths, and pip option overrides such as `--no-binary`, `--only-binary`, `-r`, `-c`, `-e`, or `-f`), installs wheels only into an isolated `$RUNNER_TEMP/license-audit-site` directory under `--require-hashes --only-binary=:all: --no-compile` (so source-distribution build backends never execute in the security job), and runs an inlined byte-identical copy of `scripts/check_licenses.py` (`python3 -I`, stdlib only) to evaluate PEP 639 `License-Expression`, `Classifier` (`License ::`) entries, and legacy `License` headers (cross-checking legacy headers and classifiers even when `License-Expression` is present, and failing closed on unparseable legacy headers alongside `License-Expression`) against `license-audit-deny-licenses`, failing closed on denied licenses, duplicate headers, classifier limit breaches, empty installs, and unrecognized/missing metadata when `license-audit-fail-on-unknown` is `true`.

## Choosing the runner

The `runs-on` input is a JSON string that every job reads through `fromJSON(inputs.runs-on)`, because `runs-on` takes a
string, an array or an object: `'"ubuntu-latest"'` (the default), `'["self-hosted","linux"]'` or
`'{"group":"my-group","labels":["linux"]}'`. Nothing can validate it before `runs-on` resolves, so invalid JSON fails the job
at expression time. A job that follows `egress-policy-secretless` reaches `audit` only on a GitHub-hosted runner with a label
in the hosted list of EX-0001, so every other runner gets `block`. On a self-hosted runner `step-security/harden-runner` needs
a StepSecurity Enterprise subscription; without one it is a no-op, so `block` is not enforced there (verified against its
README on 2026-11-25; the workflow header has the details).

A step right after harden-runner in every job enforces the trust domain: on any runner that is not GitHub-hosted the job fails unless
`allow-self-hosted: true`, which is the caller's attestation that the runner is ephemeral, one job per VM, and isolated from
secrets and the network. Even then, a self-hosted runner takes only `push`, `schedule`, `workflow_dispatch`, `release` and
same-repository `pull_request` events; `merge_group`, `workflow_run`, `issue_comment`, `pull_request_target`, a fork's pull
request, a pull request with an unnamed head repository and any unknown event fail. This keeps out code from outside the
repository's own writers; it does not isolate the runner, so a persistent runner must not be shared with a job that holds OIDC
or Doppler access. Secret-bearing jobs belong on GitHub-hosted runners or a distinct ephemeral trusted pool.

The pinned digests and the mutation tests (`tests/test_runs_on_input.py`) catch accidental and partial changes to the egress
policy check and the self-hosted guard. A change that edits a guarded script and its pinned digest together is stopped only by
review, which is what `.github/CODEOWNERS` is for. Branch protection does not yet require code-owner review, so until it does
that review is a convention, not an enforced rule.

## Docs-only skip and explicit `Security green` gate (issue #462)

Set `skip-docs-only: true` to skip the five heavy code and dependency scans (`codeql`, `dependency-audit`,
`dependency-review`, `license-audit`, `semgrep`) on a pull request that changes only documentation. Default is `false`, so existing
callers see no change until they opt in. See [Docs-only fast path and parallel CI](Docs-only-fast-path.md) for the
shared classifier rules and threat notes.

- **What skips vs. what always runs.** Only `codeql`, `dependency-audit`, `dependency-review`, `license-audit` and `semgrep` skip, and
  only when `inputs.skip-docs-only` is true, `github.event_name == 'pull_request'`, `classify` succeeds and
  `needs.classify.outputs.docs-only == 'true'`. `classify` binds the decision to both `base.sha` and `head.sha` (and
  `changed_files`) before and after listing files, and cross-checks every changed path (including renames) against
  GitHub's immutable `compare/{base_sha}...{head_sha}` endpoint, failing closed on any ref movement, ref bounce,
  truncation limit or API error. `gitleaks` (secret scan) and `advanced-security-check` never skip because
  documentation edits can still leak credentials. Push to the default branch, schedules and `workflow_dispatch` never
  skip.
- **Explicit gate (`security-gate` / `Security green`).** Runs with `if: always()` and `permissions: {}` over every
  other job. When heavy scans were deliberately skipped on a verified docs-only pull request, it succeeds with an
  explicit `::notice` and job summary recording the skipped scans, the checks that ran, and the classifier reason. Any
  failed or cancelled job, classifier failure, or scan skipped without a verified docs-only verdict fails the gate
  closed. Pinned by `tests/test_security_skip_docs_only.py`.
- **Measured savings estimate.** Across 8 recent pull request runs of GYST's own `Security` workflow on `2026-12-25`,
  the four skippable heavy scans took a median ~181.5 s of runner time (~97.5 s CodeQL, ~41 s Semgrep, ~30 s
  dependency-audit, ~13 s dependency-review; ~5 billed private-repo minutes per push), while `gitleaks` (~24 s) and
  `advanced-security-check` (~10 s) ran in ~34 s combined. Adding `classify` (~10-15 s) and `security-gate` (~10 s)
  saves ~2.5-2.7 min of runner time (~3 billed minutes on private repositories) per docs-only pull request push, and
  cuts critical-path wall time from ~100-120 s down to ~35-50 s (larger codebases with multi-minute CodeQL builds save
  proportionally more).

## A security-only repository

`security.yml` now carries `security-gate` (`Security green`) inside the reusable workflow, while a repository whose
only GYST caller is `security.yml` still adds a `gate` job that calls [ci-gate](Workflow-ci-gate.md) over `security`
(`if: always()`, `permissions: {}`), and requires `gate / CI green` in branch protection so the weekly baseline audit's
`<job> / CI green` convention holds uniformly. The README's Security caller example has it, and
[`examples/config-notes-dotfiles-caller.yml`](../../examples/config-notes-dotfiles-caller.yml) packages that minimal
caller for config, notes, and dotfile repositories (`codeql-languages: actions`, `pip-audit-requirements: ""`,
`egress-policy: block`, and no Doppler setup required).

## The same scan before a commit

`.githooks/pre-commit` runs the gitleaks scan on the *staged* changes, so a secret is caught before it is in history. It uses
the version and SHA-256 that `security.yml` pins (a test holds the two equal), keeps the verified release under
`~/.cache/gyst/gitleaks/<version>/`, checks it against the pin on every run, and honours `.gitleaks.toml`. A finding refuses the
commit and prints the rule, file and line, never the secret. With no cached binary and no network it warns and allows. It only
protects a checkout that ran `git config core.hooksPath .githooks`; push protection and the CI scan are the two that always run.
`scripts/new-repo.sh` copies the file byte for byte into an adopted repository and adds that one line to its README's Developing
section.

## A minimal caller

```yaml
on:
  push: { branches: [main] }
  pull_request:
  schedule:
    - cron: '0 6 * * 1'   # weekly, so new advisories surface between commits
  workflow_dispatch:

jobs:
  security:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/security.yml@<sha> # vX.Y.Z
    permissions:
      contents: read
      security-events: write
      pull-requests: write
      id-token: write
    secrets:
      DOPPLER_TOKEN: ${{ secrets.DOPPLER_TOKEN }}
    with:
      snyk: true
      scorecard: true
      egress-policy: block
      doppler-project: ci
      doppler-config: ci
      doppler-identity-id: ${{ vars.DOPPLER_IDENTITY_ID }}
```

## Behaviour from measured trouble

- **Snyk and the free plan.** It meters tests per month across the account. Ten repositories on `push` spent a month's Snyk
  Code tests on 2026-10-04 (34 runs), so `snyk-on` defaults to `schedule`. Findings do not fail the job; Snyk failing to run
  does.
- **Snyk's pip resolver refuses a universal lock.** A `uv pip compile --universal` lock always has lines pip skips (markers
  for other Pythons), and Snyk exits 2 with "Missing required packages". `--skip-unresolved=true` changed nothing, measured on
  four repositories on 2026-10-03. The workflow therefore scans a `pip freeze` of the environment the lock installed. A
  repository with no lock names its install in `snyk-install-command`.
- **Semgrep packs follow tracked content, and `p/owasp-top-ten` is opt-in for services.** When `semgrep-config` is empty or
  whitespace-only, the job always runs `p/github-actions` and `p/secrets`, and adds `p/python` when tracked `*.py` files
  exist, `p/dockerfile` when tracked Dockerfiles (`Dockerfile`, `Dockerfile.*`, `*.dockerfile`) exist, and `p/terraform`
  when tracked `*.tf` files exist. No `p/bash` or `p/shell` registry pack exists (the earlier default 404'd, issue #66),
  so shell-only repositories use the two base packs and [bash-ci](Workflow-bash-ci.md)'s ShellCheck covers the shell.
  Web and API services can opt in to `p/owasp-top-ten` through `semgrep-config` using space- or newline-separated configs
  (a non-whitespace value replaces the auto-detected defaults, so list every pack you want, for example
  `semgrep-config: "p/python p/dockerfile p/owasp-top-ten p/github-actions p/secrets"`). It stays opt-in so non-service
  CLI, library and infrastructure repositories do not inherit web-framework noise.
- **pip-audit and Semgrep are hash-locked.** Both install under `--require-hashes --no-deps --only-binary=:all:` from locks
  carried inside the workflow (source: `.github/requirements/`, copied in by `scripts/tool_locks.py`), because Scorecard flags
  an unhashed `pip install` (issue #87). The Semgrep version is therefore the lock's. `semgrep-version` is **deprecated and
  will be removed**: empty or equal to the locked version is accepted, anything else fails the install step naming the locked
  version. Every Snyk `pip-audit-requirements` file is validated as a plain relative regular file and must carry hashes, failing closed rather than installing unchecked.
- **Private repositories without Advanced Security: set `advanced-security: false` (issue #248).** Without it the run fails, even on a clean scan.
  Observed on 2026-10-30 on a private repository without Advanced Security: dependency review fails with "Dependency review is not supported on this repository. Please ensure that Dependency graph is enabled along with GitHub Advanced Security";
  CodeQL, Semgrep and the gitleaks SARIF upload each fail with "Resource not accessible by integration" (the failing call is the SARIF upload; the same text also
  shows as a telemetry warning). Put `advanced-security: false` once under `with:` in the caller. Then dependency
  review and CodeQL are skipped (shown as skipped, not failed), the Semgrep and gitleaks SARIF uploads are skipped, and both jobs
  write a job-summary note. Semgrep and gitleaks still run and still fail the job on a finding. The default is `true`, so every
  existing caller is unchanged. The value must be exactly `true` or `false`: a new always-running job, `advanced-security-check`,
  fails the call, loudly, on anything else (`False`, empty, a typo). It is not a gate: the scans do not wait for it and run as before, so a check that fails for another reason (a flaky canary) never switches a scan off. Only the literal `false` (any casing) skips CodeQL and dependency review; any other bad value runs them and still fails the check. Do not mask that red run: `continue-on-error` on the calling job, or a downstream aggregator that treats a skipped or failed called workflow as success, hides it.
- **Semgrep suppression** is partly unsettled (issue #83); see the scanning page.
- **Snyk CLI is pinned and installed without `sudo`.** `snyk/actions/setup` ran `sudo` (blocked by `harden-runner` `disable-sudo: true`) and downloaded `latest` without a hash check (issue #508). `security.yml` now downloads the pinned `snyk/cli` binary via `fetch_release`, verifies its SHA-256, and puts it on `PATH` under `$RUNNER_TEMP/snyk-bin`.
- **The Actions allow-list** needs subdirectory forms for `github/codeql-action/init` (and `snyk/actions/setup` stays listed until older callers re-pin); see
  [The baseline and the weekly audit](Baseline-and-the-weekly-audit.md).
- **Scorecard findings** are filed as issues weekly; one open item (#87) is a `pip install` in this workflow not yet
  pinned by hash.

<!-- inputs -->

## What it refuses to do

It never runs a token-holding scan on a pull request, never fetches Doppler secrets on one (`doppler-trusted-refs-only` is on
by default), and never turns a missing token into a pass: an expired Snyk token fails the job and names itself.
