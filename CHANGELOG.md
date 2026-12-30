# Changelog

Callers pin a commit of this repository, so a change reaches a caller only when it re-pins. Entries here
name what a caller sees after that.

## Unreleased

### Deprecated

Deprecation entries follow [docs/wiki/Versioning-and-deprecation.md](docs/wiki/Versioning-and-deprecation.md)
and the `Deprecated` category in `scripts/changelog_fragments.py`. Each entry names
the workflow or action, the deprecated input or alias, the replacement or opt-out,
and an explicit removal target (`remove in vA.B.C` or `remove after YYYY-MM-DD`,
at least 2 minor releases and 30 calendar days after announcement):

- **Format:** `**<workflow-or-action>** (<input-or-alias>): deprecated in vX.Y.0; remove in vA.B.C (or after YYYY-MM-DD). Use <replacement> (or set <opt-out>).`
- **Legacy deprecations awaiting a scheduled removal target:** `python-ci.yml` (`doppler-project`, `doppler-config`, `doppler-identity-id`, `doppler-trusted-refs-only`, secret `DOPPLER_TOKEN`), `security.yml` (`semgrep-version`), `project-sync.yml` (`app-id`), and `python-docker-release.yml` (forwarding alias for `container-release.yml`). None of these will be removed until a release sets an explicit removal version or date and the minimum deprecation window passes.

## v1.46.0 (2026-12-30)

### Breaking: drop CPython 3.11 support (issue #566, PR #580)

The CPython support floor moves from 3.11 to 3.12 (fleet servers run Ubuntu 24.04 with Python 3.12). Callers see this after they re-pin:

- **`.github/python-support.json`.** Drops `3.11`; the supported list is now `3.12`, `3.13`, `3.14`, `3.15` (`coverage_version` stays `3.13`, `tool_locks.newest` stays `3.14`).
- **`python-ci.yml`.** `python-versions` defaults to `'["3.12", "3.13", "3.14", "3.15"]'`. A caller that still needs Python 3.11 can pass `python-versions` explicitly.
- **`docs-pages.yml` and `wiki-publish.yml`.** `python-version` defaults move from `3.11` to `3.13` (matching `security.yml`, `bash-ci.yml`, `agent-scan.yml`, and `python-package-release.yml`).
- **Tool locks (`security.yml`, `agent-scan.yml`, `python-ci.yml`).** All five tool locks (`pip-audit`, `semgrep`, `cisco-ai-skill-scanner`, `cisco-ai-mcp-scanner`, `pytest-xdist`) are re-locked for CPython 3.12 through 3.14 (dropping 3.11-only pins such as `bracex < 3.11.5` and `numpy < 3.12`). **Migration:** a caller passing `python-version: "3.11"` to `security.yml` or `agent-scan.yml` must move to `3.12`, `3.13`, or `3.14` (the default `3.13` is unaffected); on 3.11 the `--only-binary` hash-locked install now fails.
- **`scripts/new-repo.sh`.** Fallback `python-versions` is `'["3.12", "3.13", "3.14", "3.15"]'`, and `requires-python` inference clamps to the 3.12 floor.
- **This repository's own CI and fixture.** `ci.yml` drops `debian:12` (Python 3.11) from `fixture-ci` `distros` while keeping `ubuntu:24.04`, `debian:13`, Kali, and Parrot; `fixture/pyproject.toml` raises `requires-python` to `>=3.12`; `pyproject.toml` raises Ruff `target-version` to `py312`.

### New workflows

- **Reusable `pages-deploy.yml` (issue #343, PR #499).** Builds static sites on every event and deploys to Cloudflare Pages with a pinned, integrity-checked `wrangler` only from the default branch or a verified default-branch `v` tag, never from a pull request. Cloudflare credentials come from Doppler over OIDC in a separate deploy job that runs no caller command, with an optional live-URL verify job.
- **Reusable `node-ci.yml` (issue #500, PR #588).** Runs a `node --test` matrix with optional lint and typecheck steps behind a fail-closed `CI green` gate.
- **Reusable `stale-actions.yml` and `scripts/stale_actions.py` (issue #395, PR #595).** Reports stale SHA-pinned GitHub Actions across a repository's workflows.
- **Reusable `markdown-lint.yml` and `scripts/run_markdown_lint.py` (issue #394, PR #599).** Opt-in Markdown linting reusable workflow with strict path confinement and bounded execution.
- **Own-pipeline `release.yml` and `scripts/check_release_tag.py` (issue #317, PR #609).** Tag-triggered self-release workflow (`push: tags: ['v*.*.*']`) that verifies a GitHub-verified signed annotated tag, `main` reachability (`--branch main`), a green `CI green` check run, no existing release, and a unique valid `CHANGELOG.md` section before creating the GitHub Release in a separate no-checkout `publish` job.

### Security and gate hardening

- **All 14 direct `ci.yml` `harden-runner` jobs moved to `block` (issue #280, PR #611).** Switched all 14 direct jobs in `.github/workflows/ci.yml` from `egress-policy: audit` to `egress-policy: block` with measured per-job `allowed-endpoints` and `disable-telemetry: true`, restored `cache: pip` (`cache-dependency-path: requirements-dev.txt`) on the 5 `setup-python` steps, and pinned the allow-lists in `tests/test_egress_policy.py`.
- **Unified fail-closed `CI green` gates across 7 reusable workflows (issue #305, PR #606).** Hardened `arduino-ci.yml`, `bash-ci.yml`, `ci-gate.yml`, `node-ci.yml`, `parallel-ci.yml`, `python-ci.yml`, `tofu-ci.yml`, and `scripts/parallel_ci_gate.py` so unexpected skips, cancelled jobs, or malformed verdicts fail closed.
- **Caller workflow lint in `scripts/audit_baseline.py` (issue #251, PR #610).** Flags pre-SAFO steps and `pull_request_target` jobs that check out untrusted pull request code.
- **Baseline severity policy and `open-alerts` age audit check (issue #443, PR #581).** Added `baseline/severity-policy.yaml` and open-alert SLA age auditing in `scripts/audit_baseline.py` and `audit.yml`.
- **Shared Ruff and mypy baseline configs (issue #446, PR #601).** Added `baseline/ruff.toml`, `baseline/mypy.toml`, and an optional `ruff-config` input on `python-ci.yml`.
- **7-day `--exclude-newer` default in `scripts/tool_locks.py` (issue #585, PR #587).** Enforces the 7-day dependency cooldown when regenerating hash-pinned tool locks.
- **Egress probe guard hardening (issue #415, PR #571).** Tightened the egress probe guard and scoped the loopback exemption in `tests/test_egress_policy.py`.
- **`doppler-secrets` action hardening (issues #427, #436, PRs #457, #544, #545).** Strictly validates `required`, treats an unknown tag ancestry verdict as untrusted (fail closed), and reports safe HTTP status and error diagnostics without leaking secrets.
- **`wiki-publish.yml` hardening (issues #431, #432, #448, PRs #551, #596).** Hardened published tree validation, added an optional `expected-sha` guard, and verified `persist-credentials` scopes strictly to `${{ github.repository }}.wiki`.
- **`upstream-sync.yml` hardening (issue #486, PR #553).** Hardened record branch rules, added pre-push open-PR and tip rechecks, verified authenticated `github-actions[bot]` push activity before reusing branches or refreshing pull requests, and added opt-in `refresh-stale-pr` (default `false`).
- **`python-ci.yml` non-root distro and clean Python options (issues #459, #526, PR #552).** Added opt-in `distro-user` (drops privileges after root package setup using atomic `0700` temp directories) and `non-group-writable-python` (prepares a verified interpreter and venv under a clean `0700` prefix).
- **8 Python CodeQL fixes in tests (issue #536, PR #538).** Resolved CodeQL alerts #104 through #111 across test fixtures and helpers.

### CI reliability, speed, and tooling

- **`python-ci.yml` parallel `xdist: true` default and single-leg coverage (issue #409, PR #598).** Enabled `pytest-xdist` by default in `python-ci.yml` and documented single-leg coverage execution.
- **SHA-256-verified caching for CI tool downloads (issue #372, PR #593).** Cached verified release binaries across `scripts/fetch-release.sh` and 8 workflows (`arduino-ci.yml`, `base-image-digest.yml`, `bash-ci.yml`, `container-release.yml`, `python-package-release.yml`, `security.yml`, `tofu-ci.yml`, `verify-published.yml`).
- **Docker mirror pull retries without S3 egress (issues #428, #474, PR #559).** Added bounded mirror pull retries and removed the Docker Hub S3 blob endpoint from `base-image-digest.yml`, `bash-ci.yml`, `container-release.yml`, and `python-ci.yml`.
- **Distro test leg stall bounds (issue #410, PR #590).** Hardened `python-ci.yml` and `bash-ci.yml` distro test legs against silent 10-minute stalls.
- **Opt-in `skip-docs-only` in `security.yml` and per-area skip gating in `ci-gate` (issues #462, #554, PRs #556, #557).** Added opt-in docs-only skipping to `security.yml` and optional `area-skippable-jobs` support to `.github/actions/ci-gate` and `scripts/ci_gate.py`.
- **Multi-file `pip-audit-requirements` in `security.yml` (issue #256, PR #604).** Accepts multiple requirement lock files in `pip-audit-requirements`.
- **`vendored-drift.yml` and `token-drift.yml` lock extensions and gate output (issue #300, PR #605).** Allowed optional `note` and `outputs` keys in lock files (with pinned `generator_sha256` verification, sanitized outside-root `PATH`, and bounded output) and added a `result` output on `vendored-drift.yml` for `ci-gate.yml`.
- **Shared `scripts/changelog_fragments.py` (issue #461, PR #584).** Added a stdlib-only fragment validator, PR checker, assembler, and release helper for `fragment-check-command` in `python-ci.yml` and `bash-ci.yml`.
- **Multi-owner live repository auto-enumeration in `scripts/audit_baseline.py` (issue #442, PR #600).** Added live owner/org repository discovery to `audit.yml` and `scripts/audit_baseline.py`.
- **`scripts/new-repo.sh` stack detection (issue #320, PR #592).** Added automatic detection for OpenTofu (`tofu-ci.yml`), Arduino (`arduino-ci.yml`), and Cloudflare Pages (`pages-deploy.yml`).
- **`scripts/fleet_status.py` and `scripts/trivy_sarif_summary.py` improvements (issues #397, #405, PRs #573, #574).** Fixed unknown totals, encoding, multi-org handling, and truncation in `fleet_status.py`; improved Trivy failed-scan diagnostics for vendor gate severity in `trivy_sarif_summary.py` and `container-release.yml`.
- **Own-pipeline test quality and speed (issues #304, #414, #448, #475, #539, #547, #548, #555, PRs #540, #543, #549, #550, #558, #572, #596, #607).** Enforced offline download skip failures in CI and enabled `pytest -rs`; sharded `ci.yml` into 8 balanced test shards and 7 `dast-live` groups; added a 60% `scripts/` coverage gate, `mypy` across `scripts/`, `scripts/doppler-ci-set.sh` hardening and 40 tests, and `classify_changes` diff-entry status validation; added the `tests/workflow_files.py` AST meta-guard for `.yaml` and `action.yaml` collection; checked composite actions outside `.github/actions` for BuildKit pins; fixed host gitconfig isolation in pytest fixtures; cleaned pre-existing Ruff lint/format issues in `scripts/`.

### Dependencies, tool locks, and base images

- **Tool locks and scanners (issues #198, #541, #546, #565, PRs #542, #567, #568, #586).** Updated Semgrep to `1.190.0`, `cisco-ai-skill-scanner` to `2.3.4`, and refreshed `pytest-xdist` and Cisco scanner locks; cleared the expired `CVE-2026-103111` risk register exception in `baseline/risk-register.yaml` and `ci.yml`.
- **Pinned actions and dev dependencies (issues #198, #463, PRs #490, #502, #530, #537, #560, #561, #570, #583).** Bumped `step-security/harden-runner` to `v2.24.1`, `actions/create-github-app-token` to `v3.5.0`, `pypa/gh-action-pypi-publish` to `v1.14.3`, and the Dependabot actions group; updated `ruff` (`0.17.8`), `pyyaml` (`6.0.5`), and fixture `python`/`alpine` base digests.

### Documentation and templates

- **Versioning and deprecation policy (issue #316, PR #602).** Added [docs/wiki/Versioning-and-deprecation.md](docs/wiki/Versioning-and-deprecation.md) and the `### Deprecated` contract under `## Unreleased`.
- **README workflow table and count parity guard (issue #319, PR #603).** `scripts/gen_wiki.py --check` verifies `README.md` workflow/action tables, count headings, and caller YAML examples against live definitions.
- **Starter caller, exit codes, cooldown docs, and roadmap catch-up (issues #258, #317, #406, #444, #445, #449, PRs #575, #578, #579, #591, #608, #609).** Added `examples/config-notes-dotfiles-caller.yml`; documented script exit-code conventions and exceptions; fixed Dependabot cooldown doc drift with boundary tests; addressed review triage follow-ups across `verify_main.py`, `project-sync.yml`, DAST tests, and docs; documented `v1.22.0` through `v1.45.0` in `docs/wiki/Roadmap.md`; replaced stale `# v1.3.1` / `# v1.4.0` README pin examples with `# vX.Y.Z`.

## v1.45.0 (2026-12-24)

### Security and workflow hardening

- **`security.yml` Semgrep SARIF suppression filter (issue #521, PR #522).** Strips in-source suppressed (`nosemgrep`) Semgrep findings before uploading SARIF so GitHub code scanning does not keep suppressed alerts open.
- **`security.yml` pinned Snyk CLI download (issue #508, PR #515).** Replaced `snyk/actions/setup` with a pinned, SHA-256-verified Snyk CLI (`v1.1309.1`) download via `fetch_release` without `sudo`.
- **Default `block` egress policy on measured workflows (issue #511, PR #516).** Enforced `egress-policy: block` defaults across measured workflows and `security-self.yml`.
- **Doppler, runner, `lory-audit.yml`, baseline audit, and AI workflow hardening (issues #509, #512, #513, #523, PRs #525, #529, #531, #534).** Hardened Doppler secret scoping, runner guards, and `lory-audit.yml` egress and event gating; hardened baseline audit checks and `selected-actions` policy; hardened `threat-model.yml` and `agent-scan.yml` and added GYST's own threat model; hardened pre-commit gitleaks hook cache verification and runtime execution.
- **Credential rotation schedule and self-security checks (issues #510, #514, PRs #524, #533).** Added a non-secret credential rotation schedule with audit expiry reminders; enabled Python CodeQL and strict tool-lock `pip-audit` checks in `security-self.yml`.

### Added and dependencies

- **`python-ci.yml` optional `coverage-test-command` input (issue #527, PR #528).** Added optional `coverage-test-command`, hardened coverage threshold bounds, and banned `workflow_run` across `.yml` and `.yaml` workflows in tests.
- **Tool locks and dev dependencies (issue #492, PRs #501, #517, #518, #532).** Bumped `filelock` across tool locks under the 7-day cooldown; bumped `pytest-xdist` (`3.9.0`), `ruff` (`0.17.7`), and `cyclonedx-python-lib` (`11.14.0`).

## v1.44.0 (2026-12-09)

### Added: opt-in SARIF severity limit (issue #496)

- **`container-release.yml`.** `trivy-limit-severities-for-sarif` defaults to `false`; setting it to `true` limits SARIF to `trivy-severity`, so lower severities are not uploaded. The configured severity gate is unchanged. A failed scan diagnostic now explains when its counts show no findings at or above the gate severity.

### Documented: upstream sync planning behavior (issue #486)

- Release listing reads 100 per page and fails if all 30 pages are full instead of choosing from a partial list. A pinned tag that moves to another SHA is recorded and held as a new revision.
- Once the new commit's hold has ended and an update is planned, an open pull request of this job for an older commit of a moved tag makes the plan fail with an instruction to close it; the next run can propose the new commit. The job does not refresh the pull request automatically.
- The plan has a `build` output. On a schedule or manual start on the default branch, a dry run builds and checks any candidate, including one held or already proposed, and writes nothing; from any other event or ref it plans only. `branch-prefix` rejects Git-invalid names and the reserved `upstream-seen/` namespace; an unreadable `seen.json` on an existing record branch fails the run.

## v1.43.0 (2026-12-06)

### New: opt-in `upstream-sync.yml` (issue #484)

A new reusable workflow generalized from the upstream watcher in Mastodon_Tweaks. Nothing existing changes: a caller sees it only by adding a job that calls it, after it re-pins.

- **`upstream-sync.yml`.** Follows an upstream repository's stable releases, pins the one it tracks to a full commit SHA (annotated tags dereferenced), holds each new release for `hold-days`, runs the caller's `build-command` (and optional `check-command`) and opens a pull request; never merges. Inputs: `upstream-repo`, `pin-file`, `tag-filter`, `stable-only`, `hold-days`, `build-command`, `check-command`, `commit-paths`, `branch-prefix`, `pr-title-template`, `runner`, `dry-run`, plus the usual egress and timeout inputs. The caller grants `contents: write` and `pull-requests: write`.
- **First-seen record.** The hold starts when the job first saw a tag and commit pair, never from git dates or the release date. The record is `seen.json` on the `upstream-seen` branch of the caller's repository (tag to sha and first_seen). A moved tag (same tag, new SHA) overwrites its record, prints a `::warning::`, holds again and opens no pull request in that run. The push is bounded (three attempts), idempotent and never forced, and touches no other branch. The tag is resolved again right before the pull request is opened.
- **Three jobs.** `plan` (read-only), `build` (the caller's commands; `contents: read`, no token in any step; uploads only the pin file and the declared `commit-paths`) and `publish` (the write scopes; runs none of the caller's commands, validates the artifact file by file, runs git without hooks and with a fixed `PATH`). Only this repository's own Actions bot's open pull request for the branch counts as already open. A leftover branch from an earlier run is reused (updated with a lease on the inspected tip), never deleted, and only when no pull request of this repository uses it and the job created it; otherwise the job fails and changes nothing. The job runs only from a `schedule` or `workflow_dispatch` on the default branch (a `dry-run` from any other event or ref plans only; on a schedule or manual start on the default branch it also builds and checks any candidate, never publishes). `plan` and `publish` have a fixed `block` egress policy and allow-list; the egress inputs apply to `build` only. A recorded first sight in the future or before the release was published is reset with a warning. Protect the `upstream-seen` branch like the default branch: new input `require-protected-record` (default `true`) opens a pull request only when GitHub reports that branch protected, otherwise the run records the first sight, holds and warns (`false` opts out, not recommended). `runner` accepts only the GitHub-hosted `ubuntu-22.04`, `ubuntu-22.04-arm`, `ubuntu-24.04`, `ubuntu-24.04-arm` and `ubuntu-latest` labels. Git runs in a neutral environment (no inherited `GIT_*`, no user or system configuration, an empty `HOME`, fixed `core.hooksPath`, `core.fsmonitor` and `protocol.ext.allow` options) and the token reaches it only through a credential helper that reads the environment; no workflow command is built from a credential. The repository's own check is `fixture-upstream-sync.yml`, which runs on a push to the default branch or a manual start, never on a pull request.
- **Script and tests.** `scripts/upstream_sync.py` (standard library only) is inlined in the workflow byte for byte; `tests/test_upstream_sync.py` holds the copy identical and covers input validation, tag filtering, tag dereferencing against a fake API, the first-seen state machine and the record branch against a real bare repository.

### Fixed: the fixture images' bases come from mirror.gcr.io by digest (issue #482)

- **`fixture/Dockerfile` and `fixture/gyst-fixture/Dockerfile`** now start `FROM mirror.gcr.io/library/<image>:<tag>@sha256:<digest>`, with the digests they already had (the mirror serves the same index digests as Docker Hub; checked for both). Main run 46549238135 failed in `fixture / Container build` pulling `python:3.14-slim`: the Docker Hub blob redirect to `docker-images-prod.s3.dualstack.us-east-1.amazonaws.com`, the same class as #472. That S3 host is still NOT allowed (any bucket can be addressed through the `Host` header); `mirror.gcr.io:443` is already in the allow-lists. No workflow file changes. No caller sees a difference: the images are the fixture's own.
- **Guard.** `tests/test_workflows.py` fails if a FROM in either fixture Dockerfile is not `mirror.gcr.io/library/...@sha256:...`, with a negative case proving it bites. Dependabot keeps tracking both directories; if its pull request ever rewrites the registry prefix, the test fails it.

## v1.42.0 (2026-11-29)

### Fixed: setup-buildx no longer pulls BuildKit from Docker Hub (issue #472)

- **`container-release.yml` and `python-ci.yml`** (the only users of `docker/setup-buildx-action`; the test collects `.yml`, `.yaml` and composite actions) now set `driver-opts: image=mirror.gcr.io/moby/buildkit@sha256:<digest>`, the `moby/buildkit:buildx-stable-1` index digest, which equals Docker Hub's. In Reach-Around Release run 46277068843 the Docker Hub pull was redirected to `docker-images-prod.s3.dualstack.us-east-1.amazonaws.com`, which is not in the `block` allow-list, and the build timed out. That S3 host is deliberately NOT added: a virtual-hosted S3 hostname lets the HTTP `Host` header pick any bucket, an exfiltration path from a job that holds a secret. `python-ci.yml`'s `allowed-endpoints` default gains `mirror.gcr.io:443` for its docker job (already allowed in `container-release.yml`).
- **Evidence.** The pinned image pulled and booted in five `block`-mode runs (harden-runner v2.23.0, `container-release.yml`'s default list without the S3 host) with no denied-domain message: amd64 runs 46280826286, 46280841531, 46280848636 and native arm64 (`ubuntu-24.04-arm`) runs 46281747819, 46281810253. In every run harden-runner's egress report listed `mirror.gcr.io` (dockerd) as the only host the pull contacted. `python-ci.yml`'s own docker job in `block` is covered by CI, not by these runs.
- **One reference, updated by Dependabot.** `tests/test_workflows.py` holds the single approved reference (`BUILDKIT_IMAGE`) and requires every setup-buildx step to match it exactly. Dependabot cannot edit `driver-opts`, so `.github/buildkit/Dockerfile` (`FROM moby/buildkit:buildx-stable-1@sha256:...` and a non-root `USER` so the Trivy configuration scan passes; never built) is tracked by the `docker` ecosystem on the weekly Monday schedule with the 7-day cooldown; its pull request fails the test until the constant and the four `driver-opts` lines are edited to the same digest. Owner: the repository maintainer. Bound: a BuildKit bump is evaluated in the first weekly run after its 7-day cooldown, and one that fixes a security problem is merged within 14 days.

## v1.41.0 (2026-11-29)

### New: opt-in `node-typecheck.yml` (issue #468)

A new reusable workflow. Nothing existing changes: a caller sees it only by adding a job that calls it, after it re-pins.

- **`node-typecheck.yml`.** `npm ci --ignore-scripts --no-audit --no-fund`, then `npx --no-install tsc -p .`, from the
  `working-directory` input (default `.`; relative, no `..`). The commands are fixed, so a caller cannot inject one, and the egress
  allow-list is fixed (`github.com`, `api.github.com`, `registry.npmjs.org`, the results receiver) with no extension input.
  Node comes from the runner's tool cache (`node-version`, default `22`). `egress-policy` is `audit` or `block` (default
  `block`). `contents: read`, no secret, `persist-credentials: false`, harden-runner `disable-sudo`.

## v1.40.0 (2026-11-28)

### Added: `skip-docs-only` in tofu-ci (issue #460)

`tofu-ci.yml` takes the same `skip-docs-only`, `docs-only-patterns` and `never-skip-patterns` inputs as python-ci and bash-ci, off by default. With `skip-docs-only: true` the `test-dirs` and `test` jobs leave out a docs-only pull request. Its `never-skip-patterns` default keeps every Terraform and lock file (`.tf`, `.tfvars`, `.hcl`, `.lock`) on the run list even when `docs-only-patterns` names them. The `CI green` gate counts a skipped test only on a docs-only verdict from a successful classifier; with `test: true` a skipped test is otherwise still a failure.

### Added: `skip-docs-only` in python-ci and bash-ci, a built-in docs-only skip (issue #460)

`python-ci.yml` and `bash-ci.yml` take `skip-docs-only` (boolean, default `false`), `docs-only-patterns` (default `*.md` and `docs/**/*.md`) and `never-skip-patterns` (default empty). With `skip-docs-only: true` a new `classify` job reads a pull request's changed files from the API, and when every path is on the list the `test` and `distro` jobs are skipped; lint, type check, workflow lint and the security scans still run, and `CI green` still fails on any failed job and now waits on `classify`. Any doubt (a failed or empty classifier, a head that moved, a file outside the list, anything under `.github/`) runs the tests. The `classify` job holds `contents: read` and `pull-requests: read`, and every caller grants both. Nothing changes for a caller that does not set the input: the default is off because a workflow cannot read repository visibility, and the `pr-python-versions` default stays empty. A caller can replace its hand-wired classify, gate and `if:` jobs with the one input; `tofu-ci` now provides the same fast path with Terraform-specific never-skip defaults.

Callers must add `pull-requests: read` to their `permissions:` when they bump, whether or not they set `skip-docs-only`: a reusable job cannot exceed the caller's grant, so a caller that leaves it out fails at startup.

### Added: a Dependabot template with the 7-day cooldown, and an audit that reads the value (issue #445)

`examples/dependabot-template.yml` is a `dependabot.yml` for a new repository with GitHub Actions, pip, docker, npm and gomod entries, each with `cooldown: default-days: 7`. The weekly audit's `dependabot-config` check used to look for the word `cooldown`; it now parses the file and fails a repository whose update entry has no cooldown, no `default-days`, or a `default-days` or `semver-*-days` under 7 (the failure names the ecosystem and value). A cooldown never delays a Dependabot security update. `examples/dependabot-gyst.yml` moved from a 2-day to a 7-day cooldown to match, so a repository that copied it will now fail the audit until it re-copies the value.

## v1.39.0 (2026-11-26)

### Added: `runs-on` and `allow-self-hosted` inputs (PR #453)

- Added `runs-on` (JSON string) and `allow-self-hosted` (default `false`) inputs to `tofu-ci.yml`, `bash-ci.yml`, `python-ci.yml`, and `container-release.yml`, running the self-hosted runner trust guard first in every job.

## v1.38.0 (2026-11-25)

### Added: `runs-on` input on security and DAST workflows (PR #440)

- Added a `runs-on` input (JSON string) to `security.yml` and `dast.yml` with a self-hosted runner trust guard that blocks untrusted `pull_request_target` and fork pull requests on self-hosted runners.

## v1.37.0 (2026-11-25)

### Fixed: failed Semgrep scans show safe finding locations (issue #435)

A Semgrep finding now prints at most 100 compact lines to the job log and job summary after the scan. Each line contains only the rule id, file, start line and severity, with control characters escaped. Matched code, messages and snippets are never printed. A redacted JSON report containing only those four fields for at most 100 findings is retained for 5 days in the `semgrep-findings` artifact, including when the scan fails or Advanced Security is unavailable. The raw SARIF stays local to the job except for the existing code scanning upload when enabled. The scan still owns the job outcome, with no masked exit code.

### Fixed: failed gitleaks scans show safe finding locations (issue #433)

A failed gitleaks history or working-tree scan now prints at most 100 compact finding lines to the job log and job summary. Each line contains only the rule id, file, start line and entropy, plus the short commit id for a history finding. Control characters are escaped, and matched text and secret values are never printed. The same redacted JSON reports are retained for 5 days in the `gitleaks-findings` artifact, including when code scanning or the SARIF upload is unavailable. The planted canary, `--redact`, and the scans' failing exit codes are unchanged.

## v1.36.0 (2026-11-14)

### Removed: the egress canary (issue #412)

The `Egress canary` step is gone from every reusable workflow, and so is `.github/actions/egress-canary`. EX-0001 closed on 2026-11-02 after harden-runner v2.22.3 fixed the westus2 defect; the step outlived it and failed a real run on a runner with bad DNS ("egress broken on this runner (known westus2 DNS issue): rerun the job").

What you see after you re-pin:

- Jobs that could run harden-runner `block` have one step fewer, and a job no longer fails on a flaky lookup of the GitHub hosts before it starts.
- Nothing else changes: `egress-policy` and `egress-policy-secretless` keep their defaults, harden-runner runs as before, `egress-policy-check` still rejects anything but `audit` or `block`, and the allow-lists are unchanged.
- `tests/test_egress_canary.py` became `tests/test_egress_policy.py`, with the canary-only tests dropped a guard that no canary step, `canary_probe` function or `/dev/tcp/` and `getent ahosts` probe comes back, and a pinned baseline of every workflow's `egress-policy` default (changing one now needs a reviewed edit to the test).

### Fixed: `wait-ci` was hardened (issue #404)

`wait-ci` was hardened.

- Protection reads percent-encode slashes in default and pull-request base branch names, including merge-time checks.

### Fixed: the release-download helper and token scope were hardened (issue #403)

The release-download helper and token scope were hardened.

## v1.35.0 (2026-11-09)

### Changed: `project-sync.yml` calls safo v0.2.0 (issue #398)

The Action behind `project-sync.yml` moves from `v0.1.2` to `v0.2.0` (commit `180002332e359b883c33aa4d512b5ba29b2c7657`, the signed annotated tag). Its release hardens which events may use a credential. Callers re-pin and change nothing else: this workflow passes neither `board-file` nor `status-body-file`, so the new rule that those files must be committed and checked out does not apply, and no checkout step or permission was added (`contents: read` and `id-token: write` stay).

What you see after you re-pin:

- **Same-repository events work as before**: `issues`, `pull_request_target` (default branch, pull request from this repository), `schedule` and `workflow_dispatch`. The run now prints one notice naming the event, the ref and the trusted revision it used.
- **A pull request from a fork is refused under `pull_request_target`.** safo now gives a credential to a fork's pull request only when the Action input `allow-fork-pull-request-target` is `"true"`; this workflow does not pass it, so the sync job fails with a message naming the event, and that card is not added until the next scheduled reconcile. A repository that is itself a fork gets no credential either (`allow-fork-repository`). Neither switch is exposed here on purpose; ask in an issue if a caller needs one.
- **Any event not on safo's allow-list** (for example `pull_request` from a fork) is refused for the same reason.
- **Test.** `tests/test_project_sync_wrapper.py` pins the new commit and asserts, for every workflow, that a checkout precedes a safo step that passes `board-file` or `status-body-file`, with a negative case.

### Added: opt-in pull request title lint (issue #393, refs #358)

- **`pr-title-lint.yml`.** A reusable, read-only pull request title gate with a configurable Python regular expression,
  `max-length` and comma-separated `allow-prefixes`. The default accepts imperative-style titles from 8 to 120 characters,
  rejects a trailing period and accepts issue-reference endings. The event title reaches Python only through `PR_TITLE`, the
  pull request head is never checked out, no secret is used, and a non-pull-request call is a notice-only no-op.
- **Bounded matching.** `scripts/check_pr_title.py` checks the Unicode character count before matching and interrupts `re.fullmatch`
  after 0.25 seconds with the stdlib POSIX interval timer. Invalid or timed-out expressions produce a clear annotation, never a
  traceback. Annotations carry the title, broken rule, fix and character counts with workflow-command characters escaped.
- **Contract.** `tests/test_pr_title_lint.py` covers valid and invalid defaults, all three behavior inputs, prefix bypasses,
  overlong, shell-shaped, multiline and Unicode titles, invalid and catastrophic expressions, script identity and CI wiring.

### New: `wait-ci.sh --from-protection` and a fail-fast on a gate name that never reports (issue #378)

Five merge captains hit a 10-minute hang or gated on the wrong thing: the default gate is a bare `CI green`, `--require-check` only adds to it, and a nested name (`ci / CI green`, `gate / CI green`) needed `--context`, which replaces the default. Nothing existing changes unless a caller uses the new flag; the fail-fast changes only how a wait that could never end is reported.

- **`--from-protection`.** The gate is read from the default branch: its classic required status checks, then its active rulesets (the union, as GitHub enforces both), with app ids honored. It replaces the default gate, is mutually exclusive with `--context`, and `--require-check` still adds. No readable required check is exit 64 naming the branch.
- **Fail fast.** A requested name that has not reported while every run on the pinned head is complete and the list read identical on 3 polls over at least 60 s now ends with exit 2 (`result` `missing`) and names the missing context and the check names that did report, instead of waiting for the hung timer. A run still open, or a late workflow that starts within that window, is waited for as before. Every other exit code, the head pin, the mergeability read and the settle rule are unchanged.
- **`--help`.** The script prints its usage and options.

### Added: `repin.sh` finds the other copies of the old pin (issue #380)

Two callers failed their re-pin pull requests because a file outside the workflows held the old SHA: a test asserting `bash-ci.yml@<old> # v1.31.0`, and a script constant that a test compared with the workflow pin.

- **Report.** After the pins are rewritten, and in `status` and `apply --dry-run`, `scripts/repin.sh` searches the tracked files of the git checkout for each old full 40-hex SHA as a whole word and lists every hit outside the rewritten workflow refs as `path:line`. Binary files, symlinks, untracked files, a longer hex string that merely contains the SHA, and release-history files (`CHANGELOG*`, `HISTORY*`, `NEWS*`, `RELEASES*`, `RELEASE_NOTES*`) are never hits.
- **New exit code 11** (`apply` and `pr`): the pins were rewritten but copies remain, listed. `pr` still opens the workflow-only pull request and names the copies in its body. Every existing code keeps its meaning; `status` keeps 0, 10 and 3.
- **`--also-update-literals`** (`apply`, `pr`): rewrites those exact copies, and a `# vX.Y.Z` comment only where it directly follows the SHA (a closing quote may sit between), prints each rewrite, and with `pr` commits those files too. `--dry-run` prints the diff. A caller that already re-pinned has no old SHA left to search for, so pass the flag on the run that re-pins.
- **The scheduled workflow** inlines the new script and does not pass the flag: a caller with copies gets the workflow-only pull request and a failed step (exit 11) that names them.
- **File names are data.** Only names made of `A-Za-z0-9._/-` are listed, rewritten or put in a pull request body; any other name (a backtick, a backslash, a newline, a space, `$(...)`, a `;`) is skipped and only counted ("N file(s) with unsafe names skipped"), and that count alone makes the run exit 11. The file name reaches awk through `ENVIRON`, never `-v`, and sed gets only `-e` scripts and `--` before the file.
- **Tests.** `tests/test_repin.py` builds a git fixture with a workflow ref, a test asserting the old pin, a script constant, a CHANGELOG line (untouched), a history file, a binary file, a symlink, an untracked file and a longer hex string.

### Added: a GYST-owned fixture image for `fixture verify` and `fixture rescan` (issue #381, refs)

`fixture verify` and `fixture rescan` checked `ghcr.io/chiefgyk3d/star-daemon:latest`, a third-party moving tag, so a rebuild, rename or privacy change there turned this repository red (#285, #315). No caller input changes; this is this repository's own pipeline.

- **`fixture/gyst-fixture/`.** A five-line Dockerfile on `alpine:3.23` pinned by digest, one copied file (`VERSION`), non-root, no build-time network, no secret.
- **`.github/workflows/fixture-image.yml`.** On a manual run or a push to `main` that changes the image source, calls this repository's own `container-release.yml` (hadolint, Trivy, keyless cosign signature, SPDX SBOM attestation, SLSA provenance) to publish `ghcr.io/chiefgyk3d/gyst-fixture`, tagged `1.0.0`, `latest` and the commit, and its merge job's summary shows the digest. It sets `allowed-publish-events: push,workflow_dispatch` and `require-tag-ref: false` for this one image, guarded by `if: github.ref == 'refs/heads/main'`; the defaults of `container-release.yml` (push events, `vX.Y.Z` tag refs) are unchanged for every caller.
- **One pin file.** `fixture/gyst-fixture/DIGEST` holds `unpublished` or one `sha256:<64 hex>`. A new `fixture pin` job in `ci.yml` reads it and hands the two fixture jobs their image, source repository, signer identity regexp and test command; any other content fails the job. While it says `unpublished` (this change) both jobs keep checking star-daemon, so `main` does not depend on an image that does not exist yet. The follow-up change writes the digest, which switches them to `gyst-fixture@sha256:...`. `tests/test_fixture_image.py` pins the format, that the digest is written nowhere else, and the signer regexp.
- **After the first publish (owner, once).** The package GHCR creates is private ("When you first publish a package, the default visibility is private"), and `fixture verify` and `fixture rescan` pull anonymously, so it must be made public. VERIFIED against GitHub Docs on 2026-11-09 ("Working with the Container registry" and "Configuring a package's access control and visibility"): on the package's page, Package settings, "Danger Zone", "Change visibility", Public (the docs warn a public package cannot be made private again). VERIFIED against the REST reference for Packages (docs.github.com/en/rest/packages/packages, 2026-11-09): it lists, gets, deletes and restores packages and package versions and has no operation that sets visibility, so there is no API command to give. The lead confirms the result with `docker logout ghcr.io; docker pull ghcr.io/chiefgyk3d/gyst-fixture@sha256:<digest>` (INFERRED to work anonymously once public; not run, the image does not exist yet).

### Added: a failed Trivy image scan names what tripped it (issue #383)

A caller sees this after it re-pins; no input changes, no egress host is added and the scan's exit behavior is unchanged.

- **`Summarize a failed Trivy scan`.** A new step in both build jobs of `container-release.yml` (`python-docker-release.yml` forwards through it) runs when the scan step fails (`inputs.trivy && failure()`, 2 minutes at most, no network). From the SARIF the scan already wrote it prints the totals by severity and one row per rule id and file path with its count, secret rules first, at most 50 rows. It never prints the matched text, a message or a snippet; ids and paths are JSON-escaped and cut to 200 characters. It always exits 0, so it never changes pass or fail.
- **The site-packages hint.** When every secret hit is under a `site-packages` path it adds one line: set `skip-secret-scan-in-site-packages: true` on the call to skip secret rules there (CVE scanning stays on). The input stays opt-in and off by default.
- **Where it lives.** `scripts/trivy_sarif_summary.py` (stdlib only); its marked block is inlined byte for byte, held identical by `tests/test_trivy_sarif_summary.py`. `verify-published.yml` and `base-image-digest.yml` scan with their own Trivy binary and JSON output, not this scan, and are unchanged.

### New: `main-verify.yml`, a post-merge check that main has green required checks (issue #379)

On 2026-11-09 commit 52592bc, a Dependabot bump merged by the auto-merge token, landed on `main` with no workflow run at all: GitHub starts no run for a push made with the job token, so `main` can sit unverified. Nothing changes for a caller; this is this repository's own workflow.

- **`main-verify.yml`.** Runs on a push to `main`, every six hours and by hand. It reads the default branch head and the required checks on it (from the branch protection when the token can read it, else `FALLBACK_CONTEXTS`, `CI green`). Green: one line, nothing else. A required check red: the job fails and the annotation lists the red contexts with counts. None reported once the commit is 10 minutes old (and no `ci.yml` run for it is queued): `ci.yml` is dispatched on `main` by `workflow_dispatch`, which a job token may start, and the required checks are awaited for at most 25 minutes. Still nothing completed, or anything not green: the job fails. Three jobs, so `actions: write` is on the dispatch job alone; no secret; default branch only; every wait and request is bounded.
- **`scripts/verify_main.py`** (stdlib only) holds the logic; `tests/test_verify_main.py` runs it against a stubbed REST API and a fake clock.
- **Limits.** The push trigger is itself not created for a push made with the job token, so a bot-merged commit is caught by the six-hour schedule, up to six hours late. `ci.yml` must keep `workflow_dispatch` (it has it; a test pins that). Not shipped as a reusable workflow: it would need the script inlined and an input for the CI workflow's file name; another repository can copy the file and the script.

### Changed: the repository's own test job runs pytest in parallel (issue #306)

- **`ci.yml` `Test the workflows`.** `Run the tests` is now `pytest -q -n auto` (pytest-xdist, one worker per CPU). The step took 622 s of a 641 s job on the latest successful main run, and the last 15 successful runs of the job took 563 to 958 s. No test, assertion or check changed, the job name and `CI green` wiring are the same, and a caller sees nothing (this file is the repository's own CI, not a reusable workflow).
- **`requirements-dev.in` / `.txt`.** `pytest-xdist==3.8.0` (and its `execnet`) added; the lock was regenerated with `pip-compile --generate-hashes --strip-extras`, which also drops the `[extras]` brackets pip-compile now strips from two existing lines.
- **Guard.** `tests/test_workflows.py` fails if the step loses `-n auto` or the lock loses `pytest-xdist`.

### Changed: every job has a measured time cap (issue #247)

On 2026-10-30 fixture jobs finished in seconds and then sat idle for 20 to 35 minutes until a cap; each cost a re-run. A caller sees nothing until it re-pins, and nothing changes in a reusable workflow's inputs or defaults.

- **Fixture calls and self jobs.** `ci.yml`, `security-self.yml`, `wiki.yml` and `dependabot-auto-merge-self.yml` now pass each reusable workflow's `timeout-minutes` input (5, or 10 for the Python CI fixture and the security scan, from the last 30 green runs: p95 under 3 minutes everywhere). `actionlint`, `zizmor`, `fixture sbom`, the two action fixtures and `rescan fails when it should` drop to 5; `dast fails when it should` drops from 60 to 30. `Test the workflows` stays at 20. Every cap has a `# normal: ~N min` comment above it.
- **Not changed.** The reusable workflows' defaults (a caller's job can be much slower than the fixture) and the container builds' 60.
- **Test and page.** `tests/test_job_timeouts.py` fails a job with no cap, a cap above 90 minutes without a written reason, an `inputs.` expression that names no number input, and a caller that leaves a called workflow's default in place. [Job timeouts](docs/wiki/Job-timeouts.md) holds the measurements, what the logs of runs 41035462015 and 41065673856 show (the hang is after the last step, not in the harden-runner post step or the artifact upload) and the effect of the docs-only gating.

### New: fleet status report, `fleet-status.yml` and `scripts/fleet_status.py` (issue #382)

This repository's own workflow; nothing a caller pins changes.

- **One page of counts.** Weekly (Monday 06:37 UTC) and on demand, for the non-archived, non-fork repositories of the owner (more owners with `--owner`, repeated): the GYST pins in each repository's `.github/workflows` against the latest release (current, behind, unknown, none), open Dependabot alert counts by severity, whether the default branch is protected (classic protection or a ruleset) with the exact required check names, and the newest default-branch push result. A markdown table goes to the job summary and a JSON file to an artifact kept 30 days.
- **Counts only, REST only, standard library only.** No advisory text, package name or secret is read into the report. Every request has a timeout, a transient failure is retried twice, the rate-limit headers are respected, a request cap applies, a redirect is refused, and a rate limit stops the run with a message and no report instead of a partial table.
- **No new credential.** The job holds `contents: read` and the default job token only. What that token cannot read (alerts, protection, other private repositories) is `n/a` in the table, never a guess; run the script by hand with a wider token to fill it in.

### Fixed: tool installs survive a GitHub download outage (issue #372, refs)

On 2026-11-09 a GitHub incident timed out anonymous traffic (HTTP 504, curl exit 22) and every plain `curl -sSfL` tool install failed on its first try. A caller sees this after it re-pins; no input changes and no egress host is added.

- **`fetch_release`.** One helper (`scripts/fetch-release.sh`) now makes all 14 release downloads: gitleaks (`security.yml`), syft (`python-package-release.yml`), Trivy (`base-image-digest.yml`, `verify-published.yml`), hadolint (`container-release.yml`), shellcheck and shfmt (`bash-ci.yml`), OpenTofu (4 jobs), tflint and OPA (`tofu-ci.yml`) and arduino-cli (`arduino-ci.yml`). It sends the job token (passed to the step as `FETCH_RELEASE_TOKEN`), when the step has one, on `https://github.com/` URLs only (through a curl config on stdin: in no argument list, and `set -x` is switched off around it). Only the two jobs already kept in `block` hand it over (`python-package-release.yml` `build`, `tofu-ci.yml` `plan`); a job that follows `egress-policy-secretless` holds no token by design (EX-0001) and downloads anonymously with the same retries. It tries at most 5 times with exponential backoff and jitter (2, 4, 8, 16 s, up to half again), caps each try at 45 s and the whole call at 170 s. The pinned SHA-256 is mandatory and fatal: a missing, malformed or mismatched hash fails at once, is never retried and leaves no file. The existing cache check and the `sha256sum -c` after the download stay.
- **Inlined, held identical.** A reusable workflow cannot call a file of its own commit, so the marked block is copied into each step; `tests/test_fetch_release.py` holds every copy byte-identical to the script, runs the function against a fake curl (retry bounds, mandatory checksum, token never in argv or logs, even under `set -x`), and fails if any step curls a release URL outside the helper.
- **Not changed.** The `sigstore/cosign-installer` (3 steps), `aquasecurity/trivy-action` (3 steps) and `anchore/sbom-action` (1 step) steps download inside third-party actions and still do so; see issue #372.

### Fix: `repin.sh` could not read workflow inputs (issue #374)

- **`scripts/repin.sh`.** `apply` and `pr` read each called workflow's inputs through the contents API, and
  passed the ref with `gh api -f`, which makes gh send a POST; GitHub rejected it, so every caller exited 5 with
  "cannot read <workflow> at the old pin". The ref now rides in the query string (a GET). A genuine input drop still
  exits 5.

### Changed: the egress steps lose the `(EX-0001)` suffix (issue #311)

- **Step names.** `Egress canary (EX-0001)` is now `Egress canary` and `Validate the egress policy inputs (EX-0001)` is now
  `Validate the egress policy inputs`, in every reusable workflow and in the `egress-canary` and `egress-policy-check`
  composite actions. The canary's error and step-summary text no longer name EX-0001. Behavior, the script and the
  `egress-policy-secretless` input are unchanged. A caller that matches the old step name, such as a merge watcher or a branch
  rule that keys on it, must update to the new name. The closed exception record stays.

### Hardening: credential scope of `repin.yml` (issue #370)

- **`repin.yml`.** The Doppler fetch no longer injects secrets into the job environment (`inject-env-vars: false`); the
  App key now reaches only the token step, through the fetch step's masked outputs. The job's harden-runner also sets
  `disable-sudo: true`. No input, secret or permission changes.

### New: opt-in `token-drift.yml` (issue #342)

A new reusable workflow. Nothing existing changes: a caller sees it only by adding a job that calls it, after it re-pins.

- **`token-drift.yml`.** For a file vendored from another repository whose upstream moves (two sites sharing brand tokens).
  It reads the lock file `vendored-drift.yml` reads (`vendored`, `sha256`, `source.repo/path/commit`) and fails when the
  lock is malformed or disagrees with the optional `vendored-path`, `source-repo` or `source-path` inputs, when the vendored
  file is not a regular file inside the repository or its SHA-256 differs from the pin, and, with `check-live`, when the
  source repository's file differs from the pin. The live check resolves `source-ref` (default branch when empty) to one
  commit through `api.github.com`, fetches the file at exactly that commit and compares file hashes; the message names the
  file, the commit and both hashes. The source must be public; the read-only job token goes to `api.github.com` only, a
  redirect is refused and at most 16 MiB is read. Default egress `api.github.com:443 github.com:443`. `contents: read`, no
  secret, inputs through the environment. `advisory` (default false) turns drift into a warning and the `drifted` output, for
  the planted fixtures. Script: `scripts/check_token_drift.py`, inlined byte for byte and held identical by
  `tests/test_token_drift.py`.
- `ci.yml` calls it on `fixture/token-drift/` (a pin, a live check against this repository's `LICENSE`, two planted drifts) and
  a `token drift control` job fails unless both planted jobs reported drift. All are in the `CI green` gate.

## v1.34.0 (2026-11-09)

### Changed: harden the CI green gate and the docs-only classification (issues #307, #325)

Only this repository's own CI changes. The aggregate `CI green` job now reads its gate code from the base commit on a pull request
instead of the pull request itself, and the docs-only list is by file type with shell files on the never-skip list. Tests pin both.

### Changed: concurrency on the self-callers, and the auto-merge actor gate (issue #313)

Only this repository's own workflows change. `security-self.yml` cancels a superseded pull request run (a push to main and the
weekly schedule run to the end). `wiki.yml` serializes publishes on a group that is not the literal `wiki` (the reusable
publish job holds that one) and never cancels one. `dependabot-auto-merge-self.yml` has one run per pull request and its job
carries the same actor `if:` as the reusable workflow. GitHub still lists a skipped run of that workflow on every pull request:
a `pull_request` trigger cannot filter on who opened it, so that entry cannot be removed, and a test pins what can be done.

### Changed: this repository's `dast-live` and `rescan-live` run when related files change, and nightly (issue #308)

Only this repository's own CI changes. The two live jobs (the real ZAP image, about 450 seconds, and the real Trivy) are gated
by the `changes` job from the entry below: they are left out of a pull request that changes only docs, the changelog or tests
they do not read. `tests/test_dast.py`, `tests/test_verify_published.py`, `tests/test_sbom.py` (run by `fixture-sbom`, which also reads
`README.md`, so that is not on the docs-only list), `tests/test_workflows.py` (which `test_dast.py`
imports) and `tests/fixtures/**` are on the classifier's `never-skip-patterns`, so a change to any of them runs the live jobs
even beside docs. `ci.yml` gains a nightly `schedule` (every day, default branch); the classifier is `false` for anything but a
pull request, so the nightly run is the whole run, live jobs included. A test fails if any job opts out of the schedule, and another fails if any path a gated job reads or runs would alone be docs only.

### Changed: this repository's `ci.yml` skips jobs a docs-only change cannot affect (issue #307)

Only this repository's own CI changes; no reusable workflow and no input a caller uses.

- A new `changes` job runs the `classify-changes` action over `docs/**`, `tests/**` and `CHANGELOG.md`. Every fixture job (all but
  `actionlint`, `zizmor`, the test suite and `CI green`) now needs it and is left out on a pull request that changes only
  those paths. Anything else (a path under `.github/`, `scripts/`, `fixture/`, a requirements file), a push, a schedule, a
  manual run, a moved head and any doubt is `docs-only=false` and runs everything, as before.
- `CI green` is now the `ci-gate` action instead of an inline `grep` for `failure|cancelled`. A skipped job used to count as a
  pass whatever the reason; now it counts only when `changes` succeeded with `docs-only=true`, or (for the jobs that already
  skipped on a fork's pull request) when the run is a fork's pull request. Any other skip, a failure, a cancellation or a job
  dropped from `needs` fails.
- `ci-gate` (action and `scripts/ci_gate.py`) gained two optional inputs, `fork-skippable-jobs` and `fork-pull-request`. Unset,
  it behaves exactly as before.
- `tests/test_path_aware_gating.py` holds the gated jobs, the gate's `skippable-jobs`, `required-jobs` and the fork list
  together.

### New: `scripts/repin.sh` and `examples/dependabot-gyst.yml` (issue #310)

Tooling only: no workflow changes, so a caller sees nothing after it re-pins. `scripts/repin.sh status|apply|pr` moves a
repository's `uses: ChiefGyk3D/git-your-ship-together/...@<sha> # vX.Y.Z` pins to a release, changing only the SHA and the
version comment (checked before anything is written), refusing a non-canonical reference or a downgrade, and, in `pr` mode, opening
one pull request on `repin/gyst-<tag>` without merging. `examples/dependabot-gyst.yml` is a `dependabot.yml` template with a group
for GYST references and a 2-day cooldown. See the [repin wiki page](docs/wiki/Script-repin.md).

### Added: `wait-ci` ends early on a merge conflict, exit 7 (issue #352)

With `--pr`, `scripts/wait-ci.sh` (and the `wait-ci` action) now reads the pull request's `mergeable` and `mergeable_state` on every
poll and again at the re-read after green. `mergeable: false` or state `dirty` ends the wait at once with the new exit code `7`
(`result` is `conflict`), naming the base branch and its head SHA, instead of waiting out the timeout or failing at merge time.
`mergeable: null` (GitHub still computing) is unknown and re-polled; `behind` is a printed note, not a failure. No existing exit code or
green criterion changes, and a conflicting pull request is never reported green or merged. Without `--pr` nothing changes.
Tests: `tests/test_wait_ci.py`.

### New: opt-in `pin-comments.yml` (issue #318)

Checks that the `# vX.Y.Z` comment on every SHA-pinned `uses:` line (workflows and composite actions) names the commit it is
pinned to: the comment must exist, the tag must exist, and it must resolve to the pin. Until now only zizmor's
`ref-version-mismatch` checked this, and only for callers that run zizmor. A lookup that cannot be completed is `UNVERIFIED` and
fails the job (input `unverified: warn` prints it and passes); lookups are bounded (10 s each, 200 and 120 s in all). Read-only;
a caller that sets nothing sees no change. This repository's own CI now runs it. Script: `scripts/check_pin_comments.py`.

### Breaking: `security.yml` no longer supports Python 3.10 (issues #347, #314)

The pip-audit and Semgrep hash locks now cover CPython 3.11 through 3.14 (they covered 3.10 through 3.14). 3.10 reached end of life on 2026-10-01
and no fixed `filelock` exists for it. Locked bumps: `filelock` 4.2.7 to 4.2.9 (the 3.10-only pins are gone), `platformdirs` 4.14.3 to 4.14.5, `py-serializable` 2.1.0 to 2.2.0.
**A caller whose `security` job passes `python-version: "3.10"` must change it** (the default `3.13` is unaffected); on 3.10 the install now fails, since the locked wheels no longer resolve.
The 3.10 grace entry in `.github/python-support.json` is deleted. The weekly audit (`audit.yml`) now runs `scripts/python_support.py`, so a listed version past its security end
or a lapsed grace entry turns it red.

### New: `python-ci.yml` `pr-python-versions` (issue #309)

Opt-in, default empty: a caller that sets nothing sees no change after it re-pins, and the `test` matrix is `python-versions` on every event.
Set to a JSON array such as `'["3.11", "3.15"]'` (the oldest and the newest), the `test` matrix on `pull_request` events is that list; push, schedule and dispatch still run the full `python-versions`, so a caller wanting the full matrix weekly adds a `schedule` trigger.
A new step in each `test` leg fails the job when the value is not a non-empty JSON array of distinct strings, names a version not in `python-versions`, or (with `coverage-threshold` set, on a pull request) leaves out `coverage-python-version`, since no leg would then check the threshold.
`CI green` is unchanged: it still needs `test` and fails on a failed leg. A caller whose branch protection requires individual `Test (Python X, runner)` checks must require only the legs the pull request matrix keeps; requiring `CI green` avoids that.

### Changed: `container-release.yml` refusal notice names only the inputs that apply (issue #329)

When `push: true` is refused, the warning annotation and job summary now follow the failed predicate instead of always naming both inputs: a pull-request event says no input can enable publishing; an event outside the allow-list names `allowed-publish-events`; a ref that is not a release tag names `require-tag-ref: false`; both failing names both. Message text only: the publish decision, outputs and inputs are unchanged.

### Fixed: the `ci-gate` composite action could not be loaded by a runner (issue #331)

**The `.github/actions/ci-gate` composite action in v1.32.0 and v1.33.0 is unusable.** (It is not the reusable workflow
`ci-gate.yml`, which is unaffected.) A job that used the action failed in Set up job with `Unrecognized named-value:
needs` (`TemplateValidationException`, `action.yml` line 12). The cause was the `needs` input's description, which quoted
`${{ toJSON(needs) }}`: a runner evaluates expressions in an action's metadata when it loads the manifest, and the `needs`
context does not exist there. Both tags stay as published. **Use v1.33.1.** Callers that already pass `needs` as an
input (`needs: ${{ toJSON(needs) }}` in their own `with:`) change nothing but the pin; the input name and its meaning are the
same. The input has no default, and the action now fails with a plain message when it is empty, not JSON, or not a non-empty
JSON object.

`classify-changes` was checked for the same mistake and has none.

How it is kept from happening again: `tests/test_action_manifests.py` refuses an unavailable context in any expression of any
action manifest (and any expression in a description), and GYST's own `CI green` now needs two jobs that run the local
`ci-gate` and `classify-changes` actions on a real runner. The cases that must fail (a failed job, an unnamed skip, a missing
input) stay in `tests/test_docs_only_fast_path.py`, against the script the action calls.

### Changed: `security.yml` says which `.gitleaksignore` entries cannot match a pull request's tree scan (issue #336)

No scan argument, ignore file, default or exit code changes: a caller that re-pins sees the same findings as before and one new
step, `Report commit-bound .gitleaksignore entries`. Since v1.29.0 (`gitleaks-scope: pr-commits`) a pull request also gets a
tree scan, and a tree scan can only match the path-and-rule form of an ignore entry (`file:rule:line`), never the commit-bound
form gitleaks writes for a history finding (`commit:file:rule:line`). A caller whose `.gitleaksignore` holds commit-bound
entries therefore sees reviewed findings fail the pull request again, and a rebase or squash orphans them in the history scan
too. The new step runs on a pull request with `pr-commits` and, when the base commit's `.gitleaksignore` holds such entries,
writes a warning and a step summary naming each by line number, file and rule id (at most 50; never a commit, never a matched
value). It never fails the job and never rewrites an entry.
Migration, pick one: drop the commit id from the entry (`file:rule:line`, also survives a rebase or squash); allowlist the path
and rule in `.gitleaks.toml` with a reason (read from the base commit on a pull request); or set `gitleaks-scope: all-refs`.
README has the details under "Migrating `.gitleaksignore` entries".

### Changed: the documented security-only caller carries a `CI green` gate (issue #337)

The README `Security` caller example now ends in a `gate` job that calls `ci-gate.yml` over `security` (`if: always()`,
`permissions: {}`), so a repository whose only GYST caller is `security.yml` produces a check, `gate / CI green`, that branch
protection can require. `scripts/audit_baseline.py` now also derives `<job> / CI green` from a job that calls `ci-gate.yml`, so
a caller that already uses `ci-gate.yml` is expected to require that check too (before, only `*-ci.yml` calls counted). Nothing
in `security.yml` changes; adding the job and requiring the check is the caller's step, and a protection write on a repository
is a separate approval.

### New: `container-release.yml` `skip-secret-scan-in-site-packages` (issue #327)

Opt-in, default `false`: a caller that sets nothing sees no change after it re-pins, and the Trivy step is byte for byte what it was.
Set to `true`, Trivy **secret** findings are suppressed (all secret rules; Trivy still reads the files) for files in installed Python packages under a short fixed list of image roots (`usr/lib`, `usr/lib64`, `usr/local/lib`, `usr/local/lib64` and `opt/venv/lib`, each followed by `pythonX.Y/site-packages/` (numeric version), anchored at the image root),
through one `allow-rules` path entry in a generated `trivy-secret.yaml` passed as `TRIVY_SECRET_CONFIG`. The vulnerability scan, `trivy-severity`,
`trivy-ignore-unfixed` and `trivy-exit-code` are unchanged, and every other path is still scanned. A genuine secret shipped by a
dependency under those roots will **not** be detected (a supply-chain tradeoff).
Fork pull requests: a caller that passes this input on `pull_request` events lets an untrusted pull request's image weaken only its own secret detection; publishing is already gated off for pull requests.
Why: a package's docstring text can match a secret rule when nothing is a credential; the installed `anthropic` SDK trips
`gcp-service-account` (11 CRITICAL findings on Boon-Tube-Daemon's image, no fixed version). Source: Trivy secret scanning docs, "Allow Rules".

### New: `repin.yml`, scheduled pin-only re-pin (issue #334)

Opt-in, new file: a caller sees nothing until it adds a job that calls it. It runs `scripts/repin.sh` (inlined byte for byte) on
the caller's schedule and, when the caller's pins of these workflows are behind the latest release, opens ONE pull request that
changes the pin SHA and the `# vX.Y.Z` comment and nothing else. It never merges, and it stops without a pull request, naming
them, when the release drops or retypes an input the caller sets or adds a required input it does not set. `repin.sh` gains
that input check (exit 5, `--allow-input-changes` to override). Opening the pull request takes a GitHub App token limited to the
calling repository (Contents, Pull requests, Workflows: write); the job's own token stays `contents: read`, and with no App the
run only reports. The App's private key is never a GitHub secret: it is fetched at run time over the job's OIDC
identity (the secret `REPIN_APP_PRIVATE_KEY`, the same steps as `project-sync.yml`), so the caller grants `id-token: write`.
Inputs: `client-id`, `dry-run`, `doppler-project`, `doppler-config`, `doppler-identity-id`, `doppler-trusted-refs-only`, the egress
trio (the default allow-list adds `api.doppler.com:443`), `timeout-minutes`; secret: `DOPPLER_TOKEN` (optional fallback, leave unset).

### Fixed: sign and attest before the release tags move (issue #286)

Callers pick this up when they re-pin. **Security-sensitive release path.** Also hardens concurrency, ordering and input handling of tag promotion.

- **`container-release.yml`: the release tags move last.** A Rekor 409 on `cosign sign` used to fail the job after the index was already published under `latest` and the other tags, leaving a published image with no SBOM or provenance. The merge job now stages the index in each registry under a tag of the run (`stage-<sha>-<run id>-<attempt>`) and writes no release tag there. It signs, attests the SBOM, records provenance and verifies the signature and the SBOM attestation of that digest in every registry. Only then does the new "Publish the release tags" step write `latest`, the branch, semver and `sha-` tags. If an earlier step fails, no release tag is written and the staged tags stay. This replaces the previous promotion inside the index step and the two "Re-check the final tags" steps.
- **The tag step is bounded, not atomic.** A registry cannot write several tags in one step, so the step cannot promise that all tags move or none. Before writing anything it checks that the staged index reads back at its digest in each registry and records the digest every release tag holds now (a not-found reply means the tag is new; any other read failure stops the step with nothing moved). It writes one tag at a time, `sha-` tags first and `latest` last, each from its own registry, reads each back, and reads every tag again after the last write. Every registry call is retried up to 4 attempts in all, waiting 5, 10 and 20 seconds, only for HTTP 408, 425, 429, any 5xx or a timeout or reset; a write that returns an error is judged by reading the tag back.
- **The restore is best effort and never overwrites another writer.** On a failure a tag is written back to its previous digest only while it still holds the digest this run wrote. A tag that holds any other digest is left alone, and the step fails with a "rollback failed" error naming the tag, the digest it holds, the digest this run promoted and the recorded previous digest. A restore needs the previous manifest to still exist, and the previous digest is whatever the tag held: this workflow does not verify it again. A tag that did not exist before cannot be deleted, so it may remain on the new digest; the step names it. If a restore is refused or fails, the step fails and names every tag and digest left behind. The step does not stop another writer with registry access.
- **A Rekor 409 `equivalent entry already exists` counts as success only after `cosign verify` (`verify-attestation` for the SBOM) of that digest passes** with the signer identity, the OIDC issuer, the calling repository and the commit of the run. Any other error fails at once. Transient errors (HTTP 408, 425, 429 and every 5xx, timeouts, resets) are retried 4 times in all, waiting 5, 10 and 20 seconds.
- **New input `signer-identity-regexp`**, strictly validated in the plan job, before any build leg pushes (literal characters and escaped dots only, ending in `@`) and again in `merge`. A caller needs no change; a fork of this repository sets its own. `python-docker-release.yml` forwards it.
- **New input `allow-unsigned-publish`** (default `false`). A run that would publish with `sign`, `sbom` or `provenance` off now fails in the plan job unless this is `true`; a run that does not publish is unaffected. A caller that publishes unsigned on purpose sets it.
- **Publishes to one destination are serialized, whatever the ref, and a release only moves the mutable tags when it is the newest.** The merge job's concurrency group is keyed on the GHCR image (Docker Hub on or off), never on the ref, and a running publish is never cancelled midway. GitHub keeps one pending run per group, so a pending run is replaced by a newer pending run for the same image; re-run the replaced one. On a branch ref the tag step reads the branch head first: a run whose commit is no longer the head writes only its `sha-` tags and warns; an unreadable head fails the job. On a `vMAJOR.MINOR.PATCH` tag ref it lists the repository's `v*` tags through the API (`contents: read`, already held) and compares SemVer 2.0.0 precedence (a stable release against stable releases only): if a newer release exists it writes only its version tag and the `sha-` tags and leaves `latest`, the major and minor tags alone, with a notice, so a backport such as `v1.9.1` after `v2.0.0` does not move `1.9` or `1`. A tag ref that is not a SemVer release has no order, so it writes only its own tag name and the `sha-` tags. If the tag list cannot be read, nothing moves.
- **Harden concurrency/ordering of tag promotion and rollback.** Covers the publish queue, the newest-ref check and the restore step of the tag step.
- **Not changed:** per-registry signing and the job's outputs (`digest`, `image`), the publish allow-list, and the digest hand-off between the build and merge jobs. The final verify does not re-check the GitHub provenance attestation. The default `signer-identity-regexp` names this repository's `container-release.yml`; it is unverified against a released image's certificate.
- **Guard.** `tests/test_container_release_publish.py` runs the step scripts with stub `cosign` and a fake registry: tag order, release order across refs, retries, failure on the first and on a later tag, a tag landing on the wrong digest, a rollback that does not overwrite another writer, every 5xx status, and the Rekor conflict path.

## v1.33.0 (2026-11-08)

### New: `parallel-ci.yml` and `ci-gate.yml` (issue #330)

Two new reusable workflows. Nothing existing changes: a caller sees them only by adding a job that calls one, after it
re-pins.

- **`parallel-ci.yml`.** One build, then caller-supplied checks as separate jobs that share it, ending in one `CI green`
  gate. A caller passes `build-command`, `build-output-path` and a `jobs` JSON list (`name`, `command`, `timeout`, `areas`,
  `pip-cache`, `tools`, `build`); the build is uploaded once as a one-day artifact named with the run attempt, and each check
  leg downloads it. `areas` path rules (plain `git diff --no-renames --name-only`) skip the checks a change cannot affect and
  **fail closed**: a push, a schedule, a manual run, an empty or unreadable diff, an unmatched path and an odd byte in a name
  all run everything. The gate fails on any failed, cancelled or unexplained-skipped job; the only skip it accepts is the
  whole `checks` job when the path rules selected nothing. Pip and tool-download caches are keyed on pin files the caller names
  and are used only under `block`. Tool setup runs in the same shell as the command that needs it; nothing is written to
  `$GITHUB_PATH` or `$GITHUB_ENV`. Every input is validated and reaches a script through the environment. Every job holds
  `contents: read` and no secret. No `continue-on-error`. Scripts: `scripts/parallel_ci_plan.py`, `scripts/parallel_ci_gate.py`.
- **`ci-gate.yml`.** The gate on its own, for a caller that runs several workflows side by side: `CI green` over a
  `needs-json` it is handed, with `deliberate-skips` as the only excuse for a skip. No token.
- Both run against `fixture/` in `ci.yml` and are in the `CI green` gate. `tests/test_egress_canary.py`'s expression
  evaluator learned the two forms the new cache conditions use (a non-empty `needs` output, a matrix flag); the rule it pins
  (no cache in an audit job) is unchanged.

## v1.32.0 (2026-11-08)

### New: opt-in CI speed-ups, `test-matrix`, `xdist` and the docs-only fast path (issue #331)

All opt-in; a caller that sets nothing sees no change after it re-pins (re-pinning downstream repositories is separate work).
The one visible difference for a `tofu-ci.yml` caller with `test: true` is an extra small job, `test directories`, that lists
the legs; the `test` job keeps its name.

- **`tofu-ci.yml` `test-matrix`** (default `false`). With `test`, `tofu test` runs as one job per directory (`fail-fast: false`)
  instead of every directory in turn. `ci-green` still reports one result and now treats a skipped `test` or `test-dirs` as a
  failure when `test` was asked for; a failed or cancelled leg already made `test` fail or cancel.
- **`python-ci.yml` `xdist`, `xdist-workers`** (default off, `auto`). Installs `pytest-xdist` 3.8.0 and `execnet` from a hash lock (`--require-hashes`, no version input) and sets
  `PYTEST_ADDOPTS=-n <workers>` for the `test-command` step only, so a command that chains scripts before pytest is unchanged.
- **`.github/actions/classify-changes` and `.github/actions/ci-gate`.** A pull request that changes only the caller's docs-only
  paths leaves a named job out on purpose, and the caller's `CI green` counts that skip as a pass and every other skip as a
  failure. The changed files come from the API and anything unconfirmed runs the job. Rules and threat notes:
  [Docs-only fast path and parallel CI](docs/wiki/Docs-only-fast-path.md). Scripts: `scripts/classify_changes.py`,
  `scripts/ci_gate.py`. Issue #330's static-site workflow should call the same actions.

## v1.31.0 (2026-11-07)

### Changed (BREAKING default for publishing callers): `container-release.yml` publishes only from a SemVer tag push (issues #325, #327, pull request #328)

Callers pick this up when they re-pin (callers pin a commit; re-pinning downstream repositories is separate work).

- **Breaking default.** With `push: true`, `container-release.yml` now publishes only for a push of a `vMAJOR.MINOR.PATCH` tag
  (SemVer 2.0.0 pre-release and build parts allowed). Any other run with `push: true` builds and scans only, prints a
  `publish skipped` warning annotation and writes a job summary naming the reason and the inputs to set.
- **New inputs.** `allowed-publish-events` (default `push`; `*` or a comma-separated list of lowercase event names, no spaces;
  validated) and `require-tag-ref` (default `true`).
- **What a caller must do.** A caller that publishes from main, a schedule or a manual run adds
  `allowed-publish-events: push,schedule,workflow_dispatch` and `require-tag-ref: false`. Without them its next run on those
  events builds and scans but does not publish. A caller that publishes only from tag pushes changes nothing.
- **Build split.** The build is split into `build` (publishing; `packages: write`) and `build-local` (no publish permission).
- **Per-registry indexes.** Each registry gets its own multi-platform index, built from digests that are verified first.
- **Strict `platforms`.** The list is validated as written and a repeated platform is refused. The tag check uses the SemVer
  2.0.0 grammar, so `v1`, `v1.2` and `vnot-a-release` do not publish.

### Changed: release workflows are stricter about publishing and assets (issues #325, #327, pull request #326)

Applies to `artifact-release.yml` and `python-package-release.yml` (and the `python-docker-release.yml` name that forwards to
them). Callers pick this up when they re-pin.

- **Publish allow-list.** Publishing runs only for an event named in `allowed-publish-events` (default `push`) on a
  `refs/tags/v<semver>` ref. A caller triggered by `release: published`, such as `hypeman` calling
  `python-package-release.yml`, must set `allowed-publish-events: push,release`.
- **Asset naming policy.** Every local file name must be ASCII letters, digits, `.`, `_` and `-`, starting and ending with a
  letter or digit; checked before any release call. A build that produces another name (spaces, `+`, non-ASCII, a leading or
  trailing `_` or `-`) must rename the file in its `build-command` before re-pinning.
- **Hidden files refused.** Names beginning with `.` in the staging directory are rejected, no longer skipped.
- **Case collisions refused.** Names that differ only in letter case are refused (a conservative policy).
- **Prerelease tags create prereleases.** A new release for a SemVer prerelease tag (for example `v1.2.3-rc.1`) is created with
  `--prerelease`. Earlier versions never set the flag.
- **Existing release must match.** An existing release must carry the `prerelease` flag its tag implies, hold only assets that
  are absent or identical by sha256, and hold exactly this build's files after the upload, or the run fails and the version is
  burned. A draft release for the tag fails the run until it is published or deleted.
- **Asset listing.** Read through the paginated listing, validated before use; every remote asset must be `uploaded` and no
  name may repeat.

## v1.30.0 (2026-11-06)

### New: opt-in `vendored-drift.yml` and `base-image-digest.yml` (issue #296)

Two new reusable workflows. Both are opt-in and existing callers are unchanged: a caller sees them only after it re-pins
(re-pinning downstream repositories is separate work) and adds a job that calls one.

- **`vendored-drift.yml`.** For a file vendored from another repository. Each lock file (path, source repository, commit,
  SHA-256) must match the vendored file's hash, and an optional generator run with `--check` must agree. No lock file is a
  failure. Read-only, no secret. Script: `scripts/check_vendored_drift.py`.
- **`base-image-digest.yml`.** Scheduled check of `FROM image:tag@sha256:...` pins: resolves today's digest of each tag and
  fails when the pinned digest has a fixable HIGH or CRITICAL finding that the current digest does not (the class that failed
  the Reach Around v0.2.1 release scan at tag time). `exit-code: "0"` reports in the job summary only. Read-only, no secret,
  no issue write. Script: `scripts/base_image_digest.py`.
- Both run against `fixture/` in `ci.yml` and are in the `CI green` gate.

## v1.29.0 (2026-11-05)

### New: `gitleaks-hash-manifest-paths` input in `security.yml` (issue #290)

Callers pick this up when they re-pin (re-pinning downstream repositories is separate work). The default is empty, so a
caller that sets nothing sees no change.

- **The false positive.** The default rule `discord-api-token` flags a SHA-256 on a line keyed `discord` (the hash of a
  `discord.svg` in an asset manifest; seen 2026-11-05 in a static-site repository).
- **New input.** Newline-separated repository-relative paths of hash manifests. For exactly those files the job allows a
  finding of `discord-api-token` whose value is exactly 64 lowercase hex characters (`condition = "AND"` over rule, value and
  path; each path anchored at both ends, no globs). Any other rule, path or value is still reported, in the history scan and
  the tree scan.
- **A pull request still cannot allowlist itself.** The allowlist is an overlay that `extend`s the configuration the scan
  uses: on a pull request the base commit's `.gitleaks.toml` (or the scanner defaults), on other events the checked-out one.
  The list is the caller's workflow input.
- **Fails closed.** A line with a glob, space, quote, `..`, an absolute path or any character outside letters, digits,
  `_ . - /`, or more than 100 paths, fails the gitleaks job; the error never echoes the value.
- **Canary** runs with the overlay in its arguments: the planted key must still be caught.

### Changed: `gitleaks-scope` now defaults to `pr-commits` (issue #260)

Callers pick this up when they re-pin (callers pin a commit; re-pinning downstream repositories is separate work).

- **The default flips from `all-refs` to `pr-commits`.** A `pull_request` run now scans only the pull request's commits
  (`base..head`) plus the checked-out tree, so a key-shaped fixture on an unmerged branch no longer turns every other pull
  request red. A push (the default branch included), a schedule, a `workflow_dispatch` and every other event still scan the
  full history, so nothing entering the default branch is scanned less.
- **Opt back in** with `gitleaks-scope: all-refs` on the workflow call to keep the old every-ref scan on pull requests.
- **Unchanged:** the accepted values (`pr-commits`, `all-refs`; anything else fails the job), the base-commit configuration
  on a pull request, the canary, and the residuals listed under the `gitleaks-scope` entry below.

## v1.28.1 (2026-11-02)

### Fixed: workflow lint under `block` could not install pyflakes (issue #282)

Callers pick this up when they re-pin.

- **`tofu-ci.yml` and `arduino-ci.yml`** now allow exactly `pypi.org:443` and `files.pythonhosted.org:443` in the `allowed-endpoints` default. `raven-actions/actionlint` runs `pipx install pyflakes` when pyflakes is missing, and since v1.28.0 the secretless `workflow-lint` job runs `block`, which dropped the connection (`domain not allowed: pypi.org`) and failed the job after about 90 seconds. `python-ci.yml` and `bash-ci.yml` already had both hosts.
- **Callers need no change.** A tofu-ci caller that added `pypi.org:443 files.pythonhosted.org:443` to `extra-allowed-endpoints` for this can remove them. No job went back to `audit`, and no wildcard was added.
- **Guard.** `tests/test_workflows.py` fails if any reusable workflow that runs actionlint lacks the two hosts in its default.
- **`python-ci.yml` and `bash-ci.yml` `distro-allowed-endpoints`** gain `docker-images-prod.s3.dualstack.us-east-1.amazonaws.com:443`. The distro image pull (`docker run debian:13`) failed in hammunition-bunker PR 54 with `domain not allowed` for that host and then an i/o timeout on the layer download; the job was already `block` before v1.28.0. No wildcard. Docker's allowlist page (docs.docker.com/desktop/setup/allow-list/, modified 2026-09-29) lists `registry-1.docker.io`, `auth.docker.io` and `production.cloudfront.docker.com` (already present) but not this S3 host, so it rests on the measured log. A caller that added it to `extra-allowed-endpoints` can remove it.

## v1.28.0 (2026-11-02)

### Changed: secretless jobs run harden-runner `block` by default again (issue #278, security exception EX-0001 closed)

Callers pick this up when they re-pin.

- **`egress-policy-secretless` now defaults to `block`** (it was `audit` since 2026-10-24) in every reusable workflow that has the input: `agent-scan`, `arduino-ci`, `bash-ci`, `container-release`, `dast`, `python-ci`, `python-docker-release`, `python-fuzz`, `python-package-release`, `security`, `threat-model`, `tofu-ci` and `verify-published`. A caller that re-pins and sets nothing now runs its secretless jobs under the `block` allow-list, the same list that `egress-policy` uses. `distro-egress-policy` and `semgrep-egress-policy` already defaulted to `block` and are unchanged; `egress-policy` keeps its own defaults.
- **The pip, buildx and Arduino-package caches come back** in those jobs. The cache gates follow each job's effective policy, so they are on under `block` and off only for a caller that opts into `audit`.
- **Opt-out input.** The input stays. A caller that hits the westus2 symptom again sets `egress-policy-secretless: audit` on the workflow call. The exact-string policy check, the `github-hosted` runtime control and the fail-fast egress canary are unchanged.
- **Check allow-lists.** A caller whose secretless jobs reached a host that only the `audit` default let through (a private mirror, an installer its code pulls) needs it in `extra-allowed-endpoints`; a blocked connection shows in the job log as `domain not allowed: <host>`.

### Closed: security exception EX-0001 (westus2 harden-runner `block`)

- **Status is closed on 2026-11-02**, by the maintainer's decision, before the 2026-11-07 expiry. The record keeps its history and gains a "Closure" section.
- **Evidence.** A 600-job experiment on harden-runner v2.22.3 (the version pinned since v1.27.0; 150 jobs per arm over 3 runs): `block` passed 15 of 15 westus2 jobs and 135 of 135 on other regions; the control, `block` on v2.22.2, passed 137 of 137 on other regions and failed 13 of 13 on westus2, every one hung to the 10-minute timeout. Audit v2.22.3 and the no-tool arm passed. Runs: [41490712453](https://github.com/ChiefGyk3D/git-your-ship-together/actions/runs/41490712453), [41493344115](https://github.com/ChiefGyk3D/git-your-ship-together/actions/runs/41493344115), [41496006377](https://github.com/ChiefGyk3D/git-your-ship-together/actions/runs/41496006377).
- **Caveats.** The root cause is not shown, only the symptom is gone with v2.22.3. Two control arms hit westus2 only 5 and 8 times.
- This repository's own `ci.yml` jobs that call harden-runner directly stay `audit` (they were `audit` before the exception, with no measured allow-list), so their pip caches stay off.

### Changed: syft 1.56.0

- **syft 1.55.0 to 1.56.0** in `python-package-release.yml` (`syft-version` and `syft-sha256` defaults). The SHA-256 is the vendor checksums file's entry for the linux_amd64 tarball, and matches `sha256sum` of the downloaded asset. A caller that pins its own `syft-version` is unchanged.

## v1.27.0 (2026-11-02)

### Changed: pinned actions and tools bumped (issue #270, pull requests #271 and #273, release #274)

Callers pick these up when they re-pin.

- **harden-runner v2.22.3.** Fixes GitHub's DNS resolver and outbound proxy blocking connections that the allow-list permits, in `block` mode.
- **Actions:** setup-python 7.1.0, zizmor-action 0.8.0, docker/login-action 4.7.0, codeql-action 4.39.1.
- **Tools** (each checked against the vendor checksums): OpenTofu 1.13.2, tflint 0.65.0, OPA 1.22.0, Trivy 0.76.1, syft 1.55.0.
- **semgrep 1.183.0** in the `security.yml` scan, so callers get the new rules and fixes on re-pin. **mypy 2.4.1** in this repository's own `ci.yml` only; no caller sees it.
- **ruff default 0.17.3.** The `lint-install-command` default pins ruff 0.17.3, so a caller on the default now lints with 0.17.3. A caller that pins its own ruff is unchanged.

### New: `gitleaks-scope` input in `security.yml` (issue #260)

- **New input `gitleaks-scope`**, exactly `all-refs` (the default; behavior unchanged for every caller) or `pr-commits`.
  Before, the secret scan read every ref in the clone, so one key-shaped fixture on an unmerged branch turned the scan red on
  every other pull request in the repository.
- **With `pr-commits`**, a `pull_request` run scans the commits of the pull request (`base..head`) plus the checked-out tree.
  A push (the default branch included), a schedule, a `workflow_dispatch` and any other event scan every ref whatever the
  input says. The clone stays at full depth so both ends of the range are present.
- **Fails closed.** Any other value fails the gitleaks job, and so does a pull request whose base or head is not a full
  commit id present in the clone; the scan never quietly covers less.
- **Canary.** The planted-key check runs in both modes with the same command shape and argument list as the real scan (one list, built once by the resolve step), and, with `pr-commits`, also exercises the range form (real commit ids) and the tree scan the job will run.
- **Configuration comes from the base on a pull request (both scopes).** On a `pull_request` event the scan reads `.gitleaks.toml` and `.gitleaksignore` from the base commit, copied outside the workspace and passed explicitly, never from the pull request's own tree; a base with no `.gitleaks.toml` gets the scanner defaults; the canary uses the same configuration, so a config that hides the planted key fails it. **Compatibility:** a caller whose pull request changes either file sees the old version until it merges, and a base config that extends another file by relative path is not supported on a pull request. Push, schedule, `workflow_dispatch` and other events keep the checked-out file. This also applies to callers that leave `gitleaks-scope` at `all-refs`. Measured with the pinned binary: a `.gitleaksignore` at the root of the scanned tree applies even with an explicit ignore path (for both the `git` and the `dir` scan), so on a pull request that file in the throwaway checkout is replaced by the base's copy, or removed when the base has none; a change to either file also produces a warning.
- **Residual.** `pr-commits` does not cover a key already in the base history, a key on another unmerged branch, or a key that
  a merge-conflict resolution adds and a later commit removes; an empty range (only the tree scan then); tags and notes outside `base..head`; a workflow re-run (original payload); an inline `gitleaks:allow` comment in the pull request's own files (honored; not disabled, since that would fail legitimate allow comments); the generated SARIF file in the workspace during the tree scan; the merge-preview tree instead of the literal head tree. The README row and the wiki page state each case; protect `.gitleaks.toml` and `.gitleaksignore` with CODEOWNERS. The tree
  scan reports in the job log, with no SARIF upload.
- **Step names changed.** "Scan the full history (gitleaks)" is now "Scan the commits (gitleaks)". A caller that matches the
  step name should update it; job names are unchanged. Existing callers: nothing else changes unless they set the input.

### Changed: `wait-ci` rechecks the check runs right before the merge (issue #263)

- `scripts/wait-ci.sh --merge` re-reads the check runs on the pinned head immediately before the merge call and applies the same
  all-green rule again. A new or open check, or a red one, stops the merge (exit 6, or exit 1 for a red gate).
- The recheck now runs before every merge attempt, retries included, and also compares the check suite counts.
- **New option `--require-protection`.** Before merging, the script reads the base branch's required status checks (branch
  protection and rulesets) and a merge queue. Without the option it warns loudly when none cover the required contexts; with it,
  that is exit 1. The script is a second line only: the atomic guarantee is GitHub-enforced required checks or a merge queue.
- A required status check counts as coverage only when it is bound to the app whose check run the script evaluates, or to no app
  (or `--any-app` was given); one bound to a different app is a warning, and exit 1 under `--require-protection`.
- Bidirectional control characters in a check name are refused like other control characters and never printed.

### Changed: `wait-ci` requires every check run on the pinned commit, not only the gate (issue #259)

- **What changed.** After it pins the head SHA, `scripts/wait-ci.sh` (and the `wait-ci` action) now needs the named gate **and**
  every other check run on that commit to be complete and not red. Success, skipped and neutral pass. A check that is queued or in
  progress is waited for, within the existing `timeout` and `hung-after` and the existing `interval`; a completed run with no
  conclusion is waited for too. Before this, a gate could pass while a separate workflow (a security scan, say) was still running
  or had been missed.
- **New exit code 6, result `other-red`.** The gate held but another check run failed, was cancelled, timed out, needed action,
  failed to start or went stale. A failed gate is still exit 1. Callers that treat any non-zero exit as a refusal need no change;
  one that matches exit 1 for a red non-gate check must also match 6.
- **New optional inputs `allow-red` and `allow-red-reason`** (script: `--allow-red NAME`, repeatable, and `--allow-red-reason TEXT`).
  Empty by default. A named non-gate check may then be red. It is a recorded exception: the reason is required and printed, a
  required context cannot be listed, and an allowed check that is still open is still waited for.
- **Late checks.** New optional input `require-check` (script: `--require-check NAME`, repeatable): a further required check that must
  exist from the expected app and succeed; a missing one is waited for until `timeout` (exit 2), never green. Success is also
  returned only after two consecutive polls, one `interval` apart, read the identical set of check runs; a new check name
  between them restarts the wait. A green therefore takes one interval longer.
- **`allow-red` scoping.** `NAME@APP` matches the name and the reporting app's slug; a bare name matches that name from any app.
- **Same-named run from another app.** It is no longer ignored: it cannot satisfy the gate and is judged as an other check
  (red is exit 6, open is waited for). `--any-app` still counts it as the gate.
- **Control characters** in `allow-red`, `allow-red-reason`, `context` and `require-check` values are exit 64.
- **Reruns.** The latest run per check name and app decides (`filter=latest`); documented, with tests.
- **Tests.** `tests/test_wait_ci.py`: gate green with another check red (every failure conclusion), open (queued, in progress,
  waiting, pending), skipped and neutral, the allow-list and its misuse, a moved head, more than one page of runs, and two runs
  with the gate's name. Docs: [wait-ci](docs/wiki/Action-wait-ci.md).

## v1.26.0 (2026-10-30)

### New: `advanced-security` input in `security.yml` for a private repository without Advanced Security (issue #248)

- **New input `advanced-security`**, exactly `true` (the default, behavior unchanged for every caller) or `false`. A private
  repository without GitHub Advanced Security sets `advanced-security: false` once in its caller; without it the run fails.
  Observed on 2026-10-30 on such a repository: dependency review fails with "Dependency review is not supported on this repository. Please ensure that Dependency graph is enabled along with GitHub Advanced Security"; CodeQL, Semgrep and the gitleaks
  SARIF upload each fail with "Resource not accessible by integration".
- **With `false`:** dependency review and CodeQL are skipped by a job-level `if` (skipped, never failed; only the literal `false` skips); Semgrep and gitleaks run
  as before and still fail the job on a finding, but their SARIF uploads are skipped; both jobs write a job-summary note naming
  what was skipped and why.
- **Loud failure on a bad value.** One new always-running job, `advanced-security-check` ("Advanced Security setting":
  harden-runner, the egress canary, no checkout), fails the called workflow unless the value is exactly `true` or `false`. It is
  not a gate: no job has `needs`, so every scan runs exactly as before, even when the check job fails. A case variant such as
  `False` skips CodeQL and dependency review (GitHub compares strings case-insensitively), and the run is still red; any other bad value runs the scans and fails the check. The check job holds `permissions: {}`.
  Do not mask that red run: `continue-on-error` on the calling job, or an aggregator that treats a skipped or failed called
  workflow as success, hides it.
- **Job count: +1** (`advanced-security-check`). A caller that requires jobs by name is unaffected; the new job reports success when
  the value is valid.
- **Existing callers.** Nothing changes unless a caller sets the input.
- **Tests.** `tests/test_advanced_security.py` runs the validator against 26 invalid values, pins that no job has `needs`, the job
  conditions, pins that no job has `needs`, and runs the summary step under bash.

### New: Python 3.14 and 3.15 in the `python-ci.yml` matrix, and one list of supported Pythons (issue #242)

- **Changed default.** `python-versions` now defaults to `["3.11", "3.12", "3.13", "3.14", "3.15"]`. A caller that leaves it
  unset gains two `Test` jobs per runner on its next re-pin; a caller that sets it is unchanged. `actions/setup-python` v7.0.0
  (the pin used here) installs both: its manifest carries stable 3.14.10 and 3.15.2 for Linux x64 and arm64 on ubuntu 22.04,
  24.04 and 26.04 (read 2026-10-30).
- **One list.** `.github/python-support.json` holds the supported CPython versions with their bugfix and security end dates
  (3.11 to 2027-10-31, 3.12 to 2028-10-31, 3.13 to 2029-10-31, 3.14 to 2030-10-31, 3.15 to 2031-10-31; checked against
  devguide.python.org/versions, page dated 2026-05-27, which gives the month). `scripts/python_support.py` reads it
  (`--today` replaces the clock); `scripts/tool_locks.py` takes its newest minor from it; the workflow defaults, the README
  and `scripts/new-repo.sh` repeat it and `tests/test_python_support.py` holds them equal.
- **Expiry test.** The same test fails once a listed version is past its security end date (the clock is injected, so the
  cases are deterministic), so the matrix shrinks on schedule.
- **`new-repo.sh`.** The generated caller now lists versions up to 3.15 (and falls back to the five supported ones).
- **Not changed: the tool locks stop at 3.14.** Several locked packages have no 3.15 wheel yet (pyyaml 6.0.3, tree-sitter,
  fastuuid, onnxruntime, ruamel.yaml.clib and others), so `security.yml` and `agent-scan.yml` still support Python up to 3.14.
  A caller's own tests are unaffected: the fixture's hash-locked requirements all resolve on 3.14 and 3.15. Python 3.10, end of
  life since 2026-10-01, is still the floor of the pip-audit and Semgrep locks; it has a grace entry in the JSON that expires
  2026-11-30 and fails the test then, so the relock from 3.11 cannot be forgotten.

### Fix: trusted-ref gate hardening (issue #238)

- **Changed.** With `doppler-trusted-refs-only` on, only listed events can be trusted. The input
  accepts `true` or `false` in any casing; any other value fails the job instead of switching the gate off. A `vN.N.N` tag
  is also refused when a complete checkout shows its commit is not in the default branch's history (best effort; see the README).

### Changed (breaking default for cross-repo callers): `verify-published.yml` pins the signing certificate to a source repository (issue #186)

- **Changed.** `identity-regexp` can only name the reusable workflow, so any repository calling the same reusable workflow
  produced a certificate that matched. New optional input `source-repository` is passed to both `cosign verify` and
  `cosign verify-attestation` as `--certificate-github-workflow-repository`. It is shape-checked (`owner/name`) and passed
  through the environment, never interpolated.
- **Default.** The calling repository (`github.repository`). A caller verifying its own image changes nothing.
- **Breaking for cross-repo callers.** A caller that verifies an image built by another repository must set `source-repository`
  to that repository when it re-pins to this version, or verification fails. This repository's own fixture jobs already set it.

### New: `agent-scan.yml`, optional advisory scans of agent skills and MCP tool definitions (issue #234)

- **Added.** A reusable workflow that runs two static scanners from Cisco AI Defense: `cisco-ai-skill-scanner` over the skill
  directories or entry files a caller names (`skill-paths`) and `cisco-ai-mcp-scanner` in `static` mode over MCP `tools/list`
  JSON files (`mcp-tool-files`). Each scan is off until its paths are given. Findings are advisory (job summary and SARIF in code
  scanning, the job stays green) until the caller sets `fail-on-severity`, which the workflow applies to the severities in the
  parsed reports (both scanners exit 0 on a critical finding, and no exit code is read as a finding; the skill scanner must
  exit 0, so a crash that left a partial report uploads nothing). The MCP scanner reports at most HIGH. Outputs: `skill-findings`, `skill-max-severity`,
  `mcp-findings`, `mcp-max-severity`.
- **Static engines only.** No LLM engine, no cloud engine, no VirusTotal, no AI Defense API, no API key, no secret. The scanners
  run from an empty directory with an environment the script builds (no token, no repository `.env`); the MCP scanner is told
  not to fetch its price list, so under `egress-policy: block` they reach nothing. The default allow-list is the checkout and the
  pip install (`api.github.com`, `files.pythonhosted.org`, `github.com`, `pypi.org`).
- **Supply chain.** Both scanners are installed from hash locks inside the workflow, `--require-hashes --no-deps
  --only-binary=:all:`: `.github/requirements/cisco-ai-skill-scanner.{in,txt}` and `cisco-ai-mcp-scanner.{in,txt}`, written by
  `scripts/tool_locks.py`, which now carries a workflow and an oldest Python per tool. Dependabot bumps them with the other locks.
- **Fails closed on what it could not scan.** A path outside the repository, a pattern that matches nothing, a file that is not a
  non-empty `{"tools": [...]}` list, two tools with the same name, a scanner that crashed, an MCP result set that is not exactly
  one result per requested tool, or a severity the script does not know fails the job and uploads no report, so a partial scan never closes the alerts of the last good run.
- **Egress and patterns.** The scan jobs run third-party code beside the checkout, so `egress-policy` defaults to `block`
  (checkout and PyPI hosts); `audit` opts out. Patterns are expanded by a bounded walk (entries, depth, matched bytes) that never
  enters a symlinked directory.
- **Jobs.** `skill-scan` and `mcp-scan` hold `contents: read` and follow `egress-policy` (their SARIF is uploaded verbatim by
  another job); `skill-upload` and `mcp-upload` hold `security-events: write`, check nothing out and follow
  `egress-policy-secretless`. A caller grants `security-events: write` even with `upload-sarif: false`.
- **Nothing changes for an existing caller.** No existing workflow changed; a caller opts in by pinning a commit that has the new file.
  Docs: [agent-scan](docs/wiki/Workflow-agent-scan.md), `examples/agent-scan-caller.yml`. Tests: `tests/test_agent_scan.py`,
  `tests/test_tool_locks.py`; CI runs the workflow on `fixture/agent-scan`, a planted skill and tool list included, and fails
  unless the scanners fire on them.
- **Licence.** Both are Apache-2.0 on PyPI. The skill scanner's `LICENSE` file is the licence header only (653 bytes) and its
  metadata says Apache-2.0, which is why GitHub shows NOASSERTION; the MCP scanner ships the full text.

### Distro legs: a Kali mirror caught mid-sync no longer reddens the gate (issue #228)

- **Fixed.** The default `distro-setup-command` of `bash-ci.yml` and `python-ci.yml` retried `apt-get update` three times, 15 s apart,
  which is shorter than Kali's mirror takes to settle ("File has unexpected size ... Mirror sync in progress?" for hours). It now tries
  six times with a pause of 20, 40, then 60 s, clears `/var/lib/apt/lists/*` between tries so a partial index is not reused, and after
  the sixth failure exits non-zero with apt's error and an `apt-get still failing after 6 attempts` line. A healthy mirror takes the
  same single pass as before. The leg is not advisory and no egress endpoint was added. A caller with its own `distro-setup-command`
  is unchanged. Tests: `tests/test_distro_apt_retry.py`.

### Semgrep 1.181.0 (issue #240)

- **Changed.** The Semgrep lock moves from 1.180.0 to 1.181.0, relocked with `scripts/tool_locks.py --relock` (the
  `semgrep.overrides` still apply), so `semgrep.txt` and the lock inside `security.yml` change together. No transitive
  version moved. A caller that still sets the deprecated `semgrep-version` to a value other than `1.181.0` fails the install step.

### CI tooling requirements updated (issue #230)

- **Changed.** The Semgrep lock in `security.yml` now resolves with `.github/requirements/semgrep.overrides`, which
  replaces dependency versions the tool itself pins. `scripts/tool_locks.py --relock` reads the file and
  `tests/test_tool_locks.py` checks the lock holds each pin. Details are tracked privately.

### EX-0001 widened: `dependency-review` and `python-ci` `test` follow `egress-policy-secretless` (issue #225)

- **Changed.** With `egress-policy-secretless` at its default (`audit`), `security.yml` `dependency-review` and
  `python-ci.yml` `test` now run harden-runner in `audit` on GitHub-hosted runners (the runtime
  `runner.environment == 'github-hosted'` control and, for `test`, the hosted-label rule apply as for the other
  relaxed jobs). Both kept failing at the egress canary on westus2. A caller that sets
  `egress-policy-secretless: block` gets `block` and the canary back for both. `test` also stops using the pip cache
  while it is in `audit`, like the other audit jobs.
- **Deviation, stated.** `dependency-review` holds `pull-requests: write` (the summary comment), which the
  "secretless" definition excluded; the maintainer decided on 2026-10-26 to relax it anyway. The record
  (`docs/security/exceptions/EX-0001-harden-runner-block-westus2.md`, "Widening of 2026-10-26") says what the token
  can do and why that is acceptable. `test` uploads the coverage report that `coverage` sends to Codecov; the
  record explains why that data file is not a privileged output.
- **Unchanged.** Every job with a stored secret, an OIDC token or a publish-capable token (`coverage`, `snyk`,
  `scorecard`, `plan`, `verify`, `verify-release`, the publish, deploy and container jobs, the Doppler jobs) stays in
  `block`, and so do the `build` and `generate` jobs whose output a release or deployment consumes verbatim. The
  expiry (2026-11-07) is unchanged.

### New: `wait-ci` watcher, script and composite action (issue #223)

- **Added.** `scripts/wait-ci.sh` and `.github/actions/wait-ci`: one tested CI watcher for monitors and merge scripts, in
  place of hand-written `mergeStateStatus` loops. It pins the head SHA at the start and checks only that commit; green needs
  the named required check (`CI green` by default, matched exactly) to have reported and succeeded on that SHA, at least N check
  runs complete, and none failed or cancelled. No check runs, or a required context that has not reported yet, is not green.
  A moved head exits 4 (or, with `--on-push reset`, re-pins; the total timeout keeps running). `--merge` squash-merges with
  `--match-head-commit` and retries a policy block a bounded number of times. A required name counts only from the expected GitHub App (`--app-id`, default Actions; `--any-app` opts out), and an explicit `--sha` is never replaced by a head move. Check run names reach bash base64-encoded, and a name with a control character is red, never green. Only a policy block is retried; a merge gh accepts but leaves queued is exit 5, not merged. Numeric options are plain bounded integers (exit 64 otherwise, no 64-bit wraparound or octal surprises), the check-run list must be whole (GitHub's 1000 cap is on check suites, so the suite count is read once per poll and 1000 or more, or an unreadable count, is never green; a check-runs `total_count` larger than the runs seen, or 1000 or more, is never green either) and every run must carry the pinned `head_sha`. A read must hold still: pages are requested one by one (at most twelve), every page must report the same `total_count`, no run id may repeat, the distinct ids must equal `total_count`, the suite count is read before and after the run pages and must be equal, readable and under 1000, and a read that looks green is repeated and must show the same (id, status, conclusion) set; this costs extra API calls per poll (two suite calls plus one per page, doubled when a read looks green). A merge is reported only when merged and head.sha come from one response and the head is the verified SHA; a PR merged at another head is exit 4 with merged=false. After a merge call the pull request must be readable: an unreadable state is exit 1 (result error), and exit 5 (queued) is reserved for a positively observed unmerged pull request at the verified head. It prints the verified SHA and never a token.
  Exit codes: 0 green (and merged if asked), 1 red, 2 timeout, 3 hung, 4 head moved, 5 queued, 64 bad input.
- **No change to any existing workflow.** Nothing calls the new action yet; a caller opts in by pinning a commit that has it.
  Docs: [wait-ci](docs/wiki/Action-wait-ci.md). Tests: `tests/test_wait_ci.py`.

### Doppler decide step: only version tags are trusted (issue #209)

- **Changed.** The trusted-ref rule in `doppler-secrets` and every inlined copy (python-ci, tofu-ci, security,
  container-release, project-sync, audit) now treats a tag as trusted only when it is exactly
  `refs/tags/vMAJOR.MINOR.PATCH`. Any other tag name no longer receives secrets, so a caller that fetched on a
  pre-release or free-form tag gets a notice and no secrets until it releases from a `vN.N.N` tag. The default
  branch, schedule, pull request and fork rules are unchanged. This narrows which refs receive secrets; the docs say
  what the Doppler identity must still restrict.
- **Changed (round 2).** A refused tag now fails a job that asked for a secret-backed feature instead of skipping it.
  The decide step has a new output, `untrusted-tag` (also exposed by `doppler-secrets`), true when the ref is a tag
  that is not `vMAJOR.MINOR.PATCH`. `security.yml` with `snyk: true` and `container-release.yml` with `push: true` and
  `dockerhub: true` then fail with an error naming the ref, where they used to warn and stay green. GHCR-only releases,
  the default branch, schedules, pull requests and forks are unchanged. A caller that triggers those jobs on a loose
  tag pattern (`v*`) and cuts a pre-release such as `v1.2.3-rc.1` now sees a red job; to opt out, do not trigger the
  Doppler-backed jobs on such tags. The decide step also resets `nocasematch` and `nocaseglob`, so an inherited
  `BASHOPTS` cannot make `V1.2.3` look like a release tag.
- **Docs (round 3).** The docs now say what the decide step does about events: any event other than a pull request
  event fetches on the default branch or a release-shaped tag (issues, issue_comment, workflow_run and
  repository_dispatch included), and a caller that holds fetched secrets on such events must not process their data
  unsafely. Narrowing the events is #219; the tests pin the current behavior. In `container-release.yml` the
  refused-tag guard sits in the `merge` job, so the run fails after per-architecture images were pushed to GHCR; no
  index and no Docker Hub image is published.
- **Docs.** The fork claim is now exact: a `pull_request` from a fork never fetches; `pull_request_target` with
  `doppler-trusted-refs-only: false` does, and the test now pins that.

### doppler-secrets: `export: outputs` and a `names` allow-list (issue #207)

- **Added.** The composite action `.github/actions/doppler-secrets` takes `export` (`env`, the default, or `outputs`) and
  `names` (a comma or whitespace separated allow-list). `env` is unchanged: every secret goes to `GITHUB_ENV`, so each
  later step and every action post-run hook inherits it. `outputs` writes nothing to `GITHUB_ENV`; every value is masked
  (each line, the whole value, its JSON-escaped form) before it is written, and one masked JSON output, `secrets`, is
  returned (`{}` when nothing was fetched) for the caller to read with `fromJSON(steps.<id>.outputs.secrets).NAME` and
  hand to single steps through `env:`. `names` narrows either mode and is **required** with `export: outputs` (an empty
  list would return the whole config). In `outputs` mode every non-empty value is masked whatever Doppler's visibility
  says, Doppler's own `DOPPLER_PROJECT`/`CONFIG`/`ENVIRONMENT` labels are never returned, an empty selected value fails
  the job, as does a value under 8 characters (masking a short or common-word value redacts that text from later logs)
  or one containing a NUL. A missing name, an invalid `export`, a malformed
  or empty-after-parsing `names`, and a result over 500,000 UTF-16 code units (GitHub's 1 MB output limit is counted in
  UTF-16) each fail the job without echoing a value. Caller rules: never pass the whole `secrets` output as an env value
  or put it in `GITHUB_ENV`, `GITHUB_STEP_SUMMARY`, artifacts, caches, debug output or job outputs; `add-mask` protects
  logs only and is not an authorization boundary; any step that receives an extracted value can steal it.
  Both authentication paths and the trusted-refs-only guard are kept; the `mode` output is unchanged.
- **Reply handling.** The Doppler reply is read into a private file capped at 4,000,000 bytes (`--max-filesize` plus
  `head -c`) and must be valid UTF-8 (`iconv -f UTF-8 -t UTF-8`) before jq parses it; the UTF-16 size is computed on
  parsed JSON because jq 1.7 raw input miscounts multibyte characters across read chunks. In `export: env` mode values
  Doppler marks unmasked stay unmasked (compatibility); `outputs` is the form for production credentials.
- **Mask function and request checks.** Every mask command is printed by one function, `emit_mask`, which escapes `%`,
  CR and LF (one line carries the Semgrep rule `unsafe-add-mask-workflow-command`, which flags any mask command; the
  escaping is proved by `test_the_mask_function_escapes_a_hostile_value`). The OIDC request URL (https, a GitHub Actions
  host) and request token (character class, length) are checked and the token masked before the first request. Every
  pipeline stage of the reply read is checked (request builder, curl, head); only the oversize path tolerates curl's
  write error. A selected value holding U+FFFD, which is what jq 1.7 makes of an escaped lone low surrogate, fails the
  job in both modes. The reply and mask list live in a private (700/600) temp directory removed on every exit.
- **Caller impact.** None unless a caller sets the new inputs. The default path still runs the pinned
  `dopplerhq/secrets-fetch-action`. The new paths call the Doppler API with curl and jq (that action can only export
  everything it reads), with credentials on standard input. The inlined decide step is untouched, so the five workflow
  copies stay byte-identical. Callers that want `outputs` (the `no-php-no-cry` and `Reach-Around` deploy workflows) re-pin
  to the release that carries this.
- **Tests.** `tests/test_doppler_outputs.py` runs the new steps as shipped against a stub `curl`.
- **Static analysis.** Semgrep's `unsafe-add-mask-workflow-command` audit rule matches any literal mask command, and `add-mask` is the
  only way to mask. The action prints it from one function, escaped first, and that one line carries a rule-scoped ignore with
  its reason; a test fails if a second mask line or a second ignore appears.

### New workflow: `lory-audit.yml` (issue #202)

- **Added.** An optional reusable workflow that asks Lory (Lorikeet Security's AI pentester) for a deep-dive audit
  through its documented pipeline scan API. For scheduled and on-demand use (a monthly cron and
  `workflow_dispatch`), not a per-pull-request gate; the caller template is `examples/lory-audit-caller.yml`.
  Advisory by default (`fail-on-findings: false`); a failed, timed-out, oversize or malformed call, or a missing or
  non-integer `exit_code`, always fails the job. `contents: read` only; the `LORY_PIPELINE_TOKEN` secret reaches one
  step and curl reads it from standard input. Findings are not copied into GitHub: the body is never
  logged, never uploaded and deleted as soon as the judging step ends; the summary shows only `exit_code` and a
  timestamp, and the findings are read in the vendor portal. The response lives in a private `mktemp -d` directory
  (0700, files 0600) handed to the next step through a step output, and the token is removed from the environment
  before any child process starts. Only an HTTP status of exactly 200 is accepted
  (redirects are not followed), curl runs with `--disable` and without proxy variables, and the egress allow-list
  is fixed in the workflow (no `allowed-endpoints` input). The first real run is a spike: the response schema beyond
  `exit_code`, deep-audit support for a non-pull-request target and the rate limits are unknown.
- **Tests.** `tests/test_lory_audit.py` runs both shell scripts as shipped against a stub `curl`. This workflow is not
  dogfooded by `ci.yml` (it needs a vendor token and calls a third party); `test_workflows.py` records that in
  `NOT_DOGFOODED`.

## v1.25.1 (2026-10-25)

### The egress canary runs only on Linux (issue #196)

- **Fix.** The EX-0001 egress canary used `timeout` and `getent`, which macOS lacks (and `getent` is missing
  in Git Bash on Windows), so a macOS matrix leg failed with the misleading "known westus2 DNS issue"
  message. Every inlined copy now has `runner.os == 'Linux' &&` in its `if`, so the step is skipped on macOS
  and Windows runners. The canary is a diagnostic for harden-runner `block` on Linux, so no control is
  weakened. Callers re-pin to pick it up. `tests/test_egress_canary.py` fails if a canary lacks the condition.

## v1.25.0 (2026-10-25)

### Security exception EX-0001: harden-runner `block` on westus2 runners

GitHub-hosted runners in the Azure region `westus2` break harden-runner in `block` mode (about 6 percent of
jobs hang or fail; see the README section "Known CI platform issue: westus2 (EX-0001)" and
`docs/security/exceptions/EX-0001-harden-runner-block-westus2.md`). Upstream has no fix date.

- **New input `egress-policy-secretless`** (exactly `audit` or `block`, default `audit`) on `python-ci`,
  `bash-ci`, `tofu-ci`, `arduino-ci`, `security`, `dast`, `python-fuzz`, `threat-model`,
  `python-docker-release`, `container-release`, `python-package-release` and `verify-published`. It
  governs only the jobs that hold no stored secret, no OIDC token and no write-scoped or publish-capable
  token, that pass no token beyond the default, and whose output no privileged job consumes. Every job still
  has the read-scoped default job token. `egress-policy` keeps governing every other job, and its default
  does not change. **Behavior change:** a caller that passes `egress-policy: block` and nothing else now gets
  `audit` on the secretless jobs until it also passes `egress-policy-secretless: block`. The exception
  expires 2026-11-07 at the latest. `python-ci`'s `test`, `dast`'s `scan`, and `docs-pages` and
  `wiki-publish` jobs in full stay under `egress-policy`, because a privileged job consumes their output.
- **GitHub-hosted runners only, decided at run time.** A secretless job is `audit` only when the policy input
  equals `audit` and GitHub's `runner.environment` is `github-hosted`; a self-hosted runner (whatever
  label it carries) runs in `block`. Where a caller chooses the runner label (`runner`, `runners`,
  `distro-runners`: `bash-ci` `test` and `distro`, `python-ci` `distro`, `python-fuzz` `fuzz`), the label
  must also match a standard GitHub-hosted label (case-insensitively, like all GitHub string comparison).
- **No cache in an audit job.** The pip cache (`python-ci`, `python-fuzz`, `docs-pages`), the buildx `gha`
  cache (`python-ci` `docker`, `container-release` non-publishing build) and the Arduino package cache are on
  only when the job's own effective policy is `block`, so code running in an audit job cannot poison a cache a
  block-mode job restores. Audit-mode jobs install without the cache and run a little slower. Hash-verified
  tool caches are unchanged.
- **Exact policy check.** A policy input that is not exactly `audit` or `block` fails the job in its first
  step, before harden-runner, with a fixed message that names the input and the length of its value. The
  effective-policy expressions use GitHub's case-insensitive `==`, so the check, not the expression, is the exact
  control. Before, harden-runner rejected such a value or treated it its own way.
- **Egress canary.** Every job that can run in `block` now has a step that fails in seconds with "egress
  broken on this runner (known westus2 DNS issue, EX-0001): rerun the job" when any address of `github.com`,
  `api.github.com` or the Actions results receiver is unreachable (four tries, a second apart), under an
  internal 90 second deadline, and prints diagnostics for a support ticket. It runs only in `block` and reads
  no secret. The block jobs' allow-lists gain `results-receiver.actions.githubusercontent.com:443` (and
  `github.com:443` / `api.github.com:443` where a list lacked them: the two `distro` jobs, `project-sync`).
- **Lower default `timeout-minutes`.** Callers that rely on the old defaults must pass the input.
  `python-ci` 30 to 15, `bash-ci` 15 to 10, `tofu-ci` 20 to 16, `security` 30 to 15, `docs-pages` 30 to 10,
  `wiki-publish` 30 to 10. Each new value is at least three times the slowest healthy p99 measured for that
  workflow (`tofu-ci`: its `test` job, p99 305 s, so 16 minutes rather than 10).
- **harden-runner pinned at v2.22.2** (`dc2769abcc0fcfbadfc1df54081c1608579ef6b2`) everywhere. This is
  hygiene, not the fix: the experiment behind EX-0001 shows v2.22.2 breaks the same way on westus2.
