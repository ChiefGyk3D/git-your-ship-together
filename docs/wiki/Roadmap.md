# Roadmap

**What this is.** What is done, what is open as a measured issue, and what is only an idea,
grouped. The sources are [docs/ROADMAP.md](../ROADMAP.md) (the long-form plan, status of
2026-09-21 plus later notes) and the open issues of 2026-10-07. Where they disagree, the
repository and the issue tracker are right and this page has a bug.

## Done

- Every reusable workflow in the list on the [Home](Home.md) page, each run against `fixture/` from the pull
  request's own ref before any caller pins it.
- The baseline, the weekly audit with its own token and Doppler project, the risk register with
  issue-opening, `scripts/new-repo.sh`.
- Hash-pinned Python dependencies in every calling repository, `block` mode egress with measured
  lists, `v*` tags immutable, Dependabot auto-merge, no GitHub Actions secret left in a calling repository.
- `python-fuzz.yml` (v1.10.0), so OpenSSF Scorecard's Fuzzing check is credited for real Atheris targets.
- hadolint, a non-root check and `trivy-exit-code: "1"` by default in the container release (2026-10-03).
- The gitleaks binary pinned by sha256 in place of the licence-gated action (#90, closed), after the
  Hammunition suite moved into an organization.
- `scripts/docmove.py` and `scripts/splitcheck.py` (#181, part of #165): registry-driven documentation moves, ordered merges, code-safe Markdown link and literal-path rewrites, deterministic `where-did-it-go` reports, and lossless split verification.
- Weekly fleet CI health pass in `fleet-status.yml` and `scripts/fleet_status.py` (#205): GYST caller pins,
  local action pin lag against GYST's canonical pins, stuck in-progress runs (`>20m`), risk-register and
  security-exception expiry countdowns, and upstream pinned action release checks.

## Unreleased

Generated from git: the merges to `main` since {{latest_release}} ({{latest_release_date}}), newest first. Nothing here is
typed, so it cannot go stale; at a release it moves, by hand, into a dated block below.

{{unreleased}}

## Released

### v1.45.0 (2026-12-24)

- `security.yml` strips in-source suppressed (`nosemgrep`) Semgrep findings before uploading SARIF so GitHub code scanning
  does not keep suppressed alerts open (#521, #522).
- `security.yml` replaces `snyk/actions/setup` with a pinned, SHA-256-verified Snyk CLI (`v1.1309.1`) download via
  `fetch_release` without `sudo` (#508, #515).
- `python-ci.yml` adds an optional `coverage-test-command` input, hardens coverage threshold bounds, and tests ban
  `workflow_run` across `.yml` and `.yaml` workflows (#527, #528).
- `egress-policy` defaults to `block` on measured workflows and `security-self.yml` (#511, #516).
- Hardened Doppler secret scoping, runner guards, and `lory-audit.yml` egress and event gating (#509, #534); hardened
  baseline audit checks and `selected-actions` policy (#512, #531); hardened `threat-model.yml` and `agent-scan.yml` and
  added GYST's own threat model (#513, #525); hardened the pre-commit gitleaks hook cache verification and runtime
  execution (#523, #529).
- Added a non-secret credential rotation schedule and audit expiry reminders (#514, #524); enabled Python CodeQL and
  strict tool-lock `pip-audit` checks in `security-self.yml` (#510, #533).
- Bumped `filelock` across tool locks with the 7-day cooldown (#492, #493, #532) and updated dev dependencies
  (`pytest-xdist` 3.9.0, `ruff` 0.17.7, `cyclonedx-python-lib` 11.14.0: #501, #517, #518).

### v1.44.0 (2026-12-09)

- `container-release.yml` adds opt-in `trivy-limit-severities-for-sarif` (default `false`) to limit SARIF uploads to
  `trivy-severity` without changing the severity gate, and clarifies failed-scan diagnostics when counts show no findings
  at or above the gate severity (#496, #497).
- Documented `upstream-sync.yml` planning behavior: bounded release pagination, moved-tag hold and stale pull request
  failure, the `build` plan output, dry-run rules, and `branch-prefix` / `seen.json` validation (#486, #487).
- Bumped `cyclonedx-python-lib` to 11.13.0 (#488).

### v1.43.0 (2026-12-06)

- New opt-in `upstream-sync.yml`: tracks an upstream repository's stable releases, pins tags to full commit SHAs, holds
  each new release for `hold-days` from first sight in `seen.json` on the `upstream-seen` branch, splits `plan`, `build`,
  and `publish` across three jobs, and opens a pull request without merging (#484, #485).
- Fixture Dockerfiles (`fixture/Dockerfile` and `fixture/gyst-fixture/Dockerfile`) pull base images from
  `mirror.gcr.io/library/` by digest, guarded by `tests/test_workflows.py` without allowing the S3 blob host (#482, #483).
- Dependency and action bumps: `alpine` 3.24 in `gyst-fixture` (#421), actions group (#481), Semgrep `opentelemetry-api`
  and `wcmatch` pins (#478, #479), `pyyaml` 6.0.4 (#477), `ruff` 0.17.6 (#476), and Dependabot prefixes in fixture title
  lint (#480).

### v1.42.0 (2026-11-29)

- `container-release.yml` and `python-ci.yml` pin BuildKit in `docker/setup-buildx-action` to `mirror.gcr.io/moby/buildkit`
  by digest so `block`-mode builds avoid Docker Hub S3 blob redirects; `.github/buildkit/Dockerfile` tracks digest bumps
  via Dependabot and `tests/test_workflows.py` enforces one approved digest (#472, #473).

### v1.41.0 (2026-11-29)

- New opt-in `node-typecheck.yml`: runs `npm ci --ignore-scripts --no-audit --no-fund` and `npx --no-install tsc -p .`
  with fixed commands, a fixed allow-list, default `block` egress, `contents: read`, and `disable-sudo` (#468, #469).

### v1.40.0 (2026-11-28)

- Opt-in `skip-docs-only` (with `docs-only-patterns` and `never-skip-patterns`) added to `python-ci.yml`, `bash-ci.yml`,
  and `tofu-ci.yml` so docs-only pull requests can skip test and distro jobs while keeping lint and security checks
  running; callers must grant `pull-requests: read` when re-pinning (#460, #465).
- Added `examples/dependabot-template.yml` with a 7-day cooldown, moved `examples/dependabot-gyst.yml` from 2 days to 7
  days, and updated the weekly audit's `dependabot-config` check to parse `dependabot.yml` and require at least 7 days
  (#445, #455).
- Added a bounded retry to signature verification in `container-release.yml` while the registry catches up (#452, #456).
- Re-pinned `step-security/harden-runner` to v2.23.0 and `actions/create-github-app-token` to v3.4.0 across workflows,
  scripts, tests, and docs (#464, #466).

### v1.39.0 (2026-11-26)

- Added `runs-on` (JSON string) and `allow-self-hosted` (default `false`) inputs to `tofu-ci.yml`, `bash-ci.yml`,
  `python-ci.yml`, and `container-release.yml`, running the self-hosted runner trust guard first in every job (#453).

### v1.38.0 (2026-11-25)

- Added a `runs-on` input (JSON string) to `security.yml` and `dast.yml` with a self-hosted runner trust guard that blocks
  untrusted `pull_request_target` and fork pull requests on self-hosted runners (#440).

### v1.37.0 (2026-11-25)

- Failed gitleaks and Semgrep scans in `security.yml` print up to 100 compact, control-character-escaped finding locations
  (rule ID, file, start line, and severity or entropy/short commit) to the job log and summary without ever printing
  matched code or secret values, and keep redacted JSON reports (`gitleaks-findings`, `semgrep-findings`) for 5 days
  (#433, #434, #435).

### v1.36.0 (2026-11-16)

- Removed the `Egress canary` step and `.github/actions/egress-canary` from every reusable workflow after EX-0001 closed;
  `tests/test_egress_policy.py` guards against its return and pins every workflow's `egress-policy` default (#412, #413).
- New opt-in `pr-title-lint.yml` (`scripts/check_pr_title.py`): read-only pull request title gate with bounded regex
  matching and configurable pattern, `max-length`, and `allow-prefixes` (#393, #400, ref #358).
- Hardened `wait-ci` (fail closed on failed protection reads, exact check names, percent-encoded slashes in branch names:
  #404, #408) and the release-download helper and token scope around downloaded tools (#403, #407); bumped `pytest` to
  9.2.0 (#396) and added a gitleaks ignore for identscan fixture findings (#426).

### v1.35.0 (2026-11-09)

- `project-sync.yml` moves to `scrum-around-and-find-out` v0.2.0, refusing fork `pull_request_target` and unlisted events
  by default (#398, #399).
- `wait-ci.sh` gains `--from-protection` (reading classic branch protection and rulesets), `--help`, and fail-fast exit 2
  (`missing`) when a requested gate never reports (#378, #387).
- `scripts/repin.sh` switches workflow input reads to GET (#374, #376), reports tracked literal copies of old pins (exit
  11), and adds `--also-update-literals` (#380, #385); `repin.yml` hardens credential scope (`inject-env-vars: false`,
  `disable-sudo: true`) (#370, #371).
- New opt-in `token-drift.yml` (`scripts/check_token_drift.py`) checks a vendored file against its lock and live upstream
  source (#342, #344).
- `container-release.yml` summarizes failed Trivy scans by rule ID and path with a `site-packages` hint (#383, #384); all
  14 release binary downloads move to `scripts/fetch-release.sh` with bounded retries and mandatory SHA-256 verification
  (#372, #373); egress steps drop the `(EX-0001)` suffix (#311, #377).
- Own-pipeline work: `main-verify.yml` (`scripts/verify_main.py`) verifies `main`'s required checks after merge (#379,
  #389); `fleet-status.yml` (`scripts/fleet_status.py`) reports fleet pins, alerts, and branch protection (#382, #386);
  GYST-owned `gyst-fixture` image replaces the third-party `star-daemon:latest` fixture target (#381, #388); measured
  `timeout-minutes` caps across jobs (#247, #390); `pytest -n auto` in own tests (#306, #391); Dependabot CPython pinned
  to 3.14 (#366, #368).

### v1.34.0 (2026-11-09)

- `container-release.yml` stages multi-platform indexes under a run-scoped tag and signs, attests, and verifies (including
  Rekor 409 verification and bounded rollback) before moving release tags, serializes publishes per image, and adds
  `signer-identity-regexp` and `allow-unsigned-publish` (#286, #288); refusal notices name only the failed predicate
  (#329, #348); opt-in `skip-secret-scan-in-site-packages` added (#327, #340).
- Fixed `.github/actions/ci-gate` failing to load due to an expression in its `needs` input description, adding
  `tests/test_action_manifests.py` and live action fixture jobs (#331, #341).
- Breaking for Python 3.10 callers of `security.yml`: dropped CPython 3.10 from the pip-audit and Semgrep locks and
  removed the 3.10 grace entry; `audit.yml` now runs `scripts/python_support.py` (#314, #347, #350).
- New opt-in `pin-comments.yml` (`scripts/check_pin_comments.py`) checks that `# vX.Y.Z` pin comments match their SHAs
  (#318, #351); new `repin.yml`, `scripts/repin.sh`, and `examples/dependabot-gyst.yml` automate pin-only GYST updates
  (#310, #334, #355).
- `python-ci.yml` adds opt-in `pr-python-versions` for a reduced PR matrix (#309, #349); `wait-ci` exits 7 (`conflict`)
  early on merge conflicts (#352, #361); `security.yml` reports commit-bound `.gitleaksignore` entries on `pr-commits`
  runs (#336) and documented security-only callers gain a `ci-gate.yml` gate (#337, #353).
- Own-pipeline path-aware gating (`classify-changes` and `ci-gate`), nightly full runs for `dast-live` and `rescan-live`,
  and concurrency plus actor gates on self-callers (#307, #308, #313, #325, #362).

### v1.33.0 (2026-11-08)

- New opt-in `parallel-ci.yml` (one build, parallel caller-supplied checks with fail-closed `areas` path rules, one
  `CI green` gate) and `ci-gate.yml` (standalone `CI green` aggregator over `needs-json`) (#330, #335).
- Fixed scanner findings from the 2026-11-02 sweep (#268).

### v1.32.0 (2026-11-08)

- Opt-in CI speed-ups: `tofu-ci.yml` `test-matrix` (one job per directory), `python-ci.yml` `xdist` and `xdist-workers`
  (hash-locked `pytest-xdist` 3.8.0), and `.github/actions/classify-changes` plus `.github/actions/ci-gate` for docs-only
  fast paths (#331, #333).

### v1.31.0 (2026-11-08)

- Breaking default for publishing `container-release.yml` callers: with `push: true`, publishing runs only on a `push` of
  a `vMAJOR.MINOR.PATCH` SemVer tag unless `allowed-publish-events` and `require-tag-ref: false` are set; splits
  publishing and non-publishing builds and writes per-registry multi-platform indexes (#325, #327, #328).
- `artifact-release.yml` and `python-package-release.yml` enforce `allowed-publish-events` on SemVer tag refs, strict
  ASCII asset naming, no hidden files or case collisions, `--prerelease` on prerelease tags, and exact verification of
  existing releases (#325, #326, #327).

### v1.30.0 (2026-11-07)

- New opt-in `vendored-drift.yml` (`scripts/check_vendored_drift.py`) checks vendored files against their lock SHA-256 and
  optional generator `--check` (#296, #297).
- New opt-in `base-image-digest.yml` (`scripts/base_image_digest.py`) checks pinned `FROM image:tag@sha256:...` digests on
  a schedule and fails when the pinned digest has fixable HIGH or CRITICAL findings resolved in today's tag digest (#296,
  #297).

### v1.29.0 (2026-11-05)

- `security.yml` switches `gitleaks-scope` default from `all-refs` to `pr-commits`, scanning `base..head` plus the
  checked-out tree on pull requests while keeping full-history scans on pushes and schedules (#260, #291).
- `security.yml` adds `gitleaks-hash-manifest-paths` to allowlist exact 64-character lowercase hex SHA-256 values matching
  `discord-api-token` in declared hash manifests, failing closed on invalid paths (#290, #293).

### v1.28.1 (2026-11-03)

- `tofu-ci.yml` and `arduino-ci.yml` add `pypi.org:443` and `files.pythonhosted.org:443` to `allowed-endpoints` so
  `workflow-lint` (`actionlint` installing `pyflakes`) passes under `block`; `python-ci.yml` and `bash-ci.yml` add the
  Docker Hub S3 blob host to `distro-allowed-endpoints` (#282, #283).

### v1.28.0 (2026-11-02)

- Closed security exception EX-0001 after a 600-job experiment confirmed `harden-runner` v2.22.3 passes on `westus2`:
  `egress-policy-secretless` defaults back to `block` across all 13 reusable workflows that carry it, restoring pip,
  buildx, and Arduino package caches (#278, #279).
- Bumped `syft` default from 1.55.0 to 1.56.0 in `python-package-release.yml` (#279).

### v1.27.0 (2026-11-02)

- `security.yml` adds `gitleaks-scope` (`all-refs` default, or `pr-commits`) and reads `.gitleaks.toml` and
  `.gitleaksignore` from the base commit on pull requests in both modes; renames the history scan step to "Scan the
  commits (gitleaks)" (#260, #261).
- `wait-ci` requires every check run on the pinned head to complete and not be red (new exit code 6 `other-red`), adds
  `allow-red`, `allow-red-reason`, `require-check`, and `--require-protection`, and rechecks all check runs right before
  `--merge` (#259, #262, #263).
- Pinned action and tool bumps: `harden-runner` v2.22.3 (fixing the `westus2` `block` DNS defect), `setup-python` 7.1.0,
  `zizmor-action` 0.8.0, `docker/login-action` 4.7.0, `codeql-action` 4.39.1, OpenTofu 1.13.2, tflint 0.65.0, OPA 1.22.0,
  Trivy 0.76.1, syft 1.55.0, Semgrep 1.183.0, and default `ruff` 0.17.3 (#265, #270, #271, #273).

### v1.26.0 (2026-10-30)

- `security.yml` input `advanced-security` (`true` by default): a private repository without GitHub Advanced Security sets
  `false` once in its caller, and dependency review and CodeQL are skipped, not failed; Semgrep and gitleaks still run and
  still fail on a finding, only their SARIF uploads are skipped. A new job, `advanced-security-check`, fails the run on any
  other value. Nothing changes for a caller that does not set it (#248, #249).
- Python 3.14 and 3.15 in the `python-ci.yml` matrix: the `python-versions` default is now 3.11 to 3.15, so a caller on the
  default gains two `Test` jobs per runner on its next re-pin. `.github/python-support.json` is the one list of supported
  versions and end dates, and a test fails when a listed version passes its end date (#242, #243).
- Trusted-ref gate hardening in `doppler-secrets`: `doppler-trusted-refs-only` takes `true` or `false` in any casing and
  fails on any other value instead of switching the gate off, and a `vN.N.N` tag whose commit is not in the default branch's
  history is refused, best effort (#238, #239, #209, #218).
- `verify-published.yml` pins the signing certificate to a source repository with the new optional `source-repository`
  input (default: the calling repository). Breaking for a caller that verifies an image another repository built: it must
  set `source-repository` when it re-pins (#186, #188).
- New: the `wait-ci` watcher, which pins the head SHA (#223, #224); `agent-scan.yml`, optional advisory scans of agent
  skills and MCP tool definitions (#234, #235); `lory-audit.yml` (#202, #204); `doppler-secrets` `export: outputs` mode and
  a `names` allow-list (#207, #208).
- Semgrep 1.181.0 (#240, #241); distro legs retry `apt-get update` with backoff (#228, #229); EX-0001 widened to
  `dependency-review` and the `python-ci` test job (#225, #226).

### v1.25.1 (2026-10-25)

- Restricted the EX-0001 egress canary step to Linux runners (`runner.os == 'Linux'`) so macOS and Windows matrix legs do
  not fail on missing `getent` or `timeout` (#196, #197).

### v1.25.0 (2026-10-25)

- Security exception EX-0001 for GitHub-hosted `westus2` runners breaking `harden-runner` `block` mode: added
  `egress-policy-secretless` (default `audit`, GitHub-hosted runners only, with caches disabled in `audit`), exact policy
  validation, a fail-fast egress canary in `block` jobs, lower default `timeout-minutes` across six workflows, and
  `harden-runner` v2.22.2 (#191).
- New opt-in `threat-model.yml`: validates an OWASP Threat Dragon v2 model for AI components and requires a model update
  or `threat-model: n/a - <reason>` when configured AI paths change on a pull request (#182, #183).
- Relicensed the repository from MIT to Apache-2.0 (#156); added `ChiefGyk3D/quectel-usbnet` to the audited baseline
  (#155); bumped fixture Python to `3.14-slim` (#158) and dev `ruff` to 0.17.0 (#152, #157).

### v1.24.0 (2026-10-12)

- `tofu-ci.yml` gains opt-in read-only `tofu test` (`test: true`) and `opa test` (`policy-directories`, with
  SHA-256-pinned OPA 1.21.0) legs, both wired into the `CI green` gate (#151).

### v1.23.0 (2026-10-10)

- `security.yml` adds `gitleaks-upload-sarif` (default `true`) so private repositories without GitHub Advanced Security
  can skip the SARIF upload while keeping the gitleaks scan and failure gate (#150).

### v1.22.0 (2026-10-10)

- `project-sync.yml` adds a `repositories` input (default: the calling repository) and updates to
  `scrum-around-and-find-out` v0.1.1 so cross-account `app-owner` runs can scope installation tokens to named repositories
  (#149).
- Wiki: moved v1.18.0 through v1.21.0 into dated Roadmap blocks (#147).

### v1.21.0 (2026-10-09)

- `python-ci.yml` pins ruff in its default lint install (`ruff==0.16.9`). The default was an unpinned `pip install ruff`,
  so ruff 0.17.0, released the same day with a new default target version, turned Lint red on every caller that
  inherits it. `new-repo.sh` emits the pin and a test keeps it pinned (#146). Move the pin here, in a release.

### v1.20.0 (2026-10-09)

- `python-package-release.yml`: PyPI publishing is a caller job with direct steps (harden-runner, download the `dist`
  artifact, `pypa/gh-action-pypi-publish`). PyPI Trusted Publishing cannot use a reusable workflow as the publisher
  (pypi/warehouse#11096), and the publish action cannot run nested in a composite action. Proven by hypeman v0.3.4
  reaching PyPI (#145). `pypi` stays `false` by default and `pypi: true` fails fast with an explanation.

### v1.19.0 (2026-10-09)

- `python-package-release.yml`: the `publish-pypi` job and the `publish-allowed-endpoints` input of v1.17.0 are removed
  and PyPI publishing moves to a composite action a caller job uses (#144). The composite action did not work
  (the publish action names its image from the repository that contains it) and v1.20.0 replaces it.

### v1.18.0 (2026-10-09)

- `project-sync.yml` is a thin wrapper around [scrum-around-and-find-out](https://github.com/ChiefGyk3D/scrum-around-and-find-out)
  v0.1.0, pinned by commit. The sync script, its inliner and their tests moved to that repository; the inputs callers
  pass are unchanged, and `app-owner` is passed through (#143).

### v1.17.0 (2026-10-08)

- `app-owner` in `project-sync.yml`: a public repository on a personal account can sync to an organization's Projects
  board, with the token minted from the organization's App installation (`organization-projects: write` only) after a
  fail-closed check that the repository is public (#140, closing #139). Shipped.
- `publish-allowed-endpoints` in `python-package-release.yml`: the PyPI publish job alone may reach `ghcr.io` and
  `pkg-containers.githubusercontent.com`, so the publish action can pull its image under egress `block`. Before this,
  every publish failed at the image pull (#141). Callers that publish to PyPI need this release.
- `dast.yml`: ZAP's port is chosen below the ephemeral range and checked by binding, which targets the intermittent exit 3
  with no report; the live job runs with `-vv` (#135, ref #133). #133 stays open while it is watched for a week.
- The fixture container upgrades liblzma5 (DSA-6549-1), so its Trivy gate passes (#141).
- Wiki: v1.16.0 moved into a dated Roadmap block (#134); Department of Internal Arguments joins the audited baseline (#137).

### v1.16.0 (2026-10-08)

- Post-release vulnerability rescans in `verify-published.yml`: opt-in `rescan: true` runs a pinned Trivy over every
  platform of `image` and the release's CycloneDX SBOM and fails on `rescan-severity`; accepted advisories need a
  `where: trivy` entry in the risk register, which the weekly audit checks (#130, closing #117).
- Signed-in `dast.yml` scans of an `https://` loopback target: the sign-in probe sends the absolute URL, so ZAP keeps the
  scheme (#131, closing #129).
- The wiki's release facts (latest release, pin, date and the Unreleased list) generated from git, with a test that bans
  literal pins in hand pages (#132).

### v1.15.0 (2026-10-07)

- `dast.yml` ([dast](Workflow-dast.md)), a new reusable workflow for OWASP ZAP: it starts the caller's service on
  loopback and scans it, with the `baseline`, `full` (active rules) and `api` scans, each proved to fail on the fixture
  (#107, #109).
- Signed-in `dast.yml` scans through a ZAP context file and user, with `auth-check-url` proving the session works before
  and after; the context is parsed with ZAP's own semantics and refused when it can leave the loopback origin (#127). In
  this release the target had to be `http://`; an `https://` target failed closed (#129).
- A CycloneDX and an SPDX SBOM attached to every release of `python-package-release.yml` (`sbom`, default `true`), and
  `verify-release-sbom` in `verify-published.yml` (#99, in #106).
- The gitleaks pre-commit hook, written into an adopted repository by `scripts/new-repo.sh` (#96, in #104), and the
  audit's `pre-commit-hook` check that reads it (#112). Rolling it out to the repositories that already exist is #126, below.
- The weekly audit's organization checks: a GitHub App token per owner, and organization owners are not counted as
  outsiders (#105).
- A per-input libFuzzer timeout, `timeout-per-input`, so a hang fails the step and leaves a `timeout-*` file (#113).
- The reusable-workflow permission startup failure documented where it bites, with a test that the README caller
  grants every permission the workflow declares (#111, closing #74).
- The shared `SECURITY.md` template in `baseline/` (#110, closing #79).
- `security.yml` installs pip-audit, Semgrep and Snyk's lock under `--require-hashes`, which clears the Scorecard
  pinned-dependencies alert (#114, closing #87).
- The wiki: the two wikis merged into one generated from `docs/wiki/` (#102, #128).

## Open, measured issues

Each has a "done when" in its issue.

**Scanning**

- **#83** A Semgrep finding suppressed in source still becomes an open code-scanning alert (`security.yml` now strips
  in-source suppressed results before SARIF upload as of v1.45.0 (#521, #522); #83 stays open pending verification across
  callers; see [Security scanning explained](Security-scanning-explained.md)).
- **#97** A `dast.yml` workflow: OWASP ZAP against a service the caller starts (first caller:
  hammunition-hill). The baseline, full and api scans have shipped; what stays open is the first caller.
- **#133** A live `dast.yml` test in this repository's CI occasionally fails because ZAP exits 3 and writes no
  report. Seen twice on `main`, in two different tests; a re-run passes. Callers are not affected.

## Open: the hardening backlog

Filed 2026-10-07 after #109, as epic **#115** (nine items, in order), each to close on GitHub-hosted runners only.

- **#116** Authenticated DAST: ZAP context and user for the full and api scans. Shipped in v1.15.0 (#127).
- **#117** Post-release vulnerability rescans in `verify-published.yml`. Shipped in v1.16.0 (#130).
- **#118** Semgrep pack selection by content: Dockerfile, Terraform, OWASP Top Ten.
- **#119** Licence audit of the whole dependency tree in `security.yml` (`license-audit` job and `scripts/check_licenses.py`, stdlib-only full-tree metadata audit with the `dependency-review` denylist default).
- **#120** Fuzz corpus persistence outside anything a pull request can write.
- **#121** Block-mode egress for this repository's own CI jobs (`security-self.yml` moved to `block` in v1.45.0 (#511,
  #516); `ci.yml` direct `harden-runner` jobs remain open).
- **#122** OpenVEX generated from the risk register, attached to releases, consumed by Trivy. Implemented with `scripts/gen_openvex.py` (deterministic OpenVEX v0.2.0 generation with strict YAML safety and fail-closed expiry/justification checks), opt-in `vex-file` in `container-release.yml` (forwarded by `python-docker-release.yml`, feeding `TRIVY_VEX`, archiving `openvex.json`, and attaching/verifying a cosign `--type openvex` attestation beside the SPDX SBOM), and opt-in `rescan-vex-file` (`--vex`) in `verify-published.yml`.
- **#123** Image hardening probes: `cap-drop ALL`, `no-new-privileges`, reproducible build. Implemented in PR #615 (opt-in `probe-cap-drop-all`, `probe-no-new-privileges`, and `probe-reproducible-build` in `container-release.yml`, dogfooded in `fixture-release`).
- **#124** Docs hygiene: `SECURITY.md` releases, a lychee link check, badges (`SECURITY.md` updated for numbered SemVer releases and SHA-pinned callers, scheduled/manual `link-check.yml` with pinned `lychee` and `.lychee.toml`, and CI / Security / OpenSSF Scorecard badges in `README.md`; OpenSSF Best Practices badge still awaits the maintainer's manual web questionnaire at `www.bestpractices.dev`).

Two baseline follow-ups filed with it:

- **#125** Baseline audit: a security-policy check that every repository carries `SECURITY.md`.
- **#126** Roll the gitleaks pre-commit hook out to every repository in `baseline/repos.txt`.

## Open: hardened wiki builder and leak scan

Tracked under epic **#165** (shared docs-to-wiki builder, publish-side tree gate, and identifier-class leak scan):

- **#166** Called-workflow script delivery decision. Complete ([Called-workflow script delivery](Called-workflow-script-delivery.md), `tests/test_called_workflow_script_delivery.py`).
- **#167** `scripts/wiki_build.py` stdlib-only core builder lifted from SAFO. Complete (#625).
- **#168** `wiki.toml`: strict config loading and `as-is`, `capitalize`, and `map` page-name rules. Complete.
- **#169** Recursive source folders and linear-time exclude list with descriptor-relative traversal. Complete.
- **#172** Remove hard-coded repo slugs and branch names; strict CLI/environment validation for owner, repo, ref, and SHA. Complete.
- **#170**, **#171**, **#173** through **#180** Image handling, page options, publish tree gate, identifier leak scan, workflow wiring, `--check-links-only`, fuzzing, `gen_wiki.py` refactor, and docs remain open.

## What needs the lab: gaps GitHub-hosted runners cannot close

Everything above runs on GitHub's runners, and most of CI security should: a job that
anyone can reproduce with a fork and no hardware is a job nobody can call special. These
are the gaps that stay open until a self-hosted runner exists, listed so the
[project board](Keeping-a-project-board-current.md) can carry them as issues. The rule from
the long-form roadmap holds for every one: **a self-hosted runner never runs a pull request.**
Ephemeral, segmented, no secret beyond the job's identity, selected only by trusted refs.

| Gap | Why GitHub-hosted cannot do it | What closes it |
|---|---|---|
| **DAST against a deployed environment.** `dast.yml` scans a loopback service the job starts, signed in through a ZAP context file and user when the repository commits one, but only with a throwaway account and no real integrations, because attack traffic at anything else from a shared runner is a liability | A staging deploy needs a network only the lab controls, real credentials for an authenticated ZAP context (a committed context file cannot hold them), and the right to be attacked | A staging namespace in the lab, started from each new image, scanned with a ZAP context file and a user whose credentials come from the lab, not the repository; the staging deploy and the healthcheck below are the same runner |
| **Hardware-in-the-loop for firmware.** `arduino-ci.yml` compiles every sketch and runs host tests; nothing flashes a board | There is no board on a GitHub runner | A runner with the boards on USB, flashing each build and running the on-device tests, on `push` and tags only |
| **Long-duration continuous fuzzing.** `python-fuzz.yml` persists a bounded, PR-unwritable corpus in a dedicated non-SemVer GitHub prerelease asset on trusted default-branch runs (issue #120), but each hosted job is still time-boxed to minutes | Multi-hour nightly fuzzing compute across many targets outlasts hosted job minutes and runner limits | A self-hosted fuzzing runner that runs long nightly campaigns off the shared queue and reports crashes as issues |
| **A findings aggregator.** Code scanning on a private repository needs GitHub Advanced Security; the ZAP, Trivy, Semgrep and gitleaks SARIF has nowhere to land there, and nothing today reads findings across 24 repositories at once | GitHub's view is per repository and paid for private ones | OWASP DefectDojo (or an equivalent) in the lab taking every SARIF upload, with the dedup and the SLAs per severity in one place |
| **SBOMs that someone reads.** Every release carries a CycloneDX and an SPDX SBOM, signed; nothing watches them after the release for an advisory published later | A new CVE against a shipped dependency is found today only when the next build's audit runs | OWASP Dependency-Track in the lab, fed each release's SBOM, alerting on a new advisory against anything shipped |
| **Runtime egress of the published images.** harden-runner measures what CI reaches; nothing measures what a daemon reaches once it runs | A runner cannot hold an image in a segmented network for an hour and log its connections | The staging deploy's network with egress logging, the product-side counterpart of the `block` allow-lists |
| **Native arm64 builds and tests.** GitHub's hosted arm64 runners now cover the public repositories; a private one still builds arm64 under QEMU | Hosted arm64 is a paid tier for private repositories, and QEMU never runs the image check on real arm64 | An ARM box in the lab as a buildx node, for the private repositories |
| **Scheduled heavy jobs off the shared queue.** The weekly audit, Trivy rebuilds, Scorecard and the 1.5 GB ZAP image pull run on a schedule across every repository | Minutes and queue time, and the audit's token that reads repository settings should not have to leave anywhere | Ephemeral runners for `schedule` jobs; the audit and the register's issue-opening first, since the key that mints their tokens then never leaves the lab |
| **Pull-through caches.** Every job pulls `python:*-slim`, the action images and the ZAP image from the internet | A cache GitHub hosts is writable from a pull request; a mirror is not | Zot or Harbor as a proxy cache and devpi for the locks; hash checking still verifies every artifact |
| **Hardware-backed release signing.** Releases are signed keyless with the job's OIDC identity, which is right for a hosted runner | A hardware key cannot be plugged into a GitHub runner | A signer in the lab for the artifacts that warrant a key a person holds, beside the keyless signature, not instead of it |
| **A SIEM, a mirror.** A quiet Security tab is noticed by nobody; the only copies of the repositories outside GitHub are laptop clones | Both are services, not jobs | Wazuh fed from the code-scanning, secret-scanning and Dependabot APIs and Doppler's activity log; a push mirror to a Gitea in the lab |

Not on the list: Windows and macOS runners (GitHub hosts them), SAST, secrets and dependency
scanning (all done hosted), and anything a pull request must run, which stays hosted by rule.

## Planned, not started

From the long-form roadmap. Treat these as intentions with reasons, not commitments.

- **Image hardening in the callers**: read-only root filesystems, dropped capabilities, a smaller base image.
- **Signed commits and tags as a rule**, once every place that commits signs.
- **Hardware-backed signing keys** with subkeys per device.
- **Feed GitHub and Doppler security events into a SIEM**, so a quiet Security tab becomes an alert somewhere
  already watched.
- **A mirror of the repositories** somewhere self-controlled.
- **Mature the risk register**: a generated page, and the same shape for other accepted risks (an unpinned
  base image, a tool kept advisory).
- **Lab-hosted runners** for heavy scheduled jobs and native arm64 builds, under one rule: a self-hosted runner
  never runs a pull request. Ephemeral, segmented, no secret beyond the job's identity, selected only by trusted
  refs.
- **Pull-through caches** for images and packages (hash checking still verifies every artifact).
- **A staging deploy** that starts each new image and watches its healthcheck, to close the gap between "the image
  built" and "the image works".
- **More languages** behind the same `CI green` gate, so branch protection stays one rule per language.

## Decided against, for now

Moving the repositories into an organization as a way to get org-level rulesets was decided against in 2026-10-03
while the maintainer's own projects stayed under the personal account. The Hammunition suite has since moved
(2026-10-05), which is where the organization issues above came from; the audit remains the enforcement across
both.
