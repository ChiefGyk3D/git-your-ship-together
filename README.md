# git-your-ship-together

[![CI](https://github.com/ChiefGyk3D/git-your-ship-together/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/ChiefGyk3D/git-your-ship-together/actions/workflows/ci.yml)
[![Security](https://github.com/ChiefGyk3D/git-your-ship-together/actions/workflows/security-self.yml/badge.svg?branch=main)](https://github.com/ChiefGyk3D/git-your-ship-together/actions/workflows/security-self.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/ChiefGyk3D/git-your-ship-together/badge)](https://scorecard.dev/viewer/?uri=github.com/ChiefGyk3D/git-your-ship-together)

> Reusable workflows. Repeatable builds. Less "what the fuck broke?"

One place to fix a pipeline bug or add a scan step, instead of one per
repository. These are the GitHub Actions workflows shared by ChiefGyk3D's
Python projects: Typo Sniper, Stream Daemon, Star Daemon, Boon Tube Daemon,
SolarStorm Scout, NetPulse, jumpcloud-wazuh-bridge, yomama-as-a-service and
penguin-overlord today (`baseline/repos.txt` is the list), and whatever comes
next. Every one of them runs lint, tests, a container build, a signed
multi-arch release and six kinds of scan with three short YAML files that say
only what is specific to that project. Secrets live in Doppler, fetched over
OIDC; there is not one GitHub Actions secret in any of the ten repositories.

It is also written to be read. If you want to see what a hardened CI setup
looks like end to end, with the reasoning and the mistakes left in, start
below.

The Python workflows are what exists today because that is what these nine
projects are. Most of the repository is not language-specific: the baseline
and its audit, the Doppler design, the auto-merge workflow, the pinning,
permission and egress rules and the tests that enforce them apply to any
repository. The container release builds whatever the Dockerfile builds.
[docs/ROADMAP.md](docs/ROADMAP.md) has the plan for the rest, one CI workflow
per language behind the same `CI green` gate, so branch protection is one
rule everywhere.

## Wiki

The [wiki](https://github.com/ChiefGyk3D/git-your-ship-together/wiki) explains what
this README states: what each workflow is, why it exists (the measured incident
or threat behind it), how to call it, and what it refuses to do, written for
someone who has never opened a workflow file. It has a getting-started page, the
secrets model (Doppler and OIDC) explained from first principles, a page per
reusable workflow with its inputs table generated from the YAML, and a glossary.
It is generated from [`docs/wiki/`](docs/wiki) by `scripts/gen_wiki.py` and
never edited by hand; this README stays the authority, and where the two
disagree the wiki has a bug.

## Start here

Read in this order. Each one is short.

1. [docs/DESIGN.md](docs/DESIGN.md): why it is built this way, what it
   defends against, and what every product in the chain is for.
2. This file: how to call the workflows, how to wire Doppler, what the
   settings outside YAML are, and the lessons that cost a day each.
3. [BASELINE.md](BASELINE.md): the settings every calling repository must
   meet, with the `gh api` command that sets each one and the audit that
   checks it.
4. `tests/test_workflows.py`: the contract. Every rule in DESIGN.md is a
   test here, so a pull request that breaks one fails before review.
5. `fixture/`: the smallest project that exercises every job, run by this
   repository's own CI. Not an example to copy; the callers are.
6. A caller. [typo-sniper's `.github/workflows`](https://github.com/ChiefGyk3D/typo-sniper/tree/main/.github/workflows)
   are three files of the shape shown below, and that is the whole per-project
   footprint.
7. [docs/ROADMAP.md](docs/ROADMAP.md): what is done, what is next, and what
   the lab's spare compute could carry.

## What is in the repository

Thirty-four reusable workflows and five composite actions:

| File | What it does |
|---|---|
| `.github/workflows/python-ci.yml` | Lint, workflow lint, test matrix, coverage upload, optional CLI smoke test, single-arch container build with a check, one `CI green` gate job |
| `.github/workflows/python-fuzz.yml` | Runs every Atheris target a repository keeps under `fuzz/` for a fixed time, fails on a crash or hang and uploads the input, and persists a bounded corpus in a dedicated non-SemVer GitHub prerelease asset (never the Actions cache). `fuzz` holds `contents: read`; the separate checkout-free `persist-corpus` job holds `contents: write` on trusted default-branch runs only |
| `.github/workflows/bash-ci.yml` | shellcheck and shfmt over every tracked script, an optional test command, an optional configuration lint (yamllint, ansible-lint), workflow lint, the same `CI green` gate. Holds no token |
| `.github/workflows/tofu-ci.yml` | For OpenTofu or Terraform: fmt, validate without a backend, tflint and a Trivy configuration scan on every push and pull request, plus opt-in `tofu test` and `opa test` over policy-as-code; a plan on the default branch only, with credentials through the Doppler gate; the same `CI green` gate. Nothing applies |
| `.github/workflows/arduino-ci.yml` | For firmware built with arduino-cli: compile every sketch for a board with pinned cores and libraries, keep the binaries as an artifact, host-side tests, workflow lint, the same `CI green` gate. Holds no token; the binaries reach a release through `artifact-release.yml` |
| `.github/workflows/node-ci.yml` | For Node.js projects: `node --test` (or a caller test command) across a configurable Node.js LTS version and runner matrix, optional lint and type-check jobs, workflow lint, and the same `CI green` gate. Holds no secret, `contents: read` at most |
| `.github/workflows/container-release.yml` | Build, test, Trivy-scan, then publish multi-arch to GHCR (and Docker Hub), sign with cosign, attach a syft SBOM, record SLSA provenance. Builds whatever the Dockerfile builds |
| `.github/workflows/python-docker-release.yml` | The old name of the above: a thin caller that forwards every input, the secret and the outputs through a `./` reference at its own commit, so an existing pin keeps working. New callers use `container-release.yml` |
| `.github/workflows/verify-published.yml` | Consumer-side verification of a published image (cosign signature, SPDX SBOM attestation and build provenance verified from outside, then each platform pulled and checked) or of a GitHub release's assets (checksums, provenance, SBOMs). Read-only, no secret, no token beyond the default one |
| `.github/workflows/vendored-drift.yml` | Opt-in drift check for a file vendored from another repository: each lock file (path, source repository, commit, sha256) must match the file's hash, and an optional generator run with `--check` must agree. Read-only, no secret |
| `.github/workflows/upstream-sync.yml` | Opt-in upstream watcher: follows another repository's stable releases, pins one by full commit SHA (tags dereferenced), holds each release for N days counted from when the job FIRST SAW it (a record on the `upstream-seen` branch, never git dates), runs your build command and opens a pull request. Never merges. Needs `contents: write` and `pull-requests: write`; see [Upstream sync](#upstream-sync) |
| `.github/workflows/repin.yml` | Opt-in scheduled re-pin: when a caller's pins of these workflows are behind the latest release, opens ONE pin-only pull request (SHA and `# vX.Y.Z` comment only), refuses and names it when the release changes an input the caller uses, never merges. Needs a GitHub App (Contents, Pull requests, Workflows: write) whose private key is fetched from Doppler; without one it reports only. See [Scheduled re-pin](#scheduled-re-pin) |
| `.github/workflows/pin-comments.yml` | Opt-in check that the `# vX.Y.Z` comment on each SHA-pinned `uses:` line names the pinned commit (GitHub API lookup, bounded; an unverifiable lookup fails unless `unverified: warn`). Script: `scripts/check_pin_comments.py`. |
| `.github/workflows/stale-actions.yml` | Opt-in stale-action report: lists SHA-pinned third-party actions whose `# vX.Y.Z` comment is behind the latest GitHub release in a Markdown table and job summary without failing by default (`fail-on-stale: false`). Script: `scripts/stale_actions.py`. |
| `.github/workflows/token-drift.yml` | Opt-in check that a vendored file (brand tokens) still equals its pin, and with `check-live` that the pin still equals the source repository's file at one resolved commit (public source, `api.github.com` only). Read-only, no secret |
| `.github/workflows/node-typecheck.yml` | Opt-in TypeScript type-check for a Node project with a lockfile: `npm ci --ignore-scripts --no-audit --no-fund` then `npx --no-install tsc -p .` from one directory. The commands and the egress list (`github.com`, `api.github.com`, `registry.npmjs.org`) are fixed; no secret, `contents: read` |
| `.github/workflows/pr-title-lint.yml` | Opt-in pull request title check: a configurable Python regular expression, length ceiling and prefix bypass list. Reads only the event payload, checks out no code and holds no token |
| `.github/workflows/require-linked-issue.yml` | Opt-in pull request issue-link check: requires a GitHub closing/reference link (`Closes #N`, `Fixes #N`, `Resolves #N`, `Refs #N`, `Part of #N`, `owner/repo#N`, or issue URL) or Jira key (`KEY-N`) in the title or body outside HTML comments and code spans, ignoring self-references, with bot-only `exempt-authors` and `exempt-repos`. Reads only the event payload, checks out no code and holds no token |
| `.github/workflows/markdown-lint.yml` | Opt-in Markdown linter using a pinned, SHA-256-verified `rvben/rumdl` single binary installed through `fetch_release` with digest-keyed caching, configurable repository-relative globs, `block` egress, and GitHub Actions annotations. Script: `scripts/run_markdown_lint.py`. Holds no secret, `contents: read` only |
| `.github/workflows/base-image-digest.yml` | Opt-in scheduled check of a Dockerfile's `FROM image:tag@sha256:...` pins: resolves today's digest of each tag and fails when the pinned digest has a fixable HIGH or CRITICAL finding (Trivy, container-release.yml's flags) that the current digest does not. Read-only, no secret, no issue write |
| `.github/workflows/parallel-ci.yml` | One build, then caller-supplied checks as separate jobs that share it: a matrix over a `jobs` list, each leg downloading the one-day build artifact, with path rules that skip checks a change cannot affect (failing closed: a push, a schedule, an unmatched path or an unreadable diff runs everything), pip and tool-download caches keyed on pin files, and one `CI green` gate that counts only deliberate skips as passed. Holds no token |
| `.github/workflows/ci-gate.yml` | The gate on its own: `CI green` over the jobs a caller hands it (`parallel-ci.yml`, `bash-ci.yml`, `security.yml`, a job of its own), red on anything that failed, was cancelled or was skipped without being named. Holds no token. A reusable workflow called as a job, not the composite action `.github/actions/ci-gate` below |
| `.github/workflows/python-package-release.yml` | Build the sdist and wheel, `twine check`, refuse a tag that disagrees with the packaged version, smoke-test from the wheel, then publish to the GitHub release with SHA256SUMS and build provenance; PyPI is published from a job in the caller's own workflow with a download step and the pypa publish action as direct steps (Trusted Publishing cannot use a reusable workflow). No secret anywhere |
| `.github/workflows/artifact-release.yml` | For a file rather than an image (a `.deb`, a firmware binary, a bundle): build it with a command, then publish it to the GitHub release with SHA256SUMS, a keyless cosign signature bundle per file and build provenance. No secret anywhere |
| `.github/workflows/docs-pages.yml` | Build a static documentation site with a command you supply (MkDocs strict by default) on every pull request; upload it and deploy it to GitHub Pages from the default branch only. The two Pages writes sit on the deploy job alone |
| `.github/workflows/pages-deploy.yml` | Build a static site with a command you supply on every event and deploy it to a Cloudflare Pages project with a lockfile-pinned, integrity-checked wrangler (`npm ci --ignore-scripts`) from a push or manual run of the default branch or a version tag; never from a pull request. The Cloudflare token and account id come from Doppler over OIDC and reach one step, the deploy; nothing is stored in a workflow file or a GitHub secret. An optional check that the live URL serves the deployed content. The OIDC grant sits on the deploy job alone, which runs none of your commands |
| `.github/workflows/threat-model.yml` | Validate an OWASP Threat Dragon v2 model (shape, IDs, flows, trust boundary, status and severity on every threat). Only `Mitigated` threats require mitigation text to pass validation. `NotApplicable` counts toward optional topic and taxonomy checks only with a reason in `mitigation`. An optional severity threshold applies to `Open` threats. A pull request that changes the AI surface must update the model or record `threat-model: n/a - <reason>`. Requires only `contents: read` |
| `.github/workflows/agent-scan.yml` | Optional, advisory scans of agent content with two Cisco AI Defense scanners, static engines only: `cisco-ai-skill-scanner` over the skill directories or entry files you name, `cisco-ai-mcp-scanner` (`static` mode) over MCP tool, prompt and resource definitions. Off unless you pass paths, advisory unless you pass `fail-on-severity`; SARIF to code scanning and a job summary. No LLM engine, no cloud engine, no key. The scan jobs hold `contents: read`; two upload jobs hold the one write |
| `.github/workflows/lory-audit.yml` | A scheduled or on-demand deep-dive audit by Lory (Lorikeet Security's AI pentester) through its pipeline scan API. Advisory by default, `fail-on-findings` to block; a failed, oversize or malformed call always fails the job. Findings are not copied into GitHub. Not a per-pull-request gate. Holds `contents: read` and one secret, `LORY_PIPELINE_TOKEN`, in one step. See [Lory audit](#lory-audit) |
| `.github/workflows/wiki-publish.yml` | Run a command that generates a wiki tree, then replace the repository's GitHub wiki with it, as `github-actions[bot]`, only when something changed, from the default branch only. The write token sits on a job that runs none of your code |
| `.github/workflows/project-sync.yml` | Keeps a GitHub Projects v2 board current: adds an issue or pull request when it opens, moves it to Done with a date when it closes or merges, and a weekly reconcile repairs what an event missed. The token comes from Doppler over OIDC; nothing from a pull request is checked out. See [Keeping a project current](#keeping-a-project-current) |
| `.github/workflows/dast.yml` | OWASP ZAP against a loopback service the caller starts: the `baseline` scan (spider and passive rules, no attack traffic), the `full` scan (the active rules too: injection, cross-site scripting, traversal) or the `api` scan (the active rules over an OpenAPI, SOAP or GraphQL definition), optionally signed in through a ZAP context file and user, with a `fail-on` threshold; reports kept as an artifact, findings uploaded as SARIF under category `zap`. The caller's service runs in a job that holds only `contents: read`; the upload is a second job that runs none of it. See [DAST](#dast-owasp-zap) |
| `.github/workflows/security.yml` | CodeQL (the `actions` language included by default), gitleaks, a dependency audit (pip-audit, and any other tool by command), Semgrep, dependency review on pull requests (with a licence denylist), optional Snyk, optional OpenSSF Scorecard |
| `.github/workflows/dependabot-auto-merge.yml` | Queues a Dependabot bump to merge itself once the required checks pass, up to a size you choose |
| `.github/actions/doppler-secrets` | Fetches a Doppler config as masked environment variables (default), or with `export: outputs` as one masked JSON output only the steps you hand it to can read; `names` narrows either to an allow-list. Over OIDC or a Service Token. The workflows inline a copy of its decide step (see the design rules); this is the source |
| `.github/actions/wait-ci` | Pins a commit and waits for its required check (`CI green` by default, exact name) to pass, then optionally squash-merges exactly that commit with `--match-head-commit`. Also requires every other check run on that commit to be complete and not red, and waits while one is open (an optional `allow-red` list records a named exception, `require-check` names late workflows, and a green is believed only after two identical reads one interval apart). `scripts/wait-ci.sh --from-protection` reads the gate from the default branch's required checks (nested names like `ci / CI green` included), and a gate name that never reports while everything else is done fails fast with exit 2 (`missing`) listing the names that did report. Exit codes: 0 green, 1 gate red, 2 timeout or missing, 3 hung, 4 head moved, 5 queued, 6 another check red. Wraps `scripts/wait-ci.sh`; a monitor's tool, not a step of the run it waits on. See [wait-ci](docs/wiki/Action-wait-ci.md) |
| `.github/actions/classify-changes` | Says whether a pull request changes only paths the caller calls docs only (for example `docs/**`, `tests/**`, `*.md`), from the changed-file list the API returns, never from the checkout. Output `docs-only=true` only when every path matches, none is under `.github/` or the caller's never-skip list, the head has not moved and the count matches the event's; anything unconfirmed is `false`, so the job runs. Wraps `scripts/classify_changes.py`. See [Docs-only fast path and parallel CI](docs/wiki/Docs-only-fast-path.md) |
| `.github/actions/ci-gate` | The body of a caller's own `CI green` job: every needed job must be `success`, and the one exception is a named job `skipped` while the classify-changes job succeeded with `docs-only=true`. A pull request from a fork may also skip the jobs named in the optional `fork-skippable-jobs` (they need a token a fork does not get), only when the caller's `fork-pull-request` is `true`. A skip for any other reason, a failure, a cancellation or a job missing from `needs` fails. The caller passes `needs: ${{ toJSON(needs) }}` as an input (it has no default, and an empty or non-JSON value fails); v1.32.0's and v1.33.0's copies cannot be loaded by a runner, use v1.33.1 or later. A composite action called as a step, not the reusable workflow `ci-gate.yml` above. Wraps `scripts/ci_gate.py`. See [Docs-only fast path and parallel CI](docs/wiki/Docs-only-fast-path.md) |
| `.github/actions/egress-policy-check` | Fails a job unless every egress policy input is exactly `audit` or `block`. The workflows inline a copy of it; this is the source |

This repository's own pipeline, which runs the workflows against a real
project before any caller pins them:

| File | What it does |
|---|---|
| `.github/workflows/ci.yml` | actionlint, zizmor, the pytest contract, then `python-ci.yml`, `bash-ci.yml`, `tofu-ci.yml`, `arduino-ci.yml`, `python-package-release.yml`, `artifact-release.yml`, `docs-pages.yml`, `wiki-publish.yml`, `threat-model.yml`, `agent-scan.yml` and `python-docker-release.yml` called at the pull request's own ref against `fixture/` (bash-ci over the whole repository; bash-ci and the package build in block mode), and a `CI green` gate that needs all of it |
| `.github/workflows/security-self.yml` | `security.yml` called the same way, on push, pull request and a Monday schedule |
| `.github/workflows/fixture-image.yml` | Publishes the fixture image `ghcr.io/chiefgyk3d/gyst-fixture` from `fixture/gyst-fixture/` through this repository's own `container-release.yml` (signed, SBOM and provenance attested), on a manual run or a push to `main` that changes the image source. `fixture verify` and `fixture rescan` check it, pinned by the digest in `fixture/gyst-fixture/DIGEST`. Not reusable |
| `.github/workflows/fixture-upstream-sync.yml` | Runs `upstream-sync.yml` at this ref as a dry run against `fixture/upstream-sync/upstream.json` on pushes to `main` that change upstream-sync files or on manual runs; validates inputs and prints the plan without writing branches or pull requests. Not reusable |
| `.github/workflows/dependabot-auto-merge-self.yml` | `dependabot-auto-merge.yml` called the same way, so this repository's own bumps exercise it |
| `.github/workflows/main-verify.yml` | After a push to `main`, every six hours and by hand: read the head commit's required checks; none reported after 10 minutes, start `ci.yml` by `workflow_dispatch` (`actions: write` on that one job) and wait, bounded; fail when a required check is red or never completes. Logic in `scripts/verify_main.py`. See [Verify main](docs/wiki/Verify-main.md) |
| `.github/workflows/release.yml` | Tag-triggered self-release (`push` of `v*.*.*`): read-only `verify` job runs `scripts/check_release_tag.py` to require a strict `vMAJOR.MINOR.PATCH` signed annotated tag reachable from `main`, green `CI green` on that exact SHA, no existing release, and a non-empty `## vX.Y.Z (YYYY-MM-DD)` entry in `CHANGELOG.md`; checkout-free `publish` job (`contents: write`) verifies the notes SHA-256 and draft absence, then creates the GitHub Release without ever overwriting an existing one. Not reusable |
| `.github/workflows/wiki.yml` | `wiki-publish.yml` called the same way for this repository's own wiki: `docs/wiki/` is the source and `scripts/gen_wiki.py` the generator, which renders every reusable workflow's inputs table from its YAML. Publishes from `main` only. See [`docs/wiki/Maintaining-this-wiki.md`](docs/wiki/Maintaining-this-wiki.md) |
| `.github/workflows/audit.yml` | The weekly audit: `scripts/audit_baseline.py` auto-enumerating every non-fork, non-archived, non-empty repository across both owners on Monday 07:00 UTC (logging the diff against `baseline/repos.txt`), with GitHub App installation tokens (one per owner) minted from a key in its own Doppler project; and an issue here for each risk-register entry about to expire. Not reusable; see [The weekly audit](#the-weekly-audit) |
| `.github/workflows/fleet-status.yml` | The fleet report: `scripts/fleet_status.py` on Monday 06:37 UTC and on demand, one table in the job summary and a JSON artifact: GYST pins against the latest release, local action pin lag against GYST's canonical pins (including `harden-runner`), open Dependabot alert counts by severity, default-branch protection and required check names, the newest push result, stuck in-progress runs (`>20` minutes), risk-register and security-exception expiry countdowns, and upstream pinned action releases, for the non-archived, non-fork repositories of the owner. Counts only; `contents: read`, no secret, so what the job token cannot read is `n/a`. Not reusable; the script also runs by hand with your own token |
| `.github/workflows/link-check.yml` | Weekly (Sunday 06:17 UTC) and on-demand external documentation link check over `README.md`, `SECURITY.md`, and `docs/wiki/` using a pinned, SHA-256-verified `lychee` binary (`v0.24.2`) and `.lychee.toml`. Runs off pull requests so transient third-party outages do not block merges; `contents: read`, no secrets, `audit` egress by construction. Not reusable |
| `.github/dependabot.yml` | Weekly action and pip bumps with a seven-day cooldown, actions grouped into one pull request |
| `fixture/` | A package with a console script, one test, a non-root Dockerfile, a hash-pinned `requirements.txt`, and one shell script with its own test: one of everything a job needs. `fixture/README.md` says how to regenerate the lock |
| `tests/` | The contract, as pytest, one file per thing it holds still. See [Developing](#developing) |
| `.github/requirements/`, `scripts/tool_locks.py` | The hash locks of pip-audit and Semgrep that `security.yml` carries inline, and the script that resolves them and copies them in |
| `pyproject.toml`, `requirements-dev.txt` | ruff and pytest configuration, and the three pinned tools the tests need |

And what keeps the callers honest:

| Path | What it is |
|---|---|
| `BASELINE.md` | The minimum every calling repository meets: people, branch protection, secrets, workflows, Actions settings, scanning, risk exceptions |
| `baseline/repos.txt` | The tracked repository inventory used for `risk-register.yaml` validation, default owner discovery, `--static-list` runs, and live-enumeration diff reporting |
| `baseline/SECURITY.template.md` | The private vulnerability reporting policy copied and filled in as `SECURITY.md` in each calling repository |
| `baseline/selected-actions.json` | The allowed-actions policy every repository sets: GitHub-owned plus the named third parties these workflows use, subdirectory forms included |
| `baseline/risk-register.yaml` | Every advisory a pipeline is told to ignore, with the reason, the mitigation, an owner and an expiry. See [Risk register](#risk-register) |
| `scripts/gen_openvex.py` | Generates deterministic OpenVEX v0.2.0 JSON documents (`https://openvex.dev/ns/v0.2.0`) from a risk-register YAML file (defaulting to `--where trivy`, deriving `@id` from caller `--repo`/`--document-id` or a neutral `urn:openvex:sha256:...` URI, writing mode `0600`, failing closed on malformed YAML, invalid URIs, missing justifications, or expired advisories) and holds the stdlib validator inlined into `container-release.yml` and `verify-published.yml` |
| `baseline/severity-policy.yaml` | Maximum age in days for open Dependabot and code-scanning alerts by severity (`critical`, `high`, `medium`, `low`), shared by `scripts/audit_baseline.py` (`open-alerts`) and SAFO |
| `baseline/ruff.toml` | Canonical shared Ruff baseline configuration (`target-version = "py312"`, `line-length = 100`, unified rules `E, F, B, I, UP, S, SIM, RUF`, `S101` test ignores). Extended directly by this repository's `pyproject.toml`, or vendored by callers with `vendored-drift.yml` and passed via `python-ci.yml`'s `ruff-config` input |
| `baseline/mypy.toml` | Canonical shared mypy baseline template (`python_version = "3.12"`, `check_untyped_defs`, `warn_redundant_casts`, `warn_unused_ignores`). Vendored by callers with `vendored-drift.yml` and passed via `mypy --config-file` in `typecheck-command`, or copied into `pyproject.toml` |
| `scripts/audit_baseline.py` | Reads each repository's settings and workflows from the API and reports PASS, FAIL or UNKNOWN per baseline item. Exit 0 only when every check passed |
| `scripts/new-repo.sh` | Adopts a repository, or starts one: reads what it holds, writes the caller workflows and `dependabot.yml` from that (leaving Doppler out unless requested or detected), commits on a branch and opens the pull request, applies every BASELINE setting, and prints the follow-up command to add the repository to `baseline/repos.txt` without dirtying this checkout. `--dry-run` writes the files somewhere else and prints the settings instead; that is what its test runs |
| `scripts/repin.sh` | Moves a repository's pins of these workflows to a release, changing only the SHA and the `# vX.Y.Z` comment: `status` (pinned against latest, with ages), `apply`, and `pr` (branch, push, pull request; never merges). Lists other copies of the old SHA in tracked files (exit 11) and rewrites them with `--also-update-literals`. A Dependabot template with a GYST group is in `examples/dependabot-gyst.yml`; `examples/dependabot-template.yml` is the general one (Actions, pip, docker, npm, gomod, each with the 7-day cooldown the weekly audit checks). See [repin](docs/wiki/Script-repin.md) |
| `examples/config-notes-dotfiles-caller.yml` | Minimal starter caller for config, notes, and dotfile repositories with no language build: calls `security.yml` (`codeql-languages: actions`, `pip-audit-requirements: ""`, `egress-policy: block`) plus `ci-gate.yml` to produce `gate / CI green`, with top-level `permissions: {}` and no Doppler setup required |
| `scripts/check-claude-gitlinks.sh` | Canonical stdlib bash check that reads the git index with `git ls-files -s -z`, fails on any mode-160000 gitlink at or under `.claude/`, and with `--require-ignore` fails when `.claude/worktrees/` is not ignored by a repository `.gitignore` (exit 2 outside a git checkout or on unreadable git state). Inlined byte-for-byte into `python-ci.yml`, `bash-ci.yml`, `tofu-ci.yml`, `node-ci.yml` and `arduino-ci.yml` |
| `scripts/wait-ci.sh` | The CI watcher behind `.github/actions/wait-ci`: pins the head SHA, waits for the required check and every other check on that commit, optionally squash-merges it. A second line only: the atomic guarantee is GitHub-enforced required checks or a merge queue (`--require-protection` fails when the base branch has none). Tested against a fake `gh` in `tests/test_wait_ci.py` |
| `scripts/doppler-ci-set.sh` | Sets one secret in the shared Doppler `ci` config. The value is typed twice with echo off and never reaches a command line, shell history or the terminal |
| `docs/wiki/` | The source of the [GitHub wiki](https://github.com/ChiefGyk3D/git-your-ship-together/wiki), a generated mirror: edit here, never on github.com. A change that alters what a person would read changes the page in the same pull request |
| `scripts/gen_wiki.py` | Builds the wiki from `docs/wiki/`: rewrites links for a flat wiki (a link to nothing is an error) and renders each workflow's inputs, secrets and outputs from its YAML. `--check` writes nothing and goes red on a stale wiki tree or README workflow/action table, count heading, or caller-example drift |
| `docs/DESIGN.md` | The reasoning: the threat model, why Doppler, the products, what the tests enforce |
| `docs/ROADMAP.md` | What is done, what is next, and what the lab could carry |

## Design rules

Applied throughout, and each one is a test:

- **Doppler is the single source of truth for secrets, in CI as well as at
  runtime.** A workflow authenticates to Doppler with a short-lived token
  minted from the job's own GitHub OIDC identity. Nothing is duplicated into
  GitHub's encrypted secrets. See [Doppler setup](#doppler-setup).
- **Every third-party action is pinned to a commit SHA** with a version
  comment; Dependabot moves both together. `tests/test_workflows.py` fails
  otherwise, and zizmor fails a caller whose comment and SHA disagree.
- **Permissions are declared per job and every write is on a list** with a
  reason (`ALLOWED_WRITES` in the tests). `contents: read` at the top of every
  file; jobs widen only what they need.
- **Nothing from an untrusted context is interpolated into a shell.** Values
  pass through `env:`. That includes every command a caller supplies.
- **Every job has a timeout**, and every checkout sets
  `persist-credentials: false`.
- **Every job starts with harden-runner.** The `egress-policy` default
  varies by workflow. `audit` logs outbound connections and `block` allows only
  listed endpoints. See [Egress](#egress).
- **The job that runs the caller's code holds no OIDC token.** The test job
  has `contents: read` and nothing else. Coverage goes to Codecov from a
  separate job that only ever touches the report artifact.
- **Secrets are fetched only on a trusted ref.** A push to the default
  branch, a version tag (vN.N.N) or a schedule. A pull request gets a notice and nothing.
- **A publishing build never reads the Actions cache.** Anyone who can open
  a pull request can write to that cache, and a poisoned layer inside a
  signed release is the one outcome the signature cannot undo.
- **The workflows never reference this repository by branch.** A reusable
  workflow cannot name the commit it runs from, so the Doppler steps are
  inlined rather than referenced as `@main`; a test holds the four copies
  identical to `.github/actions/doppler-secrets`.

## Calling the workflows

Callers pin a **commit SHA with the version in a comment**, the same rule
every third-party action is held to here, and Dependabot moves the pin (see
[Versioning and deprecation](docs/wiki/Versioning-and-deprecation.md) for
SemVer rules, breaking-change criteria, and deprecation windows):

```yaml
uses: ChiefGyk3D/git-your-ship-together/.github/workflows/python-ci.yml@<sha> # vX.Y.Z
```

Resolve a tag with `git ls-remote --tags <repo> 'refs/tags/vX.Y.Z*'` and take
the `^{}` (peeled) line when there is one: an annotated tag's own SHA is a tag
object, not a commit. Four pins in the first version of this repository were
tag objects; GitHub happened to resolve them, Dependabot would not have.

Secrets are passed by name, never with `secrets: inherit`, so a called
workflow can only ever see the one secret it declares. `DOPPLER_TOKEN` is
the Service Token fallback and may be unset; every caller here leaves it
unset and uses OIDC.

### Hygiene

Three habits apply to every shared workflow, and tests hold them.

- **`disable-sudo: true`** on every harden-runner step, so a compromised step
  cannot become root on the runner. The two exceptions are the jobs that run a
  caller's own install command, which a caller may legitimately write as
  `sudo apt-get install ...`: the `test` job of `bash-ci.yml` and `arduino-ci.yml`
  (`test-install-command`) and the `build` job of `artifact-release.yml`
  (`build-install-command`). Nothing in a shared workflow's own steps uses sudo.
- **Downloaded tools are cached, and still hash-checked.** `bash-ci.yml`
  (shellcheck, shfmt), `tofu-ci.yml` (OpenTofu, tflint) and `arduino-ci.yml`
  (arduino-cli) cache the downloaded archive with `actions/cache` under the key
  `tool-<name>-<pinned version>-<runner os>-<runner arch>`. The job then checks
  the archive on disk against the pinned SHA-256 whether it came from the cache
  or the network; a cached file that fails is thrown away and fetched again, so
  the cache can save a download but never lower the bar. `arduino-ci.yml` also
  caches arduino-cli's download staging directory, keyed on the arduino-cli
  version and a hash of `cores`, `additional-urls` and `libraries`;
  arduino-cli verifies each package against its index checksum before installing
  it. `python-ci.yml` keeps setup-python's pip cache. The publishing workflows
  cache nothing.
- **Concurrency belongs to the caller.** A reusable workflow cannot carry it:
  a called workflow's `github.workflow` is the caller's name, so the same group
  would cancel the caller itself. Put this in the caller's `ci.yml`, as the
  sample below and `scripts/new-repo.sh` do: a newer push cancels an older
  *pull request* run, but a run on the default branch or a tag is never
  cancelled half way through.

  ```yaml
  concurrency:
    group: ${{ github.workflow }}-${{ github.ref }}
    cancel-in-progress: ${{ github.event_name == 'pull_request' }}
  ```

### CI

A real caller, trimmed. The comment at the top of each caller says what is
specific to that project, because the file is otherwise the same everywhere.

```yaml
name: CI
on:
  push: { branches: [main] }
  pull_request:
  workflow_dispatch:

permissions:
  contents: read

concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}

jobs:
  ci:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/python-ci.yml@<sha> # vX.Y.Z
    permissions:
      contents: read
      pull-requests: read   # the skip-docs-only classify job lists the changed files
      id-token: write   # required even with codecov: false; job permissions are static
    secrets:
      DOPPLER_TOKEN: ${{ secrets.DOPPLER_TOKEN }}   # optional fallback, unset means OIDC only
    with:
      python-versions: '["3.12", "3.13", "3.14", "3.15"]'
      install-command: |
        python -m pip install --upgrade pip
        pip install --require-hashes -r requirements-dev.txt
      test-command: pytest
      coverage-test-command: pytest --cov=src --cov-report=xml
      lint-install-command: pip install "$(grep -E '^ruff==' requirements-dev.in)"
      lint-command: ruff check src/ tests/
      smoke-command: typo-sniper --version
      dockerfile: docker/Dockerfile
      docker-test-command: |
        docker run --rm "$IMAGE" --version
        test "$(docker run --rm --entrypoint id "$IMAGE" -u)" != "0"
      egress-policy: block
      doppler-project: ci
      doppler-config: ci
      doppler-identity-id: ${{ vars.DOPPLER_IDENTITY_ID }}
```

Point branch protection at the **CI green** job (`ci / CI green` as a caller
reports it). It needs every other job and fails if any of them failed, so a
job added here can never merge unchecked. A repository with more than one
language calls one shared CI workflow per language from one job each, and
requires each job's gate: `ci / CI green` and `shell / CI green`, say. The
audit derives that set from the caller's workflow files.

The `test` job runs the caller's own code and holds no OIDC token. Coverage is
uploaded to Codecov by a separate `coverage` job that downloads the report
artifact and never runs on a pull request, so nothing the test suite or its
dependencies can execute ever runs beside a secret. Coverage therefore
appears on Codecov per push to the default branch, not per pull request.

Inputs of `python-ci.yml`:

| Input | Default | Meaning |
|---|---|---|
| `python-versions` | `'["3.12", "3.13", "3.14", "3.15"]'` | JSON array for the test matrix. The default is every CPython still in security support (floor 3.12+), held in `.github/python-support.json` with each version's end date; `tests/test_python_support.py` fails when a listed version is past its end date, so the default shrinks on schedule |
| `runners` | `'["ubuntu-24.04"]'` | JSON array of runner labels for the `test` matrix; the first entry also uploads coverage; `ubuntu-24.04-arm` is native arm64, `macos-15` and `windows-2025` also work (commands run under bash) |
| `distros` | `'[]'` (skips the job) | JSON array of container images to run the tests in as well, e.g. `'["debian:13", "kalilinux/kali-rolling"]'`; see [Operating systems](#operating-systems) |
| `distro-runners` | `'["ubuntu-24.04"]'` | Runner labels the `distros` run on; add `ubuntu-24.04-arm` for native arm64 |
| `distro-setup-command` | install python3, venv, pip, git and ca-certificates with `apt-get`, else `dnf` | Shell run as root in each image before the install command |
| `distro-egress-policy` | `block` | harden-runner policy for the `distro` job only; `audit` for a distribution whose mirrors are not on the list |
| `distro-allowed-endpoints` | the measured list | The `distro` job's own allow-list, kept apart from `allowed-endpoints`: `mirror.gcr.io` (tried first for Docker Hub images with bounded pull retry), Docker Hub registry/auth/CloudFront CDN fallback, the Debian, Ubuntu, Kali and Parrot mirrors, and PyPI. Default `block` egress intentionally excludes the shared S3 virtual host (`#474`) and guarantees Docker Hub pulls only via `mirror.gcr.io` or `production.cloudfront.docker.com`; uncached legacy-S3 images require mirroring to `ghcr.io` (plus `ghcr.io:443 pkg-containers.githubusercontent.com:443` in `extra-allowed-endpoints`) or caller opt-in via `extra-allowed-endpoints` |
| `distro-continue-on-error` | `false` | Let a failing distro run leave the gate green, for a suite that assumes a non-root user or a newer Python than the distribution ships. |
| `distro-user` | `""` (root) | Non-root user for the `distro` job's install and test commands (setup still runs as root for `apt-get`/`dnf`). Empty preserves root execution; set `runner` to use the host runner's non-zero UID:GID or a numeric `uid:gid` in `1..2147483647`. Creates an atomic `0700` temp directory with private `HOME`, `TMPDIR` and `venv` subdirectories inside the container and drops privileges before install and test; `0` or any invalid value fails closed before `docker run` |
| `pr-python-versions` | `""` (off) | JSON array of versions the `test` matrix runs on a pull request, e.g. `'["3.12", "3.15"]'` (oldest and newest). Empty runs `python-versions` on every event, so a caller that sets nothing sees no change. Push, schedule and dispatch always run the full `python-versions`; add a `schedule` trigger for a weekly full run. Entries must be in `python-versions`, and with `coverage-threshold` set `coverage-python-version` must be one of them (a bad value fails the job). `CI green` is unchanged |
| `skip-docs-only` | `false` | Leave `test` and `distro` out of a pull request that changes only markdown, with no wiring in your `ci.yml`. A built-in `classify` job (the same classifier as the `classify-changes` action) reads the changed files from the API. Off by default because a workflow cannot read whether a repository is private. Every caller grants `pull-requests: read` in its `permissions:`, whether or not it sets this input; the classifier reads the changed files with it, and without it the classifier fails closed and every job runs. Lint and the security scans never skip, and `CI green` still fails on any failed job |
| `docs-only-patterns` | `*.md` and `docs/**/*.md` | Globs for the paths that make the tests unnecessary, used with `skip-docs-only`. Anchored at the root, `*` stops at `/`, `**` crosses it |
| `never-skip-patterns` | `""` | Globs that always run every job, on top of `.github/**`; list a markdown file your tests read |
| `coverage-python-version` | `3.13` | The matrix leg that uploads coverage |
| `install-command` | upgrade pip, `pip install -r requirements.txt` | Run before tests on every leg |
| `test-command` | `pytest` | The test suite |
| `coverage-test-command` | `""` (off) | Run instead of `test-command` on the coverage leg only (`coverage-python-version`, first runner), so other legs skip coverage overhead. Empty runs `test-command` on every leg, so a caller that sets nothing sees no change. Reaches the shell through `env:`, never interpolated |
| `xdist` | `true` | Run the `test` job's pytest in parallel by default: installs hash-locked `pytest-xdist` after `install-command` and sets `PYTEST_ADDOPTS=-n <xdist-workers>` for the `test-command` step only. Opt out with `xdist: false` and a comment stating the reason for suites that cannot run in parallel (shared fixed ports, global state, or an unactivated custom virtualenv). The command runs as written, so a command that chains scripts before `pytest` is unchanged and every `pytest` in it is parallel. The `distro` job does not use it. Tests must not share state (a port, a file) to run under it, and test ids must be the same on every worker (no memory addresses in a parametrize id). See [Docs-only fast path and parallel CI](docs/wiki/Docs-only-fast-path.md) |
| `xdist-workers` | `auto` | With `xdist`: `auto`, `logical` or a whole number of workers; anything else fails the job |
| `non-group-writable-python` | `false` | Run the `test` job with a Python interpreter whose full directory chain (including symlink targets and `sys.base_prefix`) has no group-writable or world-writable components, working under `disable-sudo: true`. Copies a group-writable toolcache installation into a `0700` directory under `$HOME`, builds a clean virtual environment, verifies every path component and the live interpreter, and fails closed on Windows or misconfigured permissions |
| `coverage-file` | `coverage.xml` | Uploaded as an artifact when present |
| `coverage-threshold` | empty (no check) | Minimum total line coverage as a percentage, e.g. `85`. The `test` job fails below it, judged from the `line-rate` of `coverage-file` (Cobertura XML, as coverage.py and pytest-cov write it) on the leg that uploads it; the test command must write that file |
| `codecov` | `false` | Also upload to Codecov over GitHub OIDC; no token, the repository just has to be enabled in the Codecov GitHub App |
| `lint-python-version` | `3.13` | Python for the lint job |
| `lint-install-command` | `pip install "ruff==0.17.3"` | Installs the linters; ruff is pinned so a new ruff release cannot turn every caller red at once |
| `lint-command` | `ruff check .` | The lint step |
| `ruff-config` | empty (off) | Optional repository-relative path to a shared Ruff TOML config file (for example `vendor/gyst/ruff.toml`, vendored from `baseline/ruff.toml` and guarded by `vendored-drift.yml`). Empty leaves existing callers unchanged. Supported on POSIX runners (Linux or macOS) only; non-POSIX/Windows runners fail closed when set. When set, the path is validated inside the workspace (rejecting whitespace-only values, leading `-`, `=`, `..`, absolute paths, control characters, symlinks, non-regular files and malformed TOML or invalid Ruff config schemas) in a step that fails closed even when `lint-continue-on-error` is set, passed via `--config` to `ruff check` and `ruff format` invocations inside `lint-command`, and exported as `RUFF_CONFIG` |
| `lint-continue-on-error` | `false` | Report lint failures without failing CI. A migration aid; no caller sets it any more |
| `typecheck-install-command` | empty | Installs the type checker, e.g. `pip install mypy==2.4.1`; empty installs nothing |
| `typecheck-command` | empty (skips the job) | Type-checks, e.g. `mypy src`; runs as the `Type check` job on `lint-python-version` and is part of the gate |
| `fragment-check-command` | empty (skips the job) | Pull requests only, full history, `BASE` set to the base branch name: the `Changelog fragment` job. See [Pull-request checks](#pull-request-checks) |
| `commit-claims-command` | empty (skips the job) | Pull requests only, full history, `BASE` and `HEAD` set: the `Commit claims` job. See [Pull-request checks](#pull-request-checks) |
| `smoke-command` | empty (skips the job) | Run after installing the project, e.g. `my-cli --version` |
| `smoke-install-command` | `pip install .` | Installs the project for the smoke test |
| `docker-build` | `true` | Build the image, single platform, never pushed |
| `dockerfile` | `Dockerfile` | Path to the Dockerfile |
| `docker-context` | `.` | Build context |
| `docker-test-command` | empty (skips the check) | Run against the built image; `$IMAGE` names it |
| `workflow-lint` | `true` | actionlint and zizmor over the caller's own `.github/workflows` |
| `claude-gitlink-check` | `true` | Fail in `lint` right after checkout if the git index contains any mode-160000 gitlink at or under `.claude/` (catches agent worktrees committed by `git add -A`; normal submodules outside `.claude/` pass). Inlines `scripts/check-claude-gitlinks.sh` byte-for-byte |
| `require-claude-worktrees-ignore` | `false` | With `claude-gitlink-check`, also fail when `.claude/worktrees/` is not ignored by a repository `.gitignore` |
| `zizmor-persona` | `regular` | zizmor strictness: `regular`, `pedantic`, `auditor` |
| `egress-policy` | `audit` | harden-runner on every job except `distro`: `audit` logs outbound connections, `block` allows only `allowed-endpoints` |
| `egress-policy-secretless` | `block` | harden-runner policy for the jobs that hold no stored secret, no OIDC token and no write-scoped token, and whose output no privileged job consumes verbatim as code or a build output (`test` is a stated EX-0001 extension: its coverage report is a data file that the privileged `coverage` job sends to Codecov); exactly `audit` or `block`. Security exception EX-0001 is closed (2026-11-02), see [Known CI platform issue: westus2 (EX-0001)](#known-ci-platform-issue-westus2-ex-0001). `audit` opts out if the defect recurs |
| `allowed-endpoints` | the measured list | harden-runner allow-list for `block`, space-separated `host:port`; see [Egress](#egress) |
| `extra-allowed-endpoints` | empty | Appended to the list, for hosts only this repository reaches |
| `doppler-project`, `doppler-config`, `doppler-identity-id` | empty | Deprecated no-ops kept for caller compatibility; `python-ci.yml` uploads to Codecov over OIDC and fetches no Doppler secrets |
| `doppler-trusted-refs-only` | `true` | Deprecated no-op kept for caller compatibility |
| `timeout-minutes` | `15` | Per-job timeout |

Every command input (`lint-command`, `test-command`, `smoke-command`,
`docker-test-command`, the install commands) reaches the shell as an
environment variable run by `bash -eo pipefail -c`, never by template
expansion into the script. Multi-line values work as written.

#### Operating systems

GitHub-hosted runners come in four kinds: Ubuntu, Ubuntu on arm64
(`ubuntu-24.04-arm`), macOS and Windows. List the ones you want in `runners`
and the `test` job runs every Python version on each. Every other
distribution is tested inside its official container image, on an Ubuntu
runner, with `distros` and `distro-runners`; putting `ubuntu-24.04-arm` in
`distro-runners` runs the same images natively on arm64, with no emulation.

Each image gets the workspace mounted, the install and test commands as
environment variables and a fresh virtual environment, after
`distro-setup-command` has installed Python and git with `apt-get` or `dnf`.
Set `distro-user: runner` (to match the host runner's non-zero UID:GID) or a
numeric `uid:gid` to drop privileges before creating the virtual environment
and running `install-command` and `test-command`, with `0700` `HOME` and
`TMPDIR` inside the container.

| To cover | Use |
|---|---|
| Ubuntu, Xubuntu, Kubuntu, Pop!_OS | `ubuntu:24.04`. Xubuntu and Kubuntu share Ubuntu's userland and Pop!_OS is Ubuntu with its own packages on top, so this covers anything that does not need a desktop session |
| Debian 12, Debian 13 | `debian:12`, `debian:13` |
| Raspberry Pi OS | Debian 12 or 13 on arm64: `debian:12` or `debian:13` with `ubuntu-24.04-arm` in `distro-runners`. This is the same userland on the same architecture, not a Raspberry Pi |
| Kali | `kalilinux/kali-rolling` |
| Parrot | `parrotsec/core` |
| Qubes | Qubes has no userland of its own; its templates are Debian or Fedora, so `debian:13` and `fedora:42` cover it |

The `distro` job runs in `block` mode with its own list,
`distro-allowed-endpoints`: Docker Hub for the image pull and the package
mirrors of the Debian, Ubuntu (amd64 and arm64), Kali and Parrot images. Fedora
and anything else that uses `dnf` is not on it, because `dnf` picks its mirror
from a metalink answer that differs from run to run, so no fixed host list
stays green. A caller testing `fedora:*` sets `distro-egress-policy: audit`
for that job, or adds the mirrors it observed to `extra-allowed-endpoints`.
A distribution's own extra repository goes in `extra-allowed-endpoints` too.

Kali and Parrot are pinned: the default `distro-setup-command` rewrites `http.kali.org`
in the image's apt sources to `kali.download`, because the official redirector
answers each request with a different mirror and a block list cannot follow
that. `kali.download` is the CDN behind it and is one name, on port 80.
Parrot's package redirector (`director.parrot.sh`) rotates the same way, so
its `deb.parrot.sh/parrot` sources are rewritten to `deb.parrot.sh/direct/parrot`,
which serves the packages itself. A
custom `distro-setup-command` that replaces the default loses the pin.

### Bash CI

For the shell in a repository, which in practice is every repository: the
nine Python callers hold 47 scripts between them. A repository that is
mostly shell names the job `ci`; one that also calls `python-ci.yml` from
`ci:` names this one `shell:` and requires both gates, as
[BASELINE.md](BASELINE.md) §2 says.

```yaml
jobs:
  shell:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/bash-ci.yml@<sha> # vX.Y.Z
    permissions:
      contents: read
      pull-requests: read   # the skip-docs-only classify job lists the changed files
    with:
      shfmt-args: -i 2 -ci
      test-command: ./tests/run.sh
      config-lint-install-command: pip install yamllint ansible-lint
      config-lint-command: |
        yamllint .
        cd ansible && ansible-lint
      workflow-lint: false   # python-ci already lints the workflow files
      egress-policy: block
```

The scripts are found, not listed: every tracked file under `paths` whose
name ends in `.sh` or `.bash`, or whose first line is a `sh` or `bash`
shebang. shellcheck and shfmt are downloaded at a pinned version and checked
against a pinned SHA-256 before they run, so no third-party action joins the
allow-list for them and what lints today is what lints next year. Nothing in
this workflow fetches a secret; no job holds more than `contents: read`.

Inputs of `bash-ci.yml`:

| Input | Default | Meaning |
|---|---|---|
| `paths` | `.` | Space-separated git pathspecs searched for scripts; `:!archive` excludes a directory |
| `skip-docs-only` | `false` | Leave `test` and `distro` out of a pull request that changes only markdown, with no wiring in your `ci.yml`. A built-in `classify` job (the same classifier as the `classify-changes` action) reads the changed files from the API. Off by default because a workflow cannot read whether a repository is private. Every caller grants `pull-requests: read` in its `permissions:`, whether or not it sets this input; the classifier reads the changed files with it, and without it the classifier fails closed and every job runs. Lint and the security scans never skip, and `CI green` still fails on any failed job |
| `docs-only-patterns` | `*.md` and `docs/**/*.md` | Globs for the paths that make the tests unnecessary, used with `skip-docs-only`. Anchored at the root, `*` stops at `/`, `**` crosses it |
| `never-skip-patterns` | `""` | Globs that always run every job, on top of `.github/**`; list a markdown file your tests read |
| `shellcheck-version`, `shellcheck-sha256` | `0.11.0` and its tarball's hash | The shellcheck release downloaded from koalaman/shellcheck |
| `shellcheck-severity` | `warning` | Lowest severity that fails: `error`, `warning`, `info`, `style` |
| `shellcheck-args` | `-x` | Extra arguments; `-x` follows `source`d files |
| `shellcheck-continue-on-error` | `false` | Report findings without failing. A migration aid for a repository that runs at `error` today |
| `shfmt` | `true` | Run shfmt and fail on a formatting diff |
| `shfmt-version`, `shfmt-sha256` | `3.14.1` and its binary's hash | The shfmt release downloaded from mvdan/sh |
| `shfmt-args` | `-i 4 -ci` | Style flags. Four-space indent is what seven of nine callers write; Skid-Finder and Hammunition pass `-i 2 -ci` |
| `shfmt-continue-on-error` | `false` | Report a diff without failing. A migration aid |
| `test-install-command` | empty | Run before the tests, e.g. `sudo apt-get install -y bats` |
| `runners` | `'["ubuntu-24.04"]'` | JSON array of runner labels for the `test` job; `ubuntu-24.04-arm` is native arm64, `macos-15` and `windows-2025` also work (commands run under bash) |
| `distros` | `'[]'` (skips the job) | JSON array of container images to run the tests in as well, e.g. `'["debian:13", "kalilinux/kali-rolling"]'`; see [Operating systems](#operating-systems) |
| `distro-runners` | `'["ubuntu-24.04"]'` | Runner labels the `distros` run on; add `ubuntu-24.04-arm` for native arm64 |
| `distro-setup-command` | install bash, git and ca-certificates with `apt-get`, else `dnf` | Shell run as root in each image before the install command |
| `distro-egress-policy` | `block` | harden-runner policy for the `distro` job only; `audit` for a distribution whose mirrors are not on the list |
| `distro-allowed-endpoints` | the measured list | The `distro` job's own allow-list, kept apart from `allowed-endpoints`: `mirror.gcr.io` (tried first for Docker Hub images with bounded pull retry), Docker Hub registry/auth/CloudFront CDN fallback, and the Debian, Ubuntu, Kali and Parrot mirrors. Default `block` egress intentionally excludes the shared S3 virtual host (`#474`) and guarantees Docker Hub pulls only via `mirror.gcr.io` or `production.cloudfront.docker.com`; uncached legacy-S3 images require mirroring to `ghcr.io` (plus `ghcr.io:443 pkg-containers.githubusercontent.com:443` in `extra-allowed-endpoints`) or caller opt-in via `extra-allowed-endpoints` |
| `distro-continue-on-error` | `false` | Let a failing distro run leave the gate green, for a suite that assumes a non-root user or a newer Python than the distribution ships. |
| `test-command` | empty (skips the job) | The shell test suite: `bats tests/`, `./tests/run.sh`, whatever the repository has |
| `config-lint-install-command` | `pip install yamllint` | Installs the configuration linters, with Python available |
| `config-lint-command` | empty (skips the job) | Lints the configuration kept beside the scripts: yamllint, ansible-lint |
| `config-lint-python-version` | `3.13` | Python for that job |
| `fragment-check-command` | empty (skips the job) | Pull requests only, full history, `BASE` set to the base branch name: the `Changelog fragment` job. See [Pull-request checks](#pull-request-checks) |
| `commit-claims-command` | empty (skips the job) | Pull requests only, full history, `BASE` and `HEAD` set: the `Commit claims` job. See [Pull-request checks](#pull-request-checks) |
| `workflow-lint` | `true` | actionlint and zizmor over the caller's own `.github/workflows`; turn off on one job when another caller job already runs it |
| `claude-gitlink-check` | `true` | Fail in `shellcheck` right after checkout if the git index contains any mode-160000 gitlink at or under `.claude/` (normal submodules outside `.claude/` pass). Inlines `scripts/check-claude-gitlinks.sh` byte-for-byte |
| `require-claude-worktrees-ignore` | `false` | With `claude-gitlink-check`, also fail when `.claude/worktrees/` is not ignored by a repository `.gitignore` |
| `zizmor-persona` | `regular` | zizmor strictness: `regular`, `pedantic`, `auditor` |
| `egress-policy` | `audit` | harden-runner on every job; see [Egress](#egress) |
| `egress-policy-secretless` | `block` | harden-runner policy for the jobs that hold no stored secret, no OIDC token and no write-scoped token, and whose output no privileged job consumes; exactly `audit` or `block`. Security exception EX-0001 is closed (2026-11-02), see [Known CI platform issue: westus2 (EX-0001)](#known-ci-platform-issue-westus2-ex-0001). `audit` opts out if the defect recurs |
| `allowed-endpoints` | the measured list | harden-runner allow-list for `block`, space-separated `host:port` |
| `extra-allowed-endpoints` | empty | Appended to the list, for hosts only this repository reaches |
| `timeout-minutes` | `10` | Per-job timeout |

### Fuzzing Python code

OpenSSF Scorecard's Fuzzing check credits a Python repository for one thing
only: an `import atheris` in a `*.py` file in the tree (or OSS-Fuzz,
ClusterFuzzLite, OneFuzz). Hypothesis does not count. `python-fuzz.yml` makes
that credit honest: it runs each Atheris target a repository keeps for a fixed
time on every call, fails the job on a crash or hang, and uploads the input that
caused it. libFuzzer also stops an individual input that runs longer than
`timeout-per-input` (default 25 seconds) and saves it as `timeout-<sha>`.

```yaml
jobs:
  fuzz:
    if: github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/python-fuzz.yml@<sha> # vX.Y.Z
    permissions:
      contents: write  # persist-corpus updates the dedicated corpus prerelease on default-branch runs only
    with:
      seconds-per-target: 60
      install-command: pip install -e ".[parse]"   # only when the default `pip install -e .` is not enough
```

Callers grant `contents: write` statically on the calling job because GitHub
Actions checks reusable-workflow permissions at parse time, even when
`persist-corpus` is skipped on pull requests or when `corpus-persist: false` is
set. Because fork pull requests receive a read-only `GITHUB_TOKEN`, a caller
that runs on `pull_request` must keep the fork `if:` guard above (the same
pattern used in this repository's own `ci.yml` for `fixture-fuzz`,
`fixture-package`, `fixture-wiki`, and `fixture-pages`) so fork pull requests
do not hit a `startup_failure`. Callers that want fork pull requests fuzzed as
well can run a separate scheduled/default-branch `python-fuzz.yml` workflow for
persistent corpora alongside a read-only fuzz check. Inside `python-fuzz.yml`,
`fuzz` (which runs your code) holds `contents: read` only, while
`persist-corpus` (which holds `contents: write`) checks out nothing, runs no
caller code, uses a fixed GitHub-only egress allow-list, and runs only on
trusted default-branch `push`, `schedule`, and `workflow_dispatch` events.

**PR-unwritable corpus persistence (issue #120).** By default
(`corpus-persist: true`), `python-fuzz.yml` stores minimized, bounded corpus
snapshots as immutable, monotonically numbered, content-addressed release
assets (`<corpus-asset-prefix>-<12-digit-gen>-<sha256>.tar.gz`, uploaded
without `--clobber`) on a dedicated non-SemVer GitHub prerelease (default tag
`fuzz-corpus`) instead of the GitHub Actions cache, so no pull request can
poison or overwrite the shared corpus and readers never hit a missing-pointer
or split-upload window:

- On every run (including pull requests), `fuzz` reads the rolling prerelease
  using its read-only token, selects the highest `uploaded` generation for its
  prefix, verifies the downloaded archive's SHA-256 against the digest in its
  name (retrying once against a fresh listing on a transient download error),
  validates every POSIX USTAR archive member under a strict decompressed-stream
  byte cap (regular files only, strict `ustar\000` header and checksum, zero
  PAX or GNU extension headers, strict `<64-hex>/<64-hex>` paths, content hash
  matching filename, no symlinks, hardlinks, traversal, or oversize entries),
  and seeds each target. If the release or generation does not exist yet
  (verified HTTP 404 JSON or no uploaded generation), the run starts cleanly
  from an empty corpus.
- Only when `fuzz` succeeds on an exact case-sensitive match of the default
  branch (`refs/heads/<default_branch>`) on `push`, `schedule`, or
  `workflow_dispatch` (never `pull_request`), `fuzz` runs `libFuzzer -merge=1`
  per target (carrying forward a target's prior sanitized seeds if its merge
  fails or returns empty), applies `corpus-max-files`, `corpus-max-file-bytes`,
  and fair-share round-robin `corpus-max-total-bytes`, packs a deterministic
  USTAR tarball plus `.sha256`, and uploads a 1-day workflow artifact bound by
  its SHA-256 job output.
- The separate checkout-free `persist-corpus` job re-verifies the exact
  default-branch trust boundary, rejects any SemVer-shaped tag (`^[Vv]?[0-9]+\.`)
  or non-prerelease release, re-checks the artifact's SHA-256 and strict
  bounded POSIX USTAR members, publishes immutable numbered generations without
  `--clobber` using a bounded 3-attempt compare-and-recheck union loop (no
  `concurrency:` queue that would cancel pending publishers; overlapping runs
  union sibling and concurrent generations across all targets, including
  zero-byte seeds), and prunes only generations outside the 3-generation and
  15-minute retention window. If a repository calls `python-fuzz.yml` from
  multiple jobs or a matrix, set a distinct `corpus-asset-prefix` per job or
  matrix leg so generations stay isolated per caller.

Add the job to the caller's `CI green` gate (`needs:`), or run it on a
schedule, so a crash cannot merge unseen. A caller that opts in without
targets fails: a missing `fuzz-dir`, or one with nothing matching
`target-glob`, is a defect, not a skip.

**A target** is a file under `fuzz-dir` matching `target-glob` (default
`fuzz/fuzz_*.py`, searched recursively), run as
`python <target> -max_total_time=<seconds> -timeout=<timeout-per-input> -max_len=<max-len> -artifact_prefix=<dir>/ -print_final_stats=1`. It must:

- `import atheris`, and wrap the imports of the code under test in
  `atheris.instrument_imports()`, or Atheris sees no coverage and fuzzes blind;
- define `def TestOneInput(data: bytes) -> None`, drawing typed values from
  `atheris.FuzzedDataProvider(data)`;
- call `atheris.Setup(sys.argv, TestOneInput)` then `atheris.Fuzz()` under
  `if __name__ == "__main__":`;
- raise only on a real bug. An error the code under test documents (a parser
  rejecting bad input) is caught inside the target; anything that escapes is
  reported as a crash.

```python
import sys

import atheris

with atheris.instrument_imports():
    from my_pkg.parser import ParseError, parse


def TestOneInput(data: bytes) -> None:
    text = atheris.FuzzedDataProvider(data).ConsumeUnicodeNoSurrogates(1024)
    try:
        parse(text)
    except ParseError:
        pass  # documented rejection of bad input, not a bug


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
```

Every target runs, one after another, even when an earlier one failed; the job
fails if any did. Each target's result and execution count is one line of the
job summary. Findings leave `crash-*`, `leak-*`, `timeout-*` or `oom-*` files,
uploaded as the `fuzz-findings` artifact for 30 days. A `timeout-*` artefact
means libFuzzer found an input that hung or ran too long, not a crash; reproduce
it with `python fuzz/fuzz_x.py timeout-<sha>`. The outer timeout remains a
backstop for a target that hangs libFuzzer itself.

Atheris is installed from one pinned version under `--require-hashes` with
`--only-binary`, so nothing is built on the runner. It publishes manylinux
wheels for x86_64 only, for CPython 3.12, 3.13 and 3.14 (measured with `pip
download atheris --no-deps --only-binary=:all: --python-version <v>` against
3.1.0), and no sdist: the default Python is `3.14`, the newest with a wheel,
and `runner` must be x86_64 Linux. Dependabot bumps `requirements-dev.in`; the
version and hashes in the workflow move with it by hand, and
`tests/test_fuzz.py` fails when the two disagree. Scorecard reads the
repository tree through the GitHub API, so `security.yml` needs no change for
it to see a caller's `fuzz/` directory.

Inputs of `python-fuzz.yml`:

| Input | Default | Meaning |
|---|---|---|
| `python-version` | `3.14` | Python for the job. Atheris 3.1.0 has wheels for 3.12, 3.13 and 3.14; 3.14 is the newest |
| `fuzz-dir` | `fuzz` | Directory searched recursively for targets; missing is a failure |
| `target-glob` | `fuzz_*.py` | `find -name` pattern of a target; no match is a failure |
| `seconds-per-target` | `60` | Seconds each target runs (`-max_total_time`); a fraction is truncated |
| `timeout-per-input` | `25` | Seconds libFuzzer allows one input (`-timeout`) before saving a `timeout-*` artefact; a fraction is truncated |
| `max-len` | `4096` | Longest input libFuzzer generates, in bytes |
| `install-command` | `pip install -e .` | Installs the project under test before Atheris; override for extras |
| `runner` | `ubuntu-24.04` | Must be x86_64 Linux: Atheris publishes no aarch64 wheel |
| `allow-self-hosted` | `false` | On a runner that is not GitHub-hosted the job fails unless this is `true`, the caller's attestation that the runner is ephemeral, one job per VM and isolated; even then a self-hosted runner refuses fork pull requests and non-allowlisted events |
| `corpus-persist` | `true` | Seed every run read-only from the rolling corpus prerelease asset and, on trusted default-branch `push`, `schedule`, and `workflow_dispatch` runs only (never `pull_request` and never the Actions cache), minimize and publish the bounded corpus from `persist-corpus` |
| `corpus-release-tag` | `fuzz-corpus` | Dedicated non-SemVer GitHub prerelease tag storing the rolling corpus archive; must match `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` and must not match `^[Vv]?[0-9]+\.` |
| `corpus-asset-prefix` | `fuzz-corpus` | Asset filename prefix (`<prefix>-<12-digit-gen>-<sha256>.tar.gz`); set a distinct prefix per caller job or matrix leg when invoking `python-fuzz.yml` more than once in the same repository |
| `corpus-max-files` | `1000` | Maximum regular corpus files kept per target (positive integer, hard cap `10000`) |
| `corpus-max-file-bytes` | `65536` | Maximum size in bytes of any single corpus file (positive integer, hard cap `1048576`) |
| `corpus-max-total-bytes` | `20971520` | Maximum total uncompressed corpus bytes across all targets (positive integer, hard cap `104857600`); fair-share round-robin prevents one target from starving others |
| `egress-policy` | `block` | harden-runner policy for `fuzz` and `persist-corpus`; defaults to `block` because `fuzz` uses the read-only job token and passes an artifact to `persist-corpus` (`contents: write`) |
| `egress-policy-secretless` | `block` | Retained for caller compatibility and validated to be `audit` or `block`; both jobs in `python-fuzz.yml` follow `egress-policy` |
| `allowed-endpoints` | the measured list | harden-runner allow-list for `fuzz` in `block` mode: GitHub and PyPI. Measured by this repository's own `fixture fuzz` job in `block` mode (`persist-corpus` uses a fixed GitHub-only allow-list) |
| `extra-allowed-endpoints` | empty | Appended to `fuzz`'s allow-list, for hosts only this repository reaches; never applied to `persist-corpus` |
| `timeout-minutes` | `30` | Job timeout; targets run one after another, so raise it with `seconds-per-target` |

### DAST (OWASP ZAP)

Everything else in `security.yml` reads code. `dast.yml` is the one check that
talks to a running service: it starts the caller's service on loopback, points
[OWASP ZAP](https://www.zaproxy.org/) at it, and fails the job when a finding
reaches `fail-on`. It fits a repository that serves HTTP (a dashboard, an API, a
docs server) and only that; a repository with no service has nothing to call.
`scan-type` picks one of ZAP's three packaged scans:

| `scan-type` | What ZAP does | Finds | Cannot find | Time on the fixture |
|---|---|---|---|---|
| `baseline` (default) | Spiders the service, runs the passive rules over every response. Sends no attack traffic | Missing or weak security headers, cookies without flags, server banners, information in responses | Anything the server does with its input: an injection, a reflected script, a traversal | about 1 minute |
| `full` | The baseline, then the active rules against every URL and parameter the spider found | The passive findings, plus reflected and persistent XSS, SQL and command injection, path traversal, remote file inclusion, and the rest of ZAP's active rules | Operations no link reaches (an API with no page linking to it); anything behind a login without a context file | several minutes |
| `api` | Imports `api-definition`, sends each operation with the parameters it declares, runs the active rules of ZAP's API-Minimal policy, and alerts on unexpected status codes and content types | The same classes of hole in an API, including operations no page links to, since the definition is the map | Operations the definition leaves out; a page | a few minutes |

```yaml
jobs:
  dast:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/dast.yml@<sha> # vX.Y.Z
    permissions:
      contents: read
      security-events: write  # the SARIF upload; omit with upload-sarif: false
    with:
      python-version: "3.13"                      # only if the service needs a Python
      install-command: pip install .              # whatever the service needs
      start-command: myapp serve --port 8080      # blocks or detaches; both work
      target-url: http://127.0.0.1:8080
      scan-type: full                             # baseline, full or api
      fail-on: medium
```

An API gets a second call, with a second artifact name and category so the two
uploads do not close each other's alerts:

```yaml
  dast-api:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/dast.yml@<sha> # vX.Y.Z
    permissions:
      contents: read
      security-events: write
    with:
      start-command: myapp serve --port 8080
      target-url: http://127.0.0.1:8080
      scan-type: api
      api-definition: openapi/myapp.yaml          # a file in the repository, or http://127.0.0.1:8080/openapi.json
      fail-on: medium
      artifact-name: zap-api-reports
      sarif-category: zap-api
```

Add the jobs to the caller's `CI green` gate (`needs:`). What a call does, in
order: refuses a bad input (a `target-url` that is not loopback, an unknown
`fail-on` or `scan-type`, a missing `rules-file` or `context-file`, a
`context-user` with no `context-file` or one the context does not hold, a context
that could sign in off host or hide where (see below), an `api-definition` that is neither a
repository file nor a loopback URL, or one given without `scan-type: api`); runs `install-command`, then `start-command` in the background with its
output in a file; waits for `ready-path` to answer 2xx or 3xx (a service that
exits non-zero before then fails at once with the tail of its log); runs the ZAP
image with the script `scan-type` names; converts ZAP's JSON report to SARIF;
writes a job summary table; and fails when an alert is at or above `fail-on`.
HTML, Markdown, JSON and SARIF reports are the `zap-reports` artifact for 14
days, whether the scan passed or not.

- **Start with `baseline`, move to `full`.** The baseline is fast and its
  findings are the ones a reverse proxy fixes in an afternoon. Once it passes
  at `medium`, switch to `full`: it is the scan that finds what the code does
  with input, and the one with no static-analysis substitute. Bound it with
  `active-scan-minutes` and raise `timeout-minutes` to match; `0` is no limit,
  and ZAP's active rules against a large service can run for a long time.
- **`fail-on` is a risk level, not a count.** ZAP rates each alert High, Medium,
  Low or Informational. A page with no security headers has Medium alerts (no
  Content-Security-Policy, no anti-clickjacking header) and Low ones, so the
  default `high` does not catch it: set `medium` to catch missing headers, `low`
  or `informational` to be stricter, `none` to report without failing. A
  reflected cross-site scripting hole is High, so the default catches that in a
  `full` or `api` scan. The SARIF carries every alert whatever the threshold,
  tagged `zap-<scan-type>` so the Security tab says which scan found it.
- **Accepting a finding** goes in `rules-file`, ZAP's own format, usually
  `.zap/rules.tsv`: tab-separated `<rule id>`, `IGNORE`, and a comment saying why.
  An `IGNORE`d rule is dropped from the report and the SARIF, and for a `full` or
  `api` scan the active rule is not run. A rule set to `FAIL` fails the job
  whatever `fail-on` says. Rule ids are in each report and at
  `https://www.zaproxy.org/docs/alerts/<id>/`.
- **Loopback only, by design, and it matters more for the active scans.** The
  `full` and `api` scans send attack payloads. The workflow refuses any
  `target-url` or `api-definition` URL that is not `127.0.0.1`, `localhost` or
  `[::1]`, and the container shares the runner's network only to reach the
  service, so a typo cannot aim an attack at a third party. For `openapi` the
  definition's `servers` are overridden with `target-url`, so a definition that
  names the production host still scans the loopback service; `soap` and
  `graphql` take the addresses the definition carries, which must be loopback
  too. The service is whatever the caller starts, so give it a recorded dataset
  and no outbound dependency, and `block` mode's allow-list stays the image pull
  and GitHub.
- **Behind a login: `context-file` and `context-user`.** The anonymous spider
  reaches only what a link on a public page reaches, and the form login in front
  of the rest stops it. Export a ZAP context (the URLs in scope, the login
  method, the users) from ZAP's desktop or API, commit it, and name it in
  `context-file`; `context-user` is which of its users to scan as. The workflow
  passes ZAP's `-n` and `-U`, and the spider (and for `full` the active scan)
  signs in as that user, so the active rules reach the pages and parameters
  behind the login. All three scan types take them: ZAP's packaged baseline,
  full and api scripts each accept `-n` and `-U` (read from the pinned image),
  and the baseline's spider signs in too, so its passive rules see the signed-in
  pages; nothing is refused by scan type. A `context-user` with no `context-file`
  is refused, since a user lives in a context, and a name the context does not
  hold is refused before the service starts, so a typo cannot become an anonymous
  scan that passes. The context names the login URL with the port, so it must
  match `target-url`, and the credentials in it belong to a throwaway account of
  the service this job starts, never a real one: the file is committed, and the
  service is on loopback with nothing behind it.

  **What the context guard checks.** ZAP sends the user's credentials to the
  URLs the context names, so the file is parsed as XML (never searched with a
  pattern: CDATA, character references and entities hide a URL from one) and
  refused unless:
  - it declares no DOCTYPE or entity, is UTF-8, and holds one `<context>`, and
    no element the check reads has child elements inside it: ZAP's configuration
    reader returns only an element's own text, so
    `<loginurl>http://<x>127.0.0.1:8080/</x>evil.example/login</loginurl>` is
    loopback to a reader that joins the children and `http://evil.example/login`
    to ZAP. The check reads exactly the element's own text, and mixed content is
    refused;
  - every `loginurl`, `loginpageurl` and `pollurl`, decoded, is an absolute
    `http` or `https` URL whose host, normalised, is `localhost` or an address
    in `127.0.0.0/8` or `::1`. Decimal, octal, hex and short IPv4 forms,
    `0.0.0.0`, `::`, IPv4-mapped IPv6, zone ids, a trailing dot and look-alike
    hosts (`127.0.0.1.evil.example`) are not loopback written plainly and are
    refused. Case is normalised, so `HTTP://LocalHost:8080` passes;
  - no such URL has user information (`http://127.0.0.1@evil.example`), a
    fragment, a backslash, whitespace, a `${...}` interpolation (ZAP expands
    them), a `{%username%}` or `{%password%}` token
    (ZAP substitutes them into a URL, which would put the credential in every
    log and report that records it; they belong in `loginbody`), a query
    parameter named like a credential, or a user's credential in it;
  - the authentication is manual (0), form-based (2) or JSON-based (5). HTTP,
    script, browser-based and auto-detect authentication can sign in at hosts or
    run code the check cannot read, so they are refused, as is any element of
    the authentication section it does not know, and session management other
    than cookies;
  - every `incregexes` entry fits a whitelist grammar, because Java matches the
    whole URL against it (`Context.isInContext` in the 2.17.0 jar) and anything
    loose is a second scope: an escaped loopback origin (dots as `\.`, IPv6 as
    `\[::1\]`; an unescaped dot is a wildcard and an unescaped `[::1]` a
    character class), an optional port of digits, then the end or a literal `/`,
    literal path characters (letters, digits, `-`, `_`, `~`, `/`, `\.`) and at
    most one trailing `.*` or `$`. `http://127\.0\.0\.1:8080` and
    `http://127\.0\.0\.1:8080/.*` pass. Anything else is refused as a form the
    check cannot prove safe, and the message says so and shows the form to use:
    `/?.*` and `/*.*` make the slash optional, so they match
    `http://127.0.0.1:8080@evil.example/x`, as does `:8080.*`; ZAP's default
    `\Q...\E.*` is refused too. No other quantifier, group, class or alternation;
  - when `context-user` is set, the context holds a user of that name (a
    context with no users at all is refused too).

  The bytes the check validated are the bytes ZAP gets: it copies them to the
  runner's temporary directory with their SHA-256, and the scan step copies and
  checks that file, not the workspace path, which `install-command` and
  `start-command` run after the check and could have rewritten. The start
  command runs with access to the context, so treat its credentials as visible
  to it: a background process of the caller can still swap the file between the
  digest check and the copy, and could read the throwaway credentials anyway.

  An error names the element and the rule and never prints the value it
  refused, because the value may be the credential.

  **Credentials stay out of the output.** The users' names and credentials are
  masked in the log (`::add-mask::`, in the raw, URL-encoded, HTML-escaped,
  JSON-escaped and base64 forms, escaped as the runner reads a command: `%` as
  `%25`, a line break as `%0D` or `%0A`; a credential with a real line break is
  refused), and a step that runs whether or not the scan
  passed removes them from `report.json`, `report.html`, `report.md` and the
  SARIF (JSON by value, never by key, so a password equal to a report key cannot
  rename it and blind the gate) before the report step and the artifact upload, deletes the copy of the
  context file from the work directory, and, if it cannot do that and check it,
  deletes the reports instead of uploading them. A credential under four
  characters cannot be redacted without mangling the reports, so the context is
  refused; use a longer throwaway value. The summary says a scan was signed in
  but not as whom.

  **Proof that it signed in: `auth-check-url`.** ZAP's scripts select the user and
  never check that it signed in, and a login that answers with the redirect the
  logged-in indicator looks for says nothing about the session that follows it
  (a cookie with the wrong `Path` makes every later request anonymous). So
  `context-user` requires `auth-check-url`, a page only a signed-in user reaches
  (a profile or account page on `target-url`), and the job is verified only if
  this holds:
  - before the context is accepted, it has a form-based or JSON-based login with
    a login URL and at least one of a logged-in or logged-out indicator (neither
    may match an empty response), and `auth-check-url` is held to the rules of
    every URL above, is on the origin of `target-url`, is inside the context's
    include regexes, and is not the login, login-page or poll URL. Manual or
    missing authentication, a missing `auth-check-url`, and `auth-check-url`
    without `context-user` are refused;
  - the scan step adds a small ZAP hook (`--hook`, which all three scripts take).
    Before the attack phase (before the spider, and again before the active
    scan, which `full` and `api` have) and once more after the scan, the hook has
    ZAP request `auth-check-url` through its own session handling, as the
    selected user (forced-user mode, switched off again right after) and, before
    the attack phase, with no user. ZAP's regex search then judges exactly those
    recorded responses with the context's indicators: signed in means the
    logged-in indicator matches and a logged-out indicator, if there is one,
    does not, or with only a logged-out indicator that it does not match;
  - verified means the user's response is signed in at every check and the
    anonymous one never is (a page anonymous users also see proves nothing). A
    login response, or any response that merely matches an indicator somewhere
    in ZAP's history, counts for nothing;
  - any failed, missing or erroring check fails the job. The message names the
    check (as the user before the attack, with no user, or after the scan) and
    the likely causes: wrong credentials, a wrong login URL or body, a session
    cookie whose Path or Domain does not cover `auth-check-url`, a session the
    scan invalidated (a logout URL that is not excluded), or a wrong indicator.
    The summary line and the `zap-authenticated` SARIF tag come from this result
    only.

  Why not ZAP's `stats.auth.*` counters: no success or failure counter appeared
  for form-based authentication in the runs here; a good and a bad login dumped
  the same keys. What it cannot prove: that the indicator is a good one, or
  that `auth-check-url` is as protected as the pages you care about. Choose a
  page that needs the same session as the rest.

  **Request-time enforcement: not required.** ZAP's own requests are fixed by the
  context: it signs in only at the vetted URLs, spiders only what the vetted
  include regexes allow and attacks only `target-url`. What remains is the
  service redirecting off host, and that service is the caller's own code, which
  already runs in this job with the same network and needs no ZAP to reach out.
  `egress-policy: block` is the control for that, and it is what this
  repository's own `fixture dast` job runs under; requiring it for
  `context-file` would make the feature unusable on the default and add no check
  that has been measured, since harden-runner's enforcement on a container with
  host networking was not. Use `block` for a signed-in scan. Both policies pass
  the same static check, and a test pins that.

  A signed-in scan and an anonymous one in the same repository need their own
  `artifact-name` and `sarif-category`, like any two scans. What it cannot do:
  sign in through a login ZAP's authentication methods do not cover, or reach a
  deployed environment, which stays refused with every other non-loopback host.
- **The AJAX spider** (`ajax-spider: true`) adds a headless browser that clicks
  through the page, for a front end whose links are built by JavaScript. A
  server-rendered page does not need it, and it is slower.
- **The image is pinned by digest, not by action.** `zaproxy/action-baseline`,
  `action-full-scan` and `action-api-scan` run the same image by the moving tag
  `stable`, file issues with the job's token and have no SARIF output; the
  workflow runs `ghcr.io/zaproxy/zaproxy:2.17.0@sha256:...` directly, with no
  token in the container and `-silent` so ZAP makes no unsolicited requests
  (measured: with no network at all the scan completes, and without `-silent` it
  tries `cfu.zaproxy.org` and `tel.zaproxy.org`). No action joins
  `baseline/selected-actions.json`. A bump is a new tag and its digest in the
  workflow's `ZAP_IMAGE`.
- **Two jobs.** `scan` runs the caller's code with `contents: read` and no
  token. `upload` holds `security-events: write`, checks nothing out and runs
  no shell; it is skipped on a pull request from a fork, whose token cannot write,
  and with `upload-sarif: false` (a private repository without GitHub Advanced
  Security cannot take SARIF at all).
- **Proved to fail, per scan type.** `tests/test_dast.py` runs the job's steps
  against canned reports (the threshold, the SARIF, every refusal), runs the scan
  step against a fake `docker` to check which ZAP script and flags each
  `scan-type` produces, and, in this repository's `dast-live` job, runs the real
  image against `fixture/dast/server.py`: the fixture with its headers passes the
  baseline at `low` and the same page without them fails at `medium`; the page
  that reflects its query unescaped (`--vulnerable`) passes the baseline, because
  nothing in its headers is wrong, and fails the full scan at `high` naming the
  cross-site scripting; the escaping page passes the full scan at `medium`; and
  the api scan imports `fixture/dast/openapi.json`, whose server is a host that
  does not exist, and still scans the loopback service. For the login,
  `fixture/dast/server.py --login` serves a form login with throwaway
  credentials and, only behind it, the same unescaped echo at `/account/search`;
  `fixture/dast/login.context` is the ZAP context for it. The full scan with no
  context passes at `high`, and the same scan with `context-file` and
  `context-user: throwaway` fails at `high` naming the cross-site scripting;
  a baseline over the headerless login fixture reaches `/account` only with the
  context. The context guard has a refusal test per way a URL can hide or point
  off host (CDATA, character references, entities and a DOCTYPE, mixed case, a
  trailing dot, look-alike hosts, decimal, octal and hex IPv4, `0.0.0.0`, the
  IPv6 forms, user information, fragment and backslash tricks, a token or a
  credential in a URL, each authentication kind the check does not vet, a scope
  regex that is not loopback), each shown to print nothing it refused (mixed content inside a URL element, an include-regex alternation and the `:8080.*` prefix form among them); and a
  context whose reports carry the credentials in a URL, an evidence field and
  the HTML shows none of them in the SARIF, the summary, the log or any
  uploaded report afterwards.

Inputs of `dast.yml`:

| Input | Default | Meaning |
|---|---|---|
| `start-command` | required | Shell command that starts the service; run in the background, may block or detach |
| `target-url` | `http://127.0.0.1:8080` | Base URL of the service; loopback only |
| `ready-path` | `/` | Path requested until it answers 2xx or 3xx |
| `ready-timeout-seconds` | `60` | How long to wait for `ready-path` |
| `rules-file` | empty | ZAP rules file for accepted findings, e.g. `.zap/rules.tsv` |
| `fail-on` | `high` | Lowest risk that fails the job: `high`, `medium`, `low`, `informational`, `none` |
| `scan-type` | `baseline` | Which ZAP scan: `baseline` (passive), `full` (active rules over what the spider found) or `api` (active rules over `api-definition`) |
| `spider-minutes` | `1` | Longest the spider runs (`baseline`, `full`); it stops sooner when it has followed every link |
| `ajax-spider` | `false` | Also run the AJAX spider, a headless browser, for pages whose links JavaScript builds (`baseline`, `full`) |
| `active-scan-minutes` | `0` | Longest the active scan runs (`full`, `api`); `0` is no limit, so set it with `timeout-minutes` |
| `api-definition` | empty | For `api`: an OpenAPI or SOAP definition as a repository file or a loopback URL, or the loopback URL of a GraphQL endpoint |
| `api-format` | `openapi` | Format of `api-definition`: `openapi` (its `servers` are overridden with `target-url`), `soap` or `graphql` |
| `context-file` | empty | A ZAP context file in the repository (URLs in scope, login method, users), passed as ZAP's `-n`; all three scan types. Parsed as XML and refused unless every sign-in URL is loopback, with no credential in a URL. Its credentials are a throwaway account's, because the file is committed; they are masked in the log and redacted from the reports |
| `auth-check-url` | empty | A page only a signed-in user reaches (a profile or account URL on `target-url`, inside the context's scope, not the login). Required with `context-user`, refused without. ZAP requests it as the user and anonymously before the attack phase and again after the scan; any failed check fails the job |
| `context-user` | empty | Which user of `context-file` to scan as (`-U`): the spider, and for `full` the active scan, run signed in. Refused without `context-file`, without `auth-check-url`, when the context holds no such user, and when the context has no form or JSON login with a logged-in or logged-out indicator; the job fails unless the checks of `auth-check-url` pass |
| `python-version` | empty | Python to set up first; empty skips it |
| `install-command` | empty | Installs the service, run before `start-command` |
| `upload-sarif` | `true` | Upload the findings under `sarif-category`; needs `security-events: write` |
| `sarif-category` | `zap` | Code scanning category; two scans in one repository need two, or each closes the other's alerts |
| `artifact-name` | `zap-reports` | Name of the reports artifact; name two calls in one run apart |
| `egress-policy` | `audit` | harden-runner policy; see [Egress](#egress) |
| `egress-policy-secretless` | `block` | harden-runner policy for the jobs that hold no stored secret, no OIDC token and no write-scoped token, and whose output no privileged job consumes; exactly `audit` or `block`. Security exception EX-0001 is closed (2026-11-02), see [Known CI platform issue: westus2 (EX-0001)](#known-ci-platform-issue-westus2-ex-0001). `audit` opts out if the defect recurs |
| `allowed-endpoints` | the measured list | harden-runner allow-list for `block`: GitHub and GHCR (the ZAP image). Measured by this repository's own `fixture dast` job in `block` mode |
| `extra-allowed-endpoints` | empty | Appended to the list, for hosts the service or its install command reaches |
| `timeout-minutes` | `20` | Timeout of the scan job (install, service start and scan); raise it for a `full` scan of a large service |
| `runs-on` | `'"ubuntu-24.04"'` | Runner for every job, as a JSON string (`runs-on` takes a string, an array or an object), e.g. `'["self-hosted","linux"]'`; see the workflow header for harden-runner on self-hosted runners |
| `allow-self-hosted` | `false` | On a runner that is not GitHub-hosted the jobs fail unless this is `true`, the caller's attestation that the runner is ephemeral, one job per VM, and isolated from secrets and the network. A self-hosted runner takes only push, schedule, workflow_dispatch, release and same-repository pull_request events, whatever this says |

### Tofu CI

For the infrastructure in a repository, which today is typo-sniper's
`infra/terraform` and Clouds-Against-Humanity's stacks and modules.
Everything that runs on a pull request runs without a cloud credential:
`fmt -check`, `validate` with no backend, tflint, Trivy's configuration
scan, and two opt-in legs: `tofu test` in each directory (`test: true`, for
tests whose providers are mocked) and `opa fmt`, `opa check --strict` and
`opa test` over Rego policies kept beside the configuration
(`policy-directories`, for a Spacelift push or plan policy or Conftest
rules). A plan needs a credential, so it runs only on a
push to the default branch, with whatever the Doppler config holds in its
environment, which is the one place the gate lets a secret exist. Nothing
applies from CI.

```yaml
jobs:
  tofu:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/tofu-ci.yml@<sha> # vX.Y.Z
    permissions:
      contents: read
      pull-requests: read   # the skip-docs-only classify job lists the changed files
      id-token: write   # the plan job's Doppler fetch, off pull requests only
    secrets:
      DOPPLER_TOKEN: ${{ secrets.DOPPLER_TOKEN }}
    with:
      directories: infra/terraform/examples/ecs-fargate infra/terraform/examples/eks-cronjob
      test: true                      # tofu test; only when the tests mock their providers
      policy-directories: policies    # opa test over the Rego in policies/
      plan-command: |
        cd infra/terraform/examples/ecs-fargate
        tofu init -input=false && tofu plan -input=false
      workflow-lint: false   # python-ci already lints the workflow files
      egress-policy: block
      extra-allowed-endpoints: registry.terraform.io:443 sts.amazonaws.com:443
      doppler-project: ci
      doppler-config: ci
      doppler-identity-id: ${{ vars.DOPPLER_IDENTITY_ID }}
```

The binary is OpenTofu, downloaded at a pinned version and checked against
a pinned hash; `binary: terraform` uses the Terraform the runner image ships
instead. tflint and OPA are downloaded the same way. A repository with more
than one root module lists them in `directories`; each is validated, linted
and, with `test: true`, tested on its own.

Inputs of `tofu-ci.yml`:

| Input | Default | Meaning |
|---|---|---|
| `directories` | `.` | Space-separated root modules, validated and linted one by one (and tested, with `test`) |
| `binary` | `tofu` | `tofu` (downloaded) or `terraform` (the runner's) |
| `tofu-version`, `tofu-sha256` | `1.13.2` and its zip's hash | The OpenTofu release downloaded from opentofu/opentofu |
| `tflint` | `true` | Run tflint over every directory |
| `tflint-version`, `tflint-sha256` | `0.65.0` and its zip's hash | The tflint release downloaded from terraform-linters/tflint |
| `test` | `false` | `tofu test` (or `terraform test`) in every directory after `init -backend=false`. Holds no credential, so turn it on when the tests use `mock_provider` |
| `test-matrix` | `false` | With `test`: one job per directory, all at once and none cancelled by another's failure, instead of every directory one after another in one job. `ci-green` still reports one result: a failed, cancelled or skipped leg fails it. Off, the job is the single `test` job it always was. See [Docs-only fast path and parallel CI](docs/wiki/Docs-only-fast-path.md) |
| `policy-directories` | empty (skips the job) | Space-separated directories of Rego policies with their `_test.rego` files; each gets `opa fmt --list --fail`, `opa check --strict` and `opa test` |
| `opa-version`, `opa-sha256` | `1.22.0` and its binary's hash | The OPA release downloaded from open-policy-agent/opa (`opa_linux_amd64_static`) |
| `trivy` | `true` | Trivy configuration scan over the repository |
| `trivy-severity` | `CRITICAL,HIGH` | Severities the scan reports |
| `trivy-exit-code` | `1` | `1` fails the job on a finding, `0` reports only. A migration aid |
| `plan-command` | empty (skips the job) | The plan, run only on a push to the default branch with the Doppler config's secrets in the environment |
| `workflow-lint` | `true` | actionlint and zizmor over the caller's own `.github/workflows`; turn off when another caller job already runs it |
| `claude-gitlink-check` | `true` | Fail in `fmt` right after checkout if the git index contains any mode-160000 gitlink at or under `.claude/` (normal submodules outside `.claude/` pass). Inlines `scripts/check-claude-gitlinks.sh` byte-for-byte |
| `require-claude-worktrees-ignore` | `false` | With `claude-gitlink-check`, also fail when `.claude/worktrees/` is not ignored by a repository `.gitignore` |
| `zizmor-persona` | `regular` | zizmor strictness |
| `egress-policy`, `allowed-endpoints`, `extra-allowed-endpoints` | `audit`, the tool downloads, Trivy's checks bundle and the workflow-lint hosts (including `pypi.org` and `files.pythonhosted.org`, for actionlint's `pipx install pyflakes`), empty | harden-runner, as in `python-ci.yml`. A provider registry or a cloud API the plan reaches goes in `extra-allowed-endpoints` |
| `egress-policy-secretless` | `block` | harden-runner policy for the jobs that hold no stored secret, no OIDC token and no write-scoped token, and whose output no privileged job consumes; exactly `audit` or `block`. Security exception EX-0001 is closed (2026-11-02), see [Known CI platform issue: westus2 (EX-0001)](#known-ci-platform-issue-westus2-ex-0001). `audit` opts out if the defect recurs |
| `doppler-project`, `doppler-config`, `doppler-identity-id` | empty | See [Doppler setup](#doppler-setup); only the plan job reads them |
| `doppler-trusted-refs-only` | `true` | Fetch only on the default branch, a version tag (vN.N.N) or a schedule; never on a pull request |
| `timeout-minutes` | `16` | Per-job timeout |

### Arduino CI

For firmware, which today is Skid-Finder's ESP32 sensor node. arduino-cli is
downloaded at a pinned version and hash; the cores and libraries are named
with versions by the caller, so the build is the same build next year.
Every sketch is compiled for the board and the binaries are kept as an
artifact; a release signs and attests them through `artifact-release.yml`,
with the same compile as its build command.

```yaml
jobs:
  firmware:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/arduino-ci.yml@<sha> # vX.Y.Z
    permissions:
      contents: read
    with:
      sketches: nodes/esp32/skidfinder_node
      fqbn: esp32:esp32:esp32
      cores: esp32:esp32@3.3.12
      additional-urls: https://espressif.github.io/arduino-esp32/package_esp32_index.json
      workflow-lint: false   # another caller job already lints the workflow files
      egress-policy: block
      extra-allowed-endpoints: espressif.github.io:443 dl.espressif.com:443
```

Inputs of `arduino-ci.yml`:

| Input | Default | Meaning |
|---|---|---|
| `sketches` | `.` | Space-separated sketch directories, each holding a `.ino` named after it |
| `fqbn` | `arduino:avr:uno` | The board to compile for |
| `cores` | `arduino:avr@1.8.8` | Space-separated cores to install, versioned |
| `additional-urls` | empty | Board manager URLs for cores outside Arduino's index |
| `libraries` | empty | Space-separated libraries from the library manager, versioned |
| `warnings` | `all` | arduino-cli compile warning level |
| `arduino-cli-version`, `arduino-cli-sha256` | `1.5.1` and its tarball's hash | The arduino-cli release downloaded from arduino/arduino-cli |
| `test-install-command` | empty | Run before the host-side tests |
| `test-command` | empty (skips the job) | The host-side unit tests |
| `workflow-lint` | `true` | actionlint and zizmor over the caller's own `.github/workflows` |
| `claude-gitlink-check` | `true` | Fail in `compile` right after checkout if the git index contains any mode-160000 gitlink at or under `.claude/` (normal submodules outside `.claude/` pass). Inlines `scripts/check-claude-gitlinks.sh` byte-for-byte |
| `require-claude-worktrees-ignore` | `false` | With `claude-gitlink-check`, also fail when `.claude/worktrees/` is not ignored by a repository `.gitignore` |
| `zizmor-persona` | `regular` | zizmor strictness |
| `egress-policy`, `allowed-endpoints`, `extra-allowed-endpoints` | `audit`, arduino-cli's download, Arduino's index and workflow-lint hosts, empty | harden-runner, as in `python-ci.yml`. A core from another index adds its hosts |
| `egress-policy-secretless` | `block` | harden-runner policy for the jobs that hold no stored secret, no OIDC token and no write-scoped token, and whose output no privileged job consumes; exactly `audit` or `block`. Security exception EX-0001 is closed (2026-11-02), see [Known CI platform issue: westus2 (EX-0001)](#known-ci-platform-issue-westus2-ex-0001). `audit` opts out if the defect recurs |
| `timeout-minutes` | `30` | Per-job timeout; a first core install takes minutes |

### Container release

```yaml
name: Release
on:
  push:
    branches: [main]
    tags: ['v*.*.*']
  pull_request:
    branches: [main]
  schedule:
    - cron: '0 5 * * 1'   # weekly build and scan; it publishes only if the caller allows it, see below
  workflow_dispatch:

permissions:
  contents: read

jobs:
  container:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/container-release.yml@<sha> # vX.Y.Z
    permissions:
      contents: read
      packages: write
      id-token: write
      attestations: write
      security-events: write
    secrets:
      DOPPLER_TOKEN: ${{ secrets.DOPPLER_TOKEN }}
    with:
      dockerfile: Docker/Dockerfile
      push: ${{ github.event_name != 'pull_request' }}
      # Publishing is allowed by default only for a push of a vMAJOR.MINOR.PATCH tag. To publish
      # from main, the weekly schedule and manual runs as well, add both lines:
      #   allowed-publish-events: push,schedule,workflow_dispatch
      #   require-tag-ref: false
      dockerhub: true
      docker-test-command: docker run --rm "$IMAGE" python -c "import stream_daemon"
      egress-policy: block
      extra-allowed-endpoints: www.sqlite.org:443   # one project's Dockerfile fetches this; not in the shared list
      doppler-project: ci
      doppler-config: ci
      doppler-identity-id: ${{ vars.DOPPLER_IDENTITY_ID }}
```

What a push produces, for every platform in `platforms`:

1. The image at `ghcr.io/<owner>/<repo>` with the tags from `tags`, and the
   same at `docker.io/<DOCKERHUB_USERNAME>/<repo>` when `dockerhub` is true and
   the Doppler config carries `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN`.
2. A **cosign signature** on the image index, keyless: the certificate names
   this workflow's GitHub identity, so there is no signing key to hold or
   rotate.
3. An **SPDX SBOM** from syft, attached as a cosign attestation on the image
   and kept as the `sbom.spdx.json` workflow artifact.
4. **SLSA build provenance** as a GitHub Artifact Attestation.
5. A Trivy scan, uploaded to the Security tab as SARIF (on pull requests too).

Each platform is built and tested natively, on its own runner: `linux/arm64`
on `ubuntu-24.04-arm`, `linux/amd64` on `ubuntu-24.04`. `docker-test-command`
and the Trivy scan therefore run against the real arm64 image, not an emulated
one. QEMU is set up only for a platform with no native runner. When
publishing, each platform job pushes its image under a temporary tag
`ghcr.io/<owner>/<repo>:<sha>-<run id>-<attempt>-<arch>` and records the digest of
that push; a `merge` job checks each digest is an image of its platform and joins
the digests (not the tags) into the index under the real tags. The temporary tags
stay in GHCR beside the index; delete them when you no longer need them.

On a pull request it builds, tests and scans and stops. Nothing is pushed,
signed or attested from a pull request, and a test holds that order. With
`push: true` the workflow publishes only for the events in
`allowed-publish-events` (default `push`) on a `vMAJOR.MINOR.PATCH` tag ref; any
other run builds and scans only, with a warning annotation and a step summary
that name the inputs to set.

**BREAKING CHANGE: publishing is now an allow-list.** A caller that sets
`push: true` publishes only for a push of a `vMAJOR.MINOR.PATCH` tag (SemVer
2.0.0 pre-release and build parts allowed) unless it opts back in. A refused run
does not fail: it builds and scans, and prints a `publish skipped` warning
annotation and a job summary that name the reason and the inputs to set. Other
changes in the same release:

- the build is split into `build` (publishing runs only, `packages: write`) and
  `build-local` (runs that do not publish, no package write), so the per-platform
  job names a branch protection rule might require can show as skipped;
- each enabled registry gets its own index, built from the verified platform
  digests and promoted by digest;
- the `platforms` input is validated as written (no spaces, no empty entries) and
  a platform listed twice is refused;
- the tag check uses the SemVer 2.0.0 grammar (`v1`, `v1.2` and `vnot-a-release`
  no longer publish);
- `allowed-publish-events` is validated, not normalized.

Required caller changes. `penguin-overlord` and `solarstorm_scout` publish from
pushes to `main`, a weekly schedule and manual runs (`push: ${{ github.event_name
!= 'pull_request' }}`), so each adds `allowed-publish-events:
push,schedule,workflow_dispatch` and `require-tag-ref: false` when it re-pins.
A caller that releases only from `v*.*.*` tag pushes changes nothing.
`hypeman` calls `python-package-release.yml`, not this workflow, and publishes on
a `release` event; it needs that workflow's publish inputs instead (see its
release notes), not these two.

**Migrating a caller that published from branches, schedules or manual runs.**
A caller with `push: ${{ github.event_name != 'pull_request' }}` that publishes
on a push to `main`, a weekly schedule or `workflow_dispatch` (the shape of
`penguin-overlord` and `solarstorm_scout`) stops publishing after it re-pins to
this version, until it sets both inputs it needs:

```yaml
    with:
      push: ${{ github.event_name != 'pull_request' }}
      allowed-publish-events: push,schedule,workflow_dispatch   # the events it publishes from
      require-tag-ref: false                                    # also publish from branches
```

`allowed-publish-events: "*"` allows every event except pull requests. A caller
that publishes only from `v*.*.*` tag pushes needs no change.

When publishing, each leg builds once, pushes that build under the temporary
tag, pulls it back by digest and runs the non-root check, the probe and the Trivy
scan against it; `merge` receives exactly the digest that passed. The index is
staged under a tag of this run, its digest and contents are checked against the
recorded digests, and that digest is signed, attested and verified before any
release tag is written. The Trivy scan and checks therefore run after the image is
pushed under its temporary tag; a failing check fails the job before `merge` runs.

What the tag checks prove, and what they do not. After each release tag is
written, and once more for every tag after the last write, `merge` reads the tag
and requires it to resolve to the signed digest. That shows each tag pointed
at the digest at the moment it was read. It does not make a tag immutable, it
does not make the tags change together, and it cannot stop another writer with
registry access from moving a tag afterwards. Signatures, the SBOM and the
provenance attach to the digest, so consumers should deploy by digest or verify
the signature of the digest they pull; serialize releases of one image with a
`concurrency` group in the caller if two runs may publish the same tags.

**Two build jobs.** Every action in a job can read the job's `GITHUB_TOKEN`
([Use GITHUB_TOKEN for authentication](https://docs.github.com/en/actions/tutorials/authenticate-with-github_token)),
and a job's `permissions:` cannot depend on an expression, so the work is split
by a job-level `if`
([Control the execution of jobs](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/control-jobs-with-conditions)).
`build` runs only when the run publishes and holds `packages: write`.
`build-local` runs when it does not, with `contents: read` and the SARIF upload
permission only, no login and no push. The checks are the same text in both
jobs, and a test holds them identical. The caller still grants the union of the
permissions; the called workflow can only narrow them.

**Docker Hub.** With `dockerhub: true` and credentials, `merge` builds a
separate index in each registry from the same verified GHCR platform digests
(buildx copies the manifests across registries; the previous version of this
workflow relied on it too, and it is observed behavior in production:
`ChiefGyk3D/Stream-Daemon` workflow run 41512180852, 2026-11-02, succeeded with
`dockerhub` enabled and logged `copying sha256:... from ghcr.io/... to docker.io/...`
before signing one digest in both registries. Docker's documentation says sources
must already exist in the destination registry, so this stays a documented risk:
if buildx ever enforces that, the Docker Hub step fails before anything is signed), checks each registry's index against the recorded
digests, requires the two index digests to be equal, and signs and attests that
digest in both registries. The registry's release tags are written last, by the
tag step, from that registry's own copy. The build jobs never hold Docker Hub
credentials. A temporary `stage-...` tag is left in each registry.

Platforms are `linux/<arch>` or `linux/<arch>/v<N>` entries separated by commas,
with no spaces and no empty entries (anything else fails the plan job), each
platform once (`linux/arm64` and `linux/arm64/v8` are the same platform).

**Order of a publish.** Each platform job records the digest it pushed. The
`merge` job builds the index from those digests only (never from a tag), checks
that each registry's index lists exactly those platform manifests, and pushes it
under an immutable staging tag (`stage-<sha>-<run id>-<attempt>`) on each
registry. It then signs it, attests the SBOM, records provenance and verifies the
signature and the SBOM attestation of that exact digest. Only then does the tag
step write `latest` and every other tag in `tags`, immutable `sha-` tags first
and `latest` last, one tag at a time, from that tag's own registry. If any
earlier step fails, no release tag is written and the job fails with a message
saying so; the staging tags (`stage-...` on the index, `<sha>-<run id>-<attempt>-<arch>`
per platform) stay and are safe to delete; after a failed run they point at images
that may not be signed.

**The tag step is bounded, not atomic.** A registry cannot write several tags in
one step, so the step cannot promise that all tags move or none. What it does:
before writing anything it checks that the staged index reads back at its digest
in each registry and records the digest every release tag holds now (a tag the
registry reports as not found counts as new; any other read failure stops the
step with nothing moved). It then writes one tag at a time and reads each back,
and reads every tag again after the last write. Every registry call is retried
up to 4 attempts in all, waiting 5, 10 and 20 seconds, but only for HTTP 408, 425,
429, any 5xx or a timeout or reset; a write that returns an error is judged by
reading the tag back, not by its exit status. Every digest a tag is moved to is
already signed, attested and verified by the steps before it, and `latest` is
written last.

On a failure the restore is best effort and never overwrites another writer. A
tag is written back to its previous digest only while it still holds the digest
this run wrote. A tag that holds any other digest was changed by someone else: it
is left alone, and the step fails with a "rollback failed" error naming the tag,
the digest it holds, the digest this run promoted and the recorded previous
digest. A tag already back on its previous digest needs no write. A restore needs
the previous manifest to still exist. The previous digest is whatever the tag held
before the run; this workflow does not verify it again, so a tag that is restored
(or left in place) is not vouched for by this release. A tag that did not exist
before cannot be deleted, so it may remain on the new digest; the step names it.
If a restore is refused or fails, the step fails and names every tag and digest
left behind. Between a write and a restore a tag holds the new, verified digest;
the step does not stop another writer with registry access. A registry has no
compare-and-swap on a tag, so the last read before a restore write cannot be made
atomic with it: this window cannot be closed, only narrowed by the group and the
immediate re-read.

**One publish per GHCR image, and release order.** Runs that publish the same
GHCR image run one at a time, whether or not Docker Hub is on, whatever their
ref, and a running one is never cancelled midway. The group key is the GHCR
image, from the plan job's repository owner and image name, never the ref, the
commit or other event data. A job has one group, so Docker Hub is not in the key:
callers with different GHCR images that share a Hub repository are not queued
behind each other. The image name and `dockerhub-repository` may contain only
letters, digits, `.`, `_`, `-` and `/`, on one line; anything else fails the plan.
The ref is checked again before each moving tag and once after the last one; a run
that is no longer the newest is rolled back and fails.
It serializes runs in the order they reach the job, not in commit order, so the
tag step also checks order itself. On a branch ref it reads the head through the
API, and a run whose commit is no longer the head publishes only its immutable
`sha-` tags, with a warning, and leaves `latest` and the branch tag alone. On a
`vMAJOR.MINOR.PATCH` tag ref it lists the repository's `v*` tags through the API
(`contents: read`, which the job already holds) and compares SemVer 2.0.0
precedence (a stable release is ordered against stable releases only): if any
existing release is newer, it publishes only its version tag and the `sha-` tags
and leaves the mutable tags (`latest`, the major and minor tags) alone, with a
notice. A tag ref that is not a SemVer release has no order, so it publishes only
its own tag name and the `sha-` tags. If the head or the tag list cannot be read,
the job fails and nothing moves. The version and `sha-` tags of an older release
are still published. The tradeoff: GitHub keeps one pending run per group, so a
pending run is replaced by a newer pending run for the same image; re-run
the replaced run. A backport such as `v1.9.1` after `v2.0.0` therefore does not
move `1.9` or `1`. The `merge` job never runs on `pull_request` or
`pull_request_target`.

A run that publishes with `sign`, `sbom` or `provenance` off fails before it
builds, and the tag step refuses too, unless `allow-unsigned-publish: true` is
set. A run that does not publish (a pull request, a ref the allow-list refuses)
is not affected.

**Rekor conflicts and retries.** A Rekor `409` (`an equivalent entry already
exists`) on `cosign sign` or `cosign attest` is success only when
`cosign verify` (or `verify-attestation`) of that digest passes with
`signer-identity-regexp`, the GitHub OIDC issuer, the calling repository and
the commit of this run; if it does not, the job fails. A transient Rekor or
Fulcio error (HTTP 408, 425, 429 and every 5xx, a timeout, a reset connection)
is retried 4 times in total, waiting 5, 10 and 20 seconds. Any other error fails
at once.

**`signer-identity-regexp`** is validated in the plan job, before any build leg pushes (and checked again in `merge`). It must be
`^https://github\.com/<owner>/<repo>/\.github/workflows/<file>@` made of
letters, digits, `_`, `-`, `/` and escaped dots only; a wildcard, alternation,
group, class, unescaped dot or missing anchor fails the job. The default names
this repository's `container-release.yml`; a fork sets its own. The accepted
identity matches any ref of the named reusable workflow, so callers pin the
reusable workflow by commit SHA: that pin is the ref the certificate carries.

**First real release.** Three things could not be measured before the first
real release and it is their canary: the `--certificate-github-workflow-sha`
constraint and the read-back of the staged index and of each release tag with
`docker buildx imagetools inspect`, which the tag step treats as absent only on
a not-found reply. Each fails closed: the job fails and the release tags stay
where they were. If the sha flag misbehaves, delete the one line
`--certificate-github-workflow-sha "$WORKFLOW_SHA"` from each verify (the
helper script and the final verify step).

The final verify does not re-check the GitHub provenance attestation: that
needs a verifier and hosts this job's allow-list does not carry, and the
provenance step already fails the job on error before the tags move.

Verify a published image:

```sh
cosign verify ghcr.io/chiefgyk3d/typo-sniper:latest \
  --certificate-identity-regexp '^https://github.com/ChiefGyk3D/git-your-ship-together/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

cosign verify-attestation --type spdxjson ghcr.io/chiefgyk3d/typo-sniper:latest \
  --certificate-identity-regexp '^https://github.com/ChiefGyk3D/git-your-ship-together/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  | jq -r .payload | base64 -d | jq .predicate

gh attestation verify oci://ghcr.io/chiefgyk3d/typo-sniper:latest --owner ChiefGyk3D
```

The certificate identity is the *reusable* workflow, not the caller. That is
how Sigstore attributes a job that runs inside a reusable workflow, and it is
the point: one identity to trust across every repository that calls it.

The legacy wrapper at `.github/workflows/python-docker-release.yml@<sha>`
forwards every input, the secret and the outputs to
`container-release.yml` at the same commit. Only the `egress-policy` default
differs. The old name forwards `audit` when you omit the input. The new name
defaults to `block`. When switching names, list any additional build hosts
in `extra-allowed-endpoints`.

For signature verification, the signing job's OIDC identity names the innermost
workflow, so a `--certificate-identity` written out in full says
`container-release.yml`; the `--certificate-identity-regexp` shown above
matches either.

Inputs of `container-release.yml`:

| Input | Default | Meaning |
|---|---|---|
| `dockerfile` | `Dockerfile` | Path to the Dockerfile |
| `context` | `.` | Build context |
| `platforms` | `linux/amd64,linux/arm64` | Platforms of the published image |
| `image-name` | repository name, lower-cased | Name under `ghcr.io/<owner>/` |
| `push` | `false` | Publish. `false` builds, tests and scans only |
| `tags` | branch, pr, semver ×3, sha, `latest` on the default branch | `docker/metadata-action` tag rules |
| `signer-identity-regexp` | `^https://github\.com/ChiefGyk3D/git-your-ship-together/\.github/workflows/container-release\.yml@` | Certificate identity the job's own signature and SBOM attestation must match after a Rekor conflict and before the tags move; strictly validated, see above |
| `allow-unsigned-publish` | `false` | `true` lets a publishing run move the release tags with `sign`, `sbom` or `provenance` off |
| `docker-test-command` | empty | Run against the locally built image; `$IMAGE` names it |
| `hadolint` | `true` | Lint the Dockerfile with hadolint before building |
| `hadolint-version` | `2.15.1` | hadolint release, downloaded as a pinned binary and cached |
| `hadolint-sha256-amd64`, `hadolint-sha256-arm64` | the hashes of 2.15.1 | SHA-256 of each Linux binary; the one for the runner's architecture is checked on every run. Change them with the version |
| `hadolint-args` | `--failure-threshold warning` | Arguments before the Dockerfile path |
| `hadolint-continue-on-error` | `false` | Report findings without failing, while a Dockerfile is being cleaned up |
| `require-non-root` | `true` | Fail when `docker run --entrypoint id <image> -u` prints `0`. Fix: a `USER` instruction. Turn off for a distroless or scratch image that has no `id` |
| `probe-read-only` | `false` | Also run the image with `--read-only --tmpfs /tmp` and fail if it breaks. Enable once the image writes only under tmpfs or volumes |
| `probe-cap-drop-all` | `false` | Also run the image with `--cap-drop ALL` and fail if it breaks. Uses `probe-command`, which is required when `probe-cap-drop-all` is true |
| `probe-no-new-privileges` | `false` | Also run the image with `--security-opt no-new-privileges:true` and fail if it breaks. Uses `probe-command`, which is required when `probe-no-new-privileges` is true |
| `probe-reproducible-build` | `false` | Verify reproducible builds with a pinned `SOURCE_DATE_EPOCH` (the checked-out commit timestamp) and BuildKit OCI timestamp rewriting (`oci-mediatypes=true,rewrite-timestamp=true`). Publishing runs apply those settings to the pushed candidate and compare its digest against a `--no-cache` rebuild; non-publishing runs compare two `--no-cache` OCI builds |
| `probe-command` | empty | Arguments for the runtime hardening probes (`probe-read-only`, `probe-cap-drop-all`, `probe-no-new-privileges`), passed to the image's own entrypoint. Must exit by itself, such as `--version`; required when any of those probes is true |
| `dockerhub` | `false` | Also publish to Docker Hub, credentials from Doppler |
| `dockerhub-repository` | repository name, lower-cased | Docker Hub repository name |
| `sign` | `true` | cosign keyless signature |
| `sbom` | `true` | syft SPDX SBOM, attached with cosign and kept as an artifact |
| `provenance` | `true` | GitHub Artifact Attestation (SLSA provenance) |
| `trivy` | `true` | Scan the image, upload SARIF |
| `trivy-severity` | `CRITICAL,HIGH` | Severities reported |
| `trivy-limit-severities-for-sarif` | `false` | Limit SARIF to `trivy-severity`; lower severities are omitted from code scanning |
| `trivy-exit-code` | `"1"` | `"1"` makes a finding fail the job, `"0"` reports only. A caller with a fixable high or critical goes red until its base image or dependency moves |
| `trivy-ignore-unfixed` | `true` | Skip an advisory that has no fix in the distribution, so it does not block |
| `trivyignores` | empty | Path to the caller's `.trivyignore`, passed to trivy-action's `trivyignores` input. Give each entry a reason and a review date |
| `vex-file` | empty | Path to the caller's OpenVEX v0.2.0 JSON document (for example generated from `baseline/risk-register.yaml` with `scripts/gen_openvex.py`), relative to the repository. Validated fail-closed (confined regular file, no symlinks, strict OpenVEX v0.2.0 schema with absolute URI `@id` and unexpired `review_by`), written mode `0600` to `$RUNNER_TEMP`, passed to Trivy via `TRIVY_VEX` (`--vex`), kept as an `openvex.json` workflow artifact on publishing runs, and attached to the published image as a cosign OpenVEX attestation beside the SPDX SBOM |
| `skip-secret-scan-in-site-packages` | `false` | Suppress all Trivy secret findings (every secret rule, not one rule id; Trivy still reads the files, so this is not a performance boundary) from files under a short fixed list of roots: `usr/lib`, `usr/lib64`, `usr/local/lib`, `usr/local/lib64` and `opt/venv/lib`, each followed by `pythonX.Y/site-packages/` (numeric version), anchored at the image root (so `home/x/lib/python3.12/site-packages/` and `app/cache/lib/...` are still scanned). Why: a package's docstring text can match a secret rule with no credential in it; Boon-Tube-Daemon's image failed on 11 CRITICAL `gcp-service-account` findings inside the installed `anthropic` SDK, text about an API enum value, present in the newest version with no fix. Tradeoff: a genuine secret shipped by a dependency under those roots will NOT be detected. The vulnerability scan, `trivy-severity`, `trivy-ignore-unfixed` and `trivy-exit-code` are unchanged, and every other path is still scanned. Mechanism: one global `allow-rules` entry with a `path` in a `trivy-secret.yaml` written to the runner temp directory and passed through `TRIVY_SECRET_CONFIG` (Trivy secret scanning docs, "Allow Rules"). It is path-wide, not limited to the `gcp-service-account` rule: Trivy documents per-rule `allow-rules` only inside a custom rule, and a custom rule with a built-in's id runs beside the built-in instead of replacing it (measured, Trivy 0.76.2), so limiting it to one rule would need `disable-rules`, which rewrites a built-in. Fork pull requests: a caller that passes this input on `pull_request` events lets an untrusted pull request's image weaken only its own secret detection; publishing is already gated off for pull requests. |
| `egress-policy`, `allowed-endpoints`, `extra-allowed-endpoints` | `block`, the measured list, empty | harden-runner enforces the allow-list by default |
| `egress-policy-secretless` | `block` | harden-runner policy for the jobs that hold no stored secret, no OIDC token and no write-scoped token, and whose output no privileged job consumes; exactly `audit` or `block`. Security exception EX-0001 is closed (2026-11-02), see [Known CI platform issue: westus2 (EX-0001)](#known-ci-platform-issue-westus2-ex-0001). `audit` opts out if the defect recurs |
| `doppler-project`, `doppler-config`, `doppler-identity-id` | empty | See [Doppler setup](#doppler-setup) |
| `doppler-trusted-refs-only` | `true` | Fetch CI secrets only on the default branch, a version tag (vN.N.N) or a schedule; never on a pull request. See [Doppler setup](#doppler-setup) |
| `allowed-publish-events` | `push` | Events from which `push: true` may publish, sign and attest: `*`, or lowercase event names separated by commas with no spaces, no empty or repeated entries (anything else fails the plan job). `*` allows every event except `pull_request` and `pull_request_target`, which never publish |
| `require-tag-ref` | `true` | Publish only from a `refs/tags/vMAJOR.MINOR.PATCH` ref, with optional SemVer 2.0.0 pre-release and build parts (no leading zeroes, no empty identifiers); `v1`, `v1.2` and `vnot-a-release` do not publish. With `allowed-publish-events: "*"` and `require-tag-ref: false` the earlier behavior (any non-pull-request ref) is restored |
| `timeout-minutes` | `60` | Timeout of each platform's build job; a platform built under QEMU is slow |

A failed Trivy scan is followed by a `Summarize a failed Trivy scan` step that prints the totals by severity and the rule id, file path and count of each hit from the scan's SARIF (never the matched text; it always exits 0). When every secret hit is under `site-packages` it also names `skip-secret-scan-in-site-packages: true`. The script is `scripts/trivy_sarif_summary.py`, inlined byte for byte and tested by `tests/test_trivy_sarif_summary.py`.

Outputs: `digest` and `image` (`ghcr.io/...@sha256:...`) of the published
index, empty when not pushed.

### Verify published

`verify-published.yml` is consumer-side verification (roadmap item 23). The
producer, `container-release.yml`, signs the image, attaches an SBOM and records
provenance; this proves those verify from outside, the way an operator would
run them. It has no secret, no Doppler and no `id-token`: it reads only.

It runs, in order, and stops at the first failure:

```
cosign verify <image> \
  --certificate-identity-regexp '<identity-regexp>' \
  --certificate-oidc-issuer <oidc-issuer> \
  --certificate-github-workflow-repository <source-repository>
cosign verify-attestation --type spdxjson <image> \
  --certificate-identity-regexp '<identity-regexp>' \
  --certificate-oidc-issuer <oidc-issuer> \
  --certificate-github-workflow-repository <source-repository>
gh attestation verify oci://<image> --owner <owner of the image>
```

then, per platform, `docker pull --platform <platform> <image>` and the
`test-command`, with `$IMAGE` set. A platform that differs from the runner's
(arm64 on the x86 runner) runs under QEMU, which is set up only then. A final
`Verified` job is the gate: it fails unless the verification succeeded.

With `release-tag` set it verifies a GitHub release as well (or instead, with
no `image`): every asset is downloaded, `sha256sum -c SHA256SUMS` must pass
and `SHA256SUMS` must list every file, `gh attestation verify <file> --owner
<owner>` must pass for every file, and, unless `verify-release-sbom` is
false, `sbom.cdx.json` and `sbom.spdx.json` must be present, listed, and the
format they claim. That is the release `python-package-release.yml` makes;
set `verify-release-sbom: false` for an `artifact-release.yml` release, which
writes none. Neither `image` nor `release-tag` is a failure, not a pass.

```yaml
on:
  schedule:
    - cron: "17 5 * * *"
  workflow_dispatch:

permissions:
  contents: read

jobs:
  verify:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/verify-published.yml@<sha> # vX.Y.Z
    permissions:
      contents: read
      packages: read
    with:
      image: ghcr.io/chiefgyk3d/star-daemon:latest
      test-command: docker run --rm "$IMAGE" --version
```

With `rescan: true` the same run asks whether an advisory has been published since
release: Trivy scans each platform of the image and the release's `sbom.cdx.json`, fails on
`rescan-severity` and writes SARIF. Schedule the caller nightly (`schedule:` plus
`workflow_dispatch:`) and grant nothing beyond `contents: read` and `packages: read`; the
SARIF is a workflow artifact, not a Security-tab upload, because a job asking for
`security-events: write` would make the call fail at startup for every caller that did not
grant it. See the [wiki page](docs/wiki/Workflow-verify-published.md) for a caller that uploads it.

The certificate identity of an image published through `container-release.yml`
is the reusable workflow's ref, so the default `identity-regexp` (any workflow
in the owner's repositories) matches it. Narrow it to pin one workflow, for
example `^https://github.com/ChiefGyk3D/git-your-ship-together/\.github/workflows/container-release\.yml@refs/tags/v`.

**Which repository built it.** That identity is the same for every repository
that calls `container-release.yml`, so a regexp alone accepts an image signed by
any of them. Both cosign commands therefore also pin the certificate's
repository claim with `--certificate-github-workflow-repository`, set from
`source-repository`. Empty means the calling repository, which is right when a
repository verifies its own image (the common case: a nightly caller next to the
release). **A caller that verifies an image another repository built must set
it**, for example `source-repository: ChiefGyk3D/Star-Daemon`; otherwise the
check fails, by design. cosign compares the value exactly and case-sensitively,
so use the repository's own spelling. The value is checked against
`^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$` and reaches cosign only through the
environment.

Inputs of `verify-published.yml`:

| Input | Default | Meaning |
|---|---|---|
| `image` | empty | Image reference, for example `ghcr.io/chiefgyk3d/star-daemon:latest`; a digest is stronger than a tag. Empty skips the image checks |
| `release-tag` | empty | GitHub release tag whose assets are verified. Empty skips the release checks; set this, `image` or both |
| `release-repository` | empty (the calling repository) | `owner/name` holding the release |
| `verify-release-sbom` | `true` | Require the two SBOMs among the release assets, listed in `SHA256SUMS` |
| `source-repository` | empty (the calling repository) | `owner/name` of the repository whose workflow built and signed the image; the certificate must name it. Set it when another repository built the image. Exact, case-sensitive |
| `identity-regexp` | `^https://github.com/ChiefGyk3D/` | Regular expression the certificate identity must match |
| `oidc-issuer` | `https://token.actions.githubusercontent.com` | OIDC issuer the certificate must name |
| `verify-sbom` | `true` | `cosign verify-attestation --type spdxjson` |
| `verify-provenance` | `true` | `gh attestation verify oci://<image> --owner <owner>` |
| `test-command` | empty | Run once per platform with `$IMAGE` set to the verified `repo@sha256:...` digest, never the tag; empty skips |
| `platforms` | `linux/amd64,linux/arm64` | Platforms to pull and test, and to rescan |
| `rescan` | `false` | Rescan the verified image (every platform) and the release's `sbom.cdx.json` with Trivy for advisories published since release. Runs only after the verification passed. Needs a nightly `schedule:` in the caller to be a rescan |
| `rescan-severity` | `CRITICAL,HIGH` | Severities the rescan reports and fails on |
| `rescan-exit-code` | `1` | Trivy's exit code on a finding; `0` reports only. Same meaning as `trivy-exit-code` in `container-release.yml` |
| `rescan-ignore-unfixed` | `true` | Skip advisories with no fixed version yet |
| `rescan-ignore-advisories` | empty | Comma-separated CVE or GHSA IDs the rescan does not fail on; each needs a `where: trivy` entry for the repository in `baseline/risk-register.yaml`, which the weekly audit checks |
| `rescan-vex-file` | empty | Path to the caller's OpenVEX v0.2.0 JSON document (generated with `scripts/gen_openvex.py`), relative to the repository. Checked out read-only, validated fail-closed, and passed to Trivy via `--vex` alongside any `rescan-ignore-advisories` |
| `rescan-artifact-name` | `verify-published-rescan` | Workflow artifact holding the SARIF and text reports |
| `trivy-version`, `trivy-sha256` | `0.76.1`, its hash | The one pinned Trivy binary; change both together |
| `egress-policy`, `allowed-endpoints`, `extra-allowed-endpoints` | `block`, the measured list, empty | harden-runner; the list covers the GHCR pull, Sigstore, and GitHub's attestation store |
| `egress-policy-secretless` | `block` | harden-runner policy for the jobs that hold no stored secret, no OIDC token and no write-scoped token, and whose output no privileged job consumes; exactly `audit` or `block`. Security exception EX-0001 is closed (2026-11-02), see [Known CI platform issue: westus2 (EX-0001)](#known-ci-platform-issue-westus2-ex-0001). `audit` opts out if the defect recurs |
| `timeout-minutes` | `20` | Job timeout |

### Scheduled re-pin

`repin.yml` keeps a caller's pins current. On a schedule it runs `scripts/repin.sh` (inlined byte for byte) and, when any
`uses: ChiefGyk3D/git-your-ship-together/...@<sha> # vX.Y.Z` pin is behind the latest release, opens ONE pull request that
changes the SHA and the version comment of every pin and nothing else, with the release and changelog links in the body. It
never merges. Other copies of the old SHA in tracked files (a test asserting the pin, a script constant) are listed in the body
and make the step exit 11; `scripts/repin.sh --also-update-literals` rewrites them. It stops without a pull request, and fails the job naming them, when the new release drops or retypes an input
the caller sets or adds a required input it does not set. Writing a branch that changes workflow files takes a GitHub App
installation token (the job token cannot hold the `workflows` permission, and a pull request it opened would start no checks):
Contents, Pull requests and Workflows set to write, limited to the calling repository, minted at the start of the job. Without
the App, on a pull request, off the default branch, or with `dry-run: true`, it only reports. The App's private key is never a
GitHub secret: the job fetches it from Doppler at run time over its own OIDC identity (the Doppler secret `REPIN_APP_PRIVATE_KEY`,
same steps as `project-sync.yml`). No personal access token is accepted.

```yaml
on:
  schedule:
    - cron: "17 6 * * 1"
  workflow_dispatch:

permissions: {}

jobs:
  repin:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/repin.yml@<sha> # vX.Y.Z
    permissions:
      contents: read
      id-token: write        # the Doppler OIDC fetch of the App key
    with:
      client-id: ${{ vars.REPIN_APP_CLIENT_ID }}
      doppler-project: <doppler project>
      doppler-config: <doppler config>
      doppler-identity-id: ${{ vars.REPIN_DOPPLER_IDENTITY_ID }}
```

Inputs of `repin.yml`:

| Input | Default | Meaning |
|---|---|---|
| `client-id` | empty | The App's Client ID (an identifier); empty makes the run report only |
| `dry-run` | `false` | Report and open nothing |
| `doppler-project`, `doppler-config` | empty | Where the Doppler secret `REPIN_APP_PRIVATE_KEY` (the App's private key) lives; empty makes the run report only |
| `doppler-identity-id` | empty | Doppler Service Account Identity UUID for OIDC |
| `doppler-trusted-refs-only` | `true` | Fetch the key only on the default branch, a version tag or a schedule |
| `egress-policy`, `allowed-endpoints`, `extra-allowed-endpoints` | `block`, Doppler and GitHub only, empty | harden-runner |
| `timeout-minutes` | `10` | Job timeout |

The optional secret `DOPPLER_TOKEN` is a fallback for a caller without OIDC; leave it unset, the key is never a GitHub secret. The same tool by hand, and a Dependabot template with a GYST group, are in the
[repin wiki page](docs/wiki/Script-repin.md).

### Pull request title lint

`pr-title-lint.yml` is an opt-in gate for the title that becomes a squash commit subject and changelog line. The title comes
from the pull request event through an environment variable; the job checks out neither the base nor the head and holds no
token. A call from any other event prints a notice and succeeds without checking a title.

```yaml
on:
  pull_request:

permissions: {}

jobs:
  title:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/pr-title-lint.yml@<sha> # vX.Y.Z
    permissions: {}
    with:
      allow-prefixes: "release:,chore(deps):"
```

Inputs of `pr-title-lint.yml`:

| Input | Default | Meaning |
|---|---|---|
| `pattern` | imperative-style title, 8 to 120 characters, no trailing period | Python regular expression applied with `re.fullmatch`; `(Refs #12)` and `(Closes #12)` endings satisfy the default |
| `max-length` | `120` | Unicode character ceiling, enforced before prefix and regular-expression matching |
| `allow-prefixes` | empty | Comma-separated prefixes that bypass `pattern`, never `max-length` |
| `egress-policy`, `egress-policy-secretless` | `block` | Standard validated harden-runner inputs; this job follows the secretless value |
| `allowed-endpoints`, `extra-allowed-endpoints` | GitHub hosts, empty | Standard allow-list inputs; the title check itself makes no request |
| `timeout-minutes` | `5` | Job timeout |

The stdlib script checks length first and wraps `re.fullmatch` in a 0.25 second POSIX interval timer, because Python's `re`
module has no timeout parameter. Invalid or catastrophically slow expressions fail with a clear annotation, not a traceback.
See [the workflow page](docs/wiki/Workflow-pr-title-lint.md) for the default verbs and annotation behavior.

### Require linked issue

`require-linked-issue.yml` is an opt-in gate enforcing the no-hidden-work rule on pull requests. It reads the pull request
title, body, number, author, author type and repository from the event payload through environment variables; the job checks
out neither the base nor the head and holds no token. A call from any other event prints a notice and succeeds as a no-op.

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

Inputs of `require-linked-issue.yml`:

| Input | Default | Meaning |
|---|---|---|
| `exempt-authors` | empty | Comma-separated bot logins allowed to open pull requests without an issue link (for example `dependabot[bot]`). Applies only when GitHub reports `user.type == 'Bot'`; human accounts never bypass the check |
| `exempt-repos` | empty | Comma-separated `owner/repo` names exempt from the issue-link requirement (case-insensitive exact match against `github.repository`) |
| `allow-jira` | `true` | Accept uppercase Jira issue keys (`KEY-N`) in addition to GitHub closing/reference keywords (`Closes`, `Fixes`, `Resolves`, `Refs`, `References`, `Part of`) with `#N`, `owner/repo#N`, or `https://github.com/owner/repo/issues/N` |
| `egress-policy`, `egress-policy-secretless` | `block` | Standard validated harden-runner inputs; this job follows the secretless value |
| `allowed-endpoints`, `extra-allowed-endpoints` | GitHub hosts, empty | Standard allow-list inputs; the issue-link check itself makes no network request |
| `timeout-minutes` | `5` | Job timeout |

Links inside HTML comments (`<!-- ... -->`), fenced code blocks, and inline code spans are stripped in linear time before
matching, and self-references to the pull request itself (`#<PR_NUMBER>` in the same repository) are ignored. Oversized or
malformed inputs fail closed with exit code `2`. See [the workflow page](docs/wiki/Workflow-require-linked-issue.md) for the
accepted link syntax and security boundaries.

### Token drift check (the pin against its source)

`token-drift.yml` is `vendored-drift.yml`'s sibling for a file that has an upstream that moves: two sites that share brand
tokens, where one is the source and the other vendors a pinned copy. It reads the same lock file (required `vendored`,
`sha256`, `source` with `repo`, `path`, `commit`, plus optional `note` and `outputs`), so one lock serves both workflows; use
`vendored-drift.yml` when a generator's output must also be checked.

It fails when the lock is malformed or disagrees with the `vendored-path`, `source-repo` or `source-path` you state in the
caller (an edit of the lock alone cannot retarget it), when the vendored file is not a regular file inside the repository or
its SHA-256 differs from the pin, and, with `check-live: true`, when the source file differs from the pin. The live check
resolves `source-ref` (empty means the default branch) to one commit through `api.github.com`, fetches the file at exactly
that commit, and compares the file, not the commit id: the source may move on without touching the file. The message names
the file, the commit and both hashes. A moving ref is allowed on purpose, since noticing that the source changed is the
point; pin `source-ref` to a commit to check only that the lock tells the truth about its own commit. The source repository
must be public (the job token cannot read another private one); the token goes to `api.github.com` only and a redirect is
refused. Run the live check on a schedule and keep pull requests offline:

```yaml
on:
  pull_request:
  push:
    branches: [main]
  schedule:
    - cron: "17 5 * * 1"

permissions:
  contents: read

jobs:
  token-drift:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/token-drift.yml@<sha> # vX.Y.Z
    permissions:
      contents: read
    with:
      lock-file: vendor/brand/tokens.lock.json
      vendored-path: vendor/brand/tokens.json
      source-repo: owner/name
      source-path: brand/tokens.json
      check-live: ${{ github.event_name == 'schedule' }}
```

Inputs of `token-drift.yml`:

| Input | Default | Meaning |
|---|---|---|
| `lock-file` | empty | The lock file; required (empty fails) |
| `vendored-path`, `source-repo`, `source-path` | empty | Optional values the lock must agree with |
| `source-ref` | empty (default branch) | With `check-live`: branch, tag or commit, resolved to one commit; plain names only |
| `check-live` | `false` | Also compare the pin with the source file |
| `advisory` | `false` | Report drift as a warning (for fixtures); malformed input still fails. Output `drifted` is `false` clean, `true` on advisory drift, empty when the job fails |
| `egress-policy`, `allowed-endpoints`, `extra-allowed-endpoints` | `block`, `api.github.com:443 github.com:443`, empty | harden-runner |
| `timeout-minutes` | `10` | Job timeout |

### Node CI

`node-ci.yml` is the reusable language CI workflow for Node.js projects. It runs `node --test` (or a caller-supplied
`test-command`, which cannot be empty) across a configurable Node.js LTS version matrix (`node-versions`, defaulting to
`["22", "24"]`) and runner matrix (`runners`, defaulting to `["ubuntu-24.04"]`), with optional `lint` and `typecheck` jobs,
`workflow-lint` over the caller's own `.github/workflows`, and the same `CI green` gate branch protection watches across
every language workflow. Every command reaches bash through an environment variable, never by template interpolation into a
`run:` script. `working-directory` and Node version strings are validated before checkout, and after checkout
`working-directory` is verified to be a real directory inside the workspace with no symbolic link components. Every job
also refuses self-hosted runners by default (`allow-self-hosted: false`), and even with attestation allows only `push`,
`schedule`, `workflow_dispatch`, `release` and same-repository `pull_request` events. No job holds a secret or any write
permission (`contents: read` on the work jobs, `permissions: {}` on `ci-green` and at workflow top level), and `ci-green`
fails closed if `test` is skipped (including an empty version or runner matrix) or if any enabled optional job is skipped.

```yaml
jobs:
  ci:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/node-ci.yml@<sha> # vX.Y.Z
    permissions:
      contents: read
    with:
      node-versions: '["22", "24"]'
      install-command: npm ci --ignore-scripts --no-audit --no-fund
      test-command: node --test
```

Inputs of `node-ci.yml`:

| Input | Default | Meaning |
|---|---|---|
| `node-versions` | `'["22", "24"]'` | JSON array of Node.js major or exact versions for the `test` matrix; digits and dots only |
| `runners` | `'["ubuntu-24.04"]'` | JSON array of runner labels for the `test` matrix |
| `working-directory` | `.` | Repository-relative directory holding `package.json` and tests; no leading `/` or `-`, no `..` |
| `install-command` | empty | Optional shell run before tests on every matrix leg (e.g. `npm ci --ignore-scripts --no-audit --no-fund`) |
| `test-command` | `node --test` | Shell run on every matrix leg; must not be empty |
| `lint-node-version` | `22` | Node.js version used for the optional `lint` and `typecheck` jobs; digits and dots only |
| `lint-install-command` | empty | Optional shell run before `lint-command` |
| `lint-command` | empty | Optional lint command; empty skips the `Lint` job |
| `typecheck-install-command` | empty | Optional shell run before `typecheck-command` |
| `typecheck-command` | empty | Optional type-check command (e.g. `npx --no-install tsc -p .`); empty skips the `Type check` job |
| `workflow-lint` | `true` | Run actionlint and zizmor over the caller's own `.github/workflows` |
| `claude-gitlink-check` | `true` | Fail in `test` right after checkout if the git index contains any mode-160000 gitlink at or under `.claude/` (normal submodules outside `.claude/` pass). Inlines `scripts/check-claude-gitlinks.sh` byte-for-byte |
| `require-claude-worktrees-ignore` | `false` | With `claude-gitlink-check`, also fail when `.claude/worktrees/` is not ignored by a repository `.gitignore` |
| `zizmor-persona` | `regular` | zizmor strictness: `regular`, `pedantic` or `auditor` |
| `egress-policy` | `block` | Accepted for a uniform caller, validated (`audit` or `block`), no effect on secretless jobs |
| `egress-policy-secretless` | `block` | harden-runner egress policy for all jobs here, `audit` or `block` (defaults to `block`; `audit` takes effect on GitHub-hosted runners only) |
| `allowed-endpoints` | GitHub, `nodejs.org`, `registry.npmjs.org`, PyPI, GHCR | harden-runner allow-list for `block`, one space-separated sorted line of `host:port` |
| `extra-allowed-endpoints` | empty | Additional `host:port` entries appended to `allowed-endpoints` |
| `timeout-minutes` | `10` | Per-job timeout |
| `allow-self-hosted` | `false` | Attest that a self-hosted runner is ephemeral and isolated; even when `true`, only `push`, `schedule`, `workflow_dispatch`, `release` and same-repository `pull_request` events are allowed |

### Node type-check

`node-typecheck.yml` runs a project's own TypeScript compiler over its sources and nothing else. It installs the lockfile's
packages with install scripts off (`npm ci --ignore-scripts --no-audit --no-fund`) and runs `npx --no-install tsc -p .` from
`working-directory`. The two commands are fixed: a caller cannot supply one, so a pinned `uses:` of this workflow can be read
once and trusted. `--no-install` makes a missing compiler fail the job instead of fetching one, so `typescript` must be in the
lockfile. The egress allow-list is fixed as well (`github.com`, `api.github.com`, `registry.npmjs.org`, the results receiver)
and has no extension input; a dependency that resolves anywhere else fails loudly. Node comes from the runner's tool cache, so
`node-version` must be one the GitHub-hosted image carries (a version that needs a download is blocked). No secret; the job
holds `contents: read` only.

```yaml
jobs:
  typecheck:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/node-typecheck.yml@<sha> # vX.Y.Z
    permissions:
      contents: read
    with:
      working-directory: mods/claude-fafo
```

Inputs of `node-typecheck.yml`:

| Input | Default | Meaning |
|---|---|---|
| `working-directory` | `.` | Directory with `package.json`, the lockfile and `tsconfig.json`; relative, no `..` |
| `node-version` | `22` | Node for `actions/setup-node`; digits and dots; must be in the runner's tool cache |
| `egress-policy-secretless` | `block` | harden-runner policy for the job (it holds no secret), exactly `audit` or `block`; the allow-list itself is not an input |
| `egress-policy` | `block` | Accepted for a uniform caller, validated, no effect here |
| `timeout-minutes` | `10` | Job timeout |

### Vendored-file drift check

`vendored-drift.yml` is for a file copied from another repository (design tokens, a schema, a shared configuration) that
must not change except by a deliberate re-vendor. Each vendored file has a lock file in your repository (required keys
`vendored`, `sha256` and `source`; optional keys `note` and `outputs`; unknown keys are rejected):

```json
{
  "vendored": "vendor/brand/tokens.css",
  "sha256": "<64 lowercase hex characters>",
  "source": {"repo": "owner/name", "path": "dist/tokens.css", "commit": "<40 hex characters>"},
  "note": "Optional single-line refresh note",
  "outputs": [
    {
      "generator": "scripts/generate_tokens.py",
      "generator_sha256": "<64 lowercase hex characters>",
      "output": "dist/generated.css"
    }
  ]
}
```

The job fails when a lock is malformed (missing required keys, unknown keys, duplicate keys, a bad commit id, a control
character in `note`, paths that escape the repository, or `outputs` entries pointing at symlinks, non-regular files or
mismatched `generator_sha256`), when the vendored file is not a regular file inside the repository, when its SHA-256 differs
from the pin, when a lock declares `outputs` without a `generator-command` bound to its single pinned generator, or, with
`generator-command`, when that command with `--check` appended exits non-zero or exceeds its output cap (the generated output
is stale). If lock validation, any vendored pin, or any pinned `outputs[].generator_sha256` check fails, `generator-command`
is not run. No lock file is a failure, not a pass. The command is split like a shell would split it but run without one, from
the repository root, with only `PATH`, `HOME`, `LANG`, `LC_ALL` and `TMPDIR` in its environment. The script is
`scripts/check_vendored_drift.py`, inlined in the workflow byte for byte, so you can also vendor it and run it locally.

The workflow exposes a `result` output (`success` or `failure`, empty if the job failed before the check step ran) so callers
can fold `drift` into their required `CI green` aggregate gate via `ci-gate.yml` (`needs: [ci, drift]`, `if: always()`,
`needs-json: ${{ toJSON(needs) }}`) or check `needs.drift.outputs.result`:

```yaml
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  drift:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/vendored-drift.yml@<sha> # vX.Y.Z
    permissions:
      contents: read
    with:
      lock-files: vendor/brand/tokens.lock.json
      generator-command: python3 scripts/generate_tokens.py

  gate:
    if: always()
    needs: [drift]
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/ci-gate.yml@<sha> # vX.Y.Z
    permissions: {}
    with:
      needs-json: ${{ toJSON(needs) }}
```

To share the canonical lint and type-checking baseline across Python repositories (`baseline/ruff.toml` and
`baseline/mypy.toml`), vendor both files into your repository (for example `vendor/gyst/ruff.toml` and
`vendor/gyst/mypy.toml`), commit a lock file for each under `lock-files`, pass `ruff-config: vendor/gyst/ruff.toml`
(or set `extend = "vendor/gyst/ruff.toml"` in `pyproject.toml`), and pass
`typecheck-command: mypy --config-file vendor/gyst/mypy.toml src` to `python-ci.yml`.

Inputs of `vendored-drift.yml`:

| Input | Default | Meaning |
|---|---|---|
| `lock-files` | empty | Newline-separated lock file paths; at least one is required |
| `generator-command` | empty | Optional; run with `--check` appended, no shell, from the repository root |
| `install-command` | empty | Optional shell run first, for what the generator needs |
| `egress-policy`, `allowed-endpoints`, `extra-allowed-endpoints` | `block`, GitHub only, empty | harden-runner; add the package index an `install-command` reaches to the extra list |
| `egress-policy-secretless` | `block` | harden-runner policy for this job, which holds no secret; exactly `audit` or `block` |
| `timeout-minutes` | `10` | Job timeout |

Outputs of `vendored-drift.yml`: `result` (`success` or `failure`, empty if the job failed before the check step ran).

### Upstream sync

`upstream-sync.yml` follows another GitHub repository's releases for a project that builds on them (a stylesheet, a schema, a
binary). It pins the release you track to a full commit SHA (annotated tags are dereferenced), holds every new release for
`hold-days`, runs your `build-command` and opens a pull request. It never merges.

The hold starts when this job first saw the tag and commit pair, never from a git date or the release date, which whoever
publishes chooses. The record is one JSON file, `seen.json`, on a branch of your repository named `upstream-seen`, mapping
each tag to its SHA and `first_seen`. A tag never seen is recorded and held. A tag seen with the same SHA is held until
`first_seen` plus the hold. A tag whose SHA changed has moved: the record is overwritten with the new SHA and a fresh
`first_seen`, the job prints a `::warning::` and holds again, and no pull request is opened for it in that run. The record is
written with one bounded, idempotent, never forced push of that branch; the tag is resolved again right before the pull
request is opened, and the job fails if the SHA moved. Every input is checked against a strict pattern and reaches the script
through an environment variable. Three jobs keep your commands away from the write token: `plan` reads the releases, `build` runs your commands (`contents: read`, no token in any step) and hands over only the pin file and the declared `commit-paths` as an artifact, and `publish` (the write scopes) validates it file by file and opens the pull request. It runs only from a `schedule` or a `workflow_dispatch` on the default branch (`dry-run: true` may run from any event and then runs the plan only). The jobs that hold a token are always `block` with a fixed allow-list; `egress-policy` and the endpoint inputs apply to `build` only. A leftover branch from an earlier run is reused with a lease on the inspected tip, never deleted, and only when no pull request uses it and both the commit metadata and authenticated repository activity (`GET /repos/{owner}/{repo}/activity`, within `contents: read`) confirm `github-actions[bot]` pushed that exact tip, with a final open-pull-request, activity, and tip recheck immediately before pushing (GitHub does not make PR creation and `git push` atomic, so keep `branch-prefix` reserved for this job and optionally guard `<branch-prefix>*` with a branch ruleset). A recorded first sight in the future or before the release was published is not believed and the hold starts over. The record branch is a precondition: with `require-protected-record` (default `true`) a pull request is opened only when GitHub reports the `upstream-seen` branch protected and active branch ruleset rules enforce both `deletion` and `non_fast_forward` (checked within `contents: read`; classic branch protection alone cannot be verified with `contents: read`); otherwise the first sight is recorded, the run stays a hold and warns you to protect the branch with a ruleset. When a moved tag leaves an older open pull request of this job, the plan fails closed by default after the new commit's hold ends; opt-in `refresh-stale-pr: true` (default `false`) refreshes that single bot pull request only if no other pull request uses the branch and authenticated repository activity confirms `github-actions[bot]` pushed the tip (blocking spoofed bot commit authors), rechecking immediately before the leased push. `runner` accepts only the GitHub-hosted `ubuntu-22.04`, `ubuntu-22.04-arm`, `ubuntu-24.04`, `ubuntu-24.04-arm` and `ubuntu-latest` labels. Git runs in a neutral environment, and the token reaches it only through a credential helper that reads the environment. Only this repository's own bot's open pull request for the branch counts as already open. The script is `scripts/upstream_sync.py`, inlined in the workflow byte for byte (once per job). A pull
request opened with the job token starts no checks of its own (a GitHub rule). Run the caller from the default branch.

```yaml
on:
  schedule:
    - cron: '0 7 * * 2'
  workflow_dispatch:

permissions:
  contents: read

concurrency:
  group: upstream-sync
  cancel-in-progress: false

jobs:
  sync:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/upstream-sync.yml@<sha> # vX.Y.Z
    permissions:
      contents: write
      pull-requests: write
    with:
      upstream-repo: owner/name
      tag-filter: '^5\.'
      build-command: bash scripts/build.sh
      commit-paths: out/styles.css
```

Inputs of `upstream-sync.yml`:

| Input | Default | Meaning |
|---|---|---|
| `upstream-repo` | required | `owner/name` of the upstream; must equal `repo` in the pin file |
| `pin-file` | `upstream.json` | JSON with `repo`, `tag`, `sha`, `dist`; the job rewrites `tag` and `sha` |
| `tag-filter` | empty | Python regular expression a release tag must match (searched), for example `^5\.` |
| `stable-only` | `true` | Skip pre-releases; a draft is never followed |
| `hold-days` | `7` | Whole days, 1 to 365, from the job's first sight of the tag |
| `build-command` | required | Shell, from the repository root, after the new pin is written; no token in its step |
| `check-command` | empty | Shell run after the build; a non-zero exit stops the job before any pull request |
| `commit-paths` | empty | Space-separated files to commit besides the pin file |
| `branch-prefix` | `upstream/` | Pull request branch is `<prefix><tag>`; a leftover branch of that name with no open pull request is replaced |
| `pr-title-template` | `Update {repo} to {tag}` | Pull request title and commit message; only `{tag}` and `{repo}` are replaced |
| `runner` | `ubuntu-24.04` | The runner label: `ubuntu-22.04`, `ubuntu-22.04-arm`, `ubuntu-24.04`, `ubuntu-24.04-arm` or `ubuntu-latest` only |
| `require-protected-record` | `true` | A pull request is opened only when the `upstream-seen` branch exists, is protected, and has active ruleset rules enforcing `deletion` and `non_fast_forward`; otherwise the run holds and warns. `false` opts out (not recommended) |
| `refresh-stale-pr` | `false` | Opt in to refreshing a single stale open pull request of this job when a moved tag's new commit finishes its hold (only if the branch tip is still created by this job); `false` fails closed and asks you to close it |
| `dry-run` | `false` | Plan, build and check; write no record, no branch and no pull request |
| `egress-policy`, `allowed-endpoints`, `extra-allowed-endpoints` | `block`, GitHub only, empty | harden-runner for the `build` job only (the token jobs are fixed `block`); add the hosts a build command reaches to the extra list |
| `timeout-minutes` | `15` | Job timeout |

### Pin comment check

`pin-comments.yml` checks that the `# vX.Y.Z` comment on every SHA-pinned `uses:` line (in `.github/workflows` and
`.github/actions`) names the commit the line is pinned to. The job fails when a pinned line has no version comment, when the
tag does not exist in that repository, or when it resolves to another commit. zizmor's `ref-version-mismatch` audit does the
same only for callers that run zizmor. Tags are looked up through the GitHub API with the job's read-only token, once per
repository and tag, with a 10 second limit per request and 200 lookups or 120 seconds in all. A lookup that cannot be
completed (network error, timeout, rate limit, unreadable answer) is `UNVERIFIED` and fails the job too, so a flaky network
never reads as green; `unverified: warn` prints those lines and passes, and a real mismatch still fails. No workflow file at
all is a failure. The script is `scripts/check_pin_comments.py`, inlined in the workflow byte for byte, so you can also vendor
it and run it locally.

```yaml
jobs:
  pin-comments:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/pin-comments.yml@<sha> # vX.Y.Z
    permissions:
      contents: read
```

Inputs of `pin-comments.yml`:

| Input | Default | Meaning |
|---|---|---|
| `unverified` | `fail` | `fail` or `warn`: what a lookup that could not be completed does |
| `egress-policy`, `allowed-endpoints`, `extra-allowed-endpoints` | `block`, GitHub only, empty | harden-runner; the job holds the job token, so it follows `egress-policy` |
| `egress-policy-secretless` | `block` | Validated but unused: this job holds the job token, so it follows `egress-policy` |
| `timeout-minutes` | `10` | Job timeout |

### Stale action report

`stale-actions.yml` lists SHA-pinned third-party actions (in `.github/workflows/*.yml|yaml` and
`.github/actions/**/action.yml|yaml`) whose `# vX.Y.Z` version comment is behind the repository's latest GitHub release.
Each unique `owner/repo` is queried once through the GitHub Releases REST API (`/repos/{owner}/{repo}/releases/latest`)
with bounded timeouts, retries, response-size cap, and lookup budget; `GITHUB_TOKEN` is sent only to
`https://api.github.com` and all redirects are refused. Repositories with no GitHub Release or a non-semver release tag
are reported as skipped rather than stale. The workflow prints a Markdown table (names and counts only) to stdout and
appends it to the GitHub job summary without failing by default (`fail-on-stale: false`). Scan errors (no workflow files,
symlinks, escapes, unreadable files) and unverified API lookups exit `2` so an unreachable API never reads as clean.
The script is `scripts/stale_actions.py`, inlined in the workflow byte for byte, so you can also run it locally.

```yaml
on:
  schedule:
    - cron: "17 6 * * 1"
  workflow_dispatch:

jobs:
  stale-actions:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/stale-actions.yml@<sha> # vX.Y.Z
    permissions:
      contents: read
```

Inputs of `stale-actions.yml`:

| Input | Default | Meaning |
|---|---|---|
| `fail-on-stale` | `false` | Fail the job (exit `1`) when any SHA-pinned action is behind its latest release |
| `egress-policy`, `allowed-endpoints`, `extra-allowed-endpoints` | `block`, GitHub only, empty | harden-runner; the job holds the job token, so it follows `egress-policy` |
| `egress-policy-secretless` | `block` | Validated but unused: this job holds the job token, so it follows `egress-policy` |
| `timeout-minutes` | `10` | Job timeout |

### Markdown lint

`markdown-lint.yml` is an opt-in reusable workflow that lints repository-relative Markdown files with a pinned
`rvben/rumdl` release (`v0.4.3`, published `2026-12-20T21:16:22Z`), downloaded through `fetch_release` with a mandatory
SHA-256 and a digest-keyed `actions/cache` entry (no `restore-keys`). Findings are reported as GitHub Actions
annotations (`--output-format github`), and any unexpected workflow command on stdout or stderr is neutralized. The
Python runner `scripts/run_markdown_lint.py` is inlined byte for byte, walks the checkout without following symlinks,
refuses non-regular files, path traversal, inline `key=value` config overrides, and empty matches, and always fails
closed (exit `2`) on configuration, confinement, or tool errors even when `fail-on-findings` is `false`.

```yaml
jobs:
  markdown-lint:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/markdown-lint.yml@<sha> # vX.Y.Z
    permissions:
      contents: read
    with:
      files: |
        README.md
        docs/**/*.md
```

Inputs of `markdown-lint.yml`:

| Input | Default | Meaning |
|---|---|---|
| `files` | `**/*.md` | Newline-separated repository-relative globs or file paths to lint; matching zero files fails closed |
| `config` | empty | Optional repository-relative path to a `rumdl` configuration file (for example `.rumdl.toml`) |
| `fail-on-findings` | `true` | Fail the job (exit `1`) on lint findings; `false` emits warning annotations and exits `0` unless a tool or config error occurs (exit `2`) |
| `rumdl-version` | `0.4.3` | Pinned `rvben/rumdl` version without the leading `v` |
| `rumdl-sha256` | pinned `0.4.3` hash | Mandatory 64-hex SHA-256 of `rumdl-v<rumdl-version>-x86_64-unknown-linux-gnu.tar.gz` |
| `egress-policy`, `egress-policy-secretless`, `allowed-endpoints`, `extra-allowed-endpoints` | `block`, `block`, GitHub download hosts, empty | harden-runner; this secretless job follows `egress-policy-secretless` |
| `timeout-minutes` | `10` | Job timeout |

See [the workflow page](docs/wiki/Workflow-markdown-lint.md) for the confinement rules and exit codes.

### Base image digest check

`base-image-digest.yml` answers a question a digest pin hides: has the tag been republished with a fix? A pinned
`FROM image:tag@sha256:...` is reproducible and frozen, and a new advisory is otherwise found when a release scan fails at tag
time. On a schedule, for each external base image the file pins by digest, the job resolves today's digest of the tag; if it
differs, it scans the pinned and the current digest with Trivy (the pinned binary of `verify-published.yml`; severities, the
unfixed filter and the ignore file are the `trivy-severity`, `trivy-ignore-unfixed` and `trivyignores` of
`container-release.yml`) and fails when the pinned digest has a fixable finding that the current one does not. A finding both
share, or one with no fix, does not fail. The findings and the line to change go to the job summary. A `FROM` that is not
pinned by digest, names no tag, or uses a variable no `ARG` before the first `FROM` sets fails the job, and so does a file
with no pinned external image: the check never passes with nothing checked.

It fails the scheduled run instead of opening an issue, so it holds `contents: read` and nothing else; a caller that wants an
issue adds a job with `needs:` and `if: failure()`. It scans public registries only, one platform, and compares by advisory
ID and package.

```yaml
on:
  schedule:
    - cron: "23 5 * * 1"   # weekly; choose your own minute
  workflow_dispatch:

permissions:
  contents: read

jobs:
  base-image:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/base-image-digest.yml@<sha> # vX.Y.Z
    permissions:
      contents: read
    with:
      dockerfile: Containerfile
```

Inputs of `base-image-digest.yml`:

| Input | Default | Meaning |
|---|---|---|
| `dockerfile` | `Dockerfile` | Path of the Dockerfile or Containerfile |
| `allow-unpinned` | `false` | Skip a `FROM` without a digest instead of failing; one pinned image must still be found |
| `platform` | `linux/amd64` | Platform whose image is scanned |
| `trivy-severity` | `CRITICAL,HIGH` | Same input and default as in `container-release.yml` |
| `trivy-ignore-unfixed` | `true` | Same input and default as in `container-release.yml` |
| `trivyignores` | empty | Path to a `.trivyignore`, as in `container-release.yml` |
| `exit-code` | `1` | `0` reports in the job summary without failing |
| `trivy-version`, `trivy-sha256` | `0.76.1`, its hash | The Trivy pin, the same as `verify-published.yml`; change both together |
| `egress-policy`, `allowed-endpoints`, `extra-allowed-endpoints` | `block`, the measured list, empty | harden-runner; add the registry of a base image that is not on Docker Hub or GHCR |
| `egress-policy-secretless` | `block` | harden-runner policy for this job, which holds no secret; exactly `audit` or `block` |
| `timeout-minutes` | `20` | Job timeout |

### Parallel CI

`parallel-ci.yml` is for a project whose CI is one long job: a build, then a dozen checks and test scripts one after another.
It runs the build once, then every check as its own job, so the wall time is the build plus the slowest check. Nothing is
dropped: each command you used to run is a line in the `jobs` list.

```yaml
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  ci:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/parallel-ci.yml@<sha> # vX.Y.Z
    permissions:
      contents: read
    with:
      setup-command: scripts/install-tool.sh            # runs in the same shell as each command that sets "tools": true
      build-command: hugo --minify --gc
      build-output-path: public
      areas: '{"docs": ["docs/*.md", "README.md"], "site": ["*"]}'
      jobs: |
        [
          {"name": "output checks", "command": "scripts/check-output.sh public"},
          {"name": "site tests", "command": "scripts/test-site.sh", "tools": true, "timeout": 25},
          {"name": "size budget", "command": "scripts/check-budget.sh public", "areas": ["site"]}
        ]
```

The check run is `ci / CI green`, the same shape as the other CI workflows. A caller that also runs `bash-ci.yml` or
`security.yml` and wants one gate over all of it calls `ci-gate.yml` (below).

**The jobs.** `changes` validates every input and decides which checks this change needs; `build` runs `build-command` and
uploads `build-output-path` (hidden files included; an executable bit does not survive an artifact) as a one-day artifact named
`<artifact-name>-<run attempt>`, so a re-run cannot collide; `checks` is a matrix over the selected `jobs`, each leg downloading
the build to the same path and running its command; `ci-green` is the gate. A job listed with `"build": false` skips the
download and starts at once.

**The `jobs` list.** One object per check: `name` (required; letters, digits, space and `._()-`), `command` (required),
`timeout` (minutes, default 15), `areas` (area names; absent or empty means always run), `pip-cache` (restore pip's download
cache), `tools` (run `setup-command` first) and `build` (default true). A typo in a key, a duplicate name, an area `areas`
does not define or an empty list fails the first job, before anything builds.

**Which checks run.** `areas` maps an area name to shell-style glob patterns (`*` crosses `/`); the first area whose pattern
matches a path wins. On a pull request the change is `git diff --no-renames --name-only` between the base and the merge result
(so moving a file out of a protected path still shows the old path). A job with `areas` runs only when the change touches one
of them. The decision **fails closed**: a push to any branch (the default branch included), a schedule, a manual run, a merge
queue, a diff that cannot be taken or is empty, a path no rule matches, and a path with a control character or invalid UTF-8
all run every job. End your rules with a catch-all (`"site": ["*"]`) so an unknown path is a named area, not a surprise. The
`skipped-jobs` and `everything` outputs say what was chosen.

**The gate.** `ci-green` runs `if: always()` and needs every other job. It is green when each is `success`; `failure`,
`cancelled` and a skip nobody asked for (for example every check skipped because the build failed) fail it. The only skip it
accepts is the whole `checks` job when `changes` succeeded and the path rules selected no check at all. There is no
`continue-on-error` anywhere in the workflow.

**Setup and PATH.** `setup-command` is written to the same shell script as the command that needs it, so
`export PATH="$RUNNER_TEMP/tool:$PATH"` there is visible to that command and to nothing else. The workflow never writes to
`$GITHUB_PATH` or `$GITHUB_ENV` (zizmor's `github-env` rule), and a setup that exits early cannot make the step pass: the
command only counts after the setup has run to its end. Verify what you download (a checksum fetched fresh from the release,
every run); the cache below holds the download, never the verified binary.

**Caches.** `cache-pip-files` (pin files with hashes) keys pip's download cache, and `cache-tool-path` with
`cache-tool-key-files` keys one tool download; the key is the hash of those files' contents, so a changed pin misses. Only
downloads are cached, never the build output; keep `--require-hashes` on installs so a cached wheel that does not match its pin
is rejected. A cache is used only where the job's egress policy is `block` (an audit job neither restores nor saves one).

**What a caller grants and what the jobs hold.** `contents: read` and nothing else, in every job. No job has a secret, an OIDC
token or a write; the artifact is generated output only. A check that needs a host (a package index, a release download) adds
it to `extra-allowed-endpoints`, which applies to every job. The defaults are `block` with the checkout's two hosts: the
runner's own infrastructure carries artifacts and caches.

Inputs of `parallel-ci.yml`:

| Input | Default | Meaning |
|---|---|---|
| `build-command` | required | Shell run once in the `build` job after `setup-command`, in the same shell |
| `build-output-path` | required | Directory the build writes, relative to the workspace; uploaded, then downloaded to the same path |
| `extra-output-path` | empty | Optional second directory to share (relative, or `RUNNER_TEMP/<path>`), uploaded and downloaded to the same absolute path |
| `jobs` | required | JSON list of check jobs; fields above |
| `areas` | `{}` | JSON object, area name to glob patterns |
| `setup-command` | empty | Tool setup, run in the same shell as the build and as each command with `"tools": true` |
| `cache-pip-files` | `[]` | JSON list of pin files keying pip's download cache |
| `build-pip-cache` | `false` | Also restore the pip cache in the build job |
| `cache-tool-path`, `cache-tool-key-files` | empty, `[]` | One cached tool download and the files that key it; given together |
| `artifact-name` | `gyst-build` | Artifact name prefix; change it when one run calls the workflow twice |
| `artifact-retention-days` | `1` | Days the artifact is kept, 1 to 7 |
| `build-timeout-minutes` | `15` | Timeout of the build job |
| `egress-policy`, `allowed-endpoints`, `extra-allowed-endpoints` | `block`, the checkout's hosts, empty | harden-runner; add the hosts your build and checks reach |
| `egress-policy-secretless` | `block` | harden-runner policy for every job here, none of which holds a secret; exactly `audit` or `block` |

Outputs of `parallel-ci.yml`: `result` (`success` or `failure`, the gate's verdict), `skipped-jobs` (comma-separated names the
path rules skipped) and `everything` (`true` when the change could not be narrowed).

The planning script is `scripts/parallel_ci_plan.py` and the gate is `scripts/parallel_ci_gate.py`, both standard library only and
inlined in the workflow byte for byte (`tests/test_parallel_ci.py` and `tests/test_ci_gate.py` hold the copies identical), so
you can vendor them and run them locally.

### CI gate

`ci-gate.yml` is the gate without the build: one job, `CI green`, green only when every job you hand it succeeded or was
skipped on purpose. Use it when several workflows run side by side (`parallel-ci.yml`, `bash-ci.yml`, `security.yml`, a job of
your own) and branch protection should require one result.

```yaml
jobs:
  ci:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/parallel-ci.yml@<sha> # vX.Y.Z
    # ... as above
  drift:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/vendored-drift.yml@<sha> # vX.Y.Z
    permissions:
      contents: read
    with:
      lock-files: vendor/tokens.lock.json
  gate:
    if: always()
    needs: [ci, drift]
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/ci-gate.yml@<sha> # vX.Y.Z
    permissions: {}
    with:
      needs-json: ${{ toJSON(needs) }}
```

`if: always()` on the calling job is what lets the gate run when a job it needs failed; without it the gate is skipped, and
branch protection reads a skipped required check as passed. A job counts only with the result `success`; `skipped` counts only
for a job named in `deliberate-skips` (a JSON list of job ids, empty by default); `failure`, `cancelled`, an unknown result,
no jobs at all and a deliberate skip that names no needed job fail. Pass a small result map instead of `toJSON(needs)` when
the needed jobs have large outputs: the value is read from an environment variable.

Inputs of `ci-gate.yml`:

| Input | Default | Meaning |
|---|---|---|
| `needs-json` | required | JSON object of the needed jobs: `toJSON(needs)`, or a map of job id to result |
| `deliberate-skips` | `[]` | JSON list of job ids that may be skipped without failing the gate |
| `egress-policy`, `allowed-endpoints`, `extra-allowed-endpoints` | `block`, the two GitHub hosts, empty | harden-runner; the gate reaches nothing |
| `egress-policy-secretless` | `block` | harden-runner policy for the gate job, which holds no secret; exactly `audit` or `block` |

Output: `result` (`success` or `failure`).

### Python package release

For a project that ships to PyPI, or attaches its wheel to a GitHub release,
or both. Four repositories wrote this by hand before it existed here.

PyPI is published from a job in *your* workflow, not from this reusable one:
Trusted Publishing cannot use a reusable workflow as the publisher. PyPI
matches the OIDC token's `job_workflow_ref`, which inside a reusable workflow
is the reusable file, and answers `invalid-publisher` even when the owner,
repository, workflow file and environment all match (warehouse#11096; hypeman
v0.3.1 and v0.3.2). The `publish-pypi` job in the example below is the fix: it is defined in
the caller, `needs` the `package` job, downloads the `dist` artifact the build
job uploaded and runs `pypa/gh-action-pypi-publish` with attestations on. The
job lives in the caller's file, so the OIDC token names the caller's workflow
and the Trusted Publisher matches. Keep `publish:` on for the `package` job so
the GitHub release is still made.

**Warning: the pypa action must be a direct step of your job.** `pypa/gh-action-pypi-publish` is a Docker action that derives its image from the repository of the action that *contains* it. Wrapped in a composite action or a reusable workflow it resolves to that repository's image: GYST v1.19.0 wrapped it in a composite, and hypeman's v0.3.3 release ran `docker run ghcr.io/ChiefGyk3D/git-your-ship-together:<sha>`, which does not exist, and failed with "Run 'docker run --help'" (run 37976560401). Keep both steps in your own job, as below.

```yaml
name: Release
on:
  release: { types: [published] }
  pull_request:          # builds and checks; never publishes
  workflow_dispatch:

permissions:
  contents: read

jobs:
  package:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/python-package-release.yml@<sha> # vX.Y.Z
    permissions:
      contents: write      # the GitHub release and its assets
      id-token: write      # build provenance
      attestations: write  # the provenance record
    with:
      publish: ${{ github.event_name == 'release' }}   # the GitHub release step; pypi stays false
      allowed-publish-events: push,release             # publishing is an allow-list; the default is push only
      verify-command: grep -q "^## \[$VERSION\]" CHANGELOG.md
      smoke-command: my-cli --version
      release-notes-command: python scripts/changelog_section.py "$VERSION"
      egress-policy: block

  publish-pypi:
    needs: package
    if: github.event_name == 'release'
    runs-on: ubuntu-latest
    environment:
      name: pypi            # the name the Trusted Publisher on PyPI holds
      url: https://pypi.org/p/<project>
    permissions:
      contents: read
      id-token: write       # PyPI Trusted Publishing; the OIDC token names THIS workflow
    steps:
      - uses: step-security/harden-runner@2729a7c62761011636927c1fdd6ae297c79cf96c # v2.24.1
        with:
          egress-policy: block
          allowed-endpoints: api.github.com:443 files.pythonhosted.org:443 fulcio.sigstore.dev:443 ghcr.io:443 github.com:443 pkg-containers.githubusercontent.com:443 productionresultssa12.blob.core.windows.net:443 pypi.org:443 rekor.sigstore.dev:443 release-assets.githubusercontent.com:443 timestamp.sigstore.dev:443 tuf-repo-cdn.sigstore.dev:443 upload.pypi.org:443 uploads.github.com:443
          disable-sudo: true
          disable-telemetry: true
      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2
        with:
          name: dist
          path: dist/
      - uses: pypa/gh-action-pypi-publish@7245906fb61fa33a13554f9d5fb856fe61758086 # v1.14.3
        with:
          attestations: true
```

The build job does everything that runs the caller's code, with
`contents: read`: build, `twine check --strict`, read the version off the
sdist's own name (so a static `version =`, a dynamic attribute and a VCS
plugin all answer alike), refuse a tag that disagrees with it, run
`verify-command`, install the wheel into a fresh venv and run
`smoke-command`, write the release notes. The release job checks
nothing out; `github-release` records build
provenance for every file and attaches them with a `SHA256SUMS` to the
release for the tag, creating it from the notes when it does not exist and
completing it when it does (a caller that triggers on `release: published`
sets `allowed-publish-events: push,release`). An existing release is never
rewritten: each asset must be absent or already there with the identical
sha256 digest, or the run fails naming the asset and the version is burned. The set is read again after the upload and re-checked against exactly the built files (file names follow a conservative naming policy, stricter than GitHub's documented renaming: ASCII letters, digits, `.`, `_`, `-`, starting and ending with a letter or digit, so a build that produces other names must rename them before re-pinning; every remote asset, extras included, must be in state `uploaded` and no name may repeat; listing pages are validated before use; a new release for a SemVer prerelease tag is created with `--prerelease` (a behavior change: earlier versions never set it) and hidden files in the staging directory are rejected, not skipped; names that differ only in letter case are refused (a conservative policy; GitHub's exact rule is not verified here); an existing release must carry the prerelease flag its tag implies; an extra asset fails the run); the asset listing is paginated; a lookup that is not a clean 404 stops the run; a draft release for the tag fails the run until it is published or deleted; concurrent writers to one release are unsupported.
Publication needs an allowed event and a `refs/tags/v<semver>` (SemVer 2.0.0: no leading zeroes, no empty identifiers) ref.
Nothing needs a secret.

Every release also carries `sbom.cdx.json` (CycloneDX) and
`sbom.spdx.json` (SPDX), written by [syft](https://github.com/anchore/syft)
over the unpacked wheel and sdist in the build job. syft is downloaded at the
version and sha256 the `syft-version` and `syft-sha256` inputs pin (the one
syft pin in this repository; `container-release.yml` uses the SBOM action's
own syft and keeps its SBOM as a cosign attestation). It reads metadata and
runs nothing, and needs no host the default allow-list lacks. The SBOMs are
their own artifact, so PyPI is handed the distributions alone; the release
job puts them in `dist/` before the checksums, so they are listed in
`SHA256SUMS`, covered by the same build-provenance record and uploaded like
any other asset. A pull request writes them too (`sbom: true`) and refuses an
SBOM that does not name the package. They describe what the artifacts
declare, the package and its metadata; syft does not resolve the dependency
tree. A release made by one call holds one pair of files: two package
directories released into one tag would overwrite each other's SBOMs.
`verify-published.yml` checks them with `release-tag`.

PyPI setup, once per project: on the project's *Publishing* page add a
Trusted Publisher naming this owner, the calling repository, the file name of
the workflow that holds the `publish-pypi` job (the caller's; this repository's
reusable workflow can never be the publisher) and the environment `pypi`. That
is the whole credential. The publish job's `harden-runner` list is the
caller's: the pypa action is a Docker action, so under `block` it needs
`ghcr.io:443` and `pkg-containers.githubusercontent.com:443` for the image pull
beside PyPI's and Sigstore's hosts, as in the example.

For TestPyPI add `repository-url: https://test.pypi.org/legacy/` to the pypa step's `with:`.

Inputs of `python-package-release.yml`:

| Input | Default | Meaning |
|---|---|---|
| `python-version` | `3.13` | Python for the build, the checks and the smoke test |
| `package-directory` | `.` | Where `pyproject.toml` lives |
| `build-install-command` | upgrade pip, install `build` and `twine` | Installs the build tooling |
| `build-command` | `python -m build` | Writes the sdist and wheel to `dist/` |
| `tag-prefix` | `v` | What precedes the version in a tag: `v1.2.3` is version `1.2.3` |
| `verify-command` | empty | Run with `$VERSION` set, to refuse a release whose tree disagrees with it: a CHANGELOG section, a `__version__` |
| `smoke-command` | empty (skips the check) | Run with the built wheel installed in a fresh venv on `PATH`, e.g. `my-cli --version` |
| `release-notes-command` | empty (GitHub generates them) | Prints the release notes to stdout with `$VERSION` set |
| `publish` | `false` | Publish the GitHub release. A pull request never publishes whatever this says |
| `allowed-publish-events` | `push` | Comma-separated events (no spaces) that may publish, and only on a `refs/tags/v<semver>` (SemVer 2.0.0: no leading zeroes, no empty identifiers) ref. Set `push,release` for a caller triggered by `release: published`. A pull request event is refused even if listed |
| `pypi` | `false` | Unsupported: `true` fails the run with the fix, because PyPI cannot trust a reusable workflow as the publisher. Publish with the two-step `publish-pypi` job in the caller's own workflow (above) |
| `pypi-environment` | `pypi` | Unused here; the environment belongs to the caller's `publish-pypi` job. Kept so existing callers parse |
| `github-release` | `true` | Attach the files, their SBOMs, `SHA256SUMS` and provenance to the GitHub release |
| `release-title` | empty (the tag) | Title of a release this workflow creates |
| `sbom` | `true` | Write `sbom.cdx.json` and `sbom.spdx.json` with syft and attach them to the release, listed in `SHA256SUMS` and attested with the rest |
| `syft-version` | `1.56.0` | syft release to download, without the `v`. Changing it means changing `syft-sha256` |
| `syft-sha256` | the 1.56.0 linux_amd64 tarball's | SHA-256 of that tarball |
| `attest` | `true` | Record SLSA build provenance for every file, SBOMs included |
| `egress-policy`, `allowed-endpoints`, `extra-allowed-endpoints` | `block`, the measured list, empty | harden-runner enforces the allow-list by default. The build's hosts were measured in block mode here; the release job's hosts are GitHub's and Sigstore's documented ones |
| `egress-policy-secretless` | `block` | harden-runner policy for the jobs that hold no stored secret, no OIDC token and no write-scoped token, and whose output no privileged job consumes; exactly `audit` or `block`. Security exception EX-0001 is closed (2026-11-02), see [Known CI platform issue: westus2 (EX-0001)](#known-ci-platform-issue-westus2-ex-0001). `audit` opts out if the defect recurs |
| `timeout-minutes` | `20` | Per-job timeout |

The workflow outputs `version`, the version the sdist was built as, for a
caller job that needs it.

### Artifact release

For anything that is a file rather than an image: hammunition-hill's `.deb`,
Skid-Finder's firmware, mother-ticker's offline bundle. The same
supply-chain story as the container release, for a file.

```yaml
name: Release
on:
  push: { tags: ['v*'] }
  pull_request:          # builds and checks; never publishes
  workflow_dispatch:

permissions:
  contents: read

jobs:
  artifacts:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/artifact-release.yml@<sha> # vX.Y.Z
    permissions:
      contents: write      # the GitHub release and its assets
      id-token: write      # keyless signing and build provenance
      attestations: write  # the provenance record
    with:
      publish: ${{ startsWith(github.ref, 'refs/tags/v') }}
      build-install-command: sudo apt-get install -y dpkg-dev
      build-command: ./packaging/debian/build.sh dist
      artifacts: dist/*.deb
      verify-command: 'dpkg-deb --info dist/*.deb | grep -q "Version: $VERSION"'
      egress-policy: block
      extra-allowed-endpoints: azure.archive.ubuntu.com:80
```

The build job holds `contents: read` and runs everything the caller wrote:
`build-command` with `$VERSION` set (the tag with its prefix removed, or
`0.0.0+<sha>` off a tag), `verify-command`, the collection of every file
matching `artifacts`, and `release-notes-command`. The publish job checks
nothing out. It writes a `SHA256SUMS`, records build provenance for every
file, signs every file with cosign (keyless, a `<file>.sigstore.json` bundle
beside it), and attaches all of it to the release for the tag, creating it
from the notes or completing it when it exists: every asset must be absent or
already there with the identical sha256 digest, never replaced (a differing
asset fails the run and the version is burned; the set is read again after the upload and re-checked against exactly the built files, so an extra asset also fails; the asset listing is paginated; a lookup that is not a clean 404 stops the run; a draft release for the tag fails the run until it is published or deleted; and concurrent writers to one release are unsupported). Publication needs an allowed
event (`allowed-publish-events`, default `push`) and a
`refs/tags/v<semver>` (SemVer 2.0.0: no leading zeroes, no empty identifiers) ref. Verify a download with
`cosign verify-blob --bundle <file>.sigstore.json <file>` against this
repository's identity, or `gh attestation verify <file> --owner ChiefGyk3D`.

Inputs of `artifact-release.yml`:

| Input | Default | Meaning |
|---|---|---|
| `build-install-command` | empty | Run before the build, e.g. `sudo apt-get install -y dpkg-dev` |
| `build-command` | empty (the job fails) | Produces the files, with `$VERSION` set |
| `artifacts` | `dist/*` | Space-separated globs naming what to publish |
| `tag-prefix` | `v` | What precedes the version in a tag |
| `verify-command` | empty | Run after the build with `$VERSION` set, to refuse a release whose files disagree with it |
| `release-notes-command` | empty (GitHub generates them) | Prints the release notes to stdout with `$VERSION` set |
| `publish` | `false` | Publish. A pull request never publishes whatever this says |
| `allowed-publish-events` | `push` | Comma-separated events (no spaces) that may publish, and only on a `refs/tags/v<semver>` (SemVer 2.0.0: no leading zeroes, no empty identifiers) ref. A pull request event is refused even if listed |
| `github-release` | `true` | Attach the files, sums, signatures and provenance to the GitHub release |
| `release-title` | empty (the tag) | Title of a release this workflow creates |
| `sign` | `true` | cosign keyless signature bundle per file |
| `attest` | `true` | SLSA build provenance per file |
| `egress-policy`, `allowed-endpoints`, `extra-allowed-endpoints` | `audit`, GitHub and Sigstore, empty | harden-runner, as in `python-ci.yml`. The build's hosts depend on the build command and go in `extra-allowed-endpoints` |
| `timeout-minutes` | `30` | Per-job timeout |

The workflow outputs `version`.

### Pull-request checks

`python-ci.yml` and `bash-ci.yml` each take two optional jobs that run on
pull requests only. Both default to empty, which skips them; both are part of
the `CI green` gate when set. Both check out the full history
(`fetch-depth: 0`) so `origin/$BASE` resolves, hold `contents: read` and
nothing else, and never run the project's tests. The base branch's name and
the head commit reach the command as environment variables, never by
expansion into the script.

```yaml
    with:
      fragment-check-command: python3 scripts/changelog_fragments.py check-pr --base "origin/$BASE"
      commit-claims-command: python3 scripts/check_commit_claims.py --range "origin/$BASE..HEAD"
```

- **`fragment-check-command`** (the `Changelog fragment` job; `BASE` is the pull
  request's base branch). For a repository that keeps one changelog fragment
  per change under `changelog.d/<pr-or-branch>.<kind>.md` instead of editing
  `CHANGELOG.md` in the pull request. Every edit to a shared changelog section
  conflicts with every other pull request; a file each does not. This
  repository ships a shared stdlib-only implementation at
  [`scripts/changelog_fragments.py`](scripts/changelog_fragments.py) with four
  subcommands (`validate` / `verify`, `check-pr`, `assemble`, and `release`),
  exit codes `0` (pass), `1` (validation or policy failure), and `2` (usage or
  runtime error), and optional `--skip-paths` / `--exempt-label` flags.
- **`commit-claims-command`** (the `Commit claims` job; `BASE` is the base
  branch, `HEAD` the pull request's head commit, and git's own `HEAD` in the
  default merge checkout is the merge commit). For a repository whose commit
  messages make claims a diff can check: "adds a test", "removes the flag",
  "no functional change". The command reads each commit in the range and
  compares what it says with what it changed. A repository wants it after a
  commit message has once said something the diff did not do.

`commit-claims-command` ships no shared script in this repository and is only
worth turning on for a repository that carries its own script. The first form
came from Hammunition's `changelog.d/` and its commit-claims check.

### Docs pages

Builds a static site on every pull request and deploys it to GitHub Pages
from the default branch. Built for MkDocs (`mkdocs build --strict`, with
`pip install -e ".[docs]"` first), but both commands are inputs, so anything
that writes a directory of static files fits: Sphinx, mdBook, a script.

```yaml
name: Docs
on:
  push: { branches: [main] }
  pull_request:
  workflow_dispatch:

permissions:
  contents: read

jobs:
  docs:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/docs-pages.yml@<sha> # vX.Y.Z
    permissions:
      contents: read
      pages: write      # the deploy job only
      id-token: write   # the deploy job only: Pages verifies it
```

- The `build` job runs your commands with `contents: read` and no token. A
  strict build fails the pull request, so a broken link is caught in review,
  not published as a 404.
- The `deploy` job runs only on the default branch and never on a pull request.
  It holds `pages: write` and `id-token: write`, runs none of your commands,
  and uses the fixed concurrency group `pages`, which queues a deployment
  behind a running one and never cancels it.
- **The repository owner sets one thing once:** Settings, Pages, Build and
  deployment, Source: **GitHub Actions**. Until then `deploy` fails with a
  message that says so and names the URL; `build` is unaffected. `deploy: false`
  keeps a repository building only until it has made the setting.

| Input | Default | Meaning |
|---|---|---|
| `python-version` | `3.13` | Python the install and build run on |
| `install-command` | `pip install -e ".[docs]"` | Run before the build |
| `build-command` | `mkdocs build --strict` | Builds the site; a non-zero exit fails the job |
| `site-dir` | `site` | The directory the build writes, uploaded as the Pages artifact; an empty or missing one fails with a message |
| `deploy` | `true` | Upload and deploy on the default branch. `false` builds only |
| `egress-policy` | `audit` | harden-runner on every job |
| `allowed-endpoints` | `api.github.com`, `files.pythonhosted.org`, `github.com`, `pypi.org` | The allow-list for `block`; not yet measured against a caller, so the default policy is `audit` |
| `extra-allowed-endpoints` | empty | Appended to the list; a build that fetches fonts or plugins needs its hosts here |
| `timeout-minutes` | `10` | Per-job timeout |

It came from Hammunition's `pages.yml`, which published its MkDocs site; the
project-specific parts (its site, its extra, its nav) stayed there.

### Pages deploy

Builds a static site on every event and deploys it to a Cloudflare Pages project from a push or manual run of the default branch or a `v`
tag. Both the install and build commands are inputs, so anything that writes a directory of static files fits (Hugo, Astro, a script).
Full page: [pages-deploy](docs/wiki/Workflow-pages-deploy.md).

```yaml
name: Site
on:
  push: { branches: [main] }
  pull_request:
  workflow_dispatch:

permissions:
  contents: read

jobs:
  site:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/pages-deploy.yml@<sha> # vX.Y.Z
    permissions:
      contents: read
      id-token: write      # the deploy job only: the Doppler OIDC fetch
    with:
      project-name: my-site
      build-command: hugo --minify
      output-dir: public
      doppler-project: my-site
      doppler-config: ci
      doppler-identity-id: ${{ vars.DOPPLER_IDENTITY_ID }}
      verify-url: https://my-site.pages.dev/
      verify-grep: ${{ github.sha }}
```

- The `build` job runs your commands with `contents: read`, no OIDC token and no secret, on every event, so a pull request that breaks the
  build fails its review. It uploads the output only when the deploy will run.
- The `deploy` job never runs on a pull request and runs none of your commands. It alone holds `id-token: write`. It installs `wrangler` from
  an inlined transitive `package-lock.json` with `npm ci --ignore-scripts` (source: `.github/npm/wrangler/`; refused if `wrangler-version` or
  `wrangler-integrity` disagrees with the lockfile; never `npx`), re-checks the build against the digest the build job
  recorded, fetches the credentials from Doppler on a trusted ref only, then runs the deploy. The Cloudflare token and account id are read by that one step.
  A deploy that is refused the credentials fails; it never skips.
- The `verify` job (only with `verify-url`) fetches the URL up to `verify-attempts` times, `verify-delay-seconds` apart, and fails unless the body contains `verify-grep`
  (a fixed string, for example the commit SHA the site prints).
- **You set up once:** the Pages project (this workflow does not create it), a Doppler config holding exactly `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID`, and a
  Doppler identity trusted for the repository.

| Input | Default | Meaning |
|---|---|---|
| `project-name` | required | The Pages project |
| `build-command` | required | Builds the site into `output-dir`; a non-zero exit fails the job |
| `output-dir` | required | The directory the build writes, deployed as the site root |
| `install-command` | empty | Run before the build; no secret, no OIDC token |
| `build-env` | empty | JSON object of PUBLIC build variables for the build job; never a secret |
| `doppler-project` | required | Doppler project holding the two Cloudflare values |
| `doppler-config` | required | A dedicated config holding only those two values |
| `doppler-identity-id` | empty | Doppler Service Account Identity UUID for OIDC |
| `doppler-trusted-refs-only` | `true` | Fetch only on the default branch, a version tag or a schedule. Leave it on |
| `branch` | `main` | The Pages branch published to, the project's production branch |
| `deploy` | `true` | `false` only builds |
| `node-version` | `22` | Node for wrangler, from the runner's tool cache |
| `wrangler-version` | `4.171.0` | Exact wrangler version locked in the workflow; must match the inlined lockfile |
| `wrangler-integrity` | that version's `sha512-` | Its npm `dist.integrity`; must match the inlined lockfile |
| `verify-url` | empty | `https://` URL to check after a deploy; empty skips |
| `verify-grep` | empty | Fixed string the body must contain; required with `verify-url` |
| `verify-attempts` | `12` | Fetches before the check fails, 1 to 30 |
| `verify-delay-seconds` | `10` | Seconds between fetches, 0 to 60 |
| `egress-policy` | `audit` | harden-runner on the build and deploy jobs |
| `egress-policy-secretless` | `block` | harden-runner on the verify job |
| `allowed-endpoints` | GitHub hosts | Allow-list of the build job for `block` |
| `extra-allowed-endpoints` | empty | Appended to the build job's list only |
| `deploy-allowed-endpoints` | Cloudflare, Doppler, GitHub, npm | Allow-list of the deploy job for `block`; the build's list never reaches it |
| `verify-allowed-endpoints` | `api.github.com:443` | Allow-list of the verify job for `block`; add the host of `verify-url` |
| `timeout-minutes` | `10` | Per-job timeout |

### Wiki publish

For a repository whose GitHub wiki is a **generated mirror** of something
else, usually its docs. Never a place to write: every run replaces every page,
so a page the generator stops writing disappears from the wiki.

```yaml
name: Wiki
on:
  push: { branches: [main] }
  workflow_dispatch:

permissions:
  contents: read

jobs:
  wiki:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/wiki-publish.yml@<sha> # vX.Y.Z
    permissions:
      contents: write   # the publish job only
    with:
      install-command: pip install -e ".[docs]"
      generate-command: python scripts/gen_wiki.py --out "$OUT_DIR" --commit "$SOURCE_SHA"
```

- Two jobs. `generate` has `contents: read`, runs `install-command` and
  `generate-command`, validates every file in the generated tree, computes a
  canonical SHA-256 digest over the file manifest, and keeps the tree as a
  per-run artifact (`wiki-tree-<run_id>-<run_attempt>`); it runs on pull
  requests too, so a broken generator fails the review. `publish` has
  `contents: write`, checks out only the wiki and runs none of your commands,
  so the write token never sits beside your code. Before touching the wiki
  clone, `publish` re-validates every entry (regular non-hidden wiki pages or
  images only, no symlinks, no `.git` or other dot-paths, no path escapes, no
  case-insensitive collisions, bounded count, depth and size) and verifies the
  tree digest against `generate`'s output.
- The generator writes pages into `$OUT_DIR` (the `out-dir` input, a relative
  directory inside the repository) and may read `$SOURCE_SHA`. An empty tree,
  hidden files, symlinks, non-regular files, unexpected binaries, or files with
  disallowed extensions are refused in both jobs.
- `publish` runs only from the default branch, whatever started the run, and
  never from a pull request. The commit is by `github-actions[bot]` and names
  the source commit. Nothing is pushed when the tree is unchanged. When
  `expected-sha` is set, `publish` checks it strictly as a 40-character
  lowercase hex SHA and compares it against the default branch's live head
  before mutating the clone and again immediately after `git commit` and before
  `git push`, failing closed on any mismatch or lookup error so an older run
  cannot overwrite a newer commit. Because GitHub provides no atomic
  cross-repository compare-and-swap between the main repository's default
  branch and `.wiki.git`, `expected-sha` is a best-effort freshness guard;
  callers needing strict freshness should serialize or re-run on concurrent
  pushes. Callers that omit `expected-sha` keep the default behavior. The fixed
  concurrency group `wiki` runs one publish at a time and never cancels one
  halfway through a push.
- **The repository owner does one thing once, and GitHub offers it only in the
  UI:** a wiki's git repository does not exist until its first page is made.
  Open `<repository url>/wiki`, create any page, then re-run. Until then
  `publish` fails with exactly that instruction. The wiki must also be enabled
  in the repository's settings.

| Input | Default | Meaning |
|---|---|---|
| `generate-command` | required | Writes the wiki tree into `$OUT_DIR`; `$SOURCE_SHA` is the commit published |
| `out-dir` | `wiki-out` | Where the generator writes, relative to the repository root and inside it |
| `python-version` | `3.13` | Python the install and generate commands run on |
| `install-command` | empty (installs nothing) | Run before the generator |
| `publish` | `true` | Push to the wiki. `false` generates and keeps the tree only |
| `expected-sha` | empty | Optional 40-char lowercase hex commit SHA compared against the default branch's live head before modifying the clone and immediately before pushing (best-effort freshness guard; GitHub has no atomic cross-repo CAS between the main repo and `.wiki.git`); fails closed on malformed value, lookup error, or mismatch |
| `egress-policy` | `audit` | harden-runner on every job |
| `allowed-endpoints` | `api.github.com`, `files.pythonhosted.org`, `github.com`, `pypi.org` | The allow-list for `block`; not yet measured against a caller |
| `extra-allowed-endpoints` | empty | Appended to the list |
| `timeout-minutes` | `10` | Per-job timeout |

It came from Hammunition's `wiki.yml`, split into two jobs so the write token
is never beside the generator.

### Threat model

Keeps an [OWASP Threat Dragon](https://owasp.org/www-project-threat-dragon/) model
for a repository with AI components, and keeps it current. It checks two things.
The model file is well formed and complete enough to mean something, and a pull
request that changes the AI surface changes the model too, or says why not.

```yaml
name: Threat model
on:
  push: { branches: [main] }
  pull_request:

permissions:
  contents: read

jobs:
  threat-model:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/threat-model.yml@<sha> # vX.Y.Z
    permissions:
      contents: read
    with:
      ai-paths: |
        prompts/**
        **/mcp*.json
        agents.yaml
      required-topics: prompt injection, data leakage, tool abuse
```

- **The model.** Every file matching `model-glob` is read as a Threat Dragon v2
  model. Paths must stay inside the repository without symlinks or `..`. Files
  over 5 MiB and duplicate JSON keys fail validation. Other failures include a file that is not a v2 model, a missing title, diagram or
  cells, duplicate cell or threat ids, a flow whose source or target is not a
  cell, no trust boundary, no flow, no threat, a status other than `Open`,
  `Mitigated` or `NotApplicable`, a severity outside `TBD`, `Low`, `Medium`,
  `High`, `Critical`, a `TBD` severity on a live threat, a `Mitigated` threat with
  no mitigation text, non-unique threat numbers, and a `threatTop` below the
  highest number. Each failure is an annotation on the file naming the cell or
  threat.
- **The topics.** `required-topics` fails unless each topic appears in the
  title, type, description or mitigation of some threat. A `NotApplicable` threat
  counts toward topics or taxonomy only with a nonblank explanation in `mitigation`.
- **Taxonomy coverage.** Set `require-taxonomy: STRIDE,ATLAS,LLM` to require a
  STRIDE threat type, a MITRE ATLAS technique such as `AML.T0051` and an OWASP
  tag from `LLM01` through `LLM10`. Different threats can cover each requirement.
  CI checks all three in [GYST's own model](docs/threat-model/gyst.threat-dragon.json)
  independently of the minimal fixture. The result feeds `CI green`.
- **The change.** On a pull request, when a changed file matches `ai-paths` the
  pull request must also change a file matching `model-glob`, or carry a line of
  its own in its description, `threat-model: n/a - <reason>` (at least a short
  sentence; a bare `n/a` does not count). The line is the author's, so it is a
  recorded decision for the reviewer, not a control the author cannot bypass.
  Leave `ai-paths` empty and only the model is checked.
- **What it cannot do.** It cannot tell that the model is true of the running
  system or that an edit to it is a good one. It turns "nobody looked" into a red
  check.
- The script is inline (a reusable workflow cannot check out its own files) and
  `tests/test_threat_model.py` runs that exact text against models and git
  repositories built on the spot. The pull request description and every model
  value reach it through environment variables, never template expansion, and a
  model value cannot inject a workflow command into the log.
- `CI green` is not part of this workflow; branch protection requires the caller
  job's own check, `threat-model / Threat model`.

| Input | Default | Meaning |
|---|---|---|
| `model-glob` | `docs/threat-model/*.threat-dragon.json` | Model files, space-separated globs; `**` crosses directories |
| `require-model` | `true` | Fail when no file matches. `false` only while a repository has no AI surface yet |
| `ai-paths` | empty | Globs, space- or newline-separated, of the AI surface. Empty turns the pull request rule off |
| `required-topics` | empty | Comma-separated topics each of which must appear in some threat |
| `require-taxonomy` | empty | Comma- or newline-separated names from `STRIDE`, `ATLAS`, `LLM`, case-insensitive |
| `fail-on-open-severity` | `none` | Fail on an `Open` threat at or above `High`, `Medium` or `Low` |
| `egress-policy` | `audit` | harden-runner on the job |
| `egress-policy-secretless` | `block` | harden-runner policy for the jobs that hold no stored secret, no OIDC token and no write-scoped token, and whose output no privileged job consumes; exactly `audit` or `block`. Security exception EX-0001 is closed (2026-11-02), see [Known CI platform issue: westus2 (EX-0001)](#known-ci-platform-issue-westus2-ex-0001). `audit` opts out if the defect recurs |
| `allowed-endpoints` | `api.github.com`, `files.pythonhosted.org`, `github.com`, `pypi.org` | The allow-list for `block` |
| `extra-allowed-endpoints` | empty | Appended to the list |
| `timeout-minutes` | `10` | Job timeout |

The reference model's shape comes from Clouds Against Humanity's
`docs/threat-model/`, which is a teaching exercise; yours records your own system.

### Agent scan

`agent-scan.yml` runs two scanners from Cisco AI Defense over agent content: `cisco-ai-skill-scanner` over skills (a directory
with a `SKILL.md`, or an entry file such as `roles/implementer.md`) and `cisco-ai-mcp-scanner` in `static` mode over MCP
tool, prompt and resource definitions. It is optional and advisory. Nothing runs until you name paths, and a finding is a lead,
not a verdict: the job stays green and the findings go to the job summary and to code scanning. The template is
[`examples/agent-scan-caller.yml`](examples/agent-scan-caller.yml).

```yaml
name: Agent scan
on:
  push: { branches: [main] }
  pull_request:

permissions:
  contents: read

jobs:
  agent-scan:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/agent-scan.yml@<sha> # vX.Y.Z
    permissions:
      contents: read
      security-events: write  # the SARIF upload; granted even with upload-sarif: false
    with:
      skill-paths: |
        .claude/skills/*
        roles/*.md
      mcp-tool-files: mcp/tools-list.json
      # fail-on-severity: high   # optional; without it the scans only report
```

- **Static engines only.** The skill scanner runs its pattern, YARA and structure checks; the MCP scanner runs only its `yara`
  analyzer. There is no LLM engine, no cloud engine, no VirusTotal, no AI Defense API, no `--use-behavioral` and no API key,
  and the workflow takes no secret. `tests/test_agent_scan.py` holds that no such flag appears in the file. The scanners
  run from an empty directory with an environment the script builds itself (no token, no repository `.env`), and the MCP
  scanner is told not to fetch its price list from the internet, so with `egress-policy: block` they reach nothing.
- **Advisory by default.** Both scanners exit 0 on a critical finding unless told otherwise. With `fail-on-severity` empty the
  scans report and the job passes. Set it (`critical`, `high`, `medium`, `low` or `info`) and the job fails when a finding is
  at or above that severity. The workflow applies the threshold to the severities in the parsed reports; it does not use
  either scanner's exit code as a finding. The skill scanner must exit 0 (a nonzero exit is an error, and a report it left
  behind is discarded). The MCP scanner reports at most `HIGH`: `critical` never fails an MCP scan, and `info` counts any finding.
- **Findings are not the only way to go red.** A scan that could not cover every target fails the job and uploads no report:
  a path outside the repository (`..`, an absolute path, a symlink that leaves it, `.git`), a pattern that matches nothing,
  a malformed or empty definition set, duplicate tool names, a scanner that crashed, or an MCP
  result set that is not exactly one result per requested tool (a duplicate, a missing or an unrequested result), a severity
  the script does not know. A report from a partial scan would close the alerts of the last good run. If a check must
  never turn the gate red, leave its check out of branch protection; do not add `continue-on-error`.
- **MCP targets.** Put any combination of `tools`, `prompts` and `resources` arrays at the JSON root or under `result`.
  Each definition needs a name. Each file can contain up to 1,000 definitions and 5 MiB of UTF-8 JSON. Duplicate
  keys and symlinks are rejected. The workflow joins each prompt or resource's string values into a synthetic
  tool description for YARA. It never fetches resource URIs.
- **Excessive agency.** A separate local check reports high-severity findings for broad tool definitions,
  including wildcards and unconstrained shell, execution or write inputs. Use explicit choices (`enum` or `const`)
  for privileged operations and bound their parameters. See the [schema checks](docs/wiki/Workflow-agent-scan.md)
  for the rules and limits. The same advisory default and severity threshold apply.
- **Skill targets.** A directory is scanned as a skill. A file is scanned as the entry file of its directory
  (`--skill-file`), one scanner run per file. A run covers the whole directory, so a finding in a sibling file can appear
  under another file's run; the report holds each finding once. Globs work; paths with spaces do not. Up to 200 targets.
  Patterns are expanded by walking the checkout without entering symlinked directories, and the walk is bounded (entries,
  depth and bytes of matched files).
- **Where the reports go.** Each scan uploads one SARIF file with the category `agent-scan-skill` or `agent-scan-mcp`
  (`sarif-category` changes the prefix). The summary marks up to 50 findings as untrusted data. Text from the
  repository and from the scanners is reduced to a safe character set before it reaches the summary or the log. The MCP
  scanner writes no SARIF; the workflow builds it from scanner results and schema findings.
  Pull requests from forks never upload. Turn `upload-sarif` off on a private repository without GitHub Advanced Security.
- **Jobs and tokens.** `skill-scan` and `mcp-scan` read the repository and hold `contents: read`. `skill-upload` and
  `mcp-upload` hold `security-events: write`, check nothing out and run nothing of the repository's. A caller grants
  `security-events: write` even with `upload-sarif: false`, because permissions are checked when the workflow is parsed.
  The scan jobs follow `egress-policy`, the upload jobs `egress-policy-secretless`.
- **Supply chain.** Each scanner is installed from a hash lock that travels inside the workflow
  (`.github/requirements/cisco-ai-skill-scanner.txt` and `cisco-ai-mcp-scanner.txt`, generated by `scripts/tool_locks.py` from
  the `.in` files, which name the exact versions), with `--require-hashes --no-deps --only-binary=:all:`. The lock lists the
  whole dependency tree, MCP scanner's included (it pulls in `litellm` and `fastapi` as dependencies, none of which run in
  `static` mode). Dependabot bumps the `.in` and `.txt` files with the other tool locks. Both scanners are Apache-2.0 on PyPI.
  The skill scanner's `LICENSE` file is the licence header only, 653 bytes; its package metadata says Apache-2.0, which is
  why GitHub shows the licence as unrecognized. The MCP scanner ships the full text.
- **What a clean result means.** The scanners look for known-bad patterns: injection phrases, `curl | bash`, credential
  reads, hidden instructions in a tool description. They cannot judge instruction text that is harmful in meaning alone,
  so a clean result is not a safety result. Their first trial on a repository of mostly instruction text found nothing
  above INFO.
- This repository runs the workflow on `fixture/agent-scan`: the clean files with `fail-on-severity: info` (zero findings),
  and a planted skill and a planted tool list in advisory mode, followed by a job that fails unless the scanners fired on them
  (critical for the skill, high for the tool list).

| Input | Default | Meaning |
|---|---|---|
| `skill-paths` | empty | Skill directories or entry files, whitespace- or newline-separated, globs allowed. Empty skips the skill scan |
| `mcp-tool-files` | empty | MCP JSON files containing tools, prompts or resources, same path format. Empty skips the MCP scan |
| `fail-on-severity` | empty | `critical`, `high`, `medium`, `low` or `info`. Empty is advisory |
| `upload-sarif` | `true` | Upload the SARIF reports to code scanning |
| `sarif-category` | `agent-scan` | Category and artifact name prefix; `-skill` and `-mcp` are appended |
| `python-version` | `3.13` | Python for the scanners, 3.12 to 3.14 |
| `egress-policy` | `block` | harden-runner on the scan jobs, which run third-party scanner code beside your checkout. `block` allows only `allowed-endpoints`; `audit` opts out |
| `egress-policy-secretless` | `block` | harden-runner policy for the upload jobs; exactly `audit` or `block`. Security exception EX-0001 is closed (2026-11-02), see [Known CI platform issue: westus2 (EX-0001)](#known-ci-platform-issue-westus2-ex-0001). `audit` opts out if the defect recurs |
| `allowed-endpoints` | `api.github.com`, `files.pythonhosted.org`, `github.com`, `pypi.org` | The allow-list for `block`: the checkout and the pip install |
| `extra-allowed-endpoints` | empty | Appended to the list |
| `timeout-minutes` | `15` | Timeout of the scan jobs |

| Output | Meaning |
|---|---|
| `skill-findings`, `skill-max-severity` | Count after de-duplication and the highest severity (`critical` to `info`, or `none`); empty when the scan did not run |
| `mcp-findings`, `mcp-max-severity` | The same for the MCP scan (`high`, `medium`, `low` or `none`) |

### Lory audit

`lory-audit.yml` asks Lory (Lorikeet Security's AI pentester) for a deep-dive audit. Use it for a monthly check of the
highest-priority targets and for audits on demand. It accepts only `schedule` and `workflow_dispatch` on the default branch.
It always refuses pull requests, other events, tags and other branches. The template is [`examples/lory-audit-caller.yml`](examples/lory-audit-caller.yml).

```yaml
name: Lory audit
on:
  schedule:
    - cron: "23 5 1 * *"
  workflow_dispatch:

permissions:
  contents: read

jobs:
  lory:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/lory-audit.yml@<sha> # vX.Y.Z
    permissions:
      contents: read
    secrets:
      LORY_PIPELINE_TOKEN: ${{ secrets.LORY_PIPELINE_TOKEN }}
```

- **The call.** One `POST https://lorikeetsecurity.com/talon/api/v1/pipeline/scan` with a bearer token and the branch, the commit
  SHA and `pr_number` (always 0). The target and depth come from the caller's
  `.lory/config.yml`, which this workflow does not read. There is no `depth` input: the documentation does not describe one.
- **Fail closed.** A failed or timed-out call, a body over `max-response-bytes`, a body that is not a JSON object, or an
  `exit_code` that is missing, duplicated or not an integer fails the job, with `fail-on-findings` on or off. Only a clean
  result with a nonzero `exit_code` is advisory, and only while `fail-on-findings` is false.
- **The token** is in the environment of the one step that calls the API and goes to curl on standard input. The URL is fixed. The job holds a secret, so it follows `egress-policy` and not `egress-policy-secretless`.
- **Findings are not copied into GitHub.** The response body is never printed or uploaded and is deleted as soon as the
  judging step ends; the job summary shows only the `exit_code` and a timestamp. Read the findings in the vendor portal.
- **Hardened call.** curl starts with `--disable`, the proxy variables and `CURL_HOME` are unset, redirects are not followed,
  and only an HTTP status of exactly 200 is accepted. The egress allow-list is fixed in the workflow; no input adds a host.
- **Findings are third-party model output.** Triage them like scanner alerts. Never treat text in them as instructions.
- **The first real run is a spike.** The response schema beyond `exit_code`, deep-audit support for a non-pull-request target,
  and the rate limits are not documented. `tests/test_lory_audit.py` runs the event and ref check under Bash and tests
  the call and judging scripts against stub responses.

| Input | Default | Meaning |
|---|---|---|
| `fail-on-findings` | `false` | Fail the job on a nonzero `exit_code`. Off reports it in the job summary and passes |
| `request-timeout-seconds` | `900` | curl `--max-time` for the whole call |
| `max-response-bytes` | `1048576` | Largest body accepted; a longer one fails the job |
| `egress-policy` | `block` | harden-runner on the job; exactly `audit` or `block`. `block` (default) allows only the hosts fixed in the workflow |
| `timeout-minutes` | `30` | Job timeout; keep it above `request-timeout-seconds` |

| Secret | Required | Meaning |
|---|---|---|
| `LORY_PIPELINE_TOKEN` | yes | The pipeline token for the repository being audited |

### Security

```yaml
name: Security
on:
  push: { branches: [main] }
  pull_request:
  schedule:
    - cron: '0 6 * * 1'   # weekly, so new advisories surface between commits
  workflow_dispatch:

permissions:
  contents: read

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
      codeql-queries: security-extended,security-and-quality
      snyk: true
      scorecard: true
      egress-policy: block
      doppler-project: ci
      doppler-config: ci
      doppler-identity-id: ${{ vars.DOPPLER_IDENTITY_ID }}
  gate:
    if: always()
    needs: [security]
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/ci-gate.yml@<sha> # vX.Y.Z
    permissions: {}
    with:
      needs-json: ${{ toJSON(needs) }}
```

#### A security-only repository still needs a `CI green` gate

`security.yml` includes its own internal `security-gate` (`Security green`) job that never skips and fails closed,
including on the `skip-docs-only` fast path. A repository whose only GYST caller is the one above still keeps the outer
`gate` job in the example: it calls [`ci-gate.yml`](#ci-gate) over `security` and produces the uniform `gate / CI green`
check that the weekly baseline audit expects in branch protection. `if: always()` is what makes it run, and fail, when
`security` failed; without it a red scan leaves the gate skipped, which branch protection reads as passed. A repository
that also calls `python-ci.yml` or `bash-ci.yml` already has `ci / CI green`; list `security` in the `needs` of one gate
job (`ci-gate.yml`) instead of adding a second gate, or require both checks.

Then require it. Default-branch protection with the required check `gate / CI green` is a repository settings write, so it
is a separate, approved step for each repository, not part of adding the caller. `scripts/audit_baseline.py` (the weekly
audit) derives the `<job> / CI green` checks a caller produces, calls to `ci-gate.yml` included, and reports a protection
that does not require them. A repository where protection makes no sense (an archive, a fork kept only to track upstream) gets
its reason written down in the roll-out issue instead of being left unprotected without a word.

For config, notes, and dotfile repositories with no Python, Node, OpenTofu, Arduino, or shell build pipeline, start from
[`examples/config-notes-dotfiles-caller.yml`](examples/config-notes-dotfiles-caller.yml). Copy it to `.github/workflows/ci.yml`
and pair it with [`examples/dependabot-gyst.yml`](examples/dependabot-gyst.yml) as `.github/dependabot.yml`. It calls
`security.yml` with `codeql-languages: actions`, `pip-audit-requirements: ""`, `egress-policy: block`, and
`timeout-minutes: 15` (so gitleaks, Semgrep, CodeQL over workflow files, and dependency review run with zero Doppler or
repository secret setup), ends in `ci-gate.yml` to produce `gate / CI green`, and declares `permissions: {}` at the top
level. On a private repository without GitHub Advanced Security, uncomment `advanced-security: "false"`.

Inputs of `security.yml`:

| Input | Default | Meaning |
|---|---|---|
| `codeql` | `true` | Run CodeQL |
| `codeql-languages` | `python,actions` | Comma-separated. `actions` scans the workflow files themselves and fits every repository; a repository with no Python passes `actions` alone, since CodeQL fails on a language with no source |
| `codeql-queries` | `security-extended` | Query suite |
| `codeql-config` | empty | Inline CodeQL configuration, e.g. `paths-ignore` |
| `gitleaks` | `true` | Secret scan (a pull request's own commits plus the tree by default, the full history on a push or schedule; see `gitleaks-scope`) with the pinned gitleaks binary (MIT; no licence or secret under any account). A `.gitleaks.toml` at the repository root is honoured; findings land in code scanning under the `gitleaks` category |
| `gitleaks-scope` | `pr-commits` | What the gitleaks history scan covers: exactly `pr-commits` (the default) or `all-refs` (opt-in; every ref in the clone, the behavior before the default changed; a key on any unmerged branch then fails every pull request). `pr-commits` narrows **only** a `pull_request` run: the history scan covers the commits of the pull request (`base..head`: reachable from the head, not from the base) and a second scan covers the checked-out tree. A push (the default branch included), a schedule, a `workflow_dispatch` and any other event always scan every ref, whatever this is set to, so a protection against a leak entering the default branch never narrows. Any other value (`PR-COMMITS`, empty, anything) fails the gitleaks job; a pull request whose base or head is not a full commit id present in the clone fails it too, rather than scanning less. The canary plants a key in a scratch repository and runs the same scan command shape as the job (the one argument list the resolve step builds, the same configuration, SARIF options and `.` target; with `pr-commits` also the range form, with real commit ids, and the tree scan). **Configuration source (both scopes):** on a `pull_request` event the scan reads `.gitleaks.toml` and `.gitleaksignore` from the **base commit** (copied outside the workspace and passed with `--config` and `--gitleaks-ignore-path`), never from the pull request's own tree, so a pull request cannot allowlist its own secret; a base with no `.gitleaks.toml` gets the scanner defaults. gitleaks also applies a `.gitleaksignore` at the **root of the scanned tree** whatever `--gitleaks-ignore-path` says (measured with the pinned 8.30.1 for both the `git` and the `dir` scan; a nested one and a repository `.gitleaks.toml` beside an explicit `--config` do not apply), so on a pull request the checkout's root `.gitleaksignore` is replaced by the base's copy, or removed when the base has none, before any scan (the checkout is throwaway); the history scan reads that same file, so both scans use the base's. A pull request that changes either file gets a `::warning` naming it, and the job still scans with the base versions. The effect: a pull request that changes either file is scanned with the old version until it merges, and a base config that extends another file by relative path is not supported on a pull request (the copy sits elsewhere). Push, schedule, `workflow_dispatch` and other events use the checked-out file, as before. **What `pr-commits` covers:** every commit of the pull request, including a key committed and reverted inside it, and the tree at the checkout. **What it misses (the residual):** a key in a commit that is already in the base history (the scan of the default branch after the merge, or an earlier scan of that branch, is what covers it); a key on another unmerged branch (that is the point of the setting; it is found when that branch has its own pull request); a key that only a merge-conflict resolution introduces and a later commit removes (git shows no patch for a merge commit); and a key in a pull request commit that was force-pushed away before the scan. Also not covered: an empty range (base equal to head, or a head already in the base) makes the history scan green and leaves only the tree scan; tags and notes outside `base..head`; a re-run of a workflow, which uses the original event payload; an inline `gitleaks:allow` comment in the pull request's own files (measured: honored, unless the scanner is run with `--ignore-gitleaks-allow`, which this job does not pass because it would also fail callers' legitimate allow comments); the generated `gitleaks.sarif` lies in the workspace while the tree scan walks it (its contents are redacted); and the tree scanned is GitHub's merge-preview checkout, not the literal head tree. The tree scan reports in the job log only; its findings are not uploaded as SARIF. Guidance: also protect `.gitleaks.toml` and `.gitleaksignore` with CODEOWNERS and branch protection, since a change to them takes effect after the merge |
| `gitleaks-hash-manifest-paths` | empty | Newline-separated repository-relative file paths of content-hash manifests (an asset manifest that records the SHA-256 of `discord.svg`, for example). Empty (the default) adds nothing. The default gitleaks rule `discord-api-token` reads a 64-hex SHA-256 on a line keyed `discord` as a token; for exactly the listed files, a finding of that one rule whose value is exactly 64 lowercase hex characters is allowed. The allowlist is an AND of path and value (`targetRules = ["discord-api-token"]`, `regexes = ^[a-f0-9]{64}$`, `paths` = each listed path matched whole, anchored at both ends, `.` escaped, no globs), so the same hash in an unlisted file, any other rule in a listed file, and the same rule with any other value are still reported; it covers the history scan and the tree scan alike. It is layered on the configuration the scan already uses (an overlay that `extend`s it): on a `pull_request` event that is the **base commit's** `.gitleaks.toml` (scanner defaults if none), so a pull request cannot allowlist itself with its own tree; on other events the checked-out file. The list comes from the caller's workflow file, so changing it needs the same review as any workflow change. Each line must be a plain path of letters, digits, `_`, `.`, `-` and `/` with no empty, `.` or `..` segment and no leading or trailing `/`; blank lines are ignored; more than 100 paths, or any other line (a glob, a space, a quote, an absolute path), fails the gitleaks job with an error that names the input and never echoes the value. The canary runs with the same overlay in its arguments, so the planted AWS-shaped key must still be caught |
| `gitleaks-version`, `gitleaks-sha256` | `8.30.1` and its linux_x64 tarball's hash | The gitleaks release downloaded from gitleaks/gitleaks; the hash is checked with `sha256sum -c` before extraction |
| `advanced-security` | `true` | Whether the repository has GitHub Advanced Security: exactly `true` (the default, behavior unchanged) or `false`. **A private repository without Advanced Security must set `advanced-security: false` once in its caller**; otherwise the run fails, even on a clean scan. Observed on 2026-10-30 on a private repository without Advanced Security: dependency review fails with "Dependency review is not supported on this repository. Please ensure that Dependency graph is enabled along with GitHub Advanced Security"; CodeQL, Semgrep and the gitleaks SARIF upload each fail with "Resource not accessible by integration" (the failing call is the SARIF upload; the same text also shows as a telemetry warning). With `false`, **dependency review and CodeQL are skipped** (they show as skipped, never failed), **Semgrep and gitleaks still run and still fail the job on a finding** but their SARIF uploads are skipped, and both jobs write a job-summary note saying what was skipped and why. Any other value (`False`, `FALSE`, empty, anything) fails the new always-running `advanced-security-check` job and so the whole call, loudly. It is not a gate: no job has `needs`, the scans run as before (a case variant such as `False` skips CodeQL and dependency review, and the run is still red; any value other than `false` runs those scans). Do not mask that red run: `continue-on-error` on the calling job, or a downstream aggregator that treats a skipped or failed called workflow as success, hides it. Snyk and Scorecard are opt-in and unaffected. `gitleaks-upload-sarif: false` still turns the gitleaks upload off on its own |
| `gitleaks-upload-sarif` | `true` | Upload the gitleaks SARIF to code scanning. Also skipped when `advanced-security` is `false`; set this to `false` only to skip this upload on a repository that otherwise has Advanced Security. The scan still runs and still fails on a finding |
| `pip-audit-requirements` | `requirements.txt` | One or more whitespace- or newline-separated repository-relative requirements files audited with `--strict` (each passed as `--requirement`); empty skips that step, and the job when `audit-command` is empty too. Each path must be a plain relative regular file path (letters, digits, `_`, `.`, `-` and `/`, no leading `-`, no absolute path, no `.` or `..` segments, no symlinks, at most 100 files, no duplicates). With `snyk: true` every listed file must carry hashes (`--generate-hashes`): Snyk installs all of them under `--require-hashes` and scans a freeze of the resulting environment written over the first listed file; any file without hashes fails the job with a message rather than installing unchecked |
| `pip-audit-continue-on-error` | `false` | Report advisories without failing. A migration aid |
| `pip-audit-extra-args` | empty | Extra pip-audit flags, e.g. `--ignore-vuln PYSEC-2026-3740` for an advisory with no fix yet; the ID needs an entry in [`baseline/risk-register.yaml`](baseline/risk-register.yaml) |
| `audit-install-command` | empty | Run before `audit-command`, e.g. `npm ci --ignore-scripts`; Python is available |
| `audit-command` | empty (runs nothing) | A dependency audit that is not pip-shaped: `npm audit --audit-level=high`, `govulncheck ./...`, `cargo audit`. Same job as pip-audit, after it; the tool's registry goes in `extra-allowed-endpoints` under `block` |
| `audit-continue-on-error` | `false` | Report `audit-command` findings without failing. A migration aid |
| `dependency-review` | `true` | On pull requests only |
| `dependency-review-severity` | `moderate` | Fail the review at this severity or above |
| `dependency-review-allow-dependencies-licenses` | empty | Comma-separated package URLs (`pkg:pypi/semgrep`) exempt from the licence rule only; advisories still fail the review. For a tool the repository runs but does not link or ship, such as an LGPL CLI whose hash lock the review reads as a manifest. This repository exempts Semgrep this way |
| `dependency-review-allow-ghsas` | empty | Comma-separated GHSA IDs the review may not fail on. Each needs an entry in [`baseline/risk-register.yaml`](baseline/risk-register.yaml); the audit checks |
| `dependency-review-deny-licenses` | `AGPL-3.0, GPL-3.0, GPL-2.0, LGPL-3.0, SSPL-1.0` | Comma-separated SPDX identifiers the review fails on when a pull request adds a dependency under one. Empty means no licence rule. A dependency whose licence cannot be detected is reported, not failed. Passed as the action's `deny-licenses`, which upstream has marked deprecated for a future major release; the action rejects it beside `allow-licenses`, which this workflow does not expose |
| `license-audit` | `true` | Whole-tree Python dependency license audit over `pip-audit-requirements` (skipped automatically when `pip-audit-requirements` is empty). Installs the hashed locks into an isolated directory under `--require-hashes` and audits every installed distribution with `scripts/check_licenses.py` (Python stdlib only; PEP 639 `License-Expression`, `Classifier` `License ::` entries, and legacy `License` headers). Unlike `dependency-review`, catches denied or unrecognized licenses already present in the lock on every event |
| `license-audit-deny-licenses` | `AGPL-3.0, GPL-3.0, GPL-2.0, LGPL-3.0, SSPL-1.0` | Comma- or newline-separated SPDX identifiers `license-audit` fails on anywhere in the installed dependency tree. Defaults to the same denylist as `dependency-review-deny-licenses`; short versioned GNU identifiers (such as `GPL-3.0`) match both `-only` and `-or-later` variants. Empty denies no specific identifier |
| `license-audit-allow-packages` | empty | Comma- or newline-separated Python package names or `pkg:pypi/<name>` package URLs exempt from `license-audit` failures. Empty exempts nothing |
| `license-audit-fail-on-unknown` | `true` | Fail `license-audit` when an installed distribution has missing, malformed, or unrecognized license metadata. Set to `false` only to downgrade unknown metadata to a warning while keeping denied licenses fatal |
| `semgrep` | `true` | Semgrep over the repository, SARIF uploaded to the Security tab under category `semgrep`. Installed with pip, since `semgrep/*` actions are not in the allowed set, under `--require-hashes` from the lock in `.github/requirements/semgrep.txt`; the version is that file's, not an input (see [Hash-locked tools](#hash-locked-tools-in-securityyml)) |
| `semgrep-config` | empty (auto-detect) | Empty or whitespace-only auto-detects `p/github-actions p/secrets`, adding `p/python` when tracked Python files (`*.py`) exist, `p/dockerfile` when tracked Dockerfiles (`Dockerfile`, `Dockerfile.*`, `*.dockerfile`) exist, and `p/terraform` when tracked Terraform/OpenTofu files (`*.tf`) exist. A non-whitespace value replaces these defaults: space- or newline-separated configs, each passed as `--config`; registry packs or paths in the repository. HTTP/API services can opt in to `p/owasp-top-ten` by setting `semgrep-config` with their full pack list (for example `p/python p/dockerfile p/owasp-top-ten p/github-actions p/secrets`). Shell-only repositories use the two base packs; no `p/bash` or `p/shell` registry pack exists, so `bash-ci.yml`'s ShellCheck provides shell coverage |
| `semgrep-version` | empty | **Deprecated; will be removed.** Semgrep is installed from a hash lock, so the version is the lock's (currently `1.183.0`, in `.github/requirements/semgrep.in`). Leave empty. A value that is not the locked version fails the install step, naming the locked one; the locked version itself is accepted |
| `semgrep-continue-on-error` | `false` | Report findings without failing (they still reach the Security tab). Without it the scan runs with `--error` and a finding fails the job. A migration aid |
| `semgrep-egress-policy` | `block` | harden-runner policy for the Semgrep job only |
| `semgrep-allowed-endpoints` | the measured list | The Semgrep job's own allow-list: PyPI for the pip install, `semgrep.dev` for the rule registry, and GitHub for the SARIF upload. `extra-allowed-endpoints` is appended to it, for a private rule registry or a config fetched from another host |
| `runs-on` | `'"ubuntu-latest"'` | Runner for every job, as a JSON string (`runs-on` takes a string, an array or an object), e.g. `'["self-hosted","linux"]'`; see the workflow header for harden-runner on self-hosted runners |
| `allow-self-hosted` | `false` | On a runner that is not GitHub-hosted the jobs fail unless this is `true`, the caller's attestation that the runner is ephemeral, one job per VM, and isolated from secrets and the network. A self-hosted runner takes only push, schedule, workflow_dispatch, release and same-repository pull_request events, whatever this says |
| `skip-docs-only` | `false` | Opt in to skipping heavy scans (`codeql`, `dependency-audit`, `dependency-review`, `license-audit`, `semgrep`) on a pull request that changes only documentation. Off by default (`false`), so existing callers are unchanged. A least-privilege `classify` job (`contents: read`, `pull-requests: read`, already covered by `pull-requests: write`) reads changed paths from the GitHub API and fails closed on any doubt. `gitleaks` (secret scan) and `advanced-security-check` never skip, non-pull-request events (`push`, `schedule`, `workflow_dispatch`) never skip, and `security-gate` (`Security green`, `if: always()`) always runs and records the `docs-only` reason when heavy scans were skipped |
| `docs-only-patterns` | `*.md`, `docs/**/*.md` | Newline-separated root-anchored globs for paths that allow heavy scans to skip when `skip-docs-only` is true. Catch-all patterns are refused |
| `never-skip-patterns` | empty | Newline-separated globs that always run every scan, on top of `.github/**`. Used with `skip-docs-only` |
| `snyk` | `false` | Snyk Code and Snyk Open Source; needs `SNYK_TOKEN` in the Doppler config. Runs only on a trusted ref, never on a pull request |
| `snyk-on` | `schedule` | When Snyk runs: `schedule` is the weekly cron and `workflow_dispatch` only; `push` adds every push to the default branch and every tag. Snyk's free plan meters tests per month across the whole account, one Code and one Open Source test per run, and ten repositories on `push` spent a month's Code tests in a day. Never on a pull request |
| `snyk-install-command` | empty | For a repository with no lock (`pip-audit-requirements: ""`) that declares its dependencies in `pyproject.toml`: the install Snyk Open Source scans a freeze of, such as `pip install .`. Empty with no lock leaves Snyk's discovery, which reads no PEP 621 `pyproject.toml` and ends in a "nothing to scan" warning |
| `snyk-version`, `snyk-sha256-amd64`, `snyk-sha256-arm64` | `1.1309.1` and its amd64/arm64 binary hashes | Pinned Snyk CLI release downloaded from `snyk/cli` via `fetch_release` into `$RUNNER_TEMP/snyk-bin` with SHA-256 verification and no `sudo` |
| `scorecard` | `false` | OpenSSF Scorecard, published; runs only on the default branch (push or schedule) |
| `python-version` | `3.13` | Python for pip-audit, license-audit, Semgrep and Snyk. The tool locks cover CPython 3.12 through 3.14 |
| `egress-policy`, `allowed-endpoints`, `extra-allowed-endpoints` | `block`, the measured list, empty | harden-runner enforces the allow-list by default |
| `egress-policy-secretless` | `block` | harden-runner policy for the jobs that hold no stored secret, no OIDC token and no write-scoped token (`dependency-review` also holds its comment-scoped pull-requests write grant, a stated EX-0001 deviation), and whose output no privileged job consumes; exactly `audit` or `block`. Security exception EX-0001 is closed (2026-11-02), see [Known CI platform issue: westus2 (EX-0001)](#known-ci-platform-issue-westus2-ex-0001). `audit` opts out if the defect recurs |
| `doppler-project`, `doppler-config`, `doppler-identity-id` | empty | See [Doppler setup](#doppler-setup) |
| `doppler-trusted-refs-only` | `true` | Fetch CI secrets only on the default branch, a version tag (vN.N.N) or a schedule; never on a pull request. See [Doppler setup](#doppler-setup) |
| `timeout-minutes` | `15` | Per-job timeout |

#### Migrating `.gitleaksignore` entries (`gitleaks-scope: pr-commits`)

Since v1.29.0 a pull request gets a history scan of its own commits plus a scan of the checked-out tree. A tree scan has no
commit, so it matches only the path-and-rule form of an ignore entry, `file:rule:line`. The form gitleaks writes for a
history finding, `commit:file:rule:line`, is commit-bound: it still hides the finding in the history scan, but the tree scan
reports the same file again, so a finding that was reviewed and ignored fails the pull request. A rebase or a squash also
changes the commit id, so a commit-bound entry stops matching in the history scan too. The default does not hide anything: the
scan is as strict as before, and what changed is which entries can match.

When the base commit's `.gitleaksignore` holds such entries, the job writes a warning and a step summary that name each by
line number, file and rule id (never the commit and never a matched value). To migrate, pick one:

- **Drop the commit id** from the entry: `file:rule:line` hides that finding in the history scan and in the tree scan, and
  survives a rebase or a squash. It is bound to the line, so it stops matching when the line moves.
- **Allowlist the path and rule** in `.gitleaks.toml` with a reason (read from the base commit on a pull request, so a pull
  request cannot add its own): a `[[allowlists]]` entry with `description`, `targetRules` and `paths`. It matches by path and
  rule, so it keeps matching when the line moves and hides nothing in another file or under another rule.
- **Keep the old scope**: `gitleaks-scope: all-refs` scans every ref and no tree, so commit-bound entries match as before.
  It also brings back the failure caused by a key on any unmerged branch.

The job never rewrites the entries itself: turning an old commit-bound review into a path-and-line entry could hide a new
finding that later lands on a reused line.

Only one job in `security.yml` is Python-shaped, and only by default: the
dependency audit runs pip-audit when `pip-audit-requirements` names one or
more files and whatever `audit-command` names otherwise, or both. CodeQL, gitleaks,
dependency review, Snyk and Scorecard read the repository whatever it is
written in. A shell-only repository therefore calls it with
`codeql-languages: actions` and `pip-audit-requirements: ""` and changes
nothing else.

The same scan can run before a commit exists. `.githooks/pre-commit` runs
gitleaks (`git --pre-commit --staged`, redacted) over the staged changes with
the version and sha256 `security.yml` pins, downloaded once to
`~/.cache/gyst/gitleaks/<version>/` and checked against the pin on every run,
and it honours the repository's `.gitleaks.toml`. A finding refuses the commit
and prints the rule, file and line, never the secret. With the binary absent
and no network it warns and allows. It only protects a checkout that turned it
on (`git config core.hooksPath .githooks`); push protection and the CI scan
are the two that always run. `scripts/new-repo.sh` copies the file, byte for
byte, into an adopted repository.

Snyk runs on the weekly schedule and on `workflow_dispatch` by default
(`snyk-on: schedule`); the free plan meters tests per month across every
repository on the account, and a push-triggered run in each of ten
repositories spent a month's Snyk Code tests in one busy day (2026-10-04,
34 runs). `snyk-on: push` restores the per-push run for a repository that
wants it. The Snyk job fails only when Snyk did not run: an expired or revoked token
(exit 2) or a project it could not read. Findings (exit 1) go to the Security
tab as SARIF and do not fail the job; Snyk is a reporter here, CodeQL and
pip-audit are the gates. A repository with nothing Snyk reads (exit 3: a
shell-only repository has no files for Snyk Code and no manifest for Snyk
Open Source) gets a warning, not a red job. When `pip-audit-requirements` names one or more locks, Snyk
Open Source installs all of them under `--require-hashes` and scans a `pip freeze` of the resulting environment on
`python-version`, exact versions of everything that actually went in, rather
than the lock files themselves (see the lessons below for why). Alerts attach to
the first listed lock's path, line 1. A repository with no lock names its install in
`snyk-install-command` (`pip install .`) and gets the same freeze, written
over `pyproject.toml`, so its alerts attach to the file that declares the
dependencies; with neither, Snyk Open Source has nothing it can read and
warns.

#### Hash-locked tools in `security.yml`

pip-audit and Semgrep are installed with `pip install --require-hashes
--no-deps --only-binary=:all:` from locks that travel inside the workflow
file, the way Atheris's does in `python-fuzz.yml`: a reusable workflow cannot
check out its own commit, so there is no file to read at run time. Scorecard's
`PinnedDependencies` check (issue #87) flags a `pip install` not pinned by
hash, and a workflow every caller pins by commit should not run unchecked
code in all of them. The source of each is `.github/requirements/<tool>.in`
(one exact version) and `<tool>.txt` (its lock: universal, so it covers every
marker, pruned to the x86_64 and aarch64 Linux and CPython 3.12 to 3.14 wheels the jobs
use). `python scripts/tool_locks.py` copies the files into `security.yml`,
`--check` fails on a difference and `--relock` resolves again with `uv` under a
built-in 7-day `--exclude-newer` UTC cooldown by default (override with
`--cooldown-days N` or `--exclude-newer <YYYY-MM-DD|YYYY-MM-DDTHH:MM:SSZ>`). The
script's docstring has the throwaway-venv commands. Dependabot watches the
`.in` files; its bump fails `tests/test_tool_locks.py` until `--relock` puts
the pruned lock back. `semgrep-version` is deprecated for the same reason: an input
cannot change a version the hashes fix, so it may only restate it.

### Dependabot auto-merge

Three things already stand between a dependency bump and the default branch:
the seven-day cooldown in `dependabot.yml`, the `ci / CI green` gate, and a
required pull request. What was left was a human clicking merge on a patch
bump that all three had already cleared. This workflow removes that click and
nothing else.

```yaml
name: Dependabot auto-merge
on: pull_request

permissions:
  contents: read

concurrency:
  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: false

jobs:
  auto-merge:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/dependabot-auto-merge.yml@<sha> # vX.Y.Z
    permissions:
      contents: write        # enable auto-merge on the pull request
      pull-requests: write   # read its Dependabot metadata
```

The reusable `auto-merge` job also declares its own per-pull-request
`concurrency` group (`gyst-dependabot-auto-merge-...`,
`cancel-in-progress: false`) and re-checks the live head SHA before disabling
auto-merge, so an older run cannot race a newer run's authorization or be
cancelled mid-cleanup (do not reuse the `gyst-dependabot-auto-merge-...` group
name in a caller workflow).

Two settings have to be on, or nothing happens: **Allow auto-merge** in the
repository (`gh api -X PATCH repos/OWNER/REPO -F allow_auto_merge=true`) and a
required status check for the merge to wait on. Both are in
[BASELINE.md](BASELINE.md).

| Input | Default | Meaning |
|---|---|---|
| `max-update-type` | `minor` | The largest semver change that may merge on its own: `patch`, `minor` or `major`. A grouped bump is judged by its largest step |
| `merge-method` | `squash` | `squash`, `merge` or `rebase`. Squash is the default because a repository that requires linear history refuses a merge commit |
| `client-id` | empty | Optional Client ID of a GitHub App (never a PAT) with `contents: write`, `pull-requests: write` and `workflows: write`, paired with the `AUTO_MERGE_APP_PRIVATE_KEY` secret to mint a one-hour repository-scoped installation token only when a verified Dependabot PR touches `.github/workflows/` |
| `egress-policy`, `allowed-endpoints`, `extra-allowed-endpoints` | `audit`, three GitHub hosts, empty | harden-runner, as in `python-ci.yml`. The default is the GitHub subset of the CI measurement: `api.github.com`, `github.com` and `release-assets.githubusercontent.com`. It is not measured from a run of this workflow, so it stays in `audit` until a real Dependabot bump confirms it |
| `timeout-minutes` | `10` | Job timeout |

**Optional GitHub App for stale workflow-touching PRs.** If a Dependabot pull
request updates `.github/workflows/` and falls behind the base branch, GitHub
refuses `enablePullRequestAutoMerge` with `GITHUB_TOKEN` because `GITHUB_TOKEN`
cannot hold the `workflows` permission. Callers that want those pull requests
to auto-merge without a manual `@dependabot rebase` can install a scoped GitHub
App (`contents: write`, `pull-requests: write`, `workflows: write`, never a
PAT), pass its Client ID in `client-id` and its private key in the optional
`AUTO_MERGE_APP_PRIVATE_KEY` secret:

```yaml
jobs:
  auto-merge:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/dependabot-auto-merge.yml@<sha> # vX.Y.Z
    permissions:
      contents: write        # enable auto-merge on the pull request
      pull-requests: write   # read its Dependabot metadata
    with:
      client-id: ${{ vars.AUTO_MERGE_APP_CLIENT_ID }}
    secrets:
      AUTO_MERGE_APP_PRIVATE_KEY: ${{ secrets.AUTO_MERGE_APP_PRIVATE_KEY }}
```

On a `pull_request` trigger from Dependabot, GitHub injects **Dependabot
secrets** (Settings -> Secrets and variables -> Dependabot), not regular
Actions secrets, so store `AUTO_MERGE_APP_PRIVATE_KEY` as a Dependabot secret.
The workflow mints the one-hour installation token (limited to the calling
repository and revoked at job end) only when a verified Dependabot bump within
`max-update-type` changes a file under `.github/workflows/`; every other pull
request keeps using `GITHUB_TOKEN`. A repository that omits `client-id` and
`AUTO_MERGE_APP_PRIVATE_KEY` is unchanged.

A major bump, or a pull request whose update type Dependabot did not report,
is left open with a notice saying so. The decision fails closed: an update
type the workflow does not recognise is never merged.

Why this is safe to give `contents: write` on a pull-request trigger, which
is normally the shape to avoid: **the job never checks the pull request out**.
It runs pinned actions and the `gh` CLI against the API, so none of the
proposed code executes beside the grant. `dependabot/fetch-metadata` verifies
the commits really are Dependabot's before reporting what they change, the job
is gated on the pull request's author and same-repository head, and GitHub
gives a fork's pull request a read-only token and no secrets whatever the
workflow asks for. No `pull_request_target`, no checkout, no code.

### Keeping a project current

`project-sync.yml` keeps a GitHub Projects v2 board in step with the issues and
pull requests of the repositories that call it. **It is for organization-owned
projects only.** Its one credential is a GitHub App installation token, and
GitHub Apps have no user-account Projects permission (the Projects permission
is listed under Organization permissions only, see
[Permissions required for GitHub Apps](https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps)),
so a token cannot write to a user-owned project; the script refuses a
`/users/` project URL before any API call. Move the project to an organization
or run the sync by hand. Each repository carries a small caller, and the logic
lives here once.

What it does, per event, never touching a field it was not told about:

| Event | Result |
|---|---|
| Issue opened | Added if absent; `status-open-issue` when it has no status |
| Issue reopened | Back to `status-open-issue` if it was Done (its done date is cleared); any other status is kept |
| Issue edited | Added if absent, nothing else |
| Pull request opened, ready for review, reopened | Added if absent; `status-open-pr`, or `status-draft-pr` while a draft |
| Pull request converted to draft | `status-draft-pr` |
| Issue or pull request closed, pull request merged | `status-done`, and `done-date-field` set to the close or merge date (UTC) |
| Weekly schedule, manual run | Reconcile (below) |

An item this workflow adds may also get `default-area-field` = `default-area`
(so a repository can say `Area = Hill`); an item already on the board keeps its
Area, Kind, Priority, Epic, Effort and every other value. The script never calls
`updateProjectV2Field`: that mutation regenerates a field's option ids and wipes
the values across the board. An option or field name it cannot find is refused,
before anything is changed, with a sentence naming the field and listing the
options it does have.

**Reconcile** (`reconcile: true`, on `schedule` and `workflow_dispatch`) walks
the board once and the repository's open issues and pull requests once, in
pages of 100, with no query per item. It adds an open issue or pull request the
board lacks, and moves a closed or merged item to Done with its close date when
it is not there already. It never reopens an item and never changes the status
of an open item that has one. It only looks at board items that belong to the
calling repository.

#### Call it

For a Python repository (and the same job in a repository of any other language;
nothing here depends on the language), in
`.github/workflows/project-sync.yml`:

```yaml
name: Project sync

on:
  issues:
    types: [opened, reopened, closed, edited]
  # zizmor: ignore[dangerous-triggers] -- no checkout, no run step, the inlined
  # script reads the event payload as JSON and never the pull request's text.
  pull_request_target: # zizmor: ignore[dangerous-triggers]
    types: [opened, reopened, ready_for_review, converted_to_draft, closed]
  schedule:
    - cron: '17 5 * * 1'
  workflow_dispatch:

permissions:
  contents: read

concurrency:
  group: project-sync-${{ github.event.issue.number || github.event.pull_request.number || github.run_id }}
  cancel-in-progress: false

jobs:
  sync:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/project-sync.yml@<sha> # vX.Y.Z
    permissions:
      contents: read
      id-token: write
    secrets:
      DOPPLER_TOKEN: ${{ secrets.DOPPLER_TOKEN }}
    with:
      project-url: https://github.com/orgs/<org>/projects/<n>
      client-id: ${{ vars.PROJECTS_APP_CLIENT_ID }}
      default-area-field: Area      # optional: the Area this repository's new items get
      default-area: Hill
      doppler-project: projects
      doppler-config: prd
      doppler-identity-id: ${{ vars.PROJECTS_DOPPLER_IDENTITY_ID }}
      doppler-trusted-refs-only: false   # required for pull_request_target; see below
```

Inputs of `project-sync.yml`:

| Input | Default | Meaning |
|---|---|---|
| `project-url` | empty (the job fails, naming it) | The project: `https://github.com/users/<login>/projects/<n>`, or `/orgs/<login>/projects/<n>` |
| `status-field` | `Status` | The single-select field holding an item's status |
| `status-open-issue` | `Backlog` | Given to an issue that opens, or reopens out of Done |
| `status-open-pr` | `In progress` | Given to a pull request that opens, reopens or is marked ready |
| `status-draft-pr` | `Backlog` | Given to a draft pull request |
| `status-done` | `Done` | Given to an item that closes or merges |
| `done-date-field` | `Done on` | Date field set to the close or merge date; empty disables it |
| `reconcile` | `true` | Walk the repository and the board on `schedule` and `workflow_dispatch`; `false` makes those a no-op |
| `default-area-field`, `default-area` | empty | A single-select field and option set on items this workflow adds, and only on those |
| `dry-run` | `false` | Read the board and print every change instead of making it. With no token it only says so and succeeds, which is how this repository's CI exercises the workflow |
| `client-id` | empty (set this or `app-id`) | The Client ID of the GitHub App, from its settings page; an identifier, not a secret. Callers pass the repository variable `PROJECTS_APP_CLIENT_ID` |
| `app-id` | empty | Deprecated, accepted for one release. The numeric App ID; `actions/create-github-app-token` deprecates it and prints a warning when it is passed. Used only when `client-id` is empty |
| `app-owner` | empty (the repository's owner) | A repository on a personal account whose board is in an organization: the organization whose installation of the App mints the token. Needs a public repository; see [A repository on a personal account, a board in an organization](#a-repository-on-a-personal-account-a-board-in-an-organization) |
| `repositories` | empty (the calling repository) | Repository names, no owner, the token is limited to. Required with `app-owner` naming another account: name repositories that account owns and the App is installed on |
| `pull-request-events` | `true` | `false` skips the whole job on a `pull_request_target` run, so a caller that keeps that trigger without a Doppler identity that covers it stays green; see below |
| `egress-policy` | `block` | harden-runner allows only listed endpoints by default |
| `allowed-endpoints` | `api.doppler.com:443 api.github.com:443 files.pythonhosted.org:443 pypi.org:443` | Doppler, the GitHub API and PyPI |
| `extra-allowed-endpoints` | empty | Appended to the list |
| `doppler-project`, `doppler-config`, `doppler-identity-id` | empty | See [Doppler setup](#doppler-setup) |
| `doppler-trusted-refs-only` | `true` | Fetch the App key only on the default branch, a version tag (vN.N.N) or a schedule. A caller that triggers on `pull_request_target` sets it `false`; see below |
| `timeout-minutes` | `15` | Job timeout |

##### A repository on a personal account, a board in an organization

An installation token belongs to one account. Installed on both your personal
account and the organization, the App mints a personal-account token by default,
and that token cannot resolve the organization's project (`Could not resolve to
a ProjectV2`). Pass `app-owner: <organization>` and the token comes from the
organization's installation instead, and name one or more of the organization's
repositories in `repositories` (names only; the calling repository belongs to the
personal account, so it cannot be the scope). The token is limited to those
repositories and carries **organization Projects write and nothing else** (the
repository is public, so its issues and pull requests need no permission). A run
that names none is refused: the token is never installation-wide. It adds no new
secret: the same App, another installation.

That token cannot read a private repository on another account, so the
repository must be **public**. Before minting, the workflow reads the
repository's visibility from the API with the job's own `contents: read` token
(so `schedule` and `workflow_dispatch` runs work too) and fails with an
`::error::` for a private repository, or if it cannot tell, rather than writing
cards it could not read. The value must be a GitHub login; anything else is
refused before minting. Left empty, or set to the repository's own owner,
nothing changes: the token is scoped to the calling repository.

##### Why `pull_request_target`, and the lint line

Every caller runs the workflow lint of `python-ci.yml`, and zizmor reports
`dangerous-triggers` on any `pull_request_target`, which would turn `CI green`
red. The two `# zizmor: ignore[dangerous-triggers]` lines in the template are
the answer, and the reasons they hold are written beside them: no checkout, no
`run:` step, a script that reads the payload as JSON. A caller repository with
workflow tests of its own (one that forbids `pull_request_target` outright, or
allow-lists every write permission) needs a narrow exemption for this one file
that also asserts the file has no `actions/checkout` and no `run:` step, so the
exemption stays falsifiable.

`pull_request_target` runs the caller's workflow file from the **base** branch
with access to secrets, without checking out PR code, so same-repository pull
requests sync to the board immediately. Since `safo v0.2.0`, safo refuses to
mint a GitHub App token for a fork's pull request under `pull_request_target`
(unless `allow-fork-pull-request-target` is set, which `project-sync.yml`
intentionally does not expose) or in a repository that is itself a fork; fork
pull requests are picked up by the next scheduled reconcile instead.
`pull_request_target` is dangerous when a job checks out and runs the pull
request's code. This job does neither: it has no checkout at all, and its one
step is the safo Action (`ChiefGyk3D/scrum-around-and-find-out`, pinned by
commit), which reads the event payload as JSON data and never expands it into a
shell. The pull request's title and body are never read. The caller must still
pass `doppler-trusted-refs-only: false`, because the Doppler rule treats
`pull_request_target` as untrusted along with every other pull request event,
and so would skip the fetch. Do not copy that line into a caller that checks out
the pull request. Pin the called workflow by commit, as every caller does: that
pin is what runs.

A caller that cannot give the Doppler identity a pull-request subject (see
[the Doppler scope](#the-project-sync-doppler-scope)) has two choices. Drop the
`pull_request_target` trigger from the caller and let the weekly reconcile add
and close pull requests, or keep the trigger and pass
`pull-request-events: false`, which skips the job on that event instead of
failing it. Leaving the trigger on with `pull-request-events: true` and no
matching identity is the red run this paragraph exists to prevent.

##### The project-sync Doppler scope

The App's private key does not live in the shared `ci` config: every value
there is exported into every CI job of every repository, and the board App's
key has no business in a lint job. It has its own scope, which is also what
lets this one workflow accept a pull-request subject without touching `ci`,
where the identity must never match `:pull_request`:

1. Doppler project `projects`, config `prd`, holding exactly one secret,
   `PROJECTS_APP_PRIVATE_KEY`.
2. One service account, `gha-projects`, Viewer on `projects`/`prd` only, with
   one OIDC identity whose subjects are, per calling repository (or the
   organization wildcard, acceptable here because the config holds only this
   key), in both forms GitHub issues:
   - `repo:<owner>/<repo>:ref:refs/heads/main`
   - `repo:<owner>/<repo>:pull_request`
   - `repo:<owner>@<owner-id>/<repo>@<repo-id>:ref:refs/heads/main`
   - `repo:<owner>@<owner-id>/<repo>@<repo-id>:pull_request`

   The audience is `https://github.com/<owner>`.
3. Callers pass `doppler-project: projects`, `doppler-config: prd` and
   `doppler-identity-id: ${{ vars.PROJECTS_DOPPLER_IDENTITY_ID }}`. That
   repository variable is separate from `DOPPLER_IDENTITY_ID`, so the `ci`
   identity is untouched.

Why `:pull_request` is acceptable here and nowhere else: the job has no
checkout and runs no code from the pull request, the config holds one key, and
that key can only write a board. Under `safo v0.2.0`, safo also refuses to mint
an installation token for a fork's `pull_request_target` event (because this
wrapper does not enable `allow-fork-pull-request-target`), so fork pull requests
do not receive a board token and wait for the scheduled reconcile. Even if that
check were bypassed or a caller opted in, the blast radius of the key in
`projects`/`prd` is bounded to writing items and field values on the board and
reading issues and pull requests in the installed repositories. It cannot read
any other secret or run any code.

#### The GitHub App the owner creates

The only credential is a GitHub App's installation token. There is no personal
access token path and no fallback. The workflow fetches the App's private key
from Doppler over the job's OIDC identity and trades it, with
`actions/create-github-app-token`, for a token that lives one hour, is scoped
to the calling repository's installation, and is revoked by the action when the
job ends. A token like that names the App in the audit log, not the maintainer,
and holds nothing a person's account would.

Create it once, by hand:

1. Open <https://github.com/settings/apps/new> (or the organization's Settings,
   Developer settings, GitHub Apps, New GitHub App). Name it (for example
   `Hammunition project sync`), set the homepage URL to the repository, and
   **uncheck Webhook, Active**: the App receives no events.
2. Permissions. **Organization permissions**: Projects, read and write. **Repository
   permissions**: Issues, read; Pull requests, read. Metadata, read, is added
   automatically. Nothing else.
3. Under "Where can this GitHub App be installed?" choose **Only on this
   account** (the organization). Click Create GitHub App.
4. On the App's page, note the **Client ID** (starts with `Iv`) and, if you
   still call with the deprecated `app-id`, the **App ID** (a number). Both are
   identifiers, not secrets.
5. Scroll to Private keys and **Generate a private key**; a `.pem` file
   downloads.
6. Open the App's Install App page, install it on the **organization**, choose
   **Only select repositories**, and pick only the repositories that call the
   workflow.
7. Store the key in Doppler. The prompt reads one line, which a PEM is not, so
   give the helper the file:
   `DOPPLER_CI_CONFIG=prd scripts/doppler-ci-set.sh --from-file ~/Downloads/<app>.private-key.pem PROJECTS_APP_PRIVATE_KEY projects`
   The name is fixed: the workflow reads `PROJECTS_APP_PRIVATE_KEY` from the Doppler config and nothing else.
   The value goes to the `projects`/`prd` config described above, never to
   `ci`, over standard input, and is never printed.
8. On each calling repository set the variable the caller reads:
   `gh variable set PROJECTS_APP_CLIENT_ID --repo <org>/<repo> --body <client id>`
   and, from the Doppler identity above,
   `gh variable set PROJECTS_DOPPLER_IDENTITY_ID --repo <org>/<repo> --body <identity uuid>`
9. Delete the downloaded `.pem`. Doppler holds the only copy.

What it can do: add items to the project and set their fields, and read issues
and pull requests, only in the six installed repositories. What it cannot do:
write code, issues or pull requests, read anything else, or act outside the
installation. To revoke it, delete the key (Private keys on the App's page) or
uninstall the App from the organization; either ends every token it can mint, and a
token already minted dies within the hour.

#### First run, end to end

A real board needs the App, so this is the owner's to do once:

1. Create the App, install it and store its key in Doppler as above.
2. Add the caller to one repository and merge it.
3. Add `dry-run: true` under `with:` and run it by hand (Actions, Project
   sync, Run workflow). The log lists each change it would make as
   `dry run: would SetSelect {...}` and changes nothing.
4. Remove `dry-run`, run it again: every open issue and pull request of the
   repository appears on the board; closed ones sit in Done with a date.
5. Open a test issue: it appears as Backlog within a minute. Close it: Done,
   with today's date. Open and close a draft pull request the same way.
6. A wrong option name in a caller (`status-done: Finished`) fails the run on
   its first line with the field's real options listed; nothing was changed.

#### The project's own workflows, as a belt and braces

GitHub's built-in project workflows exist for user projects too, and the two
mechanisms complement each other: the built-ins react inside GitHub in seconds
and cover repositories that do not call this yet, while this sets the done date,
the area and the draft status, and repairs a missed event. In the project, open
the menu, **Workflows**, and enable:

- **Item closed**: set Status to Done.
- **Pull request merged**: set Status to Done.
- **Item added to project**: set Status to Backlog.

There is no built-in that adds an item from a repository to a user-owned
project; the caller above is what does that. Both set the same value, so the
order they run in does not matter.

## Doppler setup

Doppler is the one rotation point. A CI job authenticates with a token that
lives for the job and is scoped to one repository's identity, and reads one
config that holds only what CI needs.

The Doppler steps (inlined in each workflow; `.github/actions/doppler-secrets`
is the same thing as a composite action) try, in order:

1. **OIDC** when `doppler-identity-id` is set. GitHub mints a JWT for the job
   (`id-token: write`), the action posts it to Doppler's
   `/v3/auth/oidc`, and Doppler returns a short-lived token for the identity's
   Service Account. Nothing static is stored anywhere.
2. **Service Token** when the caller passes the GitHub secret
   `DOPPLER_TOKEN`. Read-only, one config. Doppler still rotates it, but it is
   one static credential in GitHub per repository. Use it only where OIDC is
   not available (Doppler's Developer plan).
3. **Nothing**, with a notice, so a pipeline runs before Doppler is wired up.
   Steps that need a secret then skip (Docker Hub publish) or fail with a
   message naming the missing name (Snyk).

#### Handing a secret to one step: `export: outputs` and `names`

The composite action `.github/actions/doppler-secrets` (not the inlined copies in
the workflows above, which keep the environment behavior) has two more inputs:

| Input | Values | Effect |
|---|---|---|
| `export` | `env` (default), `outputs` | `env` writes every secret to `GITHUB_ENV`. `outputs` writes nothing to the environment and returns the masked values as one JSON output, `secrets`. Any other value fails the job |
| `names` | comma or whitespace separated secret names, each `^[A-Z_][A-Z0-9_]*$` | In both modes only these are exported. A name missing from the config fails the job (the message names the secret, never a value). **Required with `export: outputs`** (an empty list would return the whole config, so it fails); with `export: env`, empty means every secret |

The trade-off. With `export: env`, **every later step in the job and every
action's post-run hook inherits the whole config**: a compromised dependency or
post-run hook can read it. That is fine for the low-value CI names in a `ci` config
and wrong for a deploy job that holds a production credential. With
`export: outputs` plus `names`, the job fetches exactly what it asked for and the
caller passes it to the one step that needs it:

```yaml
- id: doppler
  uses: ChiefGyk3D/git-your-ship-together/.github/actions/doppler-secrets@<commit> # vX.Y.Z
  with:
    project: ci
    config: deploy
    identity-id: ${{ vars.DOPPLER_IDENTITY_ID }}
    export: outputs
    names: DEPLOY_KEY
- name: Deploy
  env:
    DEPLOY_KEY: ${{ fromJSON(steps.doppler.outputs.secrets).DEPLOY_KEY }}
  run: ./deploy.sh
```

In `outputs` mode every non-empty value is masked (each line, the whole multi-line
value, and its JSON-escaped form) before it is written, whatever Doppler's
visibility says, and the JSON goes through a random-delimiter `GITHUB_OUTPUT`
write. Doppler's own `DOPPLER_PROJECT`, `DOPPLER_CONFIG` and `DOPPLER_ENVIRONMENT`
labels are never returned (naming one fails). A selected value that is empty fails
the job (a missing credential must not come back as `""`, where a later step could
fall back to anonymous authentication). A value shorter than 8 characters fails the
job, because masking a short or common-word value (`true`, `prod`, `2026`) would
redact that text from every later log line. A value containing a NUL character
fails the job. The Doppler reply must be valid UTF-8 and at most 4,000,000 bytes, or
the job fails before anything is parsed. No failure message holds a value.
GitHub caps one step output at about 1 MB, counted in UTF-16; the action refuses a
result over 500,000 UTF-16 code units (1,000,000 bytes in UTF-16) and asks for a
shorter `names`. With nothing fetched (an untrusted ref, or
Doppler not configured) the output is `{}`. The callers waiting on this are the
deploy workflows of `ChiefGyk3D/no-php-no-cry` and `ChiefGyk3D/Reach-Around`.

In `export: env` mode, values Doppler marked unmasked stay unmasked (the
documented compatibility behavior of the pinned action), and the whole config or
`names` selection reaches every later step. `outputs` mode is the form to use for
production credentials.

Rules for the caller. Pass one extracted value to the one step that needs it,
through that step's `env:`. **Never** pass `steps.<id>.outputs.secrets` whole as an
env value, and never put it, or a value from it, in `GITHUB_ENV`,
`GITHUB_STEP_SUMMARY`, an artifact, a cache, debug output or a job output.
`add-mask` protects logs only; it is not an authorization boundary. Any step that
receives an extracted value, including a compromised dependency inside that
step, can steal it.

The default (`export: env`, no `names`) is unchanged and still runs the pinned
`dopplerhq/secrets-fetch-action`; the other paths call the Doppler API with curl
and jq because that action can only export everything it reads.

A fetch happens only on a **trusted ref**: the default branch, a version tag
(vN.N.N), or a schedule. A pull request from anywhere and a push to any other branch
get nothing and a notice saying so.

What the step does, exactly (trusted-ref gate hardening, #238): the event must be on a short list, `push`, `workflow_dispatch` or `schedule`; only listed events can be trusted when the gate is
on, whatever the ref. A `schedule`
run fetches; a `push` or `workflow_dispatch` fetches on the default branch or a release-shaped tag. The
`doppler-trusted-refs-only` value is `true` or `false` in any casing; anything else (empty, a typo) stops the
job and never means off. The composite action's `required` input is parsed the same way (`true` or `false` in any
casing; anything else fails the job).

**Tags, and failing closed.** A tag is trusted only when it is named `vN.N.N` and the job has a checkout with the
default branch's remote ref and a complete (not shallow) history that shows the tagged commit in that history. Every
other outcome is untrusted, gets no secret and is flagged `untrusted-tag`: a clean "not an ancestor" answer, and also
no checkout, a shallow clone (for example the default `actions/checkout` depth), no `origin/<default branch>` ref,
a git error or any unexpected result (a notice says the tag could not be verified). **Behavior change:** a job that
cuts releases must check out with `fetch-depth: 0` before the step, or set `doppler-trusted-refs-only` to `false` and
accept the risk; earlier versions kept the name rule when the tag could not be verified. In `container-release.yml`,
the `plan` job checks out with `fetch-depth: 0` on tag publishes with Docker Hub enabled and passes the ancestry
verdict (`in`, `out`, or `unknown`) to the checkout-free `merge` job. A tag protection ruleset on
`v*` in the repository is still worth having.

 That is `doppler-trusted-refs-only`, on by
default in every workflow; turning it off means a pull request's proposed code
runs in a job that holds a secret. A `pull_request` from a fork never
fetches anything, whichever way the input is set: GitHub mints no OIDC token
for it, and the step refuses it. `pull_request_target` is different: it runs
the base branch's workflow with secrets, the step does not detect a fork for
it, and with the input `false` it fetches, so set it only in a workflow that
never checks out or runs the pull request's code (see "Why pull_request_target"
below). A tag counts only when it is shaped `vMAJOR.MINOR.PATCH` and its
default-branch ancestry is verified; on any refused tag (wrong shape, not on
the default branch, or unverifiable ancestry) a job that asked for Snyk, or for
Docker Hub with `push: true`, fails with an error naming the ref (`ref is not a
trusted release tag (must be vMAJOR.MINOR.PATCH with verified default-branch
ancestry): Doppler secrets are not fetched`) instead of skipping, and a
GHCR-only release is unaffected.
`tests/test_doppler_gate.py` runs that decision under bash for the event and
ref shape.

### Once, for the workplace

Service Account Identities need a Doppler workplace on the Team or Enterprise
plan. On a Developer plan, use path 2 and skip the identity step below.

1. **Config.** One Doppler project, `ci`, with an environment `ci` and config
   `ci`, separate from every runtime project. Every caller reads that one
   config (`doppler-project: ci`, `doppler-config: ci`). Put in it only what
   the pipelines read:

   | Name | Used by |
   |---|---|
   | `DOCKERHUB_USERNAME`, `DOCKERHUB_TOKEN` | release, when `dockerhub: true` |
   | `SNYK_TOKEN` | security, when `snyk: true` |

   Every value in the config is exported into every CI job's environment
   (masked), which is why the runtime secrets do not belong here, and why
   the runtime projects hold no CI credential. Codecov is not in the
   table: the upload authenticates with the coverage job's own GitHub OIDC
   token (`use_oidc: true`), so nothing is stored for it. Enable the
   repository at https://app.codecov.io under the Codecov GitHub App and set
   `codecov: true`.

   None of these providers issues a per-repository credential, which is why
   one config serves every repository. `scripts/doppler-ci-set.sh` prompts
   for one value with echo off and sets it there:

   ```sh
   scripts/doppler-ci-set.sh SNYK_TOKEN
   scripts/doppler-ci-set.sh DOCKERHUB_USERNAME
   scripts/doppler-ci-set.sh DOCKERHUB_TOKEN
   ```

   Snyk: the personal API token from Account settings (service accounts are
   Enterprise only; the token expires and the security job says so when it
   has). Docker Hub: a personal access token with `repo:write`; tokens are
   account-wide, not per repository. Rotation is the same command again,
   once.

   The trade is stated plainly: every CI job of every repository holds every
   CI credential while it runs, including a Docker Hub token in a repository
   that never publishes there. The credentials are account-wide at their
   providers, so one copy is one place to rotate; who fetched is still in
   Doppler's log per repository, through the identities below.

### Per repository

2. **Service Account.** Workplace → Team → Service Accounts → create one per
   repository (e.g. `gha-typo-sniper`), grant it *Viewer* on the `ci`
   project's `ci` environment and nothing else. Its workplace role is empty.

3. **Identity.** On the service account, add an Identity of type OIDC:
   - Issuer: `https://token.actions.githubusercontent.com`
   - Subject: both forms GitHub can put in the token, each with its tag twin
     (`master` where that is the default branch):
     - `repo:ChiefGyk3D/<repo>:ref:refs/heads/main` and
       `repo:ChiefGyk3D/<repo>:ref:refs/tags/*`
     - `repo:ChiefGyk3D@19499446/<repo>@<repo-id>:ref:refs/heads/main` and
       `repo:ChiefGyk3D@19499446/<repo>@<repo-id>:ref:refs/tags/*`, the
       *immutable subject*, where `<repo-id>` is
       `gh api repos/ChiefGyk3D/<repo> --jq .id` and `19499446` is the
       account's id

     Which form a repository sends is its OIDC setting
     (`gh api repos/ChiefGyk3D/<repo>/actions/oidc/customization/sub`, field
     `use_immutable_subject`); repositories created from mid-2026 default to
     the immutable form, older ones to the plain form. Measured 2026-10-03:
     eight repositories on the immutable default failed every Doppler fetch
     with `claim "sub" does not match identity auth config` until that form
     was added. Listing both means a flip of the setting changes nothing.
     Doppler accepts several subjects per identity and has no update call:
     to change the list, create a new identity, point the repository variable
     at it, then delete the old one. The subject must never match
     `repo:ChiefGyk3D/<repo>:pull_request`: the workflows refuse to fetch on a
     pull request, and the identity is the second lock on the same door. The
     broad `repo:ChiefGyk3D/<repo>:*` works but matches pull-request tokens,
     so it relies on the workflow-side gate alone.
   - Audience: leave GitHub's default, `https://github.com/ChiefGyk3D`, which
     is what `dopplerhq/secrets-fetch-action` requests

   Copy the identity's UUID.

4. **Repository variable.** In the GitHub repository, Settings → Secrets and
   variables → Actions → **Variables**, add `DOPPLER_IDENTITY_ID` with the
   UUID. It is an identifier, not a secret: the trust is the OIDC claim match,
   and a variable keeps the caller YAML free of per-repository values.

5. **Delete** `DOCKERHUB_USERNAME`, `DOCKERHUB_TOKEN`, `CODECOV_TOKEN` and
   `SNYK_TOKEN` from the repository's GitHub secrets once a run has gone green
   through Doppler (`CODECOV_TOKEN` is simply no longer read). `GITHUB_TOKEN`
   is not a stored secret and stays. Then rotate the values at the provider:
   moving a token does not change it.

## Egress

Every job starts with harden-runner. In `audit` mode it logs each outbound
connection. In `block` mode it refuses hosts outside the allow-list.

Check each workflow's input table for the `egress-policy` default.
`container-release.yml`, `python-package-release.yml`, `project-sync.yml` and
`security.yml` all default to `block`. This repository also passes `block`
explicitly in `security-self.yml`. Workflows with unmeasured or caller-specific
hosts, such as `artifact-release.yml`, still default to `audit`.

The three Python workflows carry a measured list as that input's default:
every host their jobs reached across the calling repositories in a day of
audit-mode runs, with the runner's own infrastructure left out because the
agent allows it on its own. `bash-ci.yml`'s list was measured the other way
round: this repository runs it on itself in `block` mode with the default
list, so a host the list lacks fails here, named in the log, before any
caller meets it. To require blocking explicitly, pass the following input.

```yaml
with:
  egress-policy: block
```

All four language CI workflows include the workflow-lint hosts in their
defaults: `registry.npmjs.org:443` for actionlint's npm install,
`raw.githubusercontent.com:443` for its downloads, and `ghcr.io:443` plus
`pkg-containers.githubusercontent.com:443` for zizmor's image and layers.
The default test run stays hermetic. To resolve every automatically selected
Semgrep pack against `semgrep.dev` and reject missing or empty rule sets, opt
in explicitly:

```bash
GYST_TEST_SEMGREP_REGISTRY=1 pytest tests/test_security_jobs.py -k resolves_in_registry
```

The offline response-format and repository-content contracts still run by
default; only live registry resolution requires this opt-in.

Jobs that hold a secret follow `egress-policy`. Jobs covered by `egress-policy-secretless`
use that input independently. Its default returned to `block` when security exception
EX-0001 closed on 2026-11-02 (see below).
A host only one repository reaches, such as an apt repository or an
installer its Dockerfile pulls, goes in `extra-allowed-endpoints` on that
caller, not in the shared default. A blocked connection shows in the job log
as `domain not allowed: <host>`, which is also how a new dependency announces
itself.

The `distro` lists (`distro-allowed-endpoints` in `python-ci.yml` and
`bash-ci.yml`) were measured in `block` mode on the fixture's Debian 12 and 13,
Ubuntu 24.04, Kali and Parrot images on both runners:
[run 37131671587](https://github.com/ChiefGyk3D/git-your-ship-together/actions/runs/37131671587).
`semgrep-allowed-endpoints` was measured the same way in
[run 37131671510](https://github.com/ChiefGyk3D/git-your-ship-together/actions/runs/37131671510),
and `verify-published.yml`'s list (its `fixture verify` job, which refused
GitHub's attestation store until `tmaproduction.blob.core.windows.net` was
added) in the CI run above. Fedora was not measured: `dnf` takes its mirror from a
metalink answer that varies per run, so `fedora:*` needs `distro-egress-policy`
set to `audit`, or the mirrors it reached in `extra-allowed-endpoints`.

The Snyk hosts in `security.yml`'s default (`api`, `app`, `deeproxy`,
`downloads` and `static` under `snyk.io`) came from Snyk's documentation
rather than a measurement, because the first run with a token logged its
connections by IP only. Every Snyk-enabled repository has since run green
under `block` with no `domain not allowed` line, which is the measurement.

## Known CI platform issue: westus2 (EX-0001)

**Status: closed on 2026-11-02.** The `egress-policy-secretless` default is `block` again. Record, evidence and
caveats: [EX-0001](docs/security/exceptions/EX-0001-harden-runner-block-westus2.md), section "Closure".

**What it was.** GitHub-hosted runners in the Azure region `westus2` broke harden-runner in `block` mode. GitHub
was running a DNS experiment there (`egress-dns-resolver.service`); the harden-runner agent recorded one IP
per allowed domain and dropped connections to the other addresses of the same name, GitHub's results
receiver included. About 6 percent of jobs hung (steps stuck `in_progress`, a hang until the timeout) or
failed with `ECONNREFUSED` or a refused checkout. A rerun on another region passed. A 250-job experiment
showed `audit` and no tool both passed on westus2 and `block` failed there on every version tried up to
v2.22.2, with the results hosts allowed or not. Upstream: step-security/harden-runner#705, #708, #709 and
actions/runner-images#14925.

**Why it is closed.** A 600-job experiment on harden-runner v2.22.3 (the version pinned here; 150 jobs per arm over 3 runs): `block` passed
15 of 15 jobs on westus2 and 135 of 135 on other regions, while the control (`block` on v2.22.2) passed 137 of 137
on other regions and failed 13 of 13 on westus2, every one hanging to the 10-minute timeout. The maintainer decided on 2026-11-02 to return to
`block` and end the exception. Caveats, stated plainly: the root cause is not shown, only the symptom is gone
with v2.22.3; and arms a and c (the audit and no-tool controls) hit westus2 only 5 and 8 times (all passed; the other regions gave 145 and 142 ok, 0 bad), so the sample there is thin.

**If it recurs.** A caller opts back into `audit` for its secretless jobs with `egress-policy-secretless: audit`
(the input, the exact-string policy check and the runtime `github-hosted` control are all kept). The fail-fast
egress canary was removed on 2026-11-14 (#412); a recurrence shows as a hung or failed `block` job.
Open a new dated exception entry before relying on `audit` across repositories.

### History: what the exception did (2026-10-24 to 2026-11-02)

**What we did.** A time-boxed, logged security exception,
[EX-0001](docs/security/exceptions/EX-0001-harden-runner-block-westus2.md), which was to expire 2026-11-07 at the
latest (it was closed earlier, see above):

- A new input `egress-policy-secretless` (exactly `audit` or `block`, default `audit` during the exception, `block` now) on every reusable
  workflow that has a job it applies to. "Secretless" is defined narrowly: no stored secret, no OIDC
  `id-token`, no publish-capable or write-scoped token, `contents: read` (and `security-events: write` for a
  SARIF upload only), no token handed to an action or `gh` beyond the default, and no artifact or output
  that a privileged job consumes. It does not mean no credential: every job has the default job token, read-
  scoped here, available to the actions that take it as an input (checkout, harden-runner) and to steps that
  reference it explicitly. (harden-runner's `token`
  input only avoids GitHub API rate limiting; emptying it would trade this flake for another, so we do not.)
  The existing `egress-policy` keeps governing every other job and keeps its default. A job that builds or
  generates something a privileged job then publishes or deploys stays under `egress-policy`. The exception
  record lists the jobs on each side and a test pins the list to the YAML.
- Widened on 2026-10-26 (issue #225): `security.yml` `dependency-review` and `python-ci.yml` `test` now follow
  `egress-policy-secretless` too. `dependency-review` holds a comment-scoped `pull-requests: write` token, the one
  stated deviation from "secretless"; `test` holds nothing and only feeds the coverage report to Codecov. Every job
  with a stored secret, an OIDC token or a publish-capable token, and the build jobs of the release paths, stay in
  `block`. The expiry is unchanged.
- The exception covers GitHub-hosted runners only, decided at run time: a secretless job is `audit` only when
  the policy input equals `audit` and `runner.environment` is `github-hosted` (GitHub's own context; a
  self-hosted runner can carry any label, so a label proves nothing). Where a caller also picks the runner
  label (`runner`, `runners`, `distro-runners`), the label must additionally match a standard hosted
  label, case-insensitively (the list is in the exception record, with the GitHub docs page it comes from). Anything else is
  `block`, because an untrusted job must not run in `audit` on a persistent runner.
- A policy value that is not exactly `audit` or `block` fails the job. The exact-string control is the policy
  check, step 0 of every job, before harden-runner: it prints a fixed message that names the input and the length
  of its value, never the value, and nothing consumes a bad value first. GitHub's `==` and `contains()` are
  case-insensitive, so the effective-policy expressions alone would read `AUDIT` as `audit`; they are not the
  exact control, the check is. `distro` and `semgrep` stay `audit` when either their own
  input or `egress-policy-secretless` says `audit` (case-insensitively in the expression; the check above is exact).
- No cache in an audit job: the pip, buildx and Arduino-package caches are on only when the job's own effective
  policy is `block`, so code running in audit cannot poison a cache a block-mode job restores. Audit-mode jobs
  install without the cache. Hash-verified tool caches are unchanged.
- A fail-fast canary as a step of every job that can run in `block` (removed on 2026-11-14, see below).
- Lower default timeouts, so a stuck job costs minutes: `python-ci` 15 (was 30), `bash-ci` 10 (was 15),
  `tofu-ci` 16 (was 20), `security` 15 (was 30), `docs-pages` 10 (was 30), `wiki-publish` 10 (was 30).
  Each is at least three times the slowest healthy p99 measured for that workflow. A caller that relied on
  an old default passes `timeout-minutes` itself.
- harden-runner was pinned at v2.22.2 at the time. That was hygiene, not the fix: the experiment showed v2.22.2
  breaks the same way. v2.22.3 is what the closure experiment passed on.

**Opting back in (while the exception lasted).** `egress-policy-secretless: block` on a caller restored `block`
for the secretless jobs. The flip is now the other way round: `audit` opts out.

### The egress canary (removed)

Until 2026-11-14 every job that could run in `block` carried an `Egress canary` step that probed the GitHub hosts and
failed the job with "egress broken on this runner (known westus2 DNS issue)". EX-0001 closed on 2026-11-02 after
harden-runner v2.22.3 fixed the defect, and the step outlived it: it failed a real run on a runner with bad DNS, a
fault the job itself would have survived. It was removed under #412, and `tests/test_egress_policy.py` fails if an
`Egress canary` step or the `canary_probe` function returns. The `block` defaults, the `egress-policy` and
`egress-policy-secretless` inputs and the exact-string `egress-policy-check` are unchanged. The allow-lists keep the
Actions hosts they gained for it.

## Repository settings that no YAML can set

[BASELINE.md](BASELINE.md) is the full list with the reasons and the `gh api`
command for each, and `python scripts/audit_baseline.py` reports every
repository in `baseline/repos.txt` against it. In short, for each calling
repository, once its first run is green:

1. **Branch protection on the default branch**: require the `CI green` gate
   of every shared CI workflow the repository calls (`ci / CI green`, plus
   `shell / CI green` where a `shell:` job calls `bash-ci.yml`, and so on),
   require a pull request with an approval count of zero, and
   dismiss stale approvals on new pushes. A count of one on a single-maintainer
   repository never produces a review, because GitHub does not let an author
   approve their own pull request; it only blocks the merge until the owner
   overrides it as an administrator, which teaches the habit of overriding.
   Zero keeps the pull request and the green check required and lets a
   Dependabot bump merge on its own.
2. **Actions settings**: `GITHUB_TOKEN` read-only by default and unable to
   approve pull requests; every outside contributor's run needs approval, not
   only a first-time contributor's; and only GitHub-owned actions plus the
   list in `baseline/selected-actions.json` may run at all. The pins say
   which commit of an action runs; this setting says which actions may run,
   so a pull request that adds one outside the list fails at workflow start.
3. **Secret scanning and push protection** (Settings → Code security): both
   on. Push protection refuses a commit that carries a known credential
   shape before gitleaks ever sees it.
4. **Private vulnerability reporting**: on, so `SECURITY.md`'s link works.
5. **Dependabot security updates**: on. The version updates come from the
   repository's `dependabot.yml`; this switch adds the advisory-driven ones.
6. **Repository variable `DOPPLER_IDENTITY_ID`**: see Doppler setup above.
7. **No GitHub Actions secrets** once the Doppler path has produced a green
   run. `gh secret list` should print nothing.
8. **Allow auto-merge**, so a Dependabot bump that clears the cooldown and the
   gate can land without a click. See
   [Dependabot auto-merge](#dependabot-auto-merge).
9. **Version tags are immutable**: a ruleset on `refs/tags/v*` that forbids
   deleting, moving or force-pushing a tag. Callers pin SHAs, but Dependabot
   follows tags, and a moved tag is the one way a pin and its version comment
   can silently disagree.

Signed commits are not required yet. The laptop signs with a registered SSH
key and its commits and tags verify; the rule goes on when every place that
commits is signing (roadmap item 14).

## Releasing a version of this repository

Callers' Dependabot follows the tags, so a tag is the release. Choose the
version bump and record deprecations or breaking changes according to
[docs/wiki/Versioning-and-deprecation.md](docs/wiki/Versioning-and-deprecation.md)
and [`CHANGELOG.md`](CHANGELOG.md).

```sh
git fetch --tags && git tag -l | sort -V | tail -3   # see what exists before choosing a number
git tag -a v1.3.1 <sha> -m "v1.3.1: ..."
git push origin v1.3.1
```

Fetch first. Another session cut v1.3.0 while this one believed the latest
was v1.2.0, and the v1.2.1 that followed would have moved every caller's pin
backwards on the next Dependabot run; it was deleted and re-cut as v1.3.1.
zizmor's `ref-version-mismatch` audit fails a caller whose `# vX.Y.Z` comment
names a tag that does not exist, which is the intended check that a pin and
its comment agree.

## Risk register

A scanner sometimes names an advisory that cannot be fixed yet: the newest
release of a package is the affected one, or the affected code is a
transitive dependency nothing here calls. Two inputs of `security.yml` let a
caller skip such an advisory, `pip-audit-extra-args: --ignore-vuln <id>` and
`dependency-review-allow-ghsas: <id>`, and both lead to
[`baseline/risk-register.yaml`](baseline/risk-register.yaml). Taking an
exception is three steps, in this order:

1. **Enter it in the register**, in this repository: the advisory ID and its
   aliases (the GHSA and the PYSEC ID are usually the same advisory), the
   package and affected range, the repositories allowed to except it, which
   check names it, the reason it is accepted rather than fixed, what limits
   the exposure meanwhile, the date accepted, a `review_by` date at most 90
   days out, and an owner. `tests/test_risk_register.py` checks the shape and
   the dates, and fails the day an entry expires.
2. **Name it in the caller**, with a comment pointing at the register entry.
3. **Run the audit.** Its `risk-exceptions` check reads every caller's
   security workflow and fails on an ignored advisory that is not registered,
   is registered for another repository, or whose review date has passed. An
   exception therefore cannot be taken quietly and cannot be forgotten.

When the fix ships, remove both the caller's line and the entry. Renewing an
entry means moving `review_by` and saying why in the reason.

For Trivy image scans and post-release rescans, `scripts/gen_openvex.py`
generates a deterministic OpenVEX v0.2.0 JSON document from the risk register
(defaulting `--where` to `trivy` so `pip-audit`-only or `dependency-review`-only
exceptions never suppress Trivy findings unless `--where all` is passed
explicitly; failing closed on malformed YAML, duplicate keys, aliases, invalid
statuses, non-URI `@id` values, missing `not_affected` justifications, or
expired `review_by` dates). Pass the generated file to `container-release.yml`
via `vex-file` (which feeds Trivy via `TRIVY_VEX`, archives `openvex.json`, and
attaches a cosign `--type openvex` attestation verified before tags move) or to
`verify-published.yml` via `rescan-vex-file` (passed to Trivy via `--vex`).

## Troubleshooting

### Startup failure, no checks

GitHub validates the permissions a caller grants before starting any job or
evaluating its `if`. When a called workflow needs a permission the caller did
not grant, the run fails at startup with a message such as:

> `is requesting id-token: write, but is only allowed id-token: none`

This is a `startup_failure`, not a failed check: GitHub creates no check run,
so the required `ci / CI green` context never appears. A merge watcher looking
only for failing checks will see nothing. The caller job must grant the union
of permissions declared by the called workflow's jobs:

- `python-ci.yml`: `contents: read` and `id-token: write`. Keep the OIDC grant
  even when `codecov: false`: the `coverage` job's permission declaration is
  static, so disabling that job cannot remove its grant.
- `tofu-ci.yml`: `contents: read` and `id-token: write` for the plan job.
- `container-release.yml`: `contents: read`, `packages: write`,
  `id-token: write`, `attestations: write` and `security-events: write`.
- `bash-ci.yml`: `contents: read`; it needs no `id-token` grant.

## Lessons learned the hard way

Each of these cost at least an afternoon. They are here so they cost you
nothing.

- **A tag's SHA is not a commit's SHA.** `git ls-remote --tags` lists an
  annotated tag twice; the `^{}` line is the commit. Pin that one. GitHub
  resolves a tag object in `uses:`, Dependabot does not.
- **harden-runner's allow-list is one space-separated line.** A YAML literal
  block (`|`) keeps the newlines, the agent matches nothing and blocks
  everything, including PyPI. Use a folded block (`>`) or one line. Wildcards
  (`*.example.com`) are not supported and invalidate the whole list. A test
  now holds the defaults to one sorted line of `host:port`.
- **GitHub's immutable OIDC subject is on by default in newer repositories.**
  A repository created from mid-2026 sends
  `repo:OWNER@<owner-id>/REPO@<repo-id>:ref:...` as the token's `sub`, and a
  Doppler identity listing only `repo:OWNER/REPO:ref:...` rejects it with
  `claim "sub" does not match identity auth config`. Eight repositories were
  failing every Doppler fetch this way on 2026-10-03, three of them from their
  first run with Snyk on. The identities now list both forms; the setup steps
  say to. The audit cannot see Doppler's side, so a new repository's first
  push to main is the check.
- **The Actions allow-list needs the subdirectory forms too.** `snyk/actions@*`
  does not cover `snyk/actions/setup`; `github/codeql-action@*` does not cover
  `github/codeql-action/init`. And a composite action's own `uses:` lines
  count: `aquasecurity/trivy-action` calls `aquasecurity/setup-trivy`, and
  without that entry every release job failed at start with no annotation to
  say why. Read an action's `action.yml` for nested `uses:` before listing it.
- **Snyk's pip resolver refuses a universal lock.** It reads the requirements
  file itself and exits 2 with "Missing required packages" when any line names
  a package that is not installed, and a `uv pip compile --universal` lock
  always has such lines: pins under markers for other Pythons and platforms,
  which pip skips with "Ignoring X: markers ... don't match". Extras
  (`package[aws,vault]>=0.2`) trip the same check. `--skip-unresolved=true`
  is Snyk's documented answer and changed nothing, measured on four
  repositories on 2026-10-03 and reproduced with the CLI. The workflow now
  scans a `pip freeze` of the environment the lock installed, written over
  the lock in the checkout so the SARIF names a file the repository has; a
  path outside the checkout comes out absolute in the SARIF. The error only
  surfaces when every manifest fails: a repository with a second, resolvable
  manifest beside the lock passed with the message buried in its log.
- **Trivy's setuptools finding may be pip's, not yours.** pip vendors its own
  copies of setuptools and msgpack under `pip/_vendor`, so upgrading
  setuptools in the image clears nothing. `pip uninstall -y pip` as the last
  build step does, and a runtime image has no use for pip anyway.
- **A required review count of one is a required admin override** when one
  person holds write. Set it to zero and let the required check do the
  gating.
- **Dismiss-stale plus Dependabot rebases means re-approving every bump.**
  With the count at zero that is moot; with it at one, every rebase from a
  merged sibling bump dismissed the approval.
- **Codecov needs no token on a public repository.** `use_oidc: true` and the
  job's own identity is enough. The token that used to live in every
  repository that uploads was one more thing to rotate for nothing.
- **A deleted code-scanning configuration leaves its analyses in the API.**
  GitHub records the deletion as one empty analysis in that category; the old
  ones stay listed and look alive. The pull-request check summary is the
  truth: "1 configuration not found" means the deletion has not happened.
- **The first block-mode run may log IPs, not names.** harden-runner's audit
  summary showed Snyk's hosts as addresses only, so that list came from
  Snyk's documentation and was confirmed by a clean run, not measured first.
- **Fetch the tags before you cut one.** See [Releasing](#releasing-a-version-of-this-repository).
- **Every value in a Doppler config is exported.** A CI config that shares an
  environment with runtime secrets makes every runtime secret a CI secret in
  every job. Separate project, separate config, and only the names the
  pipelines read.

## Developing

```sh
pip install -r requirements-dev.txt
pytest
ruff check tests/ scripts/ fixture/ && ruff format --check tests/ fixture/
actionlint          # https://github.com/rhysd/actionlint
zizmor --offline .  # https://docs.zizmor.sh
python scripts/audit_baseline.py   # needs a token with admin read on the repositories
```

The tests are the contract, one file per thing they hold still:

| File | Holds |
|---|---|
| `tests/test_parallel_ci.py` | `parallel-ci.yml`: the planning script run over ordinary and hostile inputs (the path rules fail closed on a push, a missing or empty diff, an unmatched path, an odd byte in a name; every invalid `jobs`, `areas`, path, artifact name, retention and pin file is refused with a passing twin), the `changes` step run under bash in a real repository with a real merge commit (a rename out of a code path counts as code), the build and check steps run under bash (a setup that exits early cannot pass, PATH changes stay in the step), and the YAML: no `continue-on-error`, no expression in a `run:`, nothing written to `$GITHUB_PATH` or `$GITHUB_ENV`, a one-day artifact named with the run attempt, caches off in audit and keyed on pins |
| `tests/test_action_manifests.py` | Every expression in every `.github/actions/*/action.yml` uses a context that location can see (none over `needs`, `jobs` or `secrets`, none in a description); the checker is refused on the v1.32.0 `ci-gate` manifest |
| `tests/test_ci_gate.py` | `scripts/parallel_ci_gate.py` and the gates of `parallel-ci.yml` and `ci-gate.yml`: success only for `success`, a skip only when named, red on failure, cancellation, an unknown result, no jobs, unreadable input or a deliberate skip that names no job; the inlined copies are byte for byte the script |
| `tests/test_workflows.py` | SHA pins with version comments; no reference to this repository by branch; no `pull_request_target`; the write-permission allow-list; per-job permissions and timeouts; harden-runner first in every job; `persist-credentials: false` on every checkout; no untrusted interpolation; the inlined Doppler script identical to the composite action and gated on the decide step; no OIDC token on a job a pull request can run, and none on the test job; every input declared, defaulted, used and documented here; `CI green` needing every other job; signing and attestation only after a push; no Actions cache on a publishing build; the allow-list defaults one sorted line; every reusable workflow run against the fixture from this repository at the pull request's ref, never publishing |
| `tests/test_doppler_gate.py` | The decide script, run under bash for the push, schedule, dispatch, pull request and non-PR events and the ref shapes listed there: trusted refs fetch, untrusted refs get a notice and never fail, a fork's `pull_request` never fetches (`pull_request_target` with the gate off is pinned as it is), a refused tag fails a job that asked for a secret, the Service Token path is gated the same way |
| `tests/test_audit_baseline.py` | The audit, fed a passing repository and a broken one per criterion; a 403 comes back UNKNOWN, never PASS; exit codes tell FAIL from UNKNOWN |
| `tests/test_audit_baseline_enumeration.py` | Live multi-owner repository enumeration (users and organizations), fork/archived/empty filtering, deterministic diff against `baseline/repos.txt`, `--static-list` mode, bounded pagination, Link-header validation, and redirect refusal |
| `tests/test_security_policy.py` | The shared SECURITY.md template's reporting, support, scope and response terms, and the baseline's copy-and-fill instructions |
| `tests/test_docs_hygiene.py` | Docs hygiene (#124): `SECURITY.md` release support policy and versioning-policy link, `README.md` live CI / Security / OpenSSF Scorecard badges (without a fake Best Practices badge ID), `.lychee.toml` bounds and TLS settings, and `.github/workflows/link-check.yml` security, pinning, ShellCheck, and stubbed install/check execution |
| `tests/test_risk_register.py` | The register's shape, its dates, no duplicate advisory, every repository named is in the baseline list, and no entry has expired |
| `tests/test_dast.py` | `dast.yml`'s contract, its steps run under bash (refusals, a service that blocks, detaches, dies or never answers; the `fail-on` threshold and the SARIF against canned ZAP reports; the scan step against a fake `docker`, so each `scan-type` is shown to run its ZAP script with its flags), and, in the `dast-live` CI job, the real ZAP image against `fixture/dast/server.py`: the baseline with and without its headers, the full scan against a page that reflects its query and one that escapes it, the api scan against its OpenAPI definition, the anonymous and the signed-in full scan against the login fixture |
| `tests/test_fuzz.py` | `python-fuzz.yml`'s inputs and pin, and its run step executed under bash against tiny targets: a missing directory, no match, a passing target, a crashing one and a hanging one (which must fail the step and leave its `timeout-*` input) |
| `tests/test_fuzz_corpus.py` | PR-unwritable release-asset corpus persistence in `python-fuzz.yml` (#120): zero Actions cache and zero `--clobber`, least-privilege `fuzz` (`contents: read`) vs checkout-free `persist-corpus` (`contents: write`, fixed GitHub-only egress, bounded compare-and-recheck union without `concurrency:` queue cancellation), exact case-sensitive default-branch trust enforcement (rejecting `pull_request` and case-mismatched refs), SemVer tag and non-prerelease refusal, strict POSIX USTAR-only streaming validation (rejecting PAX headers, GNU long-name headers, symlinks, traversal, content-hash mismatches, and oversized decompressed streams while supporting zero-byte seeds), fair-share round-robin bounding, per-target merge carry-forward, retention grace pruning, `shellcheck -s bash`, and `zizmor` pedantic gate checks |
| `tests/test_python_support.py` | `.github/python-support.json` is the one list of supported CPython versions with their security-support end dates; `python-ci.yml`'s default matrix, `scripts/new-repo.sh`'s fallback and the README row equal it; every `python-version` input default is a listed version; no listed version is past its end date (the clock is a parameter, so the tests name the date); the tool-lock newest minor and oldest floors come from it, and no expired grace entry is allowed |
| `tests/test_tool_locks.py` | No `run:` step of any workflow or composite action runs a `pip install` without `--require-hashes`; `security.yml` carries `.github/requirements/*.txt` verbatim; every lock line has a hash; the Snyk install step, run under bash with a recording `pip`, installs a hashed lock under `--require-hashes` and refuses an unhashed one without calling pip |
| `tests/test_advanced_security.py` | `advanced-security`: the validation job runs under bash against 26 invalid values (case variants, empty, whitespace, unicode lookalikes, substitution strings), each failing with a clear error and nothing executed; it always runs and has no checkout; no job has `needs`, so the scans always run; the job conditions skip only on `false` (every other value, invalid ones included, runs the scans and fails the check); the SARIF uploads are gated, the scans are not; the summary note runs for real; job count is pinned |
| `tests/test_security_caller_gate.py` | The security caller example ends in a `gate` job over `ci-gate.yml` (`if: always()`, no token); a failed, cancelled or skipped scan is a red gate; the audit derives `gate / CI green` from a `ci-gate.yml` call and nothing from `security.yml` alone |
| `tests/test_security_jobs.py` | The Semgrep job's defaults and its content-driven config; the gitleaks job as a pinned binary: no licence, no Doppler, no `id-token`, the sha256 checked before extraction, the `gitleaks-scope` input (`tests/test_gitleaks_scope.py`: a decision table over event and input, fail closed on any other value, no expression in `run:`), SARIF under category `gitleaks`, and a canary step that plants an AWS-shaped key in a scratch repository and requires exit 1 before the real scan runs (the test also fetches the pinned release, checks the hash, and runs that canary for real; it skips only when offline) |
| `tests/test_pre_commit_hook.py` | `.githooks/pre-commit` pins the same gitleaks version and sha256 as `security.yml`; run in a scratch repository it refuses a planted AWS-shaped key naming the rule and file but not the secret, passes a clean commit, honours `.gitleaks.toml`, refuses on a broken config or a download that is not the pinned release, and warns and allows offline (the cases that need the binary download it through the hook and skip when offline); `new-repo.sh` writes it byte for byte, executable, and adds the `core.hooksPath` line to a README's Developing section once |
| `tests/test_wiki.py` | Every reusable workflow has a page and its generated table follows the YAML; regenerating is a no-op and `--check` catches a stale tree; every link resolves and every cited test exists; every workflow, script, composite action, audit check, test file and baseline file is mentioned somewhere in the wiki; `wiki.yml` is the self-call it should be |
| `tests/test_fixture.py` | Every fixture requirement carries a hash, every direct dependency is in the lock, the fixture image runs as a non-root user |

Break any one of those and CI names the fix.

The tests are structural. What runs the workflows is `fixture/`: a Python
project small enough to be obviously correct, with one of everything a job
needs, that this repository's own `ci.yml` puts through `python-ci.yml` and
`python-docker-release.yml` (`push: false`) at the pull request's ref, while
`security-self.yml` does the same for `security.yml`. A change to a reusable
workflow therefore runs against a real project here before any caller pins
it, and `CI green` needs those runs. `fixture/README.md` says how to
regenerate its hash-pinned `requirements.txt`.

Adding a repository: `scripts/new-repo.sh OWNER/NAME`. It reads the
repository (Python, shell, OpenTofu `*.tf`, Arduino `*.ino`, Hugo `hugo.toml`,
tool configuration, Dockerfile, test runner, the workflows already there; pass
`--language` / `--lang` to force a language), writes the caller files from
what it found with one CI job per language, replaces the old CI workflows and
lists them (along with their `run` commands) in the pull request it opens,
applies every setting in BASELINE.md, and prints the follow-up command to add
the repository to `baseline/repos.txt` without leaving uncommitted edits in the
checkout. Doppler is left out unless requested (`--doppler` /
`--doppler-identity`), required (`pages-deploy`), or detected in the
repository; when used, it prints the dashboard steps and takes the UUID back
through `--doppler-identity`.
`--dry-run --out DIR` shows the files and the settings without touching
anything. Then run the audit until it is clean. A repository not in the list
is not covered.

## The weekly audit

`.github/workflows/audit.yml` runs on Monday at 07:00 UTC and on demand
(Actions, Audit, Run workflow). It has two jobs.

**`audit`** runs `scripts/audit_baseline.py` with live repository enumeration
over every non-fork, non-archived, non-empty repository across both configured
owners (`ChiefGyk3D` and `Renegade-Penguin`), logs the deterministic diff
against `baseline/repos.txt` (showing repositories missing from `repos.txt` and
listed repositories absent from live enumeration), and puts the report in the
job summary. Use `--static-list` locally to audit only `baseline/repos.txt`.
The job is red on any FAIL and on any UNKNOWN: a check the token could not make
(including failed or truncated repository enumeration) is not a pass.
The credential is a **GitHub App**, never a personal access token. The App's
private key, `AUDIT_APP_PRIVATE_KEY`, is fetched from Doppler over the job's
OIDC identity, and `actions/create-github-app-token` trades it for one
installation token per owner in `baseline/repos.txt`: one for the user account
(`ChiefGyk3D`) and one for the organization (`Renegade-Penguin`). Each lives an
hour, is revoked when the job ends, and shows the App in the audit log. An
installation belongs to one account, which is why there are two tokens; the
script reads each repository with its owner's token (`--owner-token
OWNER=ENVVAR`) and an owner with none is `UNKNOWN`, never read with another's.
When a repository's owner is an organization, the organization is audited once
as well (the `org-*` checks in [`BASELINE.md`](BASELINE.md), "Organizations").
The key lives in a **separate Doppler project**, `audit`, config `prd`, holding
that one secret, and not in the shared `ci` project: the App can read the
settings of every repository, and the `ci` config is read by every caller's
pipeline. The App is not the project-sync App; each holds only what its job
needs. The job runs only from `main` or the schedule, and the identity is
scoped to that ref alone. harden-runner is in `block` mode with five hosts:
`api.doppler.com`, `api.github.com`, `files.pythonhosted.org`, `github.com` and
`pypi.org`.

**`register-issues`** holds no token but the workflow's own `GITHUB_TOKEN`
(`issues: write`, this repository only). It runs
`python scripts/audit_baseline.py --expiring 21`, which prints one
tab-separated line per [risk-register](#risk-register) entry whose `review_by`
is within 21 days or past, and opens one issue per entry titled
`Risk register: <id> expires <date>`. An open issue for the same `<id>` is
reused, and its title is edited when the date has moved, so a renewal never
opens a second issue. Close the issue when the entry is renewed or removed.

### Setup (the owner's, in the dashboards)

Nothing in the repository can do these; until they are done the `audit` job
fails at the Doppler step, which is the right answer to "the audit could not
run".

1. **GitHub:** create a GitHub App (Settings, Developer settings, GitHub
   Apps) for the audit: no webhook, "Where can this GitHub App be installed?"
   set to **Any account** (an App owned by one account can be installed on
   another, here the organization, only with that setting; it is not listed
   anywhere), and **only** these read-only permissions, which are exactly what
   the script's API calls need (each endpoint was matched to its permission in
   GitHub's published endpoint table):
   - Repository **Administration: read**: branch protection, the Actions
     permission endpoints (`actions/permissions`, `/workflow`,
     `/fork-pr-contributor-approval`, `/selected-actions`), and the
     `security_and_analysis` block of the repository itself
   - Repository **Contents: read**: the workflow files, `dependabot.yml` and
     the lock files it reads
   - Repository **Secrets: read** lets `repository-secrets` check the count
     returned by `GET /repos/{owner}/{repo}/actions/secrets`. The report
     omits secret names and values.
   - Repository **Dependabot alerts: read** lets `open-alerts` check the age of
     open Dependabot alerts (`GET /repos/{owner}/{repo}/dependabot/alerts?state=open`)
     against `baseline/severity-policy.yaml`. The report prints counts only.
   - Repository **Code scanning alerts: read** lets `open-alerts` check the age
     of open code-scanning alerts (`GET /repos/{owner}/{repo}/code-scanning/alerts?state=open`)
     against `baseline/severity-policy.yaml`. The report prints counts only.
   - Repository **Variables: read**: `DOPPLER_IDENTITY_ID` on each repository
   - Repository **Metadata: read** (always granted): the repository,
     collaborators, rulesets and private vulnerability reporting
   - Organization **Administration: read**: `GET /orgs/{org}` (two-factor
     requirement and new-repository defaults) and the organization's Actions
     policy endpoints
   - Organization **Members: read**: the organization's owners
     (`/orgs/{org}/members?role=admin`)

   The App needs no write permissions or Actions permission. Generate a private key (a `.pem`) and note the App's **Client ID**.
2. **GitHub:** install the App on the user account `ChiefGyk3D` (only the
   repository permissions apply there) and on the organization
   `Renegade-Penguin` (approve the organization permissions), choosing
   "All repositories" on both accounts so live enumeration covers every
   non-fork, non-archived, non-empty repository automatically. If an
   installation is limited to selected repositories, public repositories
   outside the selection still surface in the diff and report `UNKNOWN` on
   protected settings until included.
3. **Doppler:** create the project `audit` with the config `prd` and add the
   secret `AUDIT_APP_PRIVATE_KEY` (the whole `.pem`, in the dashboard).
   Delete `AUDIT_GITHUB_TOKEN` there if it exists and revoke the old
   fine-grained token.
4. **Doppler:** create the service account `gha-audit` with read access to
   that project only, and an OIDC identity on it whose subjects are
   `repo:ChiefGyk3D/git-your-ship-together:ref:refs/heads/main` and
   `repo:ChiefGyk3D@19499446/git-your-ship-together@1379819453:ref:refs/heads/main`
   (this repository sends the immutable form; see "Doppler setup").
5. **GitHub:** set two repository variables on this repository:
   `AUDIT_DOPPLER_IDENTITY_ID` to that identity's UUID and
   `AUDIT_APP_CLIENT_ID` to the App's Client ID (an identifier, not a secret;
   the workflow passes it as `client-id`, the input that replaces the
   deprecated `app-id`).

The two mint steps are exempt from zizmor's `github-app` audit in
`.github/zizmor.yml`, for stated reasons:
`actions/create-github-app-token` v3.2.0 has no `permission-*` input for the
repository Variables permission, so narrowing would turn the `doppler-identity`
check UNKNOWN, and the App's own read-only permissions are the bound instead;
and the `repositories` input is not set because the weekly audit
auto-enumerates every non-fork, non-archived, non-empty repository across both
owners at run time (step 2). A third owner in
`baseline/repos.txt` needs a third mint step, `--owner`, and `--owner-token`;
`tests/test_audit_workflow.py` fails until it has them.

### Reading a red run

Open the job summary. Each repository lists its checks as `PASS`, `FAIL` or
`UNKNOWN` with a one-line reason, and the last line counts them. A `FAIL`
names the setting that drifted; fix it in the repository (see
[`BASELINE.md`](BASELINE.md) for what each check wants), or, if the baseline
was wrong, change the baseline in the same pull request that changes the
check. `UNKNOWN` is a check the token could not make, almost always a missing App
permission or an installation that does not include the repository (a 403 or
404 in the reason, and for an organization check the permission it needed):
fix the App, not the check. A run that fails before the report, at the Doppler step, is a
setup problem; the notice above it says which input was missing. Run the
same thing by hand with `python scripts/audit_baseline.py` and your own
`gh auth login`.

## Licence

Apache-2.0. See `LICENSE` and `NOTICE`.
