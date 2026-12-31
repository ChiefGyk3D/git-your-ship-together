# Repository map

## What a push goes through

```
 project repo (a "caller")                 this repo (the shared pipelines)
┌─────────────────────────┐              ┌──────────────────────────────────┐
│ .github/workflows/      │   uses: @sha │ python-ci.yml / bash-ci.yml /    │
│   ci.yml        ────────┼─────────────▶│ tofu-ci.yml / arduino-ci.yml     │
│   release.yml   ────────┼─────────────▶│ container-release.yml / ...      │
│   security.yml  ────────┼─────────────▶│ security.yml                     │
│   auto-merge.yml ───────┼─────────────▶│ dependabot-auto-merge.yml        │
└─────────────────────────┘              └───────────────┬──────────────────┘
        only says what is                                │ on a trusted ref only
        specific to the project                          ▼
                                          Doppler (OIDC) ── CI credentials
```

For a push or pull request to a calling repository:

1. A **CI workflow per language** runs (`python-ci.yml`, `bash-ci.yml`,
   `tofu-ci.yml`, `arduino-ci.yml`). Each ends in a `CI green` gate.
2. The **security workflow** runs CodeQL, gitleaks, the dependency audit,
   dependency review, Semgrep, and optionally Snyk and Scorecard.
3. The **release workflow** builds, tests and scans, then, only after a push to
   the default branch or a tag, publishes, signs and attests.
4. A separate watcher handles Dependabot's own pull requests.

Branch protection requires only the `CI green` gate(s), so adding a job to a
workflow never leaves it unrequired.

## The shape of every workflow

Every reusable workflow follows the same pattern, which is what makes the
[tests](Testing-and-the-contract.md) possible:

- `permissions: contents: read` at the top, widened per job.
- Every job: a timeout, its own `permissions:` block, and
  [harden-runner](Egress-control.md) as the **first** step.
- Inputs for every command, passed to the shell through environment variables.
- `egress-policy` / `allowed-endpoints` / `extra-allowed-endpoints` inputs.
- Doppler credentials fetched only when the workflow genuinely needs them, and
  only on a trusted ref.
- Commands that run the **caller's code** live in a job with **no write token and
  no OIDC identity**. Publishing happens in a separate job that runs none of the
  caller's code.

That last point is the most important structural idea: *the job that runs
untrusted-ish code and the job that holds power are never the same job.* You will
see it in `python-ci.yml` (test vs coverage), `docs-pages.yml` (build vs deploy),
`wiki-publish.yml` (generate vs publish) and both release workflows (build vs
publish).

## Map of the repository

### Reusable workflows (`.github/workflows/`)

| File | Family | One line |
|---|---|---|
| `python-ci.yml` | [CI](Which-workflow-do-I-need.md) | Lint, type check, test matrix, coverage, smoke test, container build, `CI green` |
| `bash-ci.yml` | [CI](Which-workflow-do-I-need.md) | shellcheck, shfmt, tests, config lint, `CI green` |
| `tofu-ci.yml` | [CI](Which-workflow-do-I-need.md) | fmt, validate, tflint, Trivy config scan, opt-in `tofu test` and `opa test`, plan on default branch |
| `arduino-ci.yml` | [CI](Which-workflow-do-I-need.md) | Compile every sketch with pinned cores, host tests |
| `node-ci.yml` | [CI](Which-workflow-do-I-need.md) | `node --test` matrix across Node.js LTS versions, optional lint and type-check, workflow lint, `CI green` |
| `python-fuzz.yml` | [CI](Which-workflow-do-I-need.md) | Atheris fuzzing for a fixed time per target |
| `container-release.yml` | [Release](Which-workflow-do-I-need.md) | Build, test, scan, push multi-arch, sign, SBOM, provenance |
| `python-docker-release.yml` | [Release](Which-workflow-do-I-need.md) | Old name of the above; forwards everything |
| `verify-published.yml` | [Release](Which-workflow-do-I-need.md) | Verify a published image from outside |
| `parallel-ci.yml` | [CI](Workflow-parallel-ci.md) | One build, checks as parallel jobs sharing it, path rules that fail closed, `CI green` |
| `ci-gate.yml` | [CI](Workflow-ci-gate.md) | `CI green` over the jobs a caller hands it |
| `token-drift.yml` | [Automation](Which-workflow-do-I-need.md) | Fail when a vendored file no longer matches its pin, or (opt-in) the pin no longer matches the source repository's file |
| `node-typecheck.yml` | [Automation](Which-workflow-do-I-need.md) | `npm ci` with scripts off, then `tsc -p .` from one directory; fixed commands, fixed egress list |
| `pr-title-lint.yml` | [Automation](Workflow-pr-title-lint.md) | Fail a pull request whose title breaks the configured pattern or length limit |
| `require-linked-issue.yml` | [Automation](Workflow-require-linked-issue.md) | Fail a pull request that links no tracked issue in its title or body |
| `markdown-lint.yml` | [Automation](Workflow-markdown-lint.md) | Lint repository-relative Markdown files with a pinned, SHA-256-verified `rvben/rumdl` binary and GitHub Actions annotations |
| `vendored-drift.yml` | [Automation](Which-workflow-do-I-need.md) | Fail when a vendored file or its generated output no longer matches its lock |
| `upstream-sync.yml` | [Automation](Workflow-upstream-sync.md) | Scheduled: pin an upstream release by commit SHA, hold it N days from when this job first saw it (record on the `upstream-seen` branch), build, open a pull request |
| `repin.yml` | [Automation](Which-workflow-do-I-need.md) | Scheduled: open one pin-only pull request when a caller's GYST pins are behind the latest release ([repin](Workflow-repin.md)) |
| `pin-comments.yml` | [Automation](Which-workflow-do-I-need.md) | Fail when a `# vX.Y.Z` comment on a SHA-pinned `uses:` does not name the pinned commit |
| `stale-actions.yml` | [Automation](Which-workflow-do-I-need.md) | Report SHA-pinned third-party actions whose `# vX.Y.Z` comment is behind the latest GitHub release in the job summary (advisory by default) |
| `base-image-digest.yml` | [Release](Which-workflow-do-I-need.md) | Scheduled: fail when a pinned base-image digest has a fixable finding its tag's current digest fixes |
| `python-package-release.yml` | [Release](Which-workflow-do-I-need.md) | Build, check, publish to the GitHub release (PyPI via a direct pypa publish step in the caller's own job) |
| `artifact-release.yml` | [Release](Which-workflow-do-I-need.md) | Build any file, sign it, attach it to the release |
| `security.yml` | [Security](Workflow-security.md) | CodeQL, gitleaks, audit, dependency review, Semgrep, Snyk, Scorecard |
| `dast.yml` | [dast](Workflow-dast.md) | OWASP ZAP baseline, full (active) or api scan against a loopback service the caller starts, SARIF under `zap` |
| `dependabot-auto-merge.yml` | [Automation](Which-workflow-do-I-need.md) | Auto-merge Dependabot bumps up to a size |
| `project-sync.yml` | [Automation](Which-workflow-do-I-need.md) | Keep a GitHub Projects v2 board current |
| `docs-pages.yml` | [Automation](Which-workflow-do-I-need.md) | Build docs, deploy to GitHub Pages |
| `pages-deploy.yml` | [pages-deploy](Workflow-pages-deploy.md) | Build a static site, deploy it to Cloudflare Pages with a pinned wrangler and Doppler credentials, verify the live URL |
| `wiki-publish.yml` | [Automation](Which-workflow-do-I-need.md) | Replace a repository's wiki from a generated tree |
| `threat-model.yml` | [threat-model](Workflow-threat-model.md) | Validate an OWASP Threat Dragon model; on a pull request, require it to move with the AI surface |
| `lory-audit.yml` | [lory-audit](Workflow-lory-audit.md) | Scheduled or on-demand Lory deep-dive audit through its pipeline scan API; advisory by default, fails closed on a bad call |
| `agent-scan.yml` | [agent-scan](Workflow-agent-scan.md) | Optional, advisory static scans of agent skills and MCP tool, prompt and resource definitions (Cisco AI Defense scanners); SARIF under `agent-scan-skill` and `agent-scan-mcp` |

### This repository's own pipeline (not reusable)

| File | Purpose |
|---|---|
| `ci.yml` | actionlint, zizmor, the pytest contract, then every reusable workflow run against `fixture/` at the PR's ref |
| `security-self.yml` | `security.yml` run on this repository |
| `fixture-image.yml` | Publishes `ghcr.io/chiefgyk3d/gyst-fixture` (from `fixture/gyst-fixture/`) through `container-release.yml` on a manual run or a push to `main`; `fixture verify` and `fixture rescan` check it, pinned by digest |
| `dependabot-auto-merge-self.yml` | `dependabot-auto-merge.yml` run on this repository's own bumps |
| `audit.yml` | The weekly [baseline audit](Baseline-and-the-weekly-audit.md), risk-register issues, and credential rotation reminders |
| `fleet-status.yml` | Weekly and on demand: `scripts/fleet_status.py` writes one table to the job summary and a JSON artifact (GYST pins behind, local action pin lag against GYST's canonical pins, open alert counts by severity, default-branch protection and required checks, newest push result, stuck in-progress runs `>20m`, risk-register and security-exception expiry countdowns, and upstream pinned action releases). Counts only, `contents: read`, no secret; what the job token cannot read is `n/a` |
| `link-check.yml` | Weekly and on demand: runs a pinned, SHA-256-verified `lychee` binary (`v0.24.2`) with `.lychee.toml` over external HTTP/HTTPS links in `README.md`, `SECURITY.md`, and `docs/wiki/`; `contents: read`, no secret, `audit` egress by construction, never runs on pull requests |
| `wiki.yml` | Publishes this wiki from `main`; see [Maintaining this wiki](Maintaining-this-wiki.md) |
| `main-verify.yml` | After a push to `main`, every six hours and by hand: start `ci.yml` by `workflow_dispatch` when the head has no required check, fail when one is red or missing ([Verify main](Verify-main.md)) |
| `release.yml` | On a push of a `vMAJOR.MINOR.PATCH` tag: verify tag format, GitHub-verified annotated tag signature, reachability from `main`, `CI green` on the tagged commit, absence of an existing or draft release, and a non-empty `CHANGELOG.md` section, then create the GitHub Release from a separate checkout-free `publish` job |

### Everything else

| Path | What it is |
|---|---|
| `.github/actions/doppler-secrets/` | Composite action: fetch a Doppler config as masked env vars, or (`export: outputs`) as one masked JSON output, optionally narrowed by `names`. The source of the inlined copies of its decide step |
| `.github/actions/wait-ci/` | Composite action: pin a commit, wait for its required check and every other check on it, optionally squash-merge exactly that commit ([wait-ci](Action-wait-ci.md)). Wraps `scripts/wait-ci.sh` |
| `.github/actions/classify-changes/` | Composite action: `docs-only=true` only when every path a pull request changes is on the caller's docs-only list, read from the API ([Docs-only fast path](Docs-only-fast-path.md)). Wraps `scripts/classify_changes.py` |
| `.github/actions/ci-gate/` | Composite action: the body of a caller's `CI green`; a skip counts only for a named job when the classifier said docs only ([Docs-only fast path](Docs-only-fast-path.md)). Wraps `scripts/ci_gate.py` |
| `.github/actions/egress-policy-check/` | Composite action: fail unless every egress policy input is exactly `audit` or `block`. The source of the inlined copies that open every job |
| `examples/config-notes-dotfiles-caller.yml` | Minimal starter caller for config, notes, and dotfile repositories: calls `security.yml` (`codeql-languages: actions`, `pip-audit-requirements: ""`, `egress-policy: block`) and `ci-gate.yml` (`gate / CI green`) with top-level `permissions: {}` and no Doppler required |
| `examples/lory-audit-caller.yml` | Caller template for `lory-audit.yml`: a monthly cron plus `workflow_dispatch`, advisory, not a per-PR gate |
| `docs/security/exceptions/` | Dated, time-boxed security exceptions; EX-0001 is the westus2 harden-runner one |
| `.github/dependabot.yml` | Weekly action, pip (the repository root and `.github/requirements/`) and docker bumps with a seven-day cooldown |
| `.lychee.toml` | External link-checker configuration for `link-check.yml` (HTTPS/HTTP schemes, private-IP exclusion, TLS 1.2+, retry and concurrency bounds, auth-gated URL exclusions) |
| `BASELINE.md` | The settings every repository must meet, with the `gh api` command for each |
| `baseline/repos.txt` | Tracked repository inventory used for `risk-register.yaml`, default owner discovery, `--static-list`, and live-enumeration diffs |
| `baseline/selected-actions.json` | The Actions allow-list every repository sets |
| `baseline/risk-register.yaml` | Every advisory a pipeline ignores, with reason and expiry |
| `baseline/severity-policy.yaml` | Maximum age in days for open Dependabot and code-scanning alerts by severity, shared by `scripts/audit_baseline.py` (`open-alerts`) and SAFO |
| `baseline/ruff.toml` | Canonical shared Ruff baseline configuration (`py312`, `line-length = 100`, unified rules `E, F, B, I, UP, S, SIM, RUF`, test `S101` ignores), extended by `pyproject.toml` and vendored by callers via `vendored-drift.yml` and `python-ci.yml` (`ruff-config`) |
| `baseline/mypy.toml` | Canonical shared mypy baseline template (`python_version = "3.12"`, `check_untyped_defs`, `warn_redundant_casts`, `warn_unused_ignores`), vendored by callers via `vendored-drift.yml` or copied into `pyproject.toml` |
| `baseline/credential-schedule.yaml` | Non-secret rotation metadata for tracked credentials (store, project, owner, cadence, and due date) |
| `scripts/audit_baseline.py` | Reads repository settings from the API: PASS / FAIL / UNKNOWN ([Exit codes](Exit-codes.md)) |
| `scripts/audit_locks.py` | Audits every version in the fixture and tool locks, including pins for other Python versions and platforms |
| `scripts/credential_schedule.py` | Validates `baseline/credential-schedule.yaml` and opens or updates reminder issues for credentials due within the lookahead window |
| `scripts/fleet_status.py` | The fleet report `fleet-status.yml` runs: REST only, standard library only, counts only; also runnable locally with your own token |
| `.githooks/pre-commit` | The gitleaks hook on staged changes, same pin as `security.yml`; copied byte for byte by `new-repo.sh` |
| `.githooks/pre-commit` | The gitleaks hook on staged changes, same pin as `security.yml`; copied byte for byte by `new-repo.sh` |
| `scripts/new-repo.sh` | Adopt or start a repository: writes callers, opens the PR, applies settings |
| `scripts/repin.sh` | Re-pins a repository's GYST references to a release, pin-only, optionally as a pull request ([repin](Script-repin.md)) |
| `examples/dependabot-gyst.yml` | Dependabot template for a caller: a group for GYST references and the 7-day cooldown ([repin](Script-repin.md)) |
| `examples/dependabot-template.yml` | Dependabot template for any new repository: Actions, pip, docker, npm and gomod, each with a 7-day cooldown that the weekly audit reads ([baseline](Baseline-and-the-weekly-audit.md)) |
| `scripts/check-claude-gitlinks.sh` | Canonical stdlib bash check inlined byte for byte into `python-ci.yml`, `bash-ci.yml`, `tofu-ci.yml`, `node-ci.yml` and `arduino-ci.yml`: fails on any mode-160000 gitlink at or under `.claude/` and with `--require-ignore` fails when `.claude/worktrees/` is not ignored by a repository `.gitignore` (exit 2 outside a git checkout or on unreadable git state) |
| `scripts/wait-ci.sh` | The CI watcher: pinned head SHA, exit codes 0 to 6, optional pinned squash merge ([wait-ci](Action-wait-ci.md)) |
| `scripts/parallel_ci_plan.py` | The input validation and path rules `parallel-ci.yml` inlines byte for byte; also runnable locally |
| `scripts/parallel_ci_gate.py` | The gate rule `parallel-ci.yml` and `ci-gate.yml` inline byte for byte |
| `scripts/classify_changes.py`, `scripts/ci_gate.py` | The logic behind the `classify-changes` and `ci-gate` actions ([Docs-only fast path](Docs-only-fast-path.md)) |
| `scripts/verify_main.py` | The logic of `main-verify.yml` (assess, dispatch, confirm); stdlib only, run by the workflow from the checkout ([Verify main](Verify-main.md)) |
| `scripts/check_release_tag.py` | The verification and changelog extraction logic of `release.yml`: checks strict `vMAJOR.MINOR.PATCH` tag format, GitHub-verified annotated tag signature, branch reachability (pinned to `main` by `release.yml`, or the repository's default branch when `--branch` is omitted), `CI green` on the exact SHA, release absence, and non-empty `## vX.Y.Z (YYYY-MM-DD)` extraction from `CHANGELOG.md`; stdlib only |
| `scripts/check_token_drift.py` | The pin-and-source drift check `token-drift.yml` inlines byte for byte; also runnable locally |
| `scripts/check_pr_title.py` | The bounded pull request title check `pr-title-lint.yml` inlines byte for byte; also runnable locally |
| `scripts/check_linked_issue.py` | The bounded pull request issue-link check `require-linked-issue.yml` inlines byte for byte; also runnable locally |
| `scripts/run_markdown_lint.py` | The confined Markdown glob runner and annotation sanitizer `markdown-lint.yml` inlines byte for byte; also runnable locally |
| `scripts/changelog_fragments.py` | Shared stdlib-only changelog-fragment CLI (`validate`/`verify`, `check-pr`, `assemble`, `release`) for repositories wiring `fragment-check-command` in `python-ci.yml` or `bash-ci.yml` |
| `scripts/check_vendored_drift.py` | The drift check `vendored-drift.yml` inlines byte for byte; also runnable locally |
| `scripts/upstream_sync.py` | The release watcher, first-seen record and pin writer `upstream-sync.yml` inlines byte for byte; also runnable locally |
| `scripts/check_pin_comments.py` | The pin-comment check `pin-comments.yml` inlines byte for byte; also runnable locally |
| `scripts/stale_actions.py` | The stale-action report `stale-actions.yml` inlines byte for byte (REST only, stdlib only); also runnable locally |
| `scripts/base_image_digest.py` | The pin reader and report comparison `base-image-digest.yml` inlines byte for byte |
| `scripts/fetch-release.sh` | `fetch_release URL OUT SHA256`: the one release-asset download `bash-ci`, `tofu-ci`, `arduino-ci`, `security`, `container-release`, `python-package-release`, `base-image-digest`, `markdown-lint` and `verify-published` inline byte for byte: reuses a cached regular file only when its SHA-256 matches (removing tampered or non-regular entries first), at most 5 tries with backoff and jitter inside 170 s, the pinned SHA-256 mandatory and fatal, the job token sent to github.com only where a job already holds one |
| `scripts/trivy_sarif_summary.py` | The failed-scan diagnostic `container-release.yml` inlines byte for byte: rule id, path and count per hit and the totals by severity from the scan's SARIF (never the matched text); also runnable locally |
| `scripts/doppler-ci-set.sh` | Set one Doppler secret without the value touching a command line |
| `.github/requirements/` | `pip-audit` and `semgrep`: the one-line `.in` and the hash lock `security.yml` carries inline |
| `scripts/tool_locks.py` | Resolves those locks (`--relock`, enforcing a 7-day `--exclude-newer` cooldown by default; override with `--cooldown-days` or `--exclude-newer`) and copies them into their workflows; `--check` fails on a difference |
| `scripts/docmove.py` | Registry-driven documentation mover, ordered merger, Markdown link rewriter (leaving fenced, inline, and indented code untouched while handling two-line reference definitions and wiki-style links), literal-path rewriter, deterministic report writer, and lossless verifier; stdlib only |
| `scripts/splitcheck.py` | Lossless line-coverage verifier for split, moved, and merged Markdown documents (direct `--source`/`--out` or `--before`/`--after`, or registry-driven `--repo`/`--map`/`--ref` against git); ignores blank lines, provenance comments, and link-only edits outside code blocks; stdlib only |
| `scripts/gen_wiki.py` | Builds this wiki from `docs/wiki/` and renders each workflow's inputs table from its YAML |
| `scripts/wiki_build.py` | Generic stdlib-only hardened docs-to-wiki core builder (strict `wiki.toml` config with `as-is`/`capitalize`/`map` page-name rules, recursive source folders and linear-time exclude list, env-validated repo/ref/SHA URLs, descriptor-confined I/O, linear-time Markdown link rewriting, front-matter/H1 handling, atomic writes, and `--check` drift detection) |
| `fixture/` | The smallest project that exercises every job |
| `tests/` | The [contract](Testing-and-the-contract.md), as pytest |
| `docs/DESIGN.md`, `docs/ROADMAP.md` | The reasoning, and what is done and next |
| `docs/wiki/` | The source of this wiki |

## Where each kind of change lives

| I want to... | I touch |
|---|---|
| Fix a pipeline bug for every project | The reusable workflow here, then cut a tag; callers get a Dependabot PR |
| Add a scan step | `security.yml` (and its documented input) |
| Allow a new third-party action | The workflow, `baseline/selected-actions.json`, and a PUT to each repo (the point is that this is deliberate) |
| Ignore an advisory | `baseline/risk-register.yaml` first, then the caller |
| Change what repositories must do | `BASELINE.md` and `scripts/audit_baseline.py` together |
