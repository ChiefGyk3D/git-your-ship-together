# Which workflow do I need?

Every reusable workflow at a glance. Use this page to decide *which* to call. Each
workflow's own page explains how it works and carries its inputs table, generated from
the workflow's YAML so it cannot drift; the README is the authority.

## Which one do I need?

| My repository has... | Call | Page |
|---|---|---|
| Python code | `python-ci.yml` | [python-ci](Workflow-python-ci.md) |
| Shell scripts (almost every repo does) | `bash-ci.yml` | [bash-ci](Workflow-bash-ci.md) |
| OpenTofu / Terraform | `tofu-ci.yml` | [tofu-ci](Workflow-tofu-ci.md) |
| Arduino / ESP32 firmware | `arduino-ci.yml` | [arduino-ci](Workflow-arduino-ci.md) |
| Node.js code (`node --test` matrix) | `node-ci.yml` | [node-ci](Workflow-node-ci.md) |
| Atheris fuzz targets (or wants Scorecard's Fuzzing credit) | `python-fuzz.yml` | [python-fuzz](Workflow-python-fuzz.md) |
| A Dockerfile to publish (with hadolint, non-root, Trivy with opt-in OpenVEX, and opt-in runtime and reproducible-build hardening probes) | `container-release.yml` | [container-release](Workflow-container-release.md) |
| A published image you want checked from outside (with opt-in Trivy rescan and OpenVEX) | `verify-published.yml` | [verify-published](Workflow-verify-published.md) |
| A package for PyPI | `python-package-release.yml` | [python-package-release](Workflow-python-package-release.md) |
| Files to publish (`.deb`, firmware, bundles) | `artifact-release.yml` | [artifact-release](Workflow-artifact-release.md) |
| Anything (security scanning) | `security.yml` | [security](Workflow-security.md) |
| Config files, notes, or dotfiles (no language build) | Starter caller: `security.yml` + `ci-gate.yml` | [`examples/config-notes-dotfiles-caller.yml`](../../examples/config-notes-dotfiles-caller.yml) ([security](Workflow-security.md), [ci-gate](Workflow-ci-gate.md)) |
| A service that serves HTTP (a dashboard, an API; passive, active, by API definition or signed in) | `dast.yml` | [dast](Workflow-dast.md) |
| Dependabot | `dependabot-auto-merge.yml` | [dependabot-auto-merge](Workflow-dependabot-auto-merge.md) |
| A GitHub Projects v2 board (organization) | `project-sync.yml` | [project-sync](Workflow-project-sync.md) |
| A static docs site | `docs-pages.yml` | [docs-pages](Workflow-docs-pages.md) |
| A static site on Cloudflare Pages (build, deploy with a pinned wrangler, verify) | `pages-deploy.yml` | [pages-deploy](Workflow-pages-deploy.md) |
| A wiki generated from docs | `wiki-publish.yml` | [wiki-publish](Workflow-wiki-publish.md) |
| An AI component whose threat model must stay current | `threat-model.yml` | [threat-model](Workflow-threat-model.md) |
| A scheduled or on-demand deep-dive audit by Lory (not a per-PR gate) | `lory-audit.yml` | [lory-audit](Workflow-lory-audit.md) |
| A long single CI job that should run its build once and its checks side by side | `parallel-ci.yml` | [parallel-ci](Workflow-parallel-ci.md) |
| One `CI green` over several workflows side by side | `ci-gate.yml` | [ci-gate](Workflow-ci-gate.md) |
| A vendored file whose upstream moves, checked against the source too (opt-in) | `token-drift.yml` | [token-drift](Workflow-token-drift.md) |
| TypeScript type-check of a Node project with a lockfile (opt-in) | `node-typecheck.yml` | [node-typecheck](Workflow-node-typecheck.md) |
| Markdown linting with a pinned single binary and annotations (opt-in) | `markdown-lint.yml` | [markdown-lint](Workflow-markdown-lint.md) |
| A file vendored from another repository that must not drift (opt-in) | `vendored-drift.yml` | [vendored-drift](Workflow-vendored-drift.md) |
| An upstream repository's releases pinned by commit SHA, held for days, then a pull request (opt-in) | `upstream-sync.yml` | [upstream-sync](Workflow-upstream-sync.md) |
| A `# vX.Y.Z` pin comment that must match the pinned SHA (opt-in) | `pin-comments.yml` | [pin-comments](Workflow-pin-comments.md) |
| A report of SHA-pinned actions whose `# vX.Y.Z` comment is behind the latest release (opt-in, advisory by default) | `stale-actions.yml` | [stale-actions](Workflow-stale-actions.md) |
| A Dockerfile whose base image is pinned by digest and should be rechecked on a schedule (opt-in) | `base-image-digest.yml` | [base-image-digest](Workflow-base-image-digest.md) |
| Pins of these workflows kept current by a pin-only pull request on a schedule (opt-in, needs a GitHub App) | `repin.yml` | [repin](Workflow-repin.md) |
| Agent skills or MCP tool, prompt and resource definitions (optional, advisory static scan) | `agent-scan.yml` | [agent-scan](Workflow-agent-scan.md) |

Not a workflow, but a tool: to wait for a commit's CI and merge exactly that commit, use the `wait-ci` action or script ([wait-ci](Action-wait-ci.md)). To move a repository to the newest GYST release, use `scripts/repin.sh` ([repin](Script-repin.md)).

A repository with several languages calls **one CI workflow per language**, each
from its own caller job, and requires every gate. See
[Getting started](Getting-started.md).

## At a glance

| Workflow | Holds a write token? | Needs Doppler? | Runs on a PR? | Publishes? |
|---|---|---|---|---|
| `python-ci.yml` | No (the `coverage` job has `id-token`, off PRs) | Optional (Codecov uses OIDC directly) | Yes | No |
| `bash-ci.yml` | No | No | Yes | No |
| `tofu-ci.yml` | `plan` job has `id-token`, default branch only | For the plan's credentials | Yes (no plan) | No, nothing applies |
| `arduino-ci.yml` | No | No | Yes | No (binaries kept as an artifact) |
| `node-ci.yml` | No | No | Yes | No |
| `python-fuzz.yml` | `contents: write` on `persist-corpus` only (default branch only, no checkout); `fuzz` holds `contents: read` | No | Yes (read-only corpus seed) | Rolling fuzz corpus prerelease asset (off PRs) |
| `container-release.yml` | Yes, after a push only | Docker Hub credentials, if used | Builds and scans only | GHCR (and Docker Hub) |
| `verify-published.yml` | No (`packages: read`; the rescan adds nothing) | No | n/a (scheduled) | No |
| `token-drift.yml` | No | No | Yes | No |
| `node-typecheck.yml` | No | No | Yes | No |
| `markdown-lint.yml` | No (`contents: read` only) | No | Yes | No |
| `vendored-drift.yml` | No | No | Yes | No |
| `upstream-sync.yml` | Yes (`contents` and `pull-requests: write`; the build command's step holds no token) | No | No (scheduled) | No, opens a pull request and never merges |
| `repin.yml` | Only for that fetch (`id-token: write`; the job token is `contents: read`; a GitHub App token does the writes) | The App private key, fetched from the secret store over OIDC (`doppler-project`, `doppler-config`, `doppler-identity-id`) | Reports only | No, opens a pull request and never merges |
| `pin-comments.yml` | No (`contents: read` only) | No | Yes | No |
| `stale-actions.yml` | No (`contents: read` only) | No | Yes (or scheduled) | No |
| `parallel-ci.yml` | No (`contents: read` only) | No | Yes | No |
| `ci-gate.yml` | No | No | Yes | No |
| `base-image-digest.yml` | No (`contents: read` only) | No | n/a (scheduled) | No |
| `python-package-release.yml` | Yes, the release job only (your own `publish-pypi` job holds `id-token` for PyPI) | No (Trusted Publishing) | Builds and checks only | GitHub release; PyPI from your job |
| `artifact-release.yml` | Yes, publish job only | No | Builds and checks only | GitHub release |
| `security.yml` | `security-events`, plus `id-token` for Snyk and Scorecard | For `SNYK_TOKEN` | Yes (no Snyk, no secrets) | SARIF to the Security tab |
| `dast.yml` | `security-events` on the upload job only; the job that runs your service holds `contents: read` | No | Yes (not the upload, from a fork) | SARIF to the Security tab |
| `dependabot-auto-merge.yml` | `contents`/`pull-requests` write (plus optional App token for `.github/workflows/`); checks nothing out | No (`AUTO_MERGE_APP_PRIVATE_KEY` is an optional Dependabot secret) | Dependabot PRs | Merges |
| `project-sync.yml` | App token via Doppler; checks nothing out | Yes (the App's key) | `pull_request_target` | Board updates |
| `docs-pages.yml` | `pages`/`id-token` on the deploy job only | No | Builds only | GitHub Pages |
| `pages-deploy.yml` | `id-token` on the deploy job only; the build job holds `contents: read` | Yes (the Cloudflare token and account id, over OIDC, read by one step) | Builds only | Cloudflare Pages |
| `wiki-publish.yml` | `contents: write` on the publish job only | No | Generates only | The wiki |
| `threat-model.yml` | No (`contents: read`) | No | Yes | No |
| `lory-audit.yml` | No (`contents: read`; one vendor token in one step) | No (`LORY_PIPELINE_TOKEN` is a repository secret) | No (monthly and on demand) | No |
| `agent-scan.yml` | `security-events` on the two upload jobs only; the scan jobs hold `contents: read` | No | Yes (not the upload, from a fork) | SARIF to the Security tab |

(The README's input tables are authoritative for defaults; this table is the
shape, not the contract.)

## Common building blocks

Every workflow shares these inputs (exact defaults vary slightly by workflow; read
the README table):

| Input | What it does |
|---|---|
| `egress-policy` | `audit` logs outbound connections; `block` refuses anything off the list |
| `allowed-endpoints` | The measured allow-list for `block`: one line of space-separated `host:port` |
| `extra-allowed-endpoints` | Hosts only *your* repository reaches, appended to the list |
| `timeout-minutes` | Per-job timeout |
| `doppler-project`, `doppler-config`, `doppler-identity-id` | Secret fetch (where the workflow fetches any) |
| `doppler-trusted-refs-only` | Fetch only on trusted refs (default `true`; leave it) |
| `workflow-lint` / `zizmor-persona` | Lint the caller's own workflow files |

## The old name

`python-docker-release.yml` is the old name of `container-release.yml`. It is a thin
caller that forwards every input, the secret and the outputs, held identical by a
test, so existing pins keep working. The one exception is `egress-policy`: it stays on
`audit` on the legacy wrapper, while `container-release.yml` defaults to `block`. New
callers use `container-release.yml`.
