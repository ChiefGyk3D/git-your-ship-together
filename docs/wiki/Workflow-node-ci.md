# node-ci

**What it does.** Runs a Node.js project's test suite (`node --test` by default) across a configurable Node.js LTS
version and runner matrix, runs optional lint and type-check jobs, lints the caller's own `.github/workflows`, and ends
in the standard `CI green` gate. It is read-only and holds no secret.

**Why it exists.** `node-typecheck.yml` is intentionally narrow: fixed `npm ci` + `tsc -p .` with a fixed allow-list for
a small TypeScript sub-module. A full Node.js repository needs a GYST counterpart to `python-ci.yml` and `bash-ci.yml`
that exercises `node --test` across LTS versions and feeds a single `CI green` check for branch protection.

## What it runs

1. **`test` matrix.** Expands `node-versions` (default `["22", "24"]`) and `runners` (default `["ubuntu-24.04"]`) with
   `fail-fast: false`. Each leg validates `working-directory` and `matrix.node-version`, checks out with
   `persist-credentials: false`, sets up Node with `package-manager-cache: false`, runs `install-command` when set, and
   runs `test-command` (`node --test` by default; empty fails closed).
2. **`lint` (optional).** Runs on `lint-node-version` when `lint-command` is non-empty, with optional
   `lint-install-command`.
3. **`typecheck` (optional).** Runs on `lint-node-version` when `typecheck-command` is non-empty, with optional
   `typecheck-install-command`.
4. **`workflow-lint` (default on).** Runs pinned `actionlint` and `zizmor` over `.github/workflows`.
5. **`ci-green` (`CI green`).** Needs every other job, holds `permissions: {}`, and fails unless `test` succeeded and
   every other job succeeded or was deliberately skipped because its input left it off.

## A minimal caller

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

Require `ci / CI green` in branch protection. Right after checkout, the always-required `test` job runs an inlined
byte-for-byte copy of `scripts/check-claude-gitlinks.sh` (`claude-gitlink-check: true` by default; set
`require-claude-worktrees-ignore: true` to also require `.claude/worktrees/` in a repository `.gitignore`).

<!-- inputs -->

## What it refuses to do

- It accepts no `egress-policy` or `egress-policy-secretless` value other than exact `audit` or `block`.
- It accepts no `working-directory` that is absolute, starts with `-`, has a `..` segment, contains newlines, uses
  characters outside letters, digits, `.`, `_`, `-` and `/`, traverses or is a symbolic link, or resolves outside the
  repository workspace.
- It refuses any runner that is not GitHub-hosted unless `allow-self-hosted: true` is set, and even then refuses fork
  pull requests, pull requests with an unnamed head repository, and events outside `push`, `schedule`,
  `workflow_dispatch`, `release` and same-repository `pull_request`.
- It accepts no Node version outside digits and dots (`22`, `24`, `22.23.5`).
- It refuses an empty or whitespace-only `test-command`, and `CI green` fails if `test` is skipped (for example from an
  empty `node-versions` or `runners` array) or if an enabled optional job is skipped.
- It interpolates no `${{ ... }}` expression into any `run:` block: every caller command reaches bash via `env:`.
- It holds no secret, no OIDC token and no write permission (`permissions: {}` at top level and on `ci-green`,
  `contents: read` on the work jobs, `persist-credentials: false` on every checkout, and `package-manager-cache: false`
  on every `actions/setup-node`).
