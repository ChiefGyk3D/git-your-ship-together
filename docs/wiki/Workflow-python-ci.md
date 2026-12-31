# python-ci

**What it does.** The CI for a Python project: lint, an optional type check, workflow lint, the
test suite across a matrix of Python versions and runners, an optional run of the tests inside other
distributions' container images, a coverage upload, an optional CLI smoke test, a single-architecture
container build that is run before it is trusted, and two optional pull-request checks. The last job,
**`CI green`**, needs every other job and fails if any failed, so branch protection requires one name.

**Why it exists.** Nine projects each kept their own copy, and every copy had been fixed on its own. The
rules that shaped it: the job that runs your tests must not be able to mint a token; coverage must not run
beside proposed code; and "passes on my machine" is not a result, so the matrix and the distribution images
exist. See [Why GYST exists](Why-GYST-exists.md).

## Jobs and trust boundaries

| Job | Holds | Notes |
|---|---|---|
| `lint` | `contents: read` | Runs your `lint-command` |
| `typecheck` | `contents: read` | Only when `typecheck-command` is set; part of the gate |
| `workflow-lint` | `contents: read` | actionlint and zizmor over *your* `.github/workflows`; turn off on one job when another already runs it |
| `test` | `contents: read`, **no OIDC token** | Runs your tests and everything they import. It never holds a token, because that code could mint one |
| `distro` | `contents: read` | Only when `distros` is non-empty. Runs `distro-setup-command` as root in a throwaway container of a distribution's official image under its own egress list, then runs install and test as root by default or drops to `distro-user` when set. The container shares the job's network namespace, so the egress block still applies |
| `coverage` | `contents: read`, `id-token: write` | Downloads the report artifact and uploads to Codecov over OIDC. Never runs on a pull request, so nothing your tests execute ever runs beside a token. Coverage therefore appears per push to the default branch, not per pull request |
| `smoke` | `contents: read` | Installs the project and runs `smoke-command` |
| `docker` | `contents: read` | Builds the image for one platform, never pushes, runs `docker-test-command` against it |
| `fragment-check`, `commit-claims` | `contents: read` | Pull requests only; see below |
| `ci-green` | none | `if: always()`; fails if any needed job failed or was cancelled, passes on success or a deliberate skip |

## A minimal caller

```yaml
jobs:
  ci:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/python-ci.yml@<sha> # vX.Y.Z
    permissions:
      contents: read
      pull-requests: read
      id-token: write   # the coverage job declares it; without this the run is a startup_failure with no check
    with:
      python-versions: '["3.12", "3.13"]'   # omit it to test every supported CPython (see below)
      test-command: pytest
      coverage-test-command: pytest --cov=src --cov-report=xml
      egress-policy: block
```

**Which Pythons the default tests.** The default `python-versions` is every supported CPython (floor 3.12+ in security support): 3.12 to 3.15,
each with its end date in `.github/python-support.json` (3.12 to 2028-10-31, 3.13 to
2029-10-31, 3.14 to 2030-10-31, 3.15 to 2031-10-31, from the [devguide](https://devguide.python.org/versions/)). Each
version is one `Test` job per runner, so the default is four jobs on one runner and eight on two. A caller that must keep
supporting an older Python lists it in `python-versions`; nothing here stops it. `tests/test_python_support.py` fails when a
listed version is past its end date, so the default shrinks on schedule, and it holds every workflow default and the README
equal to the file. The tool locks behind `security.yml` and `agent-scan.yml` stop at 3.14: some locked packages publish
no 3.15 wheel yet.

**A smaller matrix on pull requests.** Set `pr-python-versions: '["3.12", "3.15"]'` (the oldest and newest) and a pull request
runs only those `Test` legs, while push, schedule and dispatch keep running the full `python-versions`. Add `on: schedule` to the
caller for a weekly full run. The default is empty, which changes nothing. Each entry must be in `python-versions`, and with
`coverage-threshold` set `coverage-python-version` must be an entry too; the job fails with an error otherwise. `CI green` still
needs `test`, so a failed leg still blocks the merge. Require `ci / CI green`, not individual `Test (Python ...)` checks, since the
legs a pull request creates differ from the ones main creates.

**Skipping the tests on a docs-only pull request.** Set `skip-docs-only: true` (off by default) and a pull request that changes only
`*.md` or `docs/**/*.md` leaves the `Test` and `Distro` jobs out; lint and the security scans still run, and `CI green` still fails
on any failed job. Every caller grants `pull-requests: read` in its `permissions:`, whether or not it sets this input, because a
reusable job cannot exceed the caller's grant. The classifier reads the changed files with it. See [Docs-only fast path](Docs-only-fast-path.md).

Point branch protection at `ci / CI green`. A repository with more than one language calls one CI workflow per language
from one job each and requires each gate (`ci / CI green` and `shell / CI green`, say).

**The grant that fails silently.** GitHub validates a called workflow's declared permissions at startup, before any `if`. A
caller that pins `permissions: contents: read` makes the coverage job's `id-token: write` impossible, and the run ends
`startup_failure` with **no check run at all**. Nothing is red; the required check never appears. Measured on two callers
on 2026-10-03, which then merged without a gate (issue #74, closed: the [Troubleshooting](Troubleshooting.md) page now has the
row, and a test checks that the example grants every permission the workflow declares).

## Notes from measured trouble

- **Kali and Parrot are pinned.** `kalilinux/kali-rolling` and `parrotsec/core` use redirectors that answer each
  request with a different mirror, which a block list cannot follow. The default `distro-setup-command` rewrites
  Kali's sources to `kali.download` and Parrot's to `deb.parrot.sh/direct/parrot`, each one name.
- **Fedora is not on the list.** `dnf` takes its mirror from a metalink answer that varies per run, so a caller testing
  `fedora:*` sets `distro-egress-policy: audit` or adds the mirrors it observed. The `distro` lists were measured in
  block mode on Debian 12 and 13, Ubuntu 24.04, Kali and Parrot, both runners.
- **Distribution coverage:** Ubuntu, Xubuntu, Kubuntu and Pop!_OS are covered by `ubuntu:24.04` (same userland);
  Raspberry Pi OS by `debian:12` or `debian:13` with `ubuntu-24.04-arm` (same userland, same architecture, not a Pi);
  Qubes has no userland of its own, so `debian:13` and `fedora:42` cover its templates.
- **Pull-request checks.** `fragment-check-command` and `commit-claims-command` run your own scripts on pull requests,
  with full history and the base branch and head commit as environment variables. They exist for repositories whose
  changelog is one file per change and whose commit messages make claims a diff can check ("adds a test"). Neither is
  worth turning on without a script of your own.
- **Workflow lint under `block`** needs `registry.npmjs.org` for actionlint, so the default list carries it; before that
  it was an entry every caller added by hand (issue #65).
- **Non-root distro container tests (`distro-user`).** Official distribution images start as root so `distro-setup-command`
  can install packages with `apt-get` or `dnf`. A test suite that checks POSIX `chmod 000` errors or enforces a non-root
  guard can set `distro-user: runner` (matches the host runner's non-zero UID:GID so `/src` stays owned by that user) or a
  numeric `uid:gid` (both IDs in `1..2147483647`). After setup completes, the container creates an atomic `0700` directory
  under `/tmp` with private `0700` `home`, `tmp`, and `venv` subdirectories owned by that user (using `O_NOFOLLOW`
  descriptors), ensures `/etc/passwd` and `/etc/group` entries exist, and drops privileges irreversibly before creating the
  virtual environment and running `install-command` and `test-command`. Empty (the default) preserves root execution for
  backwards compatibility; `0` or any malformed value fails closed before `docker run`.
- **Parallel tests by default (`xdist`) and single-leg coverage (`coverage-test-command`).** `xdist` defaults to `true`
  (with `xdist-workers: auto`) so every caller's `test` job runs pytest in parallel using the hash-locked `pytest-xdist`
  and `execnet` wheels. A suite that cannot run in parallel (for example, shared fixed ports, global state, or an
  unactivated custom virtualenv) opts out explicitly with `xdist: false` and a comment stating the reason. To avoid paying
  coverage instrumentation overhead on non-coverage legs, keep `test-command` free of `--cov` flags and pass the coverage
  command in `coverage-test-command`, which runs only on the leg that checks `coverage-threshold` and uploads coverage
  (`coverage-python-version` on the first runner in `runners`).
- **Non-group-writable Python path (`non-group-writable-python`).** Hosted runner toolcache directories can sit under a
  group-writable parent, which causes strict child-process path checks to refuse the interpreter. Set
  `non-group-writable-python: true` (off by default) to prepare a verified interpreter and virtual environment under a `0700`
  directory inside `$HOME` without needing `sudo`: if the active Python installation sits under a group- or world-writable
  path, the step copies its base prefix cleanly with group/world write bits removed, creates a fresh virtual environment,
  verifies every traversed directory and symlink target plus the live interpreter, and exports it via `GITHUB_PATH` and
  `GITHUB_ENV`. Windows runners or any group-/world-writable ancestor fail closed.
- **Registry mirror, availability scope, and bounded pull retry (`#428`, `#474`).** The `distro` job pulls Docker Hub images
  through `mirror.gcr.io` first (`mirror.gcr.io:443` serves layer blobs directly with no external redirect), preserving digest
  pins and leaving explicit non-Docker-Hub registries untouched, with up to 4 attempts and exponential backoff (5, 10, 20 s)
  on transient transport errors (`i/o timeout`, `failed to copy`, HTTP 429/5xx). On a mirror miss (`manifest unknown` /
  `not found`), it falls back to Docker Hub (`registry-1.docker.io`, `auth.docker.io`, `production.cloudfront.docker.com`).
  The `docker` job configures BuildKit with `[registry."docker.io"] mirrors = ["mirror.gcr.io"]`. Default `egress-policy: block`
  intentionally excludes the retargetable shared S3 virtual host (`docker-images-prod.s3.dualstack.us-east-1.amazonaws.com`,
  `#474`) and guarantees Docker Hub pulls only for images served via `mirror.gcr.io` or `production.cloudfront.docker.com`.
  Callers pulling uncached Docker Hub images whose blobs redirect to legacy S3 must mirror the image to `ghcr.io` and add
  `ghcr.io:443 pkg-containers.githubusercontent.com:443` to `extra-allowed-endpoints` (preferred, since `distro-allowed-endpoints`
  does not include GHCR by default), or explicitly opt in to legacy S3 via `extra-allowed-endpoints`. Verified by
  `tests/test_docker_pull_retry.py`.

- **Shared Ruff and mypy baseline (`ruff-config`, `baseline/ruff.toml`, `baseline/mypy.toml`, `#446`).** This repository
  publishes one canonical Ruff configuration ([`baseline/ruff.toml`](../../baseline/ruff.toml): `target-version = "py312"`,
  `line-length = 100`, unified rules `E, F, B, I, UP, S, SIM, RUF`, and `S101` ignores for test files) and one canonical
  mypy template ([`baseline/mypy.toml`](../../baseline/mypy.toml): `python_version = "3.12"`, `check_untyped_defs`,
  `warn_redundant_casts`, `warn_unused_ignores`). Callers vendor either or both files (for example under `vendor/gyst/`)
  with locks verified by [vendored-drift](Workflow-vendored-drift.md). Setting `ruff-config: vendor/gyst/ruff.toml` (empty
  by default so existing callers are unchanged; supported on POSIX Linux/macOS runners only, failing closed on Windows)
  validates the path inside `$GITHUB_WORKSPACE` without `continue-on-error` (rejecting whitespace-only values, leading `-`,
  `=`, `..`, absolute paths, control characters, symlinks, non-regular files and invalid TOML or invalid Ruff config
  schemas), injects `--config` into `ruff check` and `ruff format` invocations inside `lint-command`, and exports
  `RUFF_CONFIG` for callers that invoke `python -m ruff` explicitly. For mypy, pass
  `typecheck-command: mypy --config-file vendor/gyst/mypy.toml src` or copy `[tool.mypy]` into `pyproject.toml`.
- **`.claude/` gitlink check (`claude-gitlink-check`, `require-claude-worktrees-ignore`, `#217`).** Right after checkout,
  the always-required `lint` job runs an inlined byte-for-byte copy of `scripts/check-claude-gitlinks.sh`
  (`claude-gitlink-check: true` by default) to reject any mode-160000 gitlink at or under `.claude/` while allowing normal
  submodules outside `.claude/`. Set `require-claude-worktrees-ignore: true` to also fail when `.claude/worktrees/` is not
  ignored by a repository `.gitignore`.

<!-- inputs -->

## Choosing the runner

`runs-on` is a JSON string that every job reads through `fromJSON(inputs.runs-on)`, because `runs-on` takes a string, an
array or an object: `'"ubuntu-latest"'` (the default), `'["self-hosted","linux"]'` or `'{"group":"my-group","labels":["linux"]}'`.
Invalid JSON fails the job at expression time. `allow-self-hosted` (default `false`) is the caller's attestation that a
self-hosted runner is ephemeral, one job per VM, and isolated from secrets and the network. Without it, a step right after harden-runner in every
job fails on any runner that is not GitHub-hosted. With it, a self-hosted runner still takes only `push`, `schedule`,
`workflow_dispatch`, `release` and same-repository `pull_request` events. The `test` and `distro` jobs keep their runner matrices (`runners` and `distro-runners`) and ignore `runs-on`.

## What it refuses to do

It never gives the test job a token, never uploads coverage from a pull request, never pushes the image it builds, and never
lets a failed job leave `CI green` passing.
