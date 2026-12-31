# Called-workflow script delivery

**Decision (issue #166, unblocking #165 and #167 through #179).** When a reusable workflow in this repository runs a GYST Python script, the canonical source lives under `scripts/` and is **inlined byte for byte as a single-quoted `<<'PY'` heredoc executed under `python3 -I`**, with an offline contract test enforcing exact parity.

- **Selected for `#165` (`scripts/wiki_build.py` in `wiki-publish.yml`):** Option 3 (canonical `scripts/wiki_build.py` + inlined `<<'PY'` heredoc in the read-only `generate` job + offline byte-for-byte parity test).
- **Disqualified for reusable-workflow internal calls:** Option 2 (composite action via `$GITHUB_ACTION_PATH`). Composite actions stay reserved for **caller-invoked** steps (`ci-gate`, `classify-changes`, `wait-ci`), where the caller's own commit SHA pin resolves the action repository.
- **Deferred fallback only:** Option 1 (`job.workflow_sha` + `job.workflow_repository` sparse checkout). Reserved for a future workflow that exceeds the 350 KiB soft ceiling (70% of GitHub's 500 KB per-workflow-file limit) or genuinely requires a multi-file package, subject to live cross-repo and fork-PR verification plus the hardening checklist below.

## Why this question exists

Callers invoke GYST reusable workflows in two modes:

1. **Remote SHA-pinned call** (every external repository):
   `uses: ChiefGyk3D/git-your-ship-together/.github/workflows/wiki-publish.yml@<sha> # vX.Y.Z`
2. **Local self-call** (GYST's own `ci.yml` pull-request dogfooding and `wiki.yml` publishing):
   `uses: ./.github/workflows/wiki-publish.yml`

At runtime, `actions/checkout` defaults to checking out the **caller** repository into `$GITHUB_WORKSPACE`. GYST's own `scripts/` directory is not on disk unless the workflow either embeds the script or fetches GYST itself. Epic `#165` adds a hardened stdlib docs-to-wiki builder (`scripts/wiki_build.py`, issues `#167` through `#179`) to `wiki-publish.yml` and must execute the exact version of that script from the called workflow's commit SHA, never a moving branch.

## Verified platform semantics vs. unverified runtime claims

Checked against GitHub Actions official documentation (`docs.github.com`, read 2026-12-31) and local tooling in this repository:

| Fact | Status | Source |
|---|---|---|
| `github.workflow_ref` and `github.workflow_sha` always identify the **top-level caller** workflow, never the called reusable workflow | **Verified** | GitHub Actions `contexts` docs (read 2026-12-31) |
| `job.workflow_ref`, `job.workflow_sha`, `job.workflow_repository`, and `job.workflow_file_path` identify the **called reusable workflow** defining the current job on GitHub.com, and are **not available on GitHub Enterprise Server (GHES)** | **Verified** | GitHub Actions `contexts` docs (read 2026-12-31) |
| `steps[*].uses` forbids `${{ }}` expressions at parse time because actions are resolved before job contexts exist | **Verified** | GitHub Actions workflow syntax docs (read 2026-12-31) |
| `actions/checkout` rejects any `path:` outside `$GITHUB_WORKSPACE` (`Repository path '<path>' is not under '<GITHUB_WORKSPACE>'`) | **Verified** | `actions/checkout` path confinement check (read 2026-12-31) |
| GitHub Actions enforces a **500 KB** maximum size per workflow file (larger files fail to start runs) | **Verified** | GitHub Actions limits docs (read 2026-12-31) |
| Older `actionlint` releases rejected `job.workflow_sha` (`rhysd/actionlint#757`, fixed after `v1.7.12`); `zizmor v1.31.1` (`--offline`) reports zero findings on an `actions/checkout` using `job.workflow_repository` / `job.workflow_sha` | **Verified** | `rhysd/actionlint#757` and local `zizmor v1.31.1` run (2026-12-31) |
| `python3 -I - <<'PY'` isolates `sys.path` from hostile modules in `$GITHUB_WORKSPACE`, and single-quoted `<<'PY'` prevents shell expansion | **Verified** | Executable subprocess proofs in `tests/test_called_workflow_script_delivery.py` |
| Live runtime behavior of `job.workflow_sha` + `job.workflow_repository` + `actions/checkout` across remote cross-repo calls, local `./` PR calls, and fork PRs on GitHub-hosted runners | **Unverified** | Not executed in a live remote cross-repo run during this spike |

## Comparison of the three options

| Criterion | Option 1: `job.workflow_sha` checkout | Option 2: Composite action (`$GITHUB_ACTION_PATH`) | Option 3: Inlined `<<'PY'` heredoc + parity test |
|---|---|---|---|
| Exact commit SHA binding to called workflow | Yes on GitHub.com (via runtime fetch) | **No** (expression in `uses:` forbidden; literal SHA creates Git hash cycle; `@main` breaks pin) | **Yes** (script bytes live inside the called YAML commit) |
| Local PR dogfooding (`uses: ./.github/workflows/...`) | Extra remote fetch for the PR commit | **Broken** (literal pin runs stale commit `C-1`; `./` fails in callers) | **Yes**, identical to remote calls |
| Zero extra network / `harden-runner` `block` | No (requires `github.com:443` egress and a second clone) | N/A | **Yes** (works even in checkout-free jobs with zero extra network) |
| Isolation from untrusted caller `$GITHUB_WORKSPACE` | Needs pre-checkout temp staging so caller PR cannot collide with checkout path | `./` resolves inside caller workspace (hijack risk) | **Yes** (`python3 -I` ignores CWD; script never enters `$GITHUB_WORKSPACE`) |
| Cross-repo `GITHUB_TOKEN` auth friction | Must avoid sending caller-scoped `github.token` to another repo or handle org/private boundaries | N/A | **None** |
| GitHub Enterprise Server (GHES) support | **No** (`job.workflow_*` unavailable) | N/A | **Yes** |
| `actionlint` / `zizmor` / GYST contract tests | Requires newer `actionlint`; extra checkout step to guard | Fails `test_reusable_workflows_never_reference_this_repository_by_branch` and pin tests | **Clean** with zero ignores or allow-list changes |
| Multi-file packages / >500 KB workflows | **Yes** (primary reason to revisit) | Only for caller-invoked actions | Single stdlib file; bounded by GitHub's 500 KB YAML limit |

## Option-by-option proof

### Option 1: Sparse checkout via `job.workflow_sha` and `job.workflow_repository`

Unlike `github.workflow_sha` (which always points to the caller), `job.workflow_sha` and `job.workflow_repository` do identify the called reusable workflow on GitHub.com. In principle, a reusable workflow can check out its own script at that exact SHA using `actions/checkout` with `sparse-checkout`.

Five operational and security drawbacks make it the wrong default for single-file scripts in GYST:

1. **Workspace confinement and caller collision.** `actions/checkout` refuses any `path:` outside `$GITHUB_WORKSPACE`. Checking out GYST *after* the caller repo places GYST inside an untrusted workspace where a pull request can pre-populate that path (directory, symlink, or files swept up by a recursive docs walk). Checking out GYST *first*, copying files into `$RUNNER_TEMP`, and deleting the checkout before checking out the caller avoids collision, but adds ordering fragility to every job.
2. **Cross-repository `GITHUB_TOKEN` boundary.** `actions/checkout` defaults `token` to `${{ github.token }}`, which is scoped to the caller repository. Even against a public GYST repository, cross-repo checkouts require careful token handling (and fail if a fork or mirror is private without an extra credential).
3. **Unavailable on GHES and unverified on fork edge cases.** GitHub documents that `job.workflow_*` properties are not available on GitHub Enterprise Server, where they evaluate empty. Live cross-repo + fork-PR behavior was not exercised in this spike and remains unverified.
4. **Extra runtime network failure surface.** Adding a second `github.com:443` clone to every job increases exposure to runner network stalls and prevents checkout-free jobs (such as `ci-gate.yml`) from reusing the pattern without widening `harden-runner` egress rules.
5. **Linter version coupling.** Older `actionlint` binaries reject `job.workflow_sha` (`rhysd/actionlint#757`, fixed after `v1.7.12`).

### Option 2: Composite action via `$GITHUB_ACTION_PATH` (disqualified inside reusable workflows)

A reusable workflow cannot invoke a composite action in this repository at the called workflow's own commit SHA:

1. **Dynamic `uses:` is illegal.** `uses: ChiefGyk3D/git-your-ship-together/.github/actions/wiki-build@${{ job.workflow_sha }}` fails at workflow parse time because GitHub Actions forbids expressions in `steps[*].uses`.
2. **Static SHA pinning creates a Git hash cycle.** Commit `C` cannot contain `C`'s own commit SHA inside `.github/workflows/wiki-publish.yml`. Pinning a previous commit `C-1` requires two commits per change and breaks pull-request dogfooding in `ci.yml`, because the PR would execute `C-1`'s stale script instead of the PR's code.
3. **Branch or tag references break caller pinning.** Using `@main` or `@v1` lets a push to `main` silently alter every pinned caller with no review and no Dependabot PR, and fails both `test_every_action_is_pinned_to_a_sha_with_a_version_comment` and `test_reusable_workflows_never_reference_this_repository_by_branch`.
4. **Relative `./.github/actions/...` resolves in the caller's workspace.** Inside a called reusable workflow, `./` points to the caller's `$GITHUB_WORKSPACE`, not GYST. In an external caller it fails with file-not-found, and on an untrusted pull request an attacker could plant `.github/actions/<name>/action.yml` in the caller repo to hijack execution. (Job-level `jobs.<id>.uses: ./.github/workflows/container-release.yml` in `python-docker-release.yml` is a separate mechanism: GitHub resolves nested reusable workflow paths relative to the calling reusable workflow's own commit, which does not extend to step-level composite actions.)

**Where composite actions do belong.** Composite actions using `"$GITHUB_ACTION_PATH/../../../scripts/..."` remain the right pattern when the **caller's own workflow** invokes the action directly at a caller-pinned SHA (`ci-gate`, `classify-changes`, `wait-ci`). Moving `wiki-build` out of `wiki-publish.yml` into a caller-invoked composite action would force callers to assemble the two-job `generate` / `publish` trust boundary themselves, defeating `#165`.

### Option 3: Canonical `scripts/<name>.py` + byte-for-byte inlined `<<'PY'` heredoc (selected)

GYST already runs this pattern in production across its reusable workflow fleet, including `scripts/check_vendored_drift.py` (658 lines in `vendored-drift.yml`), `scripts/stale_actions.py` (826 lines in `stale-actions.yml`), `scripts/run_markdown_lint.py` (1,128 lines in `markdown-lint.yml`), and `scripts/upstream_sync.py` (1,288 lines inlined three times in `upstream-sync.yml`, totaling 228.2 KiB).

- **Exact SHA binding by construction.** The script bytes are committed inside the called workflow YAML at commit `C`, so a remote pin `@<sha>` and a local PR self-call `./.github/workflows/wiki-publish.yml` both execute the exact same bytes with zero extra fetches.
- **Zero extra egress or workspace pollution.** Works under `harden-runner` `egress-policy: block` with no extra hosts, no second `actions/checkout`, and no files created inside `$GITHUB_WORKSPACE`.
- **Execution isolation.** Running `python3 -I - <<'PY'` (isolated mode) removes the current working directory and `PYTHONPATH` from `sys.path`, so a malicious file in the caller's checkout (for example, `json.py` or `tomllib.py`) cannot shadow Python's standard library. Single-quoting `<<'PY'` disables bash parameter and command substitution inside the script body.
- **Ample headroom under GitHub's 500 KB limit.** `wiki-publish.yml` is 38.6 KiB (797 lines) today. SAFO's hardened `gen_wiki.py` lifted in `#167` is 851 lines; after `#168` through `#177` (TOML config, recursive walk, image validation, page options, identifier leak scan, caller-private deny patterns, and `--check-links-only`), `scripts/wiki_build.py` is projected at ~1,500 to 2,500 lines (~60 to 100 KiB), inlined once in `generate`. That puts `wiki-publish.yml` at ~100 to 140 KiB (20% to 28% of the 500 KB ceiling), smaller than `container-release.yml` (161.6 KiB), `python-ci.yml` (169.7 KiB), `security.yml` (209.1 KiB), and `upstream-sync.yml` (228.2 KiB).

## Implementation contract for `#167` through `#179`

Issues `#167` through `#179` follow this layout:

1. **Single canonical script (`#167`-`#177`).** Build `scripts/wiki_build.py` using the Python 3.12+ standard library only (`tomllib` is in stdlib, so zero third-party packages are needed). Run `ruff`, `mypy`, `pytest`, and the Atheris fuzz target (`#178`) directly against `scripts/wiki_build.py`.
2. **Inline once in `wiki-publish.yml`'s `generate` job (`#176`).** `generate` holds `contents: read` only; `publish` holds `contents: write`, runs its own tree-gate validator, and never runs `wiki_build.py`.
   - For a single invocation, run `python3 -I - ... <<'PY'`.
   - If `generate` invokes `wiki_build.py` across multiple steps (for example, build followed by identifier leak scan), write it once into `$RUNNER_TEMP/wiki_build.py` with `install -m 0600 /dev/null "$RUNNER_TEMP/wiki_build.py"` and a single-quoted `cat > "$RUNNER_TEMP/wiki_build.py" <<'PY'`, then execute `python3 -I "$RUNNER_TEMP/wiki_build.py" ...` (the same staging pattern `upstream-sync.yml` and `base-image-digest.yml` already use).
3. **Environment-only data passing.** Pass all workflow inputs, paths, and caller-private deny secrets (`#175`) via `env:`, never by `${{ }}` interpolation inside `run:`. Never echo secret values or matched content.
4. **Mandatory byte-for-byte parity test.** Add a test in `tests/` (matching `test_the_workflow_inlines_the_script_byte_for_byte` in `tests/test_vendored_drift.py`) that extracts the `<<'PY'` heredoc from `.github/workflows/wiki-publish.yml` and asserts exact equality with `scripts/wiki_build.py`.

## Crossover threshold and Option 1 fallback checklist

Revisit Option 1 (`job.workflow_sha` + `job.workflow_repository`) **only** if a reusable workflow exceeds **350 KiB** (70% of GitHub's 500 KB limit) or requires a multi-file package that cannot stay in one stdlib script. Before shipping an Option 1 checkout in any workflow, every item below is required:

1. Validate `job.workflow_repository == 'ChiefGyk3D/git-your-ship-together'` (case-exact) and that `job.workflow_sha` matches `^[0-9a-f]{40}$` before touching the network.
2. Run the GYST `sparse-checkout` **before** checking out the caller repository, with `persist-credentials: false` and explicit non-caller auth handling, copy only the named files into a `0700` directory under `$RUNNER_TEMP`, and remove the checkout directory before the caller checkout runs.
3. Verify `harden-runner` `block` mode allows `github.com:443` and passes `actionlint` plus `zizmor --persona pedantic`.
4. Prove live behavior in a real run across all three paths: a remote SHA-pinned call from another repository, a local `./.github/workflows/...` call on a PR, and a fork PR.

## What the tests enforce

`tests/test_called_workflow_script_delivery.py` holds this decision and its security invariants still:

- `test_no_reusable_workflow_calls_gyst_or_local_composite_actions`: no reusable workflow calls `ChiefGyk3D/git-your-ship-together/` or `./` in any step `uses:`.
- `test_composite_actions_use_github_action_path_for_caller_scripts`: caller-invoked composite actions (`ci-gate`, `classify-changes`, `wait-ci`) keep their `$GITHUB_ACTION_PATH/../../../scripts/...` boundary.
- `test_every_reusable_workflow_stays_below_github_file_size_ceiling`: every reusable workflow stays below GitHub's 500 KB limit, and `wiki-publish.yml` retains headroom for `#167` through `#177`.
- `test_python_isolated_mode_blocks_caller_workspace_stdlib_shadowing`: live subprocess proof that `python3 -I - <<'PY'` blocks a hostile `json.py` planted in the caller's working directory (with a negative control proving plain `python3 - <<'PY'` is hijacked without `-I`).
- `test_single_quoted_py_heredoc_blocks_shell_expansion`: live `bash` + `python3` proof that `<<'PY'` neutralizes `$VAR`, `$(...)`, and backtick expansion.
- `test_inline_heredoc_parity_extractor_matches_canonical_script_and_catches_mutation`: proves byte-for-byte heredoc extraction matches `scripts/check_vendored_drift.py` and catches a 1-byte mutation.
- `test_called_workflow_script_delivery_doc_contract`: keeps this page linked from `_Sidebar.md`, [Design rules](Design-rules.md), [wiki-publish](Workflow-wiki-publish.md), and [Testing and the contract](Testing-and-the-contract.md).
