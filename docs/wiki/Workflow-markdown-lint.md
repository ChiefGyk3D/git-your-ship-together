# markdown-lint

**What it does.** Lints repository-relative Markdown files with a pinned, SHA-256-verified `rvben/rumdl` single binary
and reports findings as GitHub Actions annotations. It holds only `contents: read` and no secret.

**Why it exists.** Documentation drift, broken heading hierarchies, and formatting bugs are easy to miss in review.
Installing a single-binary Rust linter through `fetch_release` with a mandatory SHA-256 and digest-keyed cache gives
every opt-in repository fast, repeatable Markdown checks under `block` egress without bringing a Node or Python
dependency tree into CI.

## What it runs

1. Restores the release tarball from `actions/cache` keyed by `rumdl-version`, `rumdl-sha256`, `runner.os`, and
   `runner.arch` (no `restore-keys` fallback).
2. Runs `fetch_release` (with mandatory 64-hex SHA-256 verification on both cached and fresh bytes), confirms the
   archive with a fatal `sha256sum -c -`, verifies that `rumdl` sits at the archive root as a regular non-symlink
   file, and installs it under `RUNNER_TEMP`.
3. Walks the checkout without following symlinks using `scripts/run_markdown_lint.py` (inlined byte for byte), matches
   repository-relative paths against every configured `files` glob, validates any explicit or auto-discovered root and
   per-directory config files (and confined `extends` targets) via `O_NOFOLLOW`, copies the verified regular-file bytes
   into a private `0700` staging directory bounded by a `.git` marker, and executes
   `rumdl check --output-format github --no-cache` inside that staging directory (passing `--config` for an explicit
   config, normal discovery over the staged configs, or `--no-config` when none exist) with a scrubbed environment,
   bounded timeouts, and bounded output.

Exit codes follow [Exit codes](Exit-codes.md):

- `0`: every matched file passed, or findings were reported with `fail-on-findings: false` and zero errors occurred.
- `1`: confirmed Markdown lint findings with `fail-on-findings: true` and zero errors.
- `2`: invalid inputs, invalid or escaping `config`, symlink or non-regular matched file, zero matched files, timeout,
  oversize output, or unexpected `rumdl` error. Always takes precedence over `1` and fails even when
  `fail-on-findings: false`.

## A minimal caller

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

Add the job to the `needs` of your own `CI green` gate.

## Running it locally

The runner is `scripts/run_markdown_lint.py`, standard library only. With a local `rumdl` binary you can run the same
confinement, glob matching, and annotation sanitization locally:

```sh
python3 -I scripts/run_markdown_lint.py --root . --rumdl-bin /path/to/rumdl --files '**/*.md'
```

`tests/test_markdown_lint.py` holds the workflow's inlined copy identical to `scripts/run_markdown_lint.py` byte for
byte.

<!-- inputs -->

## What it refuses to do

- It never downloads or extracts `rumdl` without an exact 64-hex SHA-256 match, and never falls back to a partial
  cache key.
- It never interpolates caller inputs into a shell command line and never passes raw globs to a shell.
- It never follows symlinks, never opens FIFOs or non-regular files, never reads files outside the repository root,
  and never treats an inline `key=value` string as a `config` file path.
- It never silently passes when any configured pattern in `files` matches zero regular Markdown files, and never masks
  a tool, configuration, or confinement error as a clean run when `fail-on-findings: false`.
- It never lets untrusted Markdown content emit GitHub Actions workflow commands other than `error`, `warning`, or
  `notice` annotations.
