# vendored-drift

**What it does.** Fails when a file vendored from another repository (design tokens, a schema, a shared configuration) is not
the bytes its lock pinned, or when what is generated from it is stale. It is read-only, holds no secret and checks nothing out
but your repository.

**Why it exists.** Two repositories that share brand tokens each grew their own copy of the same script. The check is generic:
a lock file names the vendored path, the source repository, path and commit, and the SHA-256. It is opt-in; nothing existing
changes.

## The lock file

One JSON object per vendored file, in your repository. Required keys are `vendored`, `sha256` and `source`; optional keys are
`note` and `outputs`:

```json
{
  "vendored": "vendor/brand/tokens.css",
  "sha256": "<64 lowercase hex characters>",
  "source": {"repo": "owner/name", "path": "dist/tokens.css", "commit": "<40 hex characters>"},
  "note": "Optional single-line refresh instructions (at most 2000 characters, no control characters)",
  "outputs": [
    {
      "generator": "scripts/generate_tokens.py",
      "generator_sha256": "<64 lowercase hex characters>",
      "output": "dist/generated.css"
    }
  ]
}
```

Only those documented keys are accepted; a typo or unknown key is a failure, not an ignored field. Paths are relative and must
stay inside the repository. When `outputs` is present, it must be a non-empty list (at most 100 entries) whose `generator` and
`output` paths are regular non-symlink files inside the repository with unique `output` paths, and every `generator` must match
its `generator_sha256` pin. Duplicate keys, a short commit, an uppercase hash, a control character in `note`, a vendored or
output path that is a directory or a FIFO, and a lock larger than 1 MiB all fail.

## What fails the job

1. A lock that is missing, unreadable or malformed. An empty `lock-files` fails too: nothing checked is not a pass.
2. A vendored file whose SHA-256 differs from the pin, or a declared `outputs[].generator` whose SHA-256 differs from
   `generator_sha256` (or a missing/symlinked `generator` or `output`). The message prints both hashes.
3. A lock declaring `outputs` without a `generator-command`, or with multiple distinct generators, or with a
   `generator-command` that does not directly invoke the pinned generator script (optionally through an allowed interpreter
   with safe flags only).
4. With `generator-command`: if any lock, vendored pin, or generator pin check failed, the generator is **not** run.
   Otherwise that command with `--check` appended must exit 0 within its timeout and 64 KiB output cap. It is split like a
   shell would split it and run **without** one, from the repository root, with only `PATH`, `HOME`, `LANG`, `LC_ALL` and
   `TMPDIR` in its environment, so a secret in the job cannot reach it and `;` or `$(...)` are plain arguments. Its output is
   printed prefixed and quoted, so it cannot forge a workflow command.

Every problem is listed before the job fails, not just the first.

## Folding into CI green

The workflow exposes a `result` output (`success` or `failure`, empty if the job failed before the check step ran). Add
`drift` to your caller's `ci-gate.yml` `needs:` list (or read `needs.drift.outputs.result`) so branch protection enforces
drift under the same `CI green` aggregate gate:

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

To re-vendor: copy the new file, update `sha256` and `source.commit` in the lock (and `generator_sha256` if a pinned
generator changed), regenerate, and commit all of it together. The check then passes only if all of them agree.

## Sharing the lint and type baseline

Python repositories can vendor [`baseline/ruff.toml`](../../baseline/ruff.toml) and
[`baseline/mypy.toml`](../../baseline/mypy.toml) from this repository (for example to `vendor/gyst/ruff.toml` and
`vendor/gyst/mypy.toml`), pin each with a lock file in `lock-files` (no `generator-command` needed), and pass
`ruff-config: vendor/gyst/ruff.toml` and `typecheck-command: mypy --config-file vendor/gyst/mypy.toml src` to
[python-ci](Workflow-python-ci.md).

## Running it locally

The script is `scripts/check_vendored_drift.py`, standard library only. `python3 -I scripts/check_vendored_drift.py --lock
vendor/brand/tokens.lock.json` runs the same checks (pass `--output FILE` to write `result=success|failure`). The workflow
carries a byte-identical copy, because a reusable workflow cannot read files from its own repository;
`tests/test_vendored_drift.py` fails if the copy differs.

<!-- inputs -->

## What it refuses to do

It never writes to the repository, never runs an unpinned or modified generator when `outputs` is declared, never holds a
credential, and never passes when no lock file was given.
