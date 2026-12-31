# python-fuzz

**What it does.** Runs every [Atheris](https://github.com/google/atheris) fuzz target a repository keeps under `fuzz/` for a
fixed time per target, persists and restores a bounded, minimized default-branch corpus strictly on trusted
default-branch runs outside anything a pull request can write or shadow, fails the job on a crash or hang, and uploads
the crashing input. Holds no token.

**Why it exists.** OpenSSF Scorecard's Fuzzing check credits a Python repository for exactly one thing: an `import atheris` in a
`*.py` file in the tree (or OSS-Fuzz, ClusterFuzzLite, OneFuzz). Hypothesis does not count. This workflow makes that credit
honest: the targets actually run, and a crash is a red job. The first rollout (v1.10.0, 2026-10-04) across five repositories
found real defects (parsers that mishandled a bare carriage return, a null YAML key, wrong-shape JSON, an epoch
that hung a C routine), each fixed with a failing test first.

## What a target is

A file under `fuzz-dir` matching `target-glob` (default `fuzz_*.py`, searched recursively), run as
`python <target> -max_total_time=<seconds> -max_len=<max-len> -artifact_prefix=<dir>/ -print_final_stats=1`. It must:

- `import atheris` and wrap the imports of the code under test in `atheris.instrument_imports()`, or it fuzzes blind;
- define `def TestOneInput(data: bytes) -> None`, drawing typed values from `atheris.FuzzedDataProvider(data)`;
- call `atheris.Setup(sys.argv, TestOneInput)` then `atheris.Fuzz()` under `if __name__ == "__main__":`;
- raise only on a real bug. An error the code documents (a parser rejecting bad input) is caught inside the target.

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
        pass  # documented rejection, not a bug


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
```

## Behaviour worth knowing

- **A missing `fuzz/` directory, or one with no match, is a failure, not a skip.** A caller that opts in without targets
  is wrong, and a silent pass would be the thing Scorecard was trying not to credit.
- Every target runs even when an earlier one failed; the job fails if any did. A crash leaves `crash-*` (also `leak-*`,
  `timeout-*`, `oom-*`) files, uploaded as `fuzz-findings` for 30 days. Reproduce with `python fuzz/fuzz_x.py crash-<sha>`.
- **A hang fails the step too, and leaves its input.** libFuzzer is run with `-timeout`, set by `timeout-per-input` (25 seconds by
  default), so an input that never returns is reported as a timeout, fails the target and is saved as a `timeout-*` file in
  `fuzz-findings`. The first hang found (a TLE whose epoch made an SGP4 C routine never return) had surfaced only as the
  outer per-target backstop killing the process, with no artifact (issue #82). The failure message tells you to look for
  `timeout-*` first for a hang and `crash-*` for a crash. The backstop still exists, for a target that hangs libFuzzer itself.
- Atheris is installed from one pinned version under `--require-hashes` with `--only-binary`, so nothing is built on the
  runner. It publishes x86_64 manylinux wheels for CPython 3.12 to 3.14 only, so the default Python is `3.14` and `runner`
  must be x86_64 Linux. A test fails when the workflow's pin and `requirements-dev.in` disagree.
- **Bounded, PR-unwritable corpus persistence (`corpus-cache`, default `true`).** In `block` mode on trusted
  default-branch runs (`push`, `schedule`, or `workflow_dispatch` on `refs/heads/<default_branch>`), the job restores
  the latest default-branch corpus via `actions/cache/restore` and sanitizes it with `O_NOFOLLOW`, regular-file-only
  checks, content-hash naming, and count/size bounds before seeding each target. After all targets pass, it enforces
  count and size bounds before libFuzzer `-merge=1` minimization (failing closed per target if minimization fails so
  unminimized inputs are never saved), re-sanitizes and bounds the result (`corpus-max-files`, `corpus-max-file-bytes`,
  `corpus-max-total-bytes`), and persists it via `actions/cache/save`. Pull requests and non-default branches neither
  restore nor save the corpus cache, preventing both PR cache writes and PR-scope cache shadowing; audit-mode jobs never
  restore or save any cache.
- Add the job to the caller's `CI green` `needs:` (or run it on a schedule) so a crash cannot merge unseen. The Hammunition suite's callers run
  it for 30 seconds on a pull request and 600 seconds weekly.

## A minimal caller

```yaml
jobs:
  fuzz:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/python-fuzz.yml@<sha> # vX.Y.Z
    permissions:
      contents: read
    with:
      seconds-per-target: 60
      install-command: pip install -e ".[parse]"   # only when the default is not enough
```

<!-- inputs -->

## What it refuses to do

It never holds a token beyond `contents: read`, never treats a missing target as a pass, never builds Atheris from
source on the runner, never restores or saves a fuzz corpus cache on a pull request, non-default branch, or audit-mode
job, never saves a corpus after a failed fuzz run or failed minimization, and never follows symlinks or keeps
non-regular or oversized corpus inputs.
