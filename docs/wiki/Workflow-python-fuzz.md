# python-fuzz

**What it does.** Runs every [Atheris](https://github.com/google/atheris) fuzz target a repository keeps under `fuzz/` for a
fixed time per target, fails the job on a crash and uploads the crashing input. Seeds every run read-only from a dedicated
non-SemVer GitHub prerelease corpus archive (never the Actions cache), and updates that archive only from a separate
checkout-free `persist-corpus` job on trusted default-branch runs.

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
- **Corpus persistence stays outside anything a pull request can write (issue #120).** With `corpus-persist: true` (default),
  corpus snapshots are stored as immutable, monotonically numbered, content-addressed assets
  `<corpus-asset-prefix>-<12-digit-gen>-<sha256>.tar.gz` (uploaded without `--clobber`) on a dedicated non-SemVer GitHub
  prerelease (default tag `fuzz-corpus`), never in the GitHub Actions cache. `fuzz` holds `contents: read` only, selects
  the newest `uploaded` generation, verifies its SHA-256 digest and every POSIX USTAR archive member under a strict
  decompressed-stream byte cap (regular files only, strict `ustar\000` header and checksum, zero PAX or GNU extension headers,
  strict `<64-hex>/<64-hex>` paths, content hash matching filename, no symlinks/hardlinks/traversal) before seeding, and
  starts from an empty corpus on verified HTTP 404 JSON or no uploaded generation. Only on an exact case-sensitive match of
  the default branch (`refs/heads/<default_branch>`) for `push`, `schedule`, or `workflow_dispatch` (never `pull_request`)
  does `fuzz` run `libFuzzer -merge=1` per target (carrying forward prior sanitized seeds if a target's merge fails or returns
  empty), apply per-target file and fair-share round-robin byte bounds, and stage a 1-day artifact bound by its SHA-256 job
  output. The separate checkout-free `persist-corpus` job (`contents: write`, fixed GitHub-only egress allow-list) re-verifies
  the exact default-branch check, rejects SemVer tags (`^[Vv]?[0-9]+\.`) and non-prerelease releases, re-validates the bounded
  POSIX USTAR archive, publishes immutable generations without `--clobber` via a bounded 3-attempt compare-and-recheck union
  loop (no `concurrency:` queue that would cancel pending publishers; overlapping runs union sibling generations across all
  targets, including zero-byte seeds), and prunes only generations older than the 3-generation and 15-minute retention window.
  Set a distinct `corpus-asset-prefix` per caller job or matrix leg when invoking `python-fuzz.yml` more than once in the
  same repository.
- Add the job to the caller's `CI green` `needs:` (or run it on a schedule) so a crash cannot merge unseen. The Hammunition suite's callers run
  it for 30 seconds on a pull request and 600 seconds weekly. Because fork pull requests receive a read-only `GITHUB_TOKEN` and
  cannot satisfy the static `contents: write` grant declared by `persist-corpus`, keep the fork `if:` guard below on any
  `pull_request`-triggered caller (callers that need fork PR fuzz coverage can pair a default-branch/scheduled call with a
  read-only fuzz check).

## A minimal caller

```yaml
jobs:
  fuzz:
    if: github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/python-fuzz.yml@<sha> # vX.Y.Z
    permissions:
      contents: write  # persist-corpus updates the dedicated corpus prerelease on default-branch runs only
    with:
      seconds-per-target: 60
      install-command: pip install -e ".[parse]"   # only when the default is not enough
```

<!-- inputs -->

## What it refuses to do

It never stores the fuzz corpus in the Actions cache, never lets a pull request or non-default branch write the corpus,
never touches a SemVer release tag or non-prerelease release, never runs caller code with `contents: write`, never treats a
missing target as a pass, and never builds Atheris from source on the runner.
