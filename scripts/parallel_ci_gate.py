#!/usr/bin/env python3
"""The CI gate: green only when every needed job succeeded, or was skipped on purpose.

Standard library only; every reusable workflow with a `CI green` gate (`ci-gate.yml`, `parallel-ci.yml`,
`python-ci.yml`, `bash-ci.yml`, `tofu-ci.yml`, `arduino-ci.yml`, `node-ci.yml`) carries a byte-identical copy
of this file (tests/test_ci_gate.py holds them together).

Environment:
    NEEDS        JSON object, job id -> {"result": ...} or job id -> "result" (toJSON(needs) works as is)
    DELIBERATE   JSON list of job ids that are allowed to be skipped (default [])
    EXPECTED     Optional JSON list of job ids that must be present in NEEDS (default unset; when set,
                 must be non-empty, every expected job must appear in NEEDS, and DELIBERATE must be a
                 subset of EXPECTED)

Usage:
    python3 -I parallel_ci_gate.py [--output FILE] [--deliberate JOB_ID ...]

A job passes only if its result is exactly `success`. A `skipped` job passes only if it is named in
DELIBERATE (or passed via `--deliberate`); `failure`, `cancelled`, an unknown result, a job with no result
and a skip nobody asked for all fail. No jobs at all fails (a gate over nothing is not a gate), and so does
a missing EXPECTED job or a deliberate skip that names no needed job (a typo there would otherwise let a
real skip through unnoticed). Exit 0 green, 1 not green.
`result=success|failure` is appended to --output (the step's $GITHUB_OUTPUT) before exiting.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

JOB_ID = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,99}")


def q(value: object) -> str:
    text = value if isinstance(value, str) else repr(value)
    return json.dumps(text[:100], ensure_ascii=True)


def reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out


def results_of(text: str) -> dict[str, str | None]:
    """job id -> result string (None when the job carries none)."""
    needs = json.loads(text, object_pairs_hook=reject_duplicates)
    if not isinstance(needs, dict):
        raise ValueError("NEEDS must be a JSON object")
    out: dict[str, str | None] = {}
    for job, value in needs.items():
        if not JOB_ID.fullmatch(job):
            raise ValueError(f"job id {q(job)} is not a plain job id")
        if isinstance(value, dict):
            value = value.get("result")
        out[job] = value if isinstance(value, str) else None
    return out


def job_list_of(name: str, text: str, *, allow_empty: bool) -> set[str]:
    items = json.loads(text, object_pairs_hook=reject_duplicates)
    if not isinstance(items, list) or not all(isinstance(s, str) and JOB_ID.fullmatch(s) for s in items):
        raise ValueError(f"{name} must be a JSON list of job ids")
    seen = set(items)
    if len(seen) != len(items):
        raise ValueError(f"{name} must not contain duplicate job ids")
    if not allow_empty and not seen:
        raise ValueError(f"{name} must not be empty")
    return seen


def deliberate_of(text: str) -> set[str]:
    return job_list_of("DELIBERATE", text, allow_empty=True)


def deliberate_args_of(items: list[str]) -> set[str]:
    if not all(isinstance(s, str) and JOB_ID.fullmatch(s) for s in items):
        raise ValueError("--deliberate entries must be plain job ids")
    seen = set(items)
    if len(seen) != len(items):
        raise ValueError("--deliberate must not contain duplicate job ids")
    return seen


def expected_of(text: str) -> set[str] | None:
    if not text:
        return None
    return job_list_of("EXPECTED", text, allow_empty=False)


def judge(
    results: dict[str, str | None],
    deliberate: set[str],
    expected: set[str] | None = None,
) -> list[str]:
    """One line per reason the gate is not green; empty when it is."""
    problems: list[str] = []
    if not results:
        problems.append("no needed jobs: a gate over nothing is not a gate")
    if expected is not None:
        for name in sorted(expected - set(results)):
            problems.append(f"expected job {q(name)} is missing from NEEDS")
    for name in sorted(deliberate - set(results)):
        problems.append(f"deliberate skip {q(name)} names no needed job")
    if expected is not None:
        for name in sorted((deliberate & set(results)) - expected):
            problems.append(f"deliberate skip {q(name)} is not in EXPECTED")
    for job, result in results.items():
        if result == "success":
            continue
        if result == "skipped" and job in deliberate:
            continue
        if result == "skipped":
            problems.append(f"{q(job)} was skipped and nothing said it should be")
        else:
            problems.append(f"{q(job)} is {q(result)}")
    return problems


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    parser.add_argument("--output", type=Path)
    parser.add_argument("--deliberate", action="append", default=[], metavar="JOB_ID")
    args = parser.parse_args(argv)
    results: dict[str, str | None] = {}
    deliberate: set[str] = set()
    expected: set[str] | None = None
    try:
        results = results_of(os.environ.get("NEEDS", ""))
        deliberate = deliberate_of(os.environ.get("DELIBERATE") or "[]")
        cli_deliberate = deliberate_args_of(args.deliberate)
        overlap = deliberate & cli_deliberate
        if overlap:
            raise ValueError(f"duplicate deliberate skip {q(sorted(overlap)[0])}")
        deliberate |= cli_deliberate
        expected = expected_of(os.environ.get("EXPECTED", ""))
        problems = judge(results, deliberate, expected)
    except (ValueError, RecursionError) as exc:
        problems = [f"cannot read the gate's inputs ({type(exc).__name__}: {q(str(exc))})"]
        results = {}
        deliberate = set()
        expected = None
    for job, result in results.items():
        allowed_skip = result == "skipped" and job in deliberate and (expected is None or job in expected)
        passed = result == "success" or allowed_skip
        print(f"{'ok  ' if passed else 'FAIL'} {q(job)}: {q(result)}")
    for problem in problems:
        print(f"::error title=CI gate::{problem}")
    if args.output:
        with args.output.open("a", encoding="utf-8") as handle:
            handle.write(f"result={'failure' if problems else 'success'}\n")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
