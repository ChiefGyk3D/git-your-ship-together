"""Fail-closed coverage and sharding guards for ci.yml's parallel `test` and `dast-live` matrices (issues #539, #547).

Zero coverage may be dropped silently when sharding the unit suite or partitioning the live ZAP
scans across runners:
* `tests/conftest.py` shards deterministically by `(file_path, sha256(nodeid), nodeid)` so shards
  `0..N-1` form an exact disjoint partition of 100% of collected items (balanced within +/-1 both
  globally and per test file, immune to periodic parametrize aliasing and `PYTHONHASHSEED`, and
  identical across `pytest-xdist` workers), while invalid or partial env vars fail closed with
  `pytest.UsageError`.
* `ci.yml`'s `test` job declares a contiguous `0..7` 8-shard matrix matching `GYST_SHARD_TOTAL`,
  with `fail-fast: false` and zero `${{ }}` expression interpolation in `run:`.
* `ci.yml`'s `dast-live` job partitions 100% of `live` tests in `tests/test_dast.py` across 7
  balanced groups with zero omissions, zero duplicates, and zero nonexistent names, and validates
  `DAST_LIVE_TESTS` in bash before invoking pytest.
"""

from __future__ import annotations

import ast
import copy
import importlib.util
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import conftest as gyst_conftest
import pytest
from test_workflows import REPO, WORKFLOWS, jobs, load, steps_of

CONFTEST = REPO / "tests" / "conftest.py"
TEST_DAST = REPO / "tests" / "test_dast.py"
CI_YML = WORKFLOWS / "ci.yml"


def _clean_env(**extra: str) -> dict[str, str]:
    """Environment for child pytest subprocesses, scrubbed of any parent CI shard variables."""
    env = {k: v for k, v in os.environ.items() if k not in ("GYST_SHARD_INDEX", "GYST_SHARD_TOTAL", "DAST_LIVE")}
    env.update(extra)
    return env


def _sample_suite(tmp_path: Path, count: int = 13) -> Path:
    """Copy tests/conftest.py and a sample suite with parametrized tests into an isolated dir."""
    suite = tmp_path / "suite"
    suite.mkdir()
    shutil.copy2(CONFTEST, suite / "conftest.py")
    lines = ["import pytest\n"]
    for i in range(count - 3):
        lines.append(f"def test_case_{i:02d}():\n    assert True\n")
    lines.append('@pytest.mark.parametrize("v", ["a", "b", "c"])\ndef test_param(v):\n    assert v\n')
    (suite / "test_sample.py").write_text("\n".join(lines))
    return suite


def _run_pytest(cwd: Path, *args: str, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "pytest", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        stdin=subprocess.DEVNULL,
    )


def _collected_nodeids(stdout: str) -> list[str]:
    return [line.strip() for line in stdout.splitlines() if "::" in line and not line.startswith("=")]


# --- Part A: tests/conftest.py sharding semantics & xdist compatibility ----------------------------------------


@pytest.mark.parametrize("total", [4, 8])
def test_sharding_is_an_exact_disjoint_partition_of_100_percent_of_items(tmp_path: Path, total: int):
    suite = _sample_suite(tmp_path, count=19)
    full = _run_pytest(suite, "--collect-only", "-q", env=_clean_env())
    assert full.returncode == 0, full.stdout + full.stderr
    expected = sorted(_collected_nodeids(full.stdout))
    assert len(expected) == 19, expected

    seen: list[str] = []
    per_shard: list[list[str]] = []
    for idx in range(total):
        res = _run_pytest(
            suite,
            "--collect-only",
            "-q",
            env=_clean_env(GYST_SHARD_INDEX=str(idx), GYST_SHARD_TOTAL=str(total)),
        )
        assert res.returncode == 0, res.stdout + res.stderr
        shard_items = _collected_nodeids(res.stdout)
        assert shard_items, f"shard {idx} collected nothing"
        per_shard.append(shard_items)
        seen.extend(shard_items)

    # Disjointness and complete union
    assert len(seen) == len(set(seen)), f"duplicate items across shards: {per_shard}"
    assert sorted(seen) == expected
    # Balanced split: max size difference across shards is at most 1
    sizes = [len(s) for s in per_shard]
    assert max(sizes) - min(sizes) <= 1, sizes


def test_sharding_balances_each_file_breaks_periodic_aliasing_and_ignores_pythonhashseed(tmp_path: Path):
    """Heavy files spread evenly across all 8 shards, periodic fast/slow pairs do not alias, and
    different PYTHONHASHSEED values yield identical shard membership and order."""
    suite = tmp_path / "multi"
    suite.mkdir()
    shutil.copy2(CONFTEST, suite / "conftest.py")
    (suite / "test_heavy_a.py").write_text(
        "import pytest\n"
        '@pytest.mark.parametrize("speed", ["fast", "slow"])\n'
        '@pytest.mark.parametrize("idx", [f"{i:02d}" for i in range(16)])\n'
        "def test_pair(idx, speed):\n"
        "    assert speed\n"
    )
    (suite / "test_heavy_b.py").write_text("\n".join(f"def test_b_{i:02d}():\n    assert True\n" for i in range(17)))

    per_shard_a: list[int] = []
    per_shard_b: list[int] = []
    slow_per_shard: list[int] = []
    all_a_nodeids: list[str] = []
    for idx in range(8):
        res_a = _run_pytest(
            suite,
            "--collect-only",
            "-q",
            env=_clean_env(GYST_SHARD_INDEX=str(idx), GYST_SHARD_TOTAL="8", PYTHONHASHSEED="1"),
        )
        res_b = _run_pytest(
            suite,
            "--collect-only",
            "-q",
            env=_clean_env(GYST_SHARD_INDEX=str(idx), GYST_SHARD_TOTAL="8", PYTHONHASHSEED="99999"),
        )
        assert res_a.returncode == 0 and res_b.returncode == 0
        items_a = _collected_nodeids(res_a.stdout)
        items_b = _collected_nodeids(res_b.stdout)
        assert items_a == items_b, f"shard {idx} varied with PYTHONHASHSEED"
        a_items = [n for n in items_a if n.startswith("test_heavy_a.py::")]
        all_a_nodeids.extend(a_items)
        per_shard_a.append(len(a_items))
        per_shard_b.append(sum(1 for n in items_a if n.startswith("test_heavy_b.py::")))
        slow_per_shard.append(sum(1 for n in a_items if "-slow]" in n))

    # 32 items in test_heavy_a.py -> exactly 4 per shard; 17 items in test_heavy_b.py -> 2 or 3 per shard.
    assert per_shard_a == [4] * 8, per_shard_a
    assert sorted(per_shard_b) == [2, 2, 2, 2, 2, 2, 2, 3], per_shard_b
    # Negative proof: plain lexicographic stride aliases all 16 slow cases onto odd shards (0 on even shards).
    lex_ordered = sorted(all_a_nodeids)
    lex_even_slow = sum(1 for pos, n in enumerate(lex_ordered) if pos % 2 == 0 and "-slow]" in n)
    assert lex_even_slow == 0
    # SHA-256 permutation breaks that parity aliasing so both even and odd shards carry slow cases.
    assert sum(slow_per_shard) == 16
    assert sum(slow_per_shard[0::2]) > 0 and sum(slow_per_shard[1::2]) > 0, slow_per_shard


def test_sharding_noop_when_both_env_vars_are_empty_strings(tmp_path: Path):
    suite = _sample_suite(tmp_path, count=8)
    full = _run_pytest(suite, "--collect-only", "-q", env=_clean_env())
    empty = _run_pytest(suite, "--collect-only", "-q", env=_clean_env(GYST_SHARD_INDEX="", GYST_SHARD_TOTAL=""))
    assert full.returncode == 0 and empty.returncode == 0
    assert sorted(_collected_nodeids(empty.stdout)) == sorted(_collected_nodeids(full.stdout))


@pytest.mark.parametrize(
    ("shard_env", "reason"),
    [
        ({"GYST_SHARD_INDEX": "0"}, "total missing"),
        ({"GYST_SHARD_TOTAL": "4"}, "index missing"),
        ({"GYST_SHARD_INDEX": "0", "GYST_SHARD_TOTAL": ""}, "total empty"),
        ({"GYST_SHARD_INDEX": "", "GYST_SHARD_TOTAL": "4"}, "index empty"),
        ({"GYST_SHARD_INDEX": "4", "GYST_SHARD_TOTAL": "4"}, "index == total"),
        ({"GYST_SHARD_INDEX": "5", "GYST_SHARD_TOTAL": "4"}, "index > total"),
        ({"GYST_SHARD_INDEX": "-1", "GYST_SHARD_TOTAL": "4"}, "negative index"),
        ({"GYST_SHARD_INDEX": "0", "GYST_SHARD_TOTAL": "0"}, "zero total"),
        ({"GYST_SHARD_INDEX": "0", "GYST_SHARD_TOTAL": "-4"}, "negative total"),
        ({"GYST_SHARD_INDEX": "abc", "GYST_SHARD_TOTAL": "4"}, "non-numeric index"),
        ({"GYST_SHARD_INDEX": "0", "GYST_SHARD_TOTAL": "four"}, "non-numeric total"),
        ({"GYST_SHARD_INDEX": "+0", "GYST_SHARD_TOTAL": "4"}, "plus sign"),
        ({"GYST_SHARD_INDEX": " 0 ", "GYST_SHARD_TOTAL": "4"}, "whitespace padded"),
        ({"GYST_SHARD_INDEX": "01", "GYST_SHARD_TOTAL": "4"}, "leading zero"),
        ({"GYST_SHARD_INDEX": "0\n", "GYST_SHARD_TOTAL": "4"}, "trailing newline"),
        ({"GYST_SHARD_INDEX": "1_0", "GYST_SHARD_TOTAL": "20"}, "underscore literal"),
        ({"GYST_SHARD_INDEX": "١", "GYST_SHARD_TOTAL": "4"}, "non-ASCII digit"),
    ],
)
def test_invalid_shard_env_fails_closed(tmp_path: Path, shard_env: dict[str, str], reason: str):
    suite = _sample_suite(tmp_path, count=6)
    res = _run_pytest(suite, "--collect-only", "-q", env=_clean_env(**shard_env))
    assert res.returncode != 0, f"{reason} ({shard_env}) was accepted:\n{res.stdout}\n{res.stderr}"
    assert "ERROR:" in (res.stdout + res.stderr)


def test_sharding_order_is_independent_of_initial_collection_order(monkeypatch: pytest.MonkeyPatch):
    """xdist workers abort if their collected item lists differ in order; sorting by nodeid guarantees identity."""

    class _Item:
        def __init__(self, nodeid: str) -> None:
            self.nodeid = nodeid

    class _Hook:
        def __init__(self) -> None:
            self.deselected: list[_Item] = []

        def pytest_deselected(self, items: list[_Item]) -> None:
            self.deselected.extend(items)

    class _Config:
        def __init__(self) -> None:
            self.hook = _Hook()

    nodeids = [f"tests/test_mod.py::test_{i:02d}" for i in range(12)]
    for idx in range(4):
        monkeypatch.setenv("GYST_SHARD_INDEX", str(idx))
        monkeypatch.setenv("GYST_SHARD_TOTAL", "4")
        forward = [_Item(n) for n in nodeids]
        reversed_items = [_Item(n) for n in reversed(nodeids)]
        cfg_a, cfg_b = _Config(), _Config()
        gyst_conftest.pytest_collection_modifyitems(cfg_a, forward)
        gyst_conftest.pytest_collection_modifyitems(cfg_b, reversed_items)
        assert [i.nodeid for i in forward] == [i.nodeid for i in reversed_items]
        assert len(forward) + len(cfg_a.hook.deselected) == len(nodeids)


def test_sharding_works_cleanly_under_pytest_xdist(tmp_path: Path):
    """xdist requires every worker to collect identical items in identical order."""
    if importlib.util.find_spec("xdist") is None:
        if os.environ.get("CI"):
            pytest.fail("pytest-xdist must be installed in CI (requirements-dev.txt)")
        pytest.skip("pytest-xdist is not installed in this local venv")
    suite = _sample_suite(tmp_path, count=20)
    ran_total = 0
    for idx in range(8):
        res = _run_pytest(
            suite,
            "-q",
            "-n",
            "2",
            env=_clean_env(GYST_SHARD_INDEX=str(idx), GYST_SHARD_TOTAL="8"),
        )
        assert res.returncode == 0, f"shard {idx} failed under xdist:\n{res.stdout}\n{res.stderr}"
        m = re.search(r"(\d+) passed", res.stdout)
        assert m, res.stdout
        ran_total += int(m.group(1))
    assert ran_total == 20


# --- Part B: ci.yml `test` job matrix invariants ---------------------------------------------------------------


def test_ci_test_matrix_has_contiguous_shards_matching_total_and_no_run_interpolation():
    doc = load(CI_YML)
    test_job = jobs(doc)["test"]
    strategy = test_job["strategy"]
    assert strategy["fail-fast"] is False
    shards = strategy["matrix"]["shard"]
    assert isinstance(shards, list) and len(shards) == 8
    assert all(isinstance(s, int) and not isinstance(s, bool) for s in shards)
    assert shards == list(range(len(shards))), f"shards must be contiguous 0..N-1, got {shards!r}"
    assert f"/{len(shards)})" in str(test_job.get("name", ""))

    run_step = next(s for s in steps_of(test_job) if s.get("name") == "Run the tests")
    env = run_step.get("env") or {}
    assert env["GYST_SHARD_INDEX"] == "${{ matrix.shard }}"
    assert env["GYST_SHARD_TOTAL"] == str(len(shards))
    assert "${{" not in str(run_step["run"])


def test_ci_changes_never_skips_conftest():
    doc = load(CI_YML)
    (classify,) = [s for s in steps_of(jobs(doc)["changes"]) if s.get("id") == "c"]
    never = set(classify["with"]["never-skip-patterns"].split())
    assert "tests/conftest.py" in never


# --- Part C: ci.yml `dast-live` matrix 100% coverage & bash guard ---------------------------------------------


def _live_functions_in_test_dast() -> list[str]:
    """Every top-level test function in tests/test_dast.py decorated with @live or containing 'live'."""
    tree = ast.parse(TEST_DAST.read_text(), filename=str(TEST_DAST))
    found: list[str] = []
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef) or not node.name.startswith("test_"):
            continue
        has_live_decorator = any(isinstance(d, ast.Name) and d.id == "live" for d in node.decorator_list)
        if has_live_decorator or "live" in node.name.lower():
            found.append(node.name)
    return found


def dast_live_matrix_problems(doc: dict, live_functions: list[str]) -> list[str]:
    """Validate ci.yml's `dast-live` matrix against the live tests in tests/test_dast.py."""
    problems: list[str] = []
    job = jobs(doc)["dast-live"]
    strategy = job.get("strategy") or {}
    if strategy.get("fail-fast") is not False:
        problems.append("dast-live strategy must set fail-fast: false")
    entries = (strategy.get("matrix") or {}).get("include")
    if not isinstance(entries, list) or not entries:
        return [*problems, "dast-live strategy.matrix.include must be a non-empty list"]

    seen_groups: set[str] = set()
    seen_tests: list[str] = []
    for entry in entries:
        group = entry.get("group")
        if not isinstance(group, str) or not re.fullmatch(r"[a-z0-9-]+", group):
            problems.append(f"invalid group name: {group!r}")
        elif group in seen_groups:
            problems.append(f"duplicate group name: {group!r}")
        else:
            seen_groups.add(group)

        raw_tests = entry.get("tests")
        if not isinstance(raw_tests, str) or not raw_tests.strip():
            problems.append(f"group {group!r} has empty tests")
            continue
        if "\n" in raw_tests or "\r" in raw_tests:
            problems.append(f"group {group!r} tests must be a single line")
        names = raw_tests.split()
        for name in names:
            if not re.fullmatch(r"test_live_[A-Za-z0-9_]+", name):
                problems.append(f"group {group!r} has invalid live test name {name!r}")
            seen_tests.append(name)

    dupes = sorted({name for name in seen_tests if seen_tests.count(name) > 1})
    if dupes:
        problems.append(f"duplicate live test(s) across matrix groups: {dupes}")

    expected = set(live_functions)
    listed = set(seen_tests)
    missing = sorted(expected - listed)
    extra = sorted(listed - expected)
    if missing:
        problems.append(f"live test(s) in tests/test_dast.py missing from ci.yml dast-live matrix: {missing}")
    if extra:
        problems.append(f"dast-live matrix names nonexistent test(s): {extra}")

    run_step = next((s for s in steps_of(job) if s.get("name") == "Run the live scans"), None)
    if run_step is None:
        problems.append("missing 'Run the live scans' step")
    else:
        env = run_step.get("env") or {}
        if env.get("DAST_LIVE") != "1":
            problems.append("Run the live scans step must set DAST_LIVE: '1'")
        if env.get("DAST_LIVE_TESTS") != "${{ matrix.tests }}":
            problems.append("Run the live scans step must pass matrix.tests via DAST_LIVE_TESTS env")
        if "${{" in str(run_step.get("run", "")):
            problems.append("Run the live scans step must not interpolate ${{ }} in run:")

    return problems


def test_ci_dast_live_matrix_covers_100_percent_of_live_tests_in_test_dast():
    live_functions = _live_functions_in_test_dast()
    assert len(live_functions) >= 14, f"collected too few live tests: {live_functions}"
    doc = load(CI_YML)
    entries = jobs(doc)["dast-live"]["strategy"]["matrix"]["include"]
    assert len(entries) >= 6, f"expected >= 6 balanced dast-live groups, got {len(entries)}"
    assert dast_live_matrix_problems(doc, live_functions) == []


def test_ci_dast_live_matrix_collected_nodeids_match_pytest_k_live():
    """Verify via real pytest collection that every parametrized live item runs exactly once."""
    doc = load(CI_YML)
    entries = jobs(doc)["dast-live"]["strategy"]["matrix"]["include"]

    baseline = _run_pytest(
        REPO,
        "-o",
        "addopts=",
        "--collect-only",
        "-q",
        "tests/test_dast.py",
        "-k",
        "live",
        env=_clean_env(),
    )
    assert baseline.returncode == 0, baseline.stdout + baseline.stderr
    expected = sorted(_collected_nodeids(baseline.stdout))
    assert len(expected) >= 17, expected

    collected: list[str] = []
    for entry in entries:
        targets = [f"tests/test_dast.py::{name}" for name in entry["tests"].split()]
        res = _run_pytest(REPO, "-o", "addopts=", "--collect-only", "-q", *targets, env=_clean_env())
        assert res.returncode == 0, f"group {entry['group']} failed collection:\n{res.stdout}\n{res.stderr}"
        group_items = _collected_nodeids(res.stdout)
        assert 1 <= len(group_items) <= 3, (
            f"group {entry['group']} should stay balanced (1-3 items), collected {len(group_items)}: {group_items}"
        )
        collected.extend(group_items)

    assert len(collected) == len(set(collected)), "duplicate parametrized live items across groups"
    assert sorted(collected) == expected


def test_dast_live_matrix_guard_bites():
    """Mutations (omitted test, duplicate test, unknown test, fail-fast: true) must all be flagged."""
    live_functions = _live_functions_in_test_dast()
    base = load(CI_YML)
    assert dast_live_matrix_problems(base, live_functions) == []

    # Missing a newly added live test
    assert any("missing from ci.yml" in p for p in dast_live_matrix_problems(base, [*live_functions, "test_live_new"]))

    # Nonexistent test listed in matrix
    bad_extra = copy.deepcopy(base)
    bad_extra["jobs"]["dast-live"]["strategy"]["matrix"]["include"][0]["tests"] += " test_live_does_not_exist"
    assert any("nonexistent" in p for p in dast_live_matrix_problems(bad_extra, live_functions))

    # Duplicate test listed across two groups
    bad_dup = copy.deepcopy(base)
    first_name = bad_dup["jobs"]["dast-live"]["strategy"]["matrix"]["include"][0]["tests"].split()[0]
    bad_dup["jobs"]["dast-live"]["strategy"]["matrix"]["include"][1]["tests"] += f" {first_name}"
    assert any("duplicate live test" in p for p in dast_live_matrix_problems(bad_dup, live_functions))

    # fail-fast enabled
    bad_ff = copy.deepcopy(base)
    bad_ff["jobs"]["dast-live"]["strategy"]["fail-fast"] = True
    assert any("fail-fast: false" in p for p in dast_live_matrix_problems(bad_ff, live_functions))


@pytest.mark.parametrize(
    "bad_value",
    [
        "",
        "   ",
        "test_live_ok\ntest_live_second",
        "test_live_ok\rtest_live_second",
        "test_not_live_name",
        "--version",
        "test_live_ok;id",
        "$(id)",
        "test_live_*",
        "test_live_ok\ttest_live_other",
    ],
)
def test_dast_live_step_script_rejects_hostile_test_names(tmp_path: Path, bad_value: str):
    """Run the exact bash step from ci.yml with a fake pytest to prove hostile inputs fail closed."""
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    marker = tmp_path / "pytest-called"
    (fake_bin / "pytest").write_text(f"#!/usr/bin/env bash\ntouch '{marker}'\nexit 0\n")
    (fake_bin / "pytest").chmod(0o755)

    step = next(s for s in steps_of(jobs(load(CI_YML))["dast-live"]) if s.get("name") == "Run the live scans")
    env = {
        "PATH": f"{fake_bin}:/usr/bin:/bin",
        "DAST_LIVE": "1",
        "DAST_LIVE_TESTS": bad_value,
    }
    res = subprocess.run(
        ["bash", "--noprofile", "--norc", "-c", str(step["run"])],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
        stdin=subprocess.DEVNULL,
    )
    assert res.returncode != 0, f"hostile DAST_LIVE_TESTS={bad_value!r} was accepted:\n{res.stdout}\n{res.stderr}"
    assert not marker.exists(), f"pytest was invoked for hostile DAST_LIVE_TESTS={bad_value!r}"
