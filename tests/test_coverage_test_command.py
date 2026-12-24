"""python-ci `coverage-test-command`: a separate test command for the coverage leg only."""

from __future__ import annotations

import os
import subprocess

import pytest
from test_workflows import WORKFLOWS, jobs, load, steps_of, triggers

DOC = load(WORKFLOWS / "python-ci.yml")
INPUT = triggers(DOC)["workflow_call"]["inputs"].get("coverage-test-command")


def run_step() -> dict:
    return next(s for s in steps_of(jobs(DOC)["test"]) if s.get("name") == "Run tests")


def exec_run_step(
    *,
    command: str,
    coverage_command: str,
    is_coverage_leg: str,
    pytest_addopts: str = "",
) -> subprocess.CompletedProcess[str]:
    step = run_step()
    env = {
        "PATH": os.environ["PATH"],
        "COMMAND": command,
        "COVERAGE_TEST_COMMAND": coverage_command,
        "IS_COVERAGE_LEG": is_coverage_leg,
        "PYTEST_ADDOPTS": pytest_addopts,
    }
    return subprocess.run(["bash", "-c", step["run"]], env=env, capture_output=True, text=True, timeout=60)


def test_the_input_exists_and_defaults_to_empty():
    assert INPUT is not None
    assert INPUT["type"] == "string"
    assert INPUT["default"] == "", "empty keeps test-command on every leg"


def test_it_reaches_the_shell_only_through_env():
    step = run_step()
    assert step["env"]["COVERAGE_TEST_COMMAND"] == "${{ inputs.coverage-test-command }}"
    assert "inputs.coverage-test-command" not in step["run"]
    assert "${{" not in step["run"]


def test_it_selects_the_coverage_leg_only():
    step = run_step()
    leg = step["env"]["IS_COVERAGE_LEG"]
    assert "matrix.python-version == inputs.coverage-python-version" in leg
    assert "matrix.runner == fromJSON(inputs.runners)[0]" in leg
    assert leg.endswith("&& 'true' || 'false' }}")
    assert step["env"]["COMMAND"] == "${{ inputs.test-command }}"
    assert '"$IS_COVERAGE_LEG" = true' in step["run"]
    assert '-n "$COVERAGE_TEST_COMMAND"' in step["run"]
    assert "COMMAND=$COVERAGE_TEST_COMMAND" in step["run"]


@pytest.mark.parametrize(
    ("is_coverage_leg", "coverage_command", "expected"),
    [
        ("true", "echo coverage", "coverage"),
        ("true", "", "plain"),
        ("false", "echo coverage", "plain"),
        ("false", "", "plain"),
    ],
)
def test_run_step_executes_the_right_command_for_each_branch(is_coverage_leg, coverage_command, expected):
    done = exec_run_step(
        command="echo plain",
        coverage_command=coverage_command,
        is_coverage_leg=is_coverage_leg,
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == expected


def test_run_step_preserves_pipefail_and_pytest_addopts_on_both_branches():
    for is_coverage_leg, coverage_command in [
        ("true", 'printf "%s\\n" "cov:$PYTEST_ADDOPTS"'),
        ("false", 'printf "%s\\n" "cov:$PYTEST_ADDOPTS"'),
    ]:
        done = exec_run_step(
            command='printf "%s\\n" "plain:$PYTEST_ADDOPTS"',
            coverage_command=coverage_command,
            is_coverage_leg=is_coverage_leg,
            pytest_addopts="-n auto",
        )
        assert done.returncode == 0, done.stderr
        prefix = "cov" if is_coverage_leg == "true" else "plain"
        assert done.stdout.strip() == f"{prefix}:-n auto"

    failed = exec_run_step(
        command="true",
        coverage_command="false | true",
        is_coverage_leg="true",
    )
    assert failed.returncode != 0, "pipefail must remain active for coverage-test-command"


def threshold_step() -> dict:
    return next(s for s in steps_of(jobs(DOC)["test"]) if s.get("name") == "Check the coverage threshold")


def exec_threshold_step(tmp_path, *, xml_body: str, threshold: str) -> subprocess.CompletedProcess[str]:
    cov_file = tmp_path / "coverage.xml"
    cov_file.write_text(xml_body, encoding="utf-8")
    step = threshold_step()
    env = {
        "PATH": os.environ["PATH"],
        "THRESHOLD": threshold,
        "COVERAGE_FILE_PATH": str(cov_file),
    }
    return subprocess.run(["bash", "-c", step["run"]], env=env, capture_output=True, text=True, timeout=60)


@pytest.mark.parametrize("bad_rate", ["NaN", "nan", "inf", "-inf", "-0.1", "1.5", "not-a-number"])
def test_coverage_threshold_rejects_non_finite_and_out_of_range_line_rates(tmp_path, bad_rate):
    done = exec_threshold_step(tmp_path, xml_body=f'<coverage line-rate="{bad_rate}"/>', threshold="80")
    assert done.returncode != 0, f"expected non-zero exit for line-rate={bad_rate!r}, got stdout={done.stdout!r}"
    assert "::error::" in done.stdout


@pytest.mark.parametrize("bad_threshold", ["NaN", "inf", "-inf", "-1", "101", "not-a-number"])
def test_coverage_threshold_rejects_invalid_thresholds(tmp_path, bad_threshold):
    done = exec_threshold_step(tmp_path, xml_body='<coverage line-rate="0.95"/>', threshold=bad_threshold)
    assert done.returncode != 0, f"expected non-zero exit for threshold={bad_threshold!r}, got stdout={done.stdout!r}"
    assert "::error::" in done.stdout


def test_coverage_threshold_accepts_passing_and_fails_below_threshold(tmp_path):
    ok = exec_threshold_step(tmp_path, xml_body='<coverage line-rate="0.85"/>', threshold="80")
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert "total line coverage 85.00% (threshold 80%)" in ok.stdout

    low = exec_threshold_step(tmp_path, xml_body='<coverage line-rate="0.75"/>', threshold="80")
    assert low.returncode != 0
    assert "::error::coverage 75.00% is below the threshold 80%" in low.stdout
