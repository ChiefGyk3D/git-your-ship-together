"""Default-on pytest-xdist and single-leg coverage contract for python-ci.yml (issue #409)."""

from __future__ import annotations

import os
import re
import subprocess

import pytest
from test_workflows import REPO, WORKFLOWS, jobs, load, steps_of, triggers
from workflow_files import collect_workflows

PYTHON_CI = WORKFLOWS / "python-ci.yml"
DOC = load(PYTHON_CI)
INPUTS = triggers(DOC)["workflow_call"]["inputs"]
TEST_JOB = jobs(DOC)["test"]


def step_named(job: dict, name: str) -> dict:
    return next(s for s in steps_of(job) if s.get("name") == name)


def exec_run_step(
    *,
    command: str,
    coverage_command: str = "",
    is_coverage_leg: str = "true",
    pytest_addopts: str = "-n auto",
) -> subprocess.CompletedProcess[str]:
    step = step_named(TEST_JOB, "Run tests")
    env = {
        "PATH": os.environ["PATH"],
        "COMMAND": command,
        "COVERAGE_TEST_COMMAND": coverage_command,
        "IS_COVERAGE_LEG": is_coverage_leg,
        "PYTEST_ADDOPTS": pytest_addopts,
    }
    return subprocess.run(
        ["bash", "-c", step["run"]],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def test_xdist_defaults_to_true_with_opt_out_and_hash_lock():
    assert INPUTS["xdist"]["type"] == "boolean"
    assert INPUTS["xdist"]["default"] is True
    assert "xdist: false" in INPUTS["xdist"]["description"]
    assert INPUTS["xdist-workers"]["default"] == "auto"
    assert "xdist-version" not in INPUTS

    install = step_named(TEST_JOB, "Install pytest-xdist")
    assert install["if"] == "inputs.xdist"
    assert "--require-hashes" in install["run"]
    assert "--no-deps" in install["run"]
    assert "--only-binary=:all:" in install["run"]
    assert install["env"]["REQUIREMENTS"] == (REPO / ".github" / "requirements" / "pytest-xdist.txt").read_text()


def test_xdist_addopts_expression_supports_opt_out_and_no_template_in_run():
    step = step_named(TEST_JOB, "Run tests")
    assert step["env"]["PYTEST_ADDOPTS"] == "${{ inputs.xdist && format('-n {0}', inputs.xdist-workers) || '' }}"
    assert "${{" not in step["run"]
    assert "inputs." not in step["run"]


def test_fixture_ci_dogfoods_default_xdist_and_single_leg_coverage():
    ci_workflows = {p.name: p for p in collect_workflows(WORKFLOWS)}
    assert "ci.yml" in ci_workflows and "python-ci.yml" in ci_workflows
    fixture_with = jobs(load(ci_workflows["ci.yml"]))["fixture-ci"]["with"]
    assert "xdist" not in fixture_with, "fixture-ci should exercise python-ci.yml's xdist: true default"
    assert "--cov" not in fixture_with["test-command"], "non-coverage legs must skip coverage overhead"
    assert "--cov=fixture_app" in fixture_with["coverage-test-command"]
    assert "--cov-report=xml" in fixture_with["coverage-test-command"]
    assert float(fixture_with["coverage-threshold"]) > 0


def test_caller_examples_split_test_command_and_coverage_test_command():
    for rel_path in ("README.md", "docs/wiki/Workflow-python-ci.md"):
        text = (REPO / rel_path).read_text(encoding="utf-8")
        yaml_blocks = re.findall(r"```yaml\n(.*?)```", text, re.S)
        caller_blocks = [b for b in yaml_blocks if "python-ci.yml@" in b and "with:" in b]
        assert caller_blocks, f"{rel_path} must show a python-ci.yml caller example"
        for block in caller_blocks:
            assert re.search(r"^\s*test-command:\s*pytest\s*$", block, re.M), (
                f"{rel_path}: caller example test-command should stay free of --cov flags"
            )
            assert re.search(r"^\s*coverage-test-command:\s*pytest\s+.*--cov=", block, re.M), (
                f"{rel_path}: caller example should put --cov in coverage-test-command"
            )


@pytest.mark.parametrize(
    ("is_coverage_leg", "expected_label"),
    [
        ("true", "coverage"),
        ("false", "plain"),
        ("", "plain"),
        ("TRUE", "plain"),
        ("maybe", "plain"),
    ],
)
def test_single_leg_coverage_command_runs_only_on_exact_coverage_leg_with_addopts(is_coverage_leg, expected_label):
    done = exec_run_step(
        command='printf "plain:%s\\n" "$PYTEST_ADDOPTS"',
        coverage_command='printf "coverage:%s\\n" "$PYTEST_ADDOPTS"',
        is_coverage_leg=is_coverage_leg,
        pytest_addopts="-n auto",
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == f"{expected_label}:-n auto"


def test_coverage_threshold_and_upload_match_run_tests_coverage_leg():
    run_step = step_named(TEST_JOB, "Run tests")
    leg_expr = "matrix.python-version == inputs.coverage-python-version && matrix.runner == fromJSON(inputs.runners)[0]"
    assert leg_expr in run_step["env"]["IS_COVERAGE_LEG"]

    threshold_step = step_named(TEST_JOB, "Check the coverage threshold")
    assert leg_expr in threshold_step["if"]
    assert "inputs.coverage-threshold != ''" in threshold_step["if"]

    upload_step = step_named(TEST_JOB, "Upload coverage report")
    assert leg_expr in upload_step["if"]
    assert "hashFiles(inputs.coverage-file) != ''" in upload_step["if"]
