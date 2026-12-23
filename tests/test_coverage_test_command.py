"""python-ci `coverage-test-command`: a separate test command for the coverage leg only."""

from __future__ import annotations

from test_workflows import WORKFLOWS, jobs, load, steps_of, triggers

DOC = load(WORKFLOWS / "python-ci.yml")
INPUT = triggers(DOC)["workflow_call"]["inputs"].get("coverage-test-command")


def run_step() -> dict:
    return next(s for s in steps_of(jobs(DOC)["test"]) if s.get("name") == "Run tests")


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
    assert step["env"]["COMMAND"] == "${{ inputs.test-command }}"
    assert '"$IS_COVERAGE_LEG" = true' in step["run"]
    assert '-n "$COVERAGE_TEST_COMMAND"' in step["run"]
    assert "COMMAND=$COVERAGE_TEST_COMMAND" in step["run"]
