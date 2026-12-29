"""Default-on pytest-xdist and single-leg coverage in python-ci.yml (issue #409)."""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

import pytest
from test_workflows import REPO, WORKFLOWS, jobs, load, steps_of, triggers
from workflow_files import collect_workflows

PYTHON_CI = WORKFLOWS / "python-ci.yml"
DOC = load(PYTHON_CI)
INPUTS = triggers(DOC)["workflow_call"]["inputs"]
TEST_JOB = jobs(DOC)["test"]
NO_COV_FLAGS = "--no-cov -W ignore::pytest_cov.CovDisabledWarning"


def step_named(job: dict, name: str) -> dict:
    return next(s for s in steps_of(job) if s.get("name") == name)


def _make_pytest_recorder(tmp_path: Path, name: str = "pytest") -> Path:
    """Create a tiny executable stub that prints PYTEST_ADDOPTS and its argv without executing real tests."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    stub = bin_dir / name
    stub.write_text('#!/bin/sh\nprintf "addopts=%s|args=%s\\n" "$PYTEST_ADDOPTS" "$*"\n', encoding="utf-8")
    stub.chmod(stub.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return bin_dir


def exec_run_step(
    *,
    command: str,
    coverage_command: str = "",
    is_coverage_leg: str = "true",
    pytest_addopts: str = "-n auto",
    path_env: str | None = None,
    cwd: Path | None = None,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    step = step_named(TEST_JOB, "Run tests")
    env = {
        "PATH": path_env if path_env is not None else os.environ["PATH"],
        "COMMAND": command,
        "COVERAGE_TEST_COMMAND": coverage_command,
        "IS_COVERAGE_LEG": is_coverage_leg,
        "PYTEST_ADDOPTS": pytest_addopts,
    }
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        ["bash", "-c", step["run"]],
        env=env,
        cwd=str(cwd) if cwd is not None else None,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


# --- xdist default and opt-out ----------------------------------------------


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
    expr = step["env"]["PYTEST_ADDOPTS"]
    assert expr == "${{ inputs.xdist && format('-n {0}', inputs.xdist-workers) || '' }}"
    assert "${{" not in step["run"]
    assert "inputs." not in step["run"]


def test_fixture_ci_dogfoods_default_xdist_and_single_leg_coverage():
    ci_workflows = {p.name: p for p in collect_workflows(WORKFLOWS)}
    assert "ci.yml" in ci_workflows and "python-ci.yml" in ci_workflows
    fixture_with = jobs(load(ci_workflows["ci.yml"]))["fixture-ci"]["with"]
    assert "xdist" not in fixture_with, "fixture-ci should exercise python-ci.yml's xdist: true default"
    assert "--cov=fixture_app" in fixture_with["test-command"]
    assert "--cov-report=xml" in fixture_with["test-command"]
    assert float(fixture_with["coverage-threshold"]) > 0


# --- single-leg coverage enforcement ----------------------------------------


def test_coverage_leg_never_disables_coverage(tmp_path):
    bin_dir = _make_pytest_recorder(tmp_path)
    done = exec_run_step(
        command="pytest --cov=pkg --cov-report=xml",
        coverage_command="",
        is_coverage_leg="true",
        pytest_addopts="-n auto",
        path_env=f"{bin_dir}:{os.environ['PATH']}",
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "addopts=-n auto|args=--cov=pkg --cov-report=xml"


def test_coverage_leg_runs_coverage_test_command_without_no_cov(tmp_path):
    bin_dir = _make_pytest_recorder(tmp_path)
    done = exec_run_step(
        command="pytest",
        coverage_command="pytest --cov=pkg --cov-report=xml",
        is_coverage_leg="true",
        pytest_addopts="-n auto",
        path_env=f"{bin_dir}:{os.environ['PATH']}",
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "addopts=-n auto|args=--cov=pkg --cov-report=xml"


@pytest.mark.parametrize(
    ("command", "initial_addopts", "expected_addopts"),
    [
        ("pytest --cov=pkg --cov-report=xml", "-n auto", f"-n auto {NO_COV_FLAGS}"),
        ("pytest --cov pkg", "-n 4", f"-n 4 {NO_COV_FLAGS}"),
        ("pytest --cov", "", NO_COV_FLAGS),
        ("pytest --cov-report=xml", "-n auto", f"-n auto {NO_COV_FLAGS}"),
        ("pytest --cov-fail-under=80", "-n auto", f"-n auto {NO_COV_FLAGS}"),
        ("pytest --cov-branch", "-n auto", f"-n auto {NO_COV_FLAGS}"),
        ("pytest --cov-config=.coveragerc", "-n auto", f"-n auto {NO_COV_FLAGS}"),
        ("pytest --cov-append", "-n auto", f"-n auto {NO_COV_FLAGS}"),
        ("true\npytest \\\n  --cov=pkg", "-n auto", f"-n auto {NO_COV_FLAGS}"),
    ],
)
def test_non_coverage_leg_disables_pytest_cov_for_cov_commands(tmp_path, command, initial_addopts, expected_addopts):
    bin_dir = _make_pytest_recorder(tmp_path)
    done = exec_run_step(
        command=command,
        coverage_command="",
        is_coverage_leg="false",
        pytest_addopts=initial_addopts,
        path_env=f"{bin_dir}:{os.environ['PATH']}",
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip().startswith(f"addopts={expected_addopts}|args=")


def test_non_coverage_leg_disables_pytest_cov_even_for_unactivated_venv_or_user_site(tmp_path):
    """Works regardless of which Python interpreter runs pytest (venv, --user, custom PYTHONUSERBASE)."""
    venv_bin = tmp_path / ".venv" / "bin"
    venv_bin.mkdir(parents=True)
    venv_py = venv_bin / "python"
    venv_py.write_text('#!/bin/sh\nprintf "addopts=%s\\n" "$PYTEST_ADDOPTS"\n', encoding="utf-8")
    venv_py.chmod(venv_py.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    done = exec_run_step(
        command=f"{venv_py} -m pytest --cov=pkg --cov-report=xml",
        coverage_command="",
        is_coverage_leg="false",
        pytest_addopts="-n auto",
        extra_env={"PYTHONUSERBASE": str(tmp_path / "custom-ub")},
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == f"addopts=-n auto {NO_COV_FLAGS}"


@pytest.mark.parametrize(
    "command",
    [
        "pytest",
        "pytest -q tests/",
        "pytest --coverage",
        "pytest tests/test--cov.py",
        "pytest --no-cov",
    ],
)
def test_non_coverage_leg_leaves_addopts_unchanged_without_cov_flags(tmp_path, command):
    bin_dir = _make_pytest_recorder(tmp_path)
    done = exec_run_step(
        command=command,
        coverage_command="",
        is_coverage_leg="false",
        pytest_addopts="-n auto",
        path_env=f"{bin_dir}:{os.environ['PATH']}",
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip().startswith("addopts=-n auto|args=")


def test_non_coverage_leg_respects_pytest_disable_plugin_autoload(tmp_path):
    """When PYTEST_DISABLE_PLUGIN_AUTOLOAD is set, do not inject --no-cov (pytest would reject it)."""
    bin_dir = _make_pytest_recorder(tmp_path)
    done = exec_run_step(
        command="pytest --cov=pkg",
        coverage_command="",
        is_coverage_leg="false",
        pytest_addopts="",
        path_env=f"{bin_dir}:{os.environ['PATH']}",
        extra_env={"PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"},
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "addopts=|args=--cov=pkg"


def test_non_coverage_leg_leaves_addopts_unchanged_when_coverage_test_command_set(tmp_path):
    bin_dir = _make_pytest_recorder(tmp_path)
    done = exec_run_step(
        command="pytest --cov=pkg",
        coverage_command="pytest --cov=pkg --cov-report=xml",
        is_coverage_leg="false",
        pytest_addopts="-n auto",
        path_env=f"{bin_dir}:{os.environ['PATH']}",
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "addopts=-n auto|args=--cov=pkg"


@pytest.mark.parametrize("bad_flag", ["", "TRUE", "False", "0", "maybe"])
def test_malformed_is_coverage_leg_fails_closed_without_disabling_coverage(tmp_path, bad_flag):
    """Only the exact literal 'false' disables coverage; anything else leaves coverage intact."""
    bin_dir = _make_pytest_recorder(tmp_path)
    done = exec_run_step(
        command="pytest --cov=pkg --cov-report=xml",
        coverage_command="",
        is_coverage_leg=bad_flag,
        pytest_addopts="-n auto",
        path_env=f"{bin_dir}:{os.environ['PATH']}",
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "addopts=-n auto|args=--cov=pkg --cov-report=xml"


def test_non_coverage_leg_spawns_no_python_before_command_and_preserves_pipefail(tmp_path):
    """Run tests never spawns python before COMMAND (no sitecustomize/.pth runs) and keeps pipefail."""
    marker = tmp_path / "python-invoked"
    bin_dir = _make_pytest_recorder(tmp_path)
    py_trap = bin_dir / "python"
    py_trap.write_text(f'#!/bin/sh\necho invoked > "{marker}"\nexit 99\n', encoding="utf-8")
    py_trap.chmod(py_trap.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    done = exec_run_step(
        command="pytest --cov=pkg --cov-report=xml",
        coverage_command="",
        is_coverage_leg="false",
        pytest_addopts="-n auto",
        path_env=f"{bin_dir}:{os.environ['PATH']}",
        cwd=tmp_path,
    )
    assert done.returncode == 0, done.stderr
    assert not marker.exists(), "Run tests wrapper must not invoke python before COMMAND"
    assert done.stdout.strip() == f"addopts=-n auto {NO_COV_FLAGS}|args=--cov=pkg --cov-report=xml"

    failed = exec_run_step(
        command="false | true",
        coverage_command="",
        is_coverage_leg="false",
        pytest_addopts="-n auto",
    )
    assert failed.returncode != 0, "pipefail must remain active on non-coverage legs"


def test_coverage_threshold_and_upload_remain_gated_to_coverage_leg():
    run_step = step_named(TEST_JOB, "Run tests")
    leg_expr = "matrix.python-version == inputs.coverage-python-version && matrix.runner == fromJSON(inputs.runners)[0]"
    assert leg_expr in run_step["env"]["IS_COVERAGE_LEG"]

    threshold_step = step_named(TEST_JOB, "Check the coverage threshold")
    assert leg_expr in threshold_step["if"]
    assert "inputs.coverage-threshold != ''" in threshold_step["if"]

    upload_step = step_named(TEST_JOB, "Upload coverage report")
    assert leg_expr in upload_step["if"]
    assert "hashFiles(inputs.coverage-file) != ''" in upload_step["if"]
