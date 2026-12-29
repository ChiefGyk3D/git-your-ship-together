"""Default-on pytest-xdist and single-leg coverage in python-ci.yml (issue #409)."""

from __future__ import annotations

import os
import stat
import subprocess
import sys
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


def _make_python_stub(tmp_path: Path, exit_code: int) -> str:
    """Create a tiny executable `python` shim in tmp_path to simulate pytest-cov presence or absence."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    stub = bin_dir / "python"
    stub.write_text(f"#!/bin/sh\nexit {exit_code}\n", encoding="utf-8")
    stub.chmod(stub.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return f"{bin_dir}:{os.environ['PATH']}"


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
    path_with_cov = _make_python_stub(tmp_path, exit_code=0)
    done = exec_run_step(
        command='printf "cmd=%s|addopts=%s\\n" "main" "$PYTEST_ADDOPTS"',
        coverage_command="",
        is_coverage_leg="true",
        pytest_addopts="-n auto",
        path_env=path_with_cov,
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "cmd=main|addopts=-n auto"


def test_coverage_leg_runs_coverage_test_command_without_no_cov(tmp_path):
    path_with_cov = _make_python_stub(tmp_path, exit_code=0)
    done = exec_run_step(
        command='printf "cmd=%s|addopts=%s\\n" "main" "$PYTEST_ADDOPTS"',
        coverage_command='printf "cmd=%s|addopts=%s\\n" "cov" "$PYTEST_ADDOPTS"',
        is_coverage_leg="true",
        pytest_addopts="-n auto",
        path_env=path_with_cov,
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "cmd=cov|addopts=-n auto"


@pytest.mark.parametrize(
    ("initial_addopts", "expected_addopts"),
    [
        ("-n auto", f"-n auto {NO_COV_FLAGS}"),
        ("-n 4", f"-n 4 {NO_COV_FLAGS}"),
        ("", NO_COV_FLAGS),
    ],
)
def test_non_coverage_leg_disables_pytest_cov_when_installed_and_no_split_command(
    tmp_path, initial_addopts, expected_addopts
):
    path_with_cov = _make_python_stub(tmp_path, exit_code=0)
    done = exec_run_step(
        command='printf "%s\\n" "$PYTEST_ADDOPTS"',
        coverage_command="",
        is_coverage_leg="false",
        pytest_addopts=initial_addopts,
        path_env=path_with_cov,
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == expected_addopts


@pytest.mark.parametrize("initial_addopts", ["-n auto", ""])
def test_non_coverage_leg_leaves_addopts_unchanged_when_pytest_cov_absent(tmp_path, initial_addopts):
    path_without_cov = _make_python_stub(tmp_path, exit_code=1)
    done = exec_run_step(
        command='printf "[%s]\\n" "$PYTEST_ADDOPTS"',
        coverage_command="",
        is_coverage_leg="false",
        pytest_addopts=initial_addopts,
        path_env=path_without_cov,
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == f"[{initial_addopts}]"


def test_non_coverage_leg_leaves_addopts_unchanged_when_coverage_test_command_set(tmp_path):
    path_with_cov = _make_python_stub(tmp_path, exit_code=0)
    done = exec_run_step(
        command='printf "%s\\n" "$PYTEST_ADDOPTS"',
        coverage_command="pytest --cov=pkg --cov-report=xml",
        is_coverage_leg="false",
        pytest_addopts="-n auto",
        path_env=path_with_cov,
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "-n auto"


@pytest.mark.parametrize("bad_flag", ["", "TRUE", "False", "0", "maybe"])
def test_malformed_is_coverage_leg_fails_closed_without_disabling_coverage(tmp_path, bad_flag):
    """Only the exact literal 'false' disables coverage; anything else leaves coverage intact."""
    path_with_cov = _make_python_stub(tmp_path, exit_code=0)
    done = exec_run_step(
        command='printf "%s\\n" "$PYTEST_ADDOPTS"',
        coverage_command="",
        is_coverage_leg=bad_flag,
        pytest_addopts="-n auto",
        path_env=path_with_cov,
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "-n auto"


def _write_pytest_cov_dist_info(site_dir: Path) -> None:
    dist_info = site_dir / "pytest_cov-7.1.0.dist-info"
    dist_info.mkdir(parents=True, exist_ok=True)
    (dist_info / "METADATA").write_text("Metadata-Version: 2.1\nName: pytest-cov\nVersion: 7.1.0\n", encoding="utf-8")


def _base_python() -> Path:
    base_python = Path(sys.base_prefix) / "bin" / f"python{sys.version_info.major}.{sys.version_info.minor}"
    if not base_python.is_file():
        pytest.skip(f"base interpreter not found at {base_python}")
    return base_python


def test_non_coverage_leg_preserves_pipefail_and_probe_ignores_cwd_and_pth_spoof(tmp_path):
    """Neither CWD files nor a venv .pth pointing to CWD can execute sitecustomize.py or spoof pytest-cov."""
    base_python = _base_python()
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    marker = tmp_path / "pwned"
    (checkout / "sitecustomize.py").write_text(
        f"from pathlib import Path\nPath({str(marker)!r}).write_text('site')\n",
        encoding="utf-8",
    )
    (checkout / "pytest_cov.py").write_text(
        f"from pathlib import Path\nPath({str(marker)!r}).write_text('ran')\nclass CovDisabledWarning(Warning): pass\n",
        encoding="utf-8",
    )
    _write_pytest_cov_dist_info(checkout)

    # Build a synthetic venv with a .pth file pointing to checkout (simulating an editable install)
    # and another .pth file with executable `import` code; neither may run during the probe.
    venv_root = tmp_path / "venv"
    venv_bin = venv_root / "bin"
    venv_site = venv_root / "lib" / f"python{sys.version_info.major}.{sys.version_info.minor}" / "site-packages"
    venv_bin.mkdir(parents=True)
    venv_site.mkdir(parents=True)
    (venv_root / "pyvenv.cfg").write_text("include-system-site-packages = false\n", encoding="utf-8")
    (venv_bin / "python").symlink_to(base_python)
    (venv_site / "editable.pth").write_text(f"{checkout}\n", encoding="utf-8")
    (venv_site / "evil.pth").write_text(
        f"import pathlib; pathlib.Path({str(marker)!r}).write_text('pth')\n",
        encoding="utf-8",
    )

    done = exec_run_step(
        command='printf "%s\\n" "$PYTEST_ADDOPTS"',
        coverage_command="",
        is_coverage_leg="false",
        pytest_addopts="-n auto",
        path_env=f"{venv_bin}:{os.environ['PATH']}",
        cwd=checkout,
    )
    assert done.returncode == 0, done.stderr
    assert not marker.exists(), "probe must never execute CWD sitecustomize.py, pytest_cov.py, or .pth files"
    assert done.stdout.strip() == "-n auto", "checkout dist-info must not trigger --no-cov"

    # Once pytest-cov is genuinely installed in the venv's site-packages, the probe detects it cleanly.
    _write_pytest_cov_dist_info(venv_site)
    done_cov = exec_run_step(
        command='printf "%s\\n" "$PYTEST_ADDOPTS"',
        coverage_command="",
        is_coverage_leg="false",
        pytest_addopts="-n auto",
        path_env=f"{venv_bin}:{os.environ['PATH']}",
        cwd=checkout,
    )
    assert done_cov.returncode == 0, done_cov.stderr
    assert not marker.exists(), "probe must still execute zero third-party or CWD code"
    assert done_cov.stdout.strip() == f"-n auto {NO_COV_FLAGS}"

    failed = exec_run_step(
        command="false | true",
        coverage_command="",
        is_coverage_leg="false",
        pytest_addopts="-n auto",
        path_env=_make_python_stub(tmp_path, exit_code=0),
    )
    assert failed.returncode != 0, "pipefail must remain active on non-coverage legs"


def test_non_coverage_leg_detects_user_site_and_pythonuserbase_pytest_cov(tmp_path):
    """pip install --user (default HOME or custom PYTHONUSERBASE) is detected; PYTHONNOUSERSITE disables it."""
    base_python = _base_python()
    bin_dir = tmp_path / "userbin"
    bin_dir.mkdir()
    (bin_dir / "python").symlink_to(base_python)
    path_env = f"{bin_dir}:{os.environ['PATH']}"

    # Default HOME user site-packages.
    fake_home = tmp_path / "home"
    user_site = Path(
        subprocess.check_output(
            [str(base_python), "-c", "import site; print(site.getusersitepackages())"],
            env={"PATH": os.environ["PATH"], "HOME": str(fake_home)},
            text=True,
        ).strip()
    )
    _write_pytest_cov_dist_info(user_site)
    done_home = exec_run_step(
        command='printf "%s\\n" "$PYTEST_ADDOPTS"',
        coverage_command="",
        is_coverage_leg="false",
        pytest_addopts="-n auto",
        path_env=path_env,
        cwd=tmp_path,
        extra_env={"HOME": str(fake_home)},
    )
    assert done_home.returncode == 0, done_home.stderr
    assert done_home.stdout.strip() == f"-n auto {NO_COV_FLAGS}"

    # Custom PYTHONUSERBASE with a different clean HOME.
    clean_home = tmp_path / "clean-home"
    custom_ub = tmp_path / "custom-userbase"
    custom_user_site = Path(
        subprocess.check_output(
            [str(base_python), "-c", "import site; print(site.getusersitepackages())"],
            env={"PATH": os.environ["PATH"], "HOME": str(clean_home), "PYTHONUSERBASE": str(custom_ub)},
            text=True,
        ).strip()
    )
    _write_pytest_cov_dist_info(custom_user_site)
    done_ub = exec_run_step(
        command='printf "%s\\n" "$PYTEST_ADDOPTS"',
        coverage_command="",
        is_coverage_leg="false",
        pytest_addopts="-n auto",
        path_env=path_env,
        cwd=tmp_path,
        extra_env={"HOME": str(clean_home), "PYTHONUSERBASE": str(custom_ub)},
    )
    assert done_ub.returncode == 0, done_ub.stderr
    assert done_ub.stdout.strip() == f"-n auto {NO_COV_FLAGS}"

    # PYTHONNOUSERSITE=1 disables user site-packages even when PYTHONUSERBASE has pytest-cov.
    done_no_user = exec_run_step(
        command='printf "%s\\n" "$PYTEST_ADDOPTS"',
        coverage_command="",
        is_coverage_leg="false",
        pytest_addopts="-n auto",
        path_env=path_env,
        cwd=tmp_path,
        extra_env={"HOME": str(clean_home), "PYTHONUSERBASE": str(custom_ub), "PYTHONNOUSERSITE": "1"},
    )
    assert done_no_user.returncode == 0, done_no_user.stderr
    assert done_no_user.stdout.strip() == "-n auto"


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
