"""Contract tests for the shared Ruff and mypy baseline and python-ci ruff-config input (#446)."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest
import yaml
from workflow_files import REPO, WORKFLOWS_DIR, collect_workflows

BASELINE_RUFF = REPO / "baseline" / "ruff.toml"
BASELINE_MYPY = REPO / "baseline" / "mypy.toml"
PYPROJECT = REPO / "pyproject.toml"
DRIFT_SCRIPT = REPO / "scripts" / "check_vendored_drift.py"
EM_DASH = "\u2014"


def _find_tool(name: str) -> str | None:
    sibling = Path(sys.executable).parent / name
    if sibling.is_file() and os.access(sibling, os.X_OK):
        return str(sibling)
    return shutil.which(name)


def _python_ci_doc() -> dict:
    workflows = {p.name: p for p in collect_workflows(WORKFLOWS_DIR)}
    assert "python-ci.yml" in workflows
    return yaml.safe_load(workflows["python-ci.yml"].read_text(encoding="utf-8"))


def _python_ci_steps() -> tuple[dict, dict, list[dict]]:
    doc = _python_ci_doc()
    steps = doc["jobs"]["lint"]["steps"]
    validate_step = next(s for s in steps if s.get("name") == "Validate ruff-config")
    lint_step = next(s for s in steps if s.get("name") == "Lint")
    return validate_step, lint_step, steps


def _write_fake_ruff(bin_dir: Path, log_file: Path, *, exit_code: int = 0) -> None:
    bin_dir.mkdir(parents=True, exist_ok=True)
    script = bin_dir / "ruff"
    script.write_text(
        f"""#!{sys.executable}
import json, os, sys
from pathlib import Path

record = {{
    "argv": sys.argv[1:],
    "RUFF_CONFIG": os.environ.get("RUFF_CONFIG"),
    "cwd": os.getcwd(),
}}
with Path({json.dumps(str(log_file))}).open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(record) + "\\n")
sys.exit({exit_code})
""",
        encoding="utf-8",
    )
    script.chmod(0o700)


def _run_step(
    step: dict,
    workspace: Path,
    *,
    ruff_config: str,
    command: str = "ruff check .",
    runner_os: str = "Linux",
    path_prefix: Path | None = None,
    strip_ruff: bool = False,
) -> subprocess.CompletedProcess[str]:
    if strip_ruff:
        # Provide python3 and bash without exposing any ruff executable on PATH.
        minimal_bin = workspace.parent / "minimal-bin"
        minimal_bin.mkdir(exist_ok=True)
        py_link = minimal_bin / "python3"
        if not py_link.exists():
            py_link.symlink_to(sys.executable)
        bash_path = shutil.which("bash") or "/bin/bash"
        bash_link = minimal_bin / "bash"
        if not bash_link.exists():
            bash_link.symlink_to(bash_path)
        env_path = str(minimal_bin)
    else:
        base_path = os.environ.get("PATH", "/usr/bin:/bin")
        py_dir = str(Path(sys.executable).resolve().parent)
        parts = [p for p in [str(path_prefix) if path_prefix else "", py_dir, base_path] if p]
        env_path = os.pathsep.join(parts)

    env = {
        "PATH": env_path,
        "HOME": str(workspace.parent),
        "TMPDIR": str(workspace.parent),
        "GITHUB_WORKSPACE": str(workspace),
        "RUNNER_OS_NAME": runner_os,
        "RUFF_CONFIG_INPUT": ruff_config,
        "COMMAND": command,
    }
    return subprocess.run(
        ["bash", "-c", step["run"]],
        cwd=workspace,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


# --- Canonical baseline files and GYST dogfooding ---------------------------


def test_baseline_ruff_toml_contract():
    text = BASELINE_RUFF.read_text(encoding="utf-8")
    assert EM_DASH not in text
    data = tomllib.loads(text)
    assert data["target-version"] == "py312"
    assert data["line-length"] == 100
    assert data["lint"]["select"] == ["E", "F", "B", "I", "UP", "S", "SIM", "RUF"]
    pfi = data["lint"]["per-file-ignores"]
    for pattern in ("tests/**", "**/tests/**", "test_*.py", "*_test.py", "conftest.py"):
        assert "S101" in pfi[pattern], f"missing S101 ignore for {pattern!r}"


def test_baseline_mypy_toml_contract():
    text = BASELINE_MYPY.read_text(encoding="utf-8")
    assert EM_DASH not in text
    data = tomllib.loads(text)
    mypy_cfg = data["tool"]["mypy"]
    assert mypy_cfg["python_version"] == "3.12"
    assert mypy_cfg["check_untyped_defs"] is True
    assert mypy_cfg["warn_redundant_casts"] is True
    assert mypy_cfg["warn_unused_ignores"] is True
    assert "files" not in mypy_cfg, "shared template must not hardcode a repo-specific files list"


def test_gyst_pyproject_dogfoods_shared_baselines():
    pyproj = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
    ruff_cfg = pyproj["tool"]["ruff"]
    assert ruff_cfg["extend"] == "baseline/ruff.toml"
    assert "target-version" not in ruff_cfg, "inherit target-version from baseline/ruff.toml"
    assert "select" not in ruff_cfg.get("lint", {}), "inherit lint.select from baseline/ruff.toml"

    baseline_mypy = tomllib.loads(BASELINE_MYPY.read_text(encoding="utf-8"))["tool"]["mypy"]
    gyst_mypy = pyproj["tool"]["mypy"]
    for key, expected in baseline_mypy.items():
        assert gyst_mypy.get(key) == expected, f"pyproject.toml [tool.mypy].{key} drifted from baseline/mypy.toml"


def test_live_ruff_enforces_unified_baseline_under_config_and_extend(tmp_path):
    ruff = _find_tool("ruff")
    if ruff is None:
        pytest.skip("ruff not installed in this environment")

    (tmp_path / "vendor" / "gyst").mkdir(parents=True)
    shutil.copyfile(BASELINE_RUFF, tmp_path / "vendor" / "gyst" / "ruff.toml")
    (tmp_path / "src").mkdir()
    (tmp_path / "tests").mkdir()

    (tmp_path / "src" / "clean.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a + b\n",
        encoding="utf-8",
    )
    (tmp_path / "tests" / "test_clean.py").write_text(
        "def test_add() -> None:\n    assert 1 + 1 == 2\n",
        encoding="utf-8",
    )

    # Clean project passes under --config
    ok_cfg = subprocess.run(
        [ruff, "check", "--no-cache", "--config", "vendor/gyst/ruff.toml", "src/", "tests/"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert ok_cfg.returncode == 0, ok_cfg.stdout + ok_cfg.stderr

    # Clean project passes under pyproject.toml extend = "vendor/gyst/ruff.toml"
    (tmp_path / "pyproject.toml").write_text('[tool.ruff]\nextend = "vendor/gyst/ruff.toml"\n', encoding="utf-8")
    ok_ext = subprocess.run(
        [ruff, "check", "--no-cache", "src/", "tests/"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert ok_ext.returncode == 0, ok_ext.stdout + ok_ext.stderr

    # Negative check: S, SIM, and RUF rules fire on src/
    (tmp_path / "src" / "bad.py").write_text(
        "def bad(d: dict[str, int]) -> bool:\n"
        "    assert d\n"
        "    if 'a' in d.keys():\n"
        "        return True\n"
        "    return False\n",
        encoding="utf-8",
    )
    bad = subprocess.run(
        [ruff, "check", "--no-cache", "--config", "vendor/gyst/ruff.toml", "src/bad.py"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert bad.returncode == 1
    assert "S101" in bad.stdout
    assert "SIM118" in bad.stdout


def test_live_mypy_enforces_baseline_template(tmp_path):
    mypy = _find_tool("mypy")
    if mypy is None:
        pytest.skip("mypy not installed in this environment")

    (tmp_path / "vendor" / "gyst").mkdir(parents=True)
    shutil.copyfile(BASELINE_MYPY, tmp_path / "vendor" / "gyst" / "mypy.toml")
    (tmp_path / "good.py").write_text("def square(n: int) -> int:\n    return n * n\n", encoding="utf-8")
    ok = subprocess.run(
        [mypy, "--config-file", "vendor/gyst/mypy.toml", "good.py"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert ok.returncode == 0, ok.stdout + ok.stderr

    # check_untyped_defs catches type mismatch inside an untyped function
    (tmp_path / "bad_untyped.py").write_text(
        "def f():\n    x: int = 'wrong'\n    return x\n",
        encoding="utf-8",
    )
    bad1 = subprocess.run(
        [mypy, "--config-file", "vendor/gyst/mypy.toml", "bad_untyped.py"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert bad1.returncode != 0
    assert "Incompatible types" in bad1.stdout

    # warn_unused_ignores catches stale type: ignore comments
    (tmp_path / "bad_ignore.py").write_text("x: int = 1  # type: ignore[assignment]\n", encoding="utf-8")
    bad2 = subprocess.run(
        [mypy, "--config-file", "vendor/gyst/mypy.toml", "bad_ignore.py"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert bad2.returncode != 0
    assert "unused-ignore" in bad2.stdout


# --- python-ci.yml ruff-config structure and execution ----------------------


def test_python_ci_ruff_config_input_and_step_wiring():
    doc = _python_ci_doc()
    triggers = doc.get("on") if "on" in doc else doc.get(True)
    spec = triggers["workflow_call"]["inputs"].get("ruff-config")
    assert spec is not None
    assert spec["type"] == "string"
    assert spec["default"] == ""
    assert spec["description"].strip()
    assert EM_DASH not in spec["description"]

    lint_job = doc["jobs"]["lint"]
    assert lint_job["permissions"] == {"contents": "read"}

    validate_step, lint_step, steps = _python_ci_steps()
    names = [s.get("name") for s in steps]
    assert names.index("Install linters") < names.index("Validate ruff-config") < names.index("Lint")

    assert validate_step["if"] == "inputs.ruff-config != ''"
    assert "continue-on-error" not in validate_step, "bad ruff-config must fail even if lint-continue-on-error is true"
    assert validate_step["shell"] == "bash"
    assert validate_step["env"]["RUNNER_OS_NAME"] == "${{ runner.os }}"
    assert validate_step["env"]["RUFF_CONFIG_INPUT"] == "${{ inputs.ruff-config }}"
    assert "${{" not in validate_step["run"]
    assert "sudo" not in validate_step["run"]
    assert "os.supports_dir_fd" in validate_step["run"]

    assert lint_step["shell"] == "bash"
    assert lint_step["continue-on-error"] == "${{ inputs.lint-continue-on-error }}"
    assert lint_step["env"]["COMMAND"] == "${{ inputs.lint-command }}"
    assert lint_step["env"]["RUNNER_OS_NAME"] == "${{ runner.os }}"
    assert lint_step["env"]["RUFF_CONFIG_INPUT"] == "${{ inputs.ruff-config }}"
    assert "${{" not in lint_step["run"]
    assert "sudo" not in lint_step["run"]
    assert "os.supports_dir_fd" in lint_step["run"]


@pytest.mark.parametrize(
    "bad_value",
    [
        " ",
        "   ",
        "\t",
        "\n",
        "\r\n",
        "\u00a0",
        " vendor/ruff.toml",
        "vendor/ruff.toml ",
        "../ruff.toml",
        "vendor/../../ruff.toml",
        "./ruff.toml",
        "vendor/./ruff.toml",
        "vendor//ruff.toml",
        "vendor/",
        ".",
        "..",
        "-ruff.toml",
        "--config",
        "--isolated",
        "line-length=100",
        "vendor/a=b.toml",
        "vendor\\ruff.toml",
        "/etc/passwd",
        "/tmp/ruff.toml",
        "C:ruff.toml",
        "C:/ruff.toml",
        "vendor/ruff.toml\n::warning::spoof",
        "vendor/ruff.toml\rfoo",
        "vendor/ruff\x1b.toml",
        "vendor/ruff\x7f.toml",
        "vendor/ruff\u202e.toml",
        "a" * 1001,
    ],
)
def test_ruff_config_rejects_hostile_strings_in_both_steps(tmp_path, bad_value):
    validate_step, lint_step, _ = _python_ci_steps()
    ws = tmp_path / "ws"
    ws.mkdir()
    log_file = tmp_path / "ruff.jsonl"
    bin_dir = tmp_path / "bin"
    _write_fake_ruff(bin_dir, log_file)

    for step in (validate_step, lint_step):
        proc = _run_step(step, ws, ruff_config=bad_value, command="ruff check .", path_prefix=bin_dir)
        assert proc.returncode != 0, f"expected refusal for {bad_value!r} in {step['name']}"
        assert "::error title=ruff-config::" in proc.stdout
        assert "::warning::spoof" not in proc.stdout
        assert not log_file.exists(), f"ruff must not execute for invalid ruff-config {bad_value!r}"


def test_ruff_config_rejects_symlinks_non_regular_files_bad_toml_and_missing_ruff(tmp_path):
    validate_step, lint_step, _ = _python_ci_steps()
    ws = tmp_path / "ws"
    (ws / "vendor").mkdir(parents=True)
    outside = tmp_path / "outside.toml"
    outside.write_text('target-version = "py312"\n', encoding="utf-8")
    outside_dir = tmp_path / "outside-dir"
    outside_dir.mkdir()
    (outside_dir / "ruff.toml").write_text('target-version = "py312"\n', encoding="utf-8")

    valid_inside = ws / "vendor" / "real.toml"
    valid_inside.write_text('target-version = "py312"\n', encoding="utf-8")

    # 1. Symlink file escaping workspace
    (ws / "vendor" / "escape.toml").symlink_to(outside)
    # 2. Symlink parent directory escaping workspace
    (ws / "escape-dir").symlink_to(outside_dir)
    # 3. Intra-workspace symlink (rejected by O_NOFOLLOW)
    (ws / "vendor" / "intra-link.toml").symlink_to(valid_inside)
    # 4. Directory instead of file
    (ws / "vendor" / "adir").mkdir()
    # 5. FIFO (named pipe)
    fifo = ws / "vendor" / "pipe.toml"
    os.mkfifo(fifo)
    # 6. Oversized file (> 1 MiB)
    (ws / "vendor" / "huge.toml").write_bytes(b"#" * ((1 << 20) + 16))
    # 7. Invalid UTF-8
    (ws / "vendor" / "bad-utf8.toml").write_bytes(b"\xff\xfe\x00")
    # 8. Malformed TOML
    (ws / "vendor" / "bad.toml").write_text("select = [\n", encoding="utf-8")

    bin_dir = tmp_path / "bin"
    log_file = tmp_path / "ruff.jsonl"
    _write_fake_ruff(bin_dir, log_file)

    bad_paths = [
        "vendor/missing.toml",
        "vendor/escape.toml",
        "escape-dir/ruff.toml",
        "vendor/intra-link.toml",
        "vendor/adir",
        "vendor/pipe.toml",
        "vendor/huge.toml",
        "vendor/bad-utf8.toml",
        "vendor/bad.toml",
    ]
    for rel in bad_paths:
        for step in (validate_step, lint_step):
            proc = _run_step(step, ws, ruff_config=rel, command="ruff check .", path_prefix=bin_dir)
            assert proc.returncode != 0, f"expected refusal for {rel!r} in {step['name']}"
            assert "::error title=ruff-config::" in proc.stdout
            assert not log_file.exists()

    # 9. Valid config file but ruff not on PATH
    for step in (validate_step, lint_step):
        proc = _run_step(step, ws, ruff_config="vendor/real.toml", command="ruff check .", strip_ruff=True)
        assert proc.returncode != 0, f"expected refusal when ruff is absent in {step['name']}"
        assert "::error title=ruff-config::" in proc.stdout


def test_empty_ruff_config_preserves_existing_lint_command_behavior(tmp_path):
    _, lint_step, _ = _python_ci_steps()
    ws = tmp_path / "ws"
    ws.mkdir()
    marker = ws / "ran.txt"
    proc = _run_step(
        lint_step,
        ws,
        ruff_config="",
        command=f'printf "rc=%s\\n" "${{RUFF_CONFIG-UNSET}}" > "{marker}"',
        strip_ruff=True,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert marker.read_text(encoding="utf-8") == "rc=UNSET\n"


@pytest.mark.parametrize("win_os", ["Windows", "windows", "WINDOWS"])
def test_ruff_config_fails_closed_on_windows_and_empty_still_passes(tmp_path, win_os):
    validate_step, lint_step, _ = _python_ci_steps()
    ws = tmp_path / "ws"
    (ws / "vendor").mkdir(parents=True)
    shutil.copyfile(BASELINE_RUFF, ws / "vendor" / "ruff.toml")
    bin_dir = tmp_path / "bin"
    log_file = tmp_path / "ruff.jsonl"
    _write_fake_ruff(bin_dir, log_file)

    for step in (validate_step, lint_step):
        proc = _run_step(
            step,
            ws,
            ruff_config="vendor/ruff.toml",
            command="ruff check .",
            runner_os=win_os,
            path_prefix=bin_dir,
        )
        assert proc.returncode != 0, f"expected POSIX refusal for {win_os!r} in {step['name']}"
        assert "::error title=ruff-config::ruff-config is only supported on POSIX runners" in proc.stdout
        assert not log_file.exists()

    # Empty ruff-config remains supported on Windows runners unchanged.
    marker = ws / "win-ok.txt"
    ok = _run_step(
        lint_step,
        ws,
        ruff_config="",
        command=f'printf "ok\\n" > "{marker}"',
        runner_os=win_os,
        strip_ruff=True,
    )
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert marker.read_text(encoding="utf-8") == "ok\n"


def test_valid_ruff_config_injects_config_flag_for_check_and_format(tmp_path):
    validate_step, lint_step, _ = _python_ci_steps()
    ws = tmp_path / "ws"
    (ws / "vendor" / "gyst").mkdir(parents=True)
    cfg = ws / "vendor" / "gyst" / "ruff.toml"
    shutil.copyfile(BASELINE_RUFF, cfg)
    bin_dir = tmp_path / "bin"
    log_file = tmp_path / "ruff.jsonl"
    _write_fake_ruff(bin_dir, log_file)

    val = _run_step(validate_step, ws, ruff_config="vendor/gyst/ruff.toml", path_prefix=bin_dir)
    assert val.returncode == 0, val.stdout + val.stderr
    # Validate ruff-config invokes ruff to schema-validate the config before Lint runs.
    val_records = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]
    assert len(val_records) == 1
    assert val_records[0]["argv"][:4] == ["check", "--no-cache", "--config", str(cfg.resolve())]
    assert "--ignore" in val_records[0]["argv"] and "ALL" in val_records[0]["argv"]
    log_file.unlink()

    cmd = "\n".join(
        [
            "ruff check src/ tests/",
            "ruff format --check src/ tests/",
            "ruff --quiet check src/",
            "ruff --color never check src/",
            'ruff --config "line-length = 120" check src/',
            "ruff check -- --isolated",
            'ruff check --config "line-length = 120" src/',
            "ruff check --config other.toml src/",
            "ruff check --config=other.toml src/",
            "ruff check --isolated src/",
            "ruff --version",
            "ruff check --help",
        ]
    )
    lint = _run_step(lint_step, ws, ruff_config="vendor/gyst/ruff.toml", command=cmd, path_prefix=bin_dir)
    assert lint.returncode == 0, lint.stdout + lint.stderr

    expected_cfg = str(cfg.resolve())
    records = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]
    assert len(records) == 12
    assert all(r["RUFF_CONFIG"] == "vendor/gyst/ruff.toml" for r in records)

    assert records[0]["argv"] == ["check", "--config", expected_cfg, "src/", "tests/"]
    assert records[1]["argv"] == ["format", "--config", expected_cfg, "--check", "src/", "tests/"]
    assert records[2]["argv"] == ["--quiet", "check", "--config", expected_cfg, "src/"]
    assert records[3]["argv"] == ["--color", "never", "check", "--config", expected_cfg, "src/"]
    assert records[4]["argv"] == ["--config", expected_cfg, "--config", "line-length = 120", "check", "src/"]
    assert records[5]["argv"] == ["check", "--config", expected_cfg, "--", "--isolated"]
    assert records[6]["argv"] == ["check", "--config", expected_cfg, "--config", "line-length = 120", "src/"]
    assert records[7]["argv"] == ["check", "--config", "other.toml", "src/"]
    assert records[8]["argv"] == ["check", "--config=other.toml", "src/"]
    assert records[9]["argv"] == ["check", "--isolated", "src/"]
    assert records[10]["argv"] == ["--version"]
    assert records[11]["argv"] == ["check", "--help"]

    # Temp shim directory must be removed after the step exits.
    leftovers = list(tmp_path.glob("gyst-ruff-config-*"))
    assert leftovers == []


def test_lint_step_propagates_nonzero_exit_code_with_ruff_config(tmp_path):
    _, lint_step, _ = _python_ci_steps()
    ws = tmp_path / "ws"
    (ws / "vendor").mkdir(parents=True)
    shutil.copyfile(BASELINE_RUFF, ws / "vendor" / "ruff.toml")
    bin_dir = tmp_path / "bin"
    log_file = tmp_path / "ruff.jsonl"
    _write_fake_ruff(bin_dir, log_file, exit_code=1)

    proc = _run_step(lint_step, ws, ruff_config="vendor/ruff.toml", command="ruff check .", path_prefix=bin_dir)
    assert proc.returncode == 1
    assert log_file.exists()


def test_lint_step_end_to_end_with_real_ruff_binary(tmp_path):
    ruff = _find_tool("ruff")
    if ruff is None:
        pytest.skip("ruff not installed in this environment")

    validate_step, lint_step, _ = _python_ci_steps()
    ws = tmp_path / "ws"
    (ws / "vendor" / "gyst").mkdir(parents=True)
    shutil.copyfile(BASELINE_RUFF, ws / "vendor" / "gyst" / "ruff.toml")
    (ws / "src").mkdir()
    (ws / "tests").mkdir()
    (ws / "src" / "app.py").write_text("def greet(name: str) -> str:\n    return f'hi {name}'\n", encoding="utf-8")
    (ws / "tests" / "test_app.py").write_text("def test_ok() -> None:\n    assert True\n", encoding="utf-8")

    ruff_dir = Path(ruff).resolve().parent
    cmd = "ruff check --no-cache src/ tests/ && ruff format --no-cache --check src/ tests/"
    # Clean file needs double quotes for ruff format; verify format --check fails on single quotes.
    bad_fmt = _run_step(lint_step, ws, ruff_config="vendor/gyst/ruff.toml", command=cmd, path_prefix=ruff_dir)
    assert bad_fmt.returncode != 0

    (ws / "src" / "app.py").write_text('def greet(name: str) -> str:\n    return f"hi {name}"\n', encoding="utf-8")
    ok = _run_step(lint_step, ws, ruff_config="vendor/gyst/ruff.toml", command=cmd, path_prefix=ruff_dir)
    assert ok.returncode == 0, ok.stdout + ok.stderr

    # Root-level ruff.toml (no parent directory segments) also validates and executes cleanly.
    shutil.copyfile(BASELINE_RUFF, ws / "ruff.toml")
    ok_root = _run_step(lint_step, ws, ruff_config="ruff.toml", command=cmd, path_prefix=ruff_dir)
    assert ok_root.returncode == 0, ok_root.stdout + ok_root.stderr

    # Daybreak finding 1 regression: global inline --config before `check` still loads shared baseline
    # AND applies the inline override (105-char line passes at line-length=120 while S101 still fires).
    long_line = 'x = "' + ("a" * 100) + '"\n'
    (ws / "src" / "app.py").write_text(f"def greet() -> str:\n    {long_line}    return x\n", encoding="utf-8")
    ok_global_override = _run_step(
        lint_step,
        ws,
        ruff_config="vendor/gyst/ruff.toml",
        command='ruff --config "line-length = 120" check --no-cache src/ tests/',
        path_prefix=ruff_dir,
    )
    assert ok_global_override.returncode == 0, ok_global_override.stdout + ok_global_override.stderr
    (ws / "src" / "app.py").write_text(
        f"def greet() -> str:\n    assert True\n    {long_line}    return x\n",
        encoding="utf-8",
    )
    bad_global_override = _run_step(
        lint_step,
        ws,
        ruff_config="vendor/gyst/ruff.toml",
        command='ruff --config "line-length = 120" check --no-cache src/ tests/',
        path_prefix=ruff_dir,
    )
    assert bad_global_override.returncode != 0
    assert "S101" in bad_global_override.stdout
    assert "E501" not in bad_global_override.stdout

    # Daybreak finding 2 regression: syntactically valid TOML with invalid Ruff schema fails closed
    # in Validate ruff-config (which has no continue-on-error).
    (ws / "vendor" / "gyst" / "bad-schema.toml").write_text('target-version = "bogus"\n', encoding="utf-8")
    bad_schema = _run_step(
        validate_step,
        ws,
        ruff_config="vendor/gyst/bad-schema.toml",
        path_prefix=ruff_dir,
    )
    assert bad_schema.returncode != 0
    assert "::error title=ruff-config::ruff rejected the configuration file" in bad_schema.stdout

    # Verify S101 fires in src/ while allowed in tests/
    (ws / "src" / "app.py").write_text(
        'def greet(name: str) -> str:\n    assert name\n    return f"hi {name}"\n',
        encoding="utf-8",
    )
    bad_lint = _run_step(lint_step, ws, ruff_config="vendor/gyst/ruff.toml", command=cmd, path_prefix=ruff_dir)
    assert bad_lint.returncode != 0
    assert "S101" in bad_lint.stdout


# --- vendored-drift.yml compatibility ---------------------------------------


def test_baseline_configs_work_with_check_vendored_drift(tmp_path):
    vendor_dir = tmp_path / "vendor" / "gyst"
    vendor_dir.mkdir(parents=True)
    fake_commit = "a" * 40

    locks: list[Path] = []
    for src, name in ((BASELINE_RUFF, "ruff.toml"), (BASELINE_MYPY, "mypy.toml")):
        dest = vendor_dir / name
        data = src.read_bytes()
        dest.write_bytes(data)
        lock = vendor_dir / f"{name}.lock.json"
        lock.write_text(
            json.dumps(
                {
                    "vendored": f"vendor/gyst/{name}",
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "source": {
                        "repo": "ChiefGyk3D/git-your-ship-together",
                        "path": f"baseline/{name}",
                        "commit": fake_commit,
                    },
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        locks.append(lock)

    base_cmd = [
        sys.executable,
        "-I",
        str(DRIFT_SCRIPT),
        "--root",
        str(tmp_path),
        "--lock",
        str(locks[0]),
        "--lock",
        str(locks[1]),
    ]

    ok = subprocess.run(base_cmd, capture_output=True, text=True, timeout=30, check=False)
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert "ok   2 lock(s)" in ok.stdout

    # Drift in ruff.toml must fail
    ruff_bytes = (vendor_dir / "ruff.toml").read_bytes()
    (vendor_dir / "ruff.toml").write_bytes(ruff_bytes + b"\n# drift\n")
    drifted_ruff = subprocess.run(base_cmd, capture_output=True, text=True, timeout=30, check=False)
    assert drifted_ruff.returncode == 1
    assert "hash mismatch" in drifted_ruff.stdout
    (vendor_dir / "ruff.toml").write_bytes(ruff_bytes)

    # Drift in mypy.toml must fail
    mypy_bytes = (vendor_dir / "mypy.toml").read_bytes()
    (vendor_dir / "mypy.toml").write_bytes(mypy_bytes + b"\n# drift\n")
    drifted_mypy = subprocess.run(base_cmd, capture_output=True, text=True, timeout=30, check=False)
    assert drifted_mypy.returncode == 1
    assert "hash mismatch" in drifted_mypy.stdout
