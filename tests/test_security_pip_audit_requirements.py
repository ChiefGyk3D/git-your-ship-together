"""security.yml `pip-audit-requirements`: single and multi-file validation for pip-audit and Snyk (issue #256).

Verifies backwards compatibility for a single requirements path, multi-file lists
separated by spaces/tabs/newlines/CRLF, fail-closed rejection of option injection,
path traversal, absolute paths, shell metacharacters, symlinks, directories,
duplicates, missing files, whitespace-only input, and >100 entries across both
`Audit pinned dependencies (pip-audit)` and the Snyk install/scan steps.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from test_workflows import WORKFLOWS, jobs, load, steps_of, triggers

DOC = load(WORKFLOWS / "security.yml")
INPUTS = triggers(DOC)["workflow_call"]["inputs"]
DEP_AUDIT = jobs(DOC)["dependency-audit"]
SNYK = jobs(DOC)["snyk"]

PIP_AUDIT_STEP = next(s for s in steps_of(DEP_AUDIT) if s.get("name") == "Audit pinned dependencies (pip-audit)")
SNYK_INSTALL_STEP = next(s for s in steps_of(SNYK) if s.get("name") == "Install dependencies for Snyk Open Source")
SNYK_SCA_STEP = next(s for s in steps_of(SNYK) if s.get("name") == "Snyk Open Source (SCA)")

HASHED_LOCK = "requests==2.32.5 \\\n    --hash=sha256:" + ("a" * 64) + "\n"
HASHED_LOCK_2 = "fido2==2.0.0 \\\n    --hash=sha256:" + ("b" * 64) + "\n"


def _write_exe(path: Path, body: str) -> None:
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _run_pip_audit_step(
    tmp_path: Path,
    requirements: str,
    extra_args: str = "",
) -> tuple[subprocess.CompletedProcess[str], list[list[str]]]:
    stubs = tmp_path / "stubs"
    stubs.mkdir(exist_ok=True)
    log = tmp_path / "pip-audit.jsonl"
    log.unlink(missing_ok=True)
    _write_exe(
        stubs / "pip-audit",
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        "with open(os.environ['CALL_LOG'], 'a', encoding='utf-8') as fh:\n"
        "    fh.write(json.dumps(sys.argv[1:]) + '\\n')\n",
    )
    env = {
        **os.environ,
        "PATH": f"{stubs}:{os.environ['PATH']}",
        "CALL_LOG": str(log),
        "REQUIREMENTS": requirements,
        "EXTRA_ARGS": extra_args,
    }
    res = subprocess.run(
        ["bash", "-c", PIP_AUDIT_STEP["run"]],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    calls = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()] if log.exists() else []
    return res, calls


def _run_snyk_install_step(
    tmp_path: Path,
    requirements: str,
    install_cmd: str = "",
) -> tuple[subprocess.CompletedProcess[str], list[list[str]]]:
    stubs = tmp_path / "stubs"
    stubs.mkdir(exist_ok=True)
    log = tmp_path / "pip.jsonl"
    log.unlink(missing_ok=True)
    _write_exe(
        stubs / "pip",
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        "with open(os.environ['CALL_LOG'], 'a', encoding='utf-8') as fh:\n"
        "    fh.write(json.dumps(sys.argv[1:]) + '\\n')\n",
    )
    env = {
        **os.environ,
        "PATH": f"{stubs}:{os.environ['PATH']}",
        "CALL_LOG": str(log),
        "REQUIREMENTS": requirements,
        "INSTALL": install_cmd,
    }
    res = subprocess.run(
        ["bash", "-c", SNYK_INSTALL_STEP["run"]],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    calls = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()] if log.exists() else []
    return res, calls


def _run_snyk_sca_step(
    tmp_path: Path,
    requirements: str,
    install_cmd: str = "",
    freeze_output: str = "fido2==2.0.0\nrequests==2.32.5\n",
    snyk_rc: int = 0,
) -> tuple[subprocess.CompletedProcess[str], list[list[str]]]:
    stubs = tmp_path / "stubs"
    stubs.mkdir(exist_ok=True)
    log = tmp_path / "snyk.jsonl"
    log.unlink(missing_ok=True)
    _write_exe(
        stubs / "pip",
        f"#!{sys.executable}\n"
        "import os, sys\n"
        "if sys.argv[1:] == ['freeze', '--exclude-editable']:\n"
        "    sys.stdout.write(os.environ['FREEZE_OUT'])\n"
        "else:\n"
        "    sys.exit(2)\n",
    )
    _write_exe(
        stubs / "snyk",
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        "with open(os.environ['CALL_LOG'], 'a', encoding='utf-8') as fh:\n"
        "    fh.write(json.dumps(sys.argv[1:]) + '\\n')\n"
        "sys.exit(int(os.environ['SNYK_RC']))\n",
    )
    env = {
        **os.environ,
        "PATH": f"{stubs}:{os.environ['PATH']}",
        "CALL_LOG": str(log),
        "REQUIREMENTS": requirements,
        "INSTALL": install_cmd,
        "FREEZE_OUT": freeze_output,
        "SNYK_RC": str(snyk_rc),
        "SNYK_TOKEN": "dummy-test-token",
    }
    res = subprocess.run(
        ["bash", "-c", SNYK_SCA_STEP["run"]],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    calls = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()] if log.exists() else []
    return res, calls


def test_input_wiring_uses_env_and_preserves_default():
    assert INPUTS["pip-audit-requirements"]["default"] == "requirements.txt"
    for step in (PIP_AUDIT_STEP, SNYK_INSTALL_STEP, SNYK_SCA_STEP):
        assert step["env"]["REQUIREMENTS"] == "${{ inputs.pip-audit-requirements }}"
        assert "${{" not in step["run"], f"{step['name']} must never interpolate expressions in run:"


def test_pip_audit_single_file_backwards_compatible(tmp_path):
    (tmp_path / "requirements.txt").write_text(HASHED_LOCK, encoding="utf-8")
    res, calls = _run_pip_audit_step(tmp_path, "requirements.txt")
    assert res.returncode == 0, res.stdout + res.stderr
    assert calls == [["--requirement", "requirements.txt", "--strict"]]


@pytest.mark.parametrize(
    ("raw_input", "expected"),
    [
        ("requirements.txt requirements-passkey.txt", ["requirements.txt", "requirements-passkey.txt"]),
        ("requirements.txt\nrequirements-passkey.txt\n", ["requirements.txt", "requirements-passkey.txt"]),
        (
            "  requirements.txt\t\r\n  ops/requirements-extra.txt  \n",
            ["requirements.txt", "ops/requirements-extra.txt"],
        ),
        (
            "requirements.txt\n\nrequirements-passkey.txt   ops/requirements-extra.txt",
            ["requirements.txt", "requirements-passkey.txt", "ops/requirements-extra.txt"],
        ),
    ],
)
def test_pip_audit_accepts_whitespace_and_newline_lists(tmp_path, raw_input, expected):
    (tmp_path / "requirements.txt").write_text(HASHED_LOCK, encoding="utf-8")
    (tmp_path / "requirements-passkey.txt").write_text(HASHED_LOCK_2, encoding="utf-8")
    (tmp_path / "ops").mkdir()
    (tmp_path / "ops" / "requirements-extra.txt").write_text(HASHED_LOCK, encoding="utf-8")

    res, calls = _run_pip_audit_step(tmp_path, raw_input, extra_args="--ignore-vuln PYSEC-2026-1")
    assert res.returncode == 0, res.stdout + res.stderr
    expected_args = [arg for path in expected for arg in ("--requirement", path)]
    assert calls == [expected_args + ["--strict", "--ignore-vuln", "PYSEC-2026-1"]]


BAD_PATHS = [
    "",
    "   ",
    "\n\t\r\n",
    "--foo",
    "-r",
    "-",
    "requirements.txt --index-url=https://example.invalid",
    "../requirements.txt",
    "ops/../requirements.txt",
    "./requirements.txt",
    "ops/./requirements.txt",
    "/etc/passwd",
    "/tmp/requirements.txt",
    "ops//requirements.txt",
    "ops/",
    "*.txt",
    "requirements.txt;id",
    "$(id)",
    "`id`",
    "requirements.txt|cat",
    "'requirements.txt'",
    '"requirements.txt"',
    "requirements.txt\u200b",
    "requirements.txt\u00a0other.txt",
    "req\v.txt",
    "missing.txt",
    "requirements.txt missing.txt",
    "requirements.txt requirements.txt",
]


@pytest.mark.parametrize("bad_input", BAD_PATHS)
def test_pip_audit_rejects_malicious_or_missing_paths(tmp_path, bad_input):
    (tmp_path / "requirements.txt").write_text(HASHED_LOCK, encoding="utf-8")
    res, calls = _run_pip_audit_step(tmp_path, bad_input)
    assert res.returncode != 0, f"expected failure for {bad_input!r}"
    assert calls == [], f"pip-audit must never run on rejected input {bad_input!r}"


def test_pip_audit_rejects_symlinks_and_directories_and_over_100_files(tmp_path):
    outside = tmp_path / "outside.txt"
    outside.write_text(HASHED_LOCK, encoding="utf-8")
    (tmp_path / "link.txt").symlink_to(outside)
    real_dir = tmp_path / "realdir"
    real_dir.mkdir()
    (real_dir / "req.txt").write_text(HASHED_LOCK, encoding="utf-8")
    (tmp_path / "symdir").symlink_to(real_dir)

    for candidate in ("link.txt", "symdir/req.txt", "realdir"):
        res, calls = _run_pip_audit_step(tmp_path, candidate)
        assert res.returncode != 0, f"expected failure for {candidate!r}"
        assert calls == []

    many = []
    for n in range(101):
        name = f"req-{n}.txt"
        (tmp_path / name).write_text(HASHED_LOCK, encoding="utf-8")
        many.append(name)
    res, calls = _run_pip_audit_step(tmp_path, "\n".join(many))
    assert res.returncode != 0
    assert "at most 100" in res.stdout
    assert calls == []


def test_snyk_install_and_sca_multi_file_flow(tmp_path):
    (tmp_path / "requirements.txt").write_text(HASHED_LOCK, encoding="utf-8")
    (tmp_path / "requirements-passkey.txt").write_text(HASHED_LOCK_2, encoding="utf-8")

    raw = "requirements.txt\nrequirements-passkey.txt\n"
    res_install, pip_calls = _run_snyk_install_step(tmp_path, raw)
    assert res_install.returncode == 0, res_install.stdout + res_install.stderr
    assert pip_calls == [["install", "--require-hashes", "-r", "requirements.txt", "-r", "requirements-passkey.txt"]]

    freeze = "fido2==2.0.0\nrequests==2.32.5\n"
    res_sca, snyk_calls = _run_snyk_sca_step(tmp_path, raw, freeze_output=freeze)
    assert res_sca.returncode == 0, res_sca.stdout + res_sca.stderr
    assert snyk_calls == [
        [
            "test",
            "--file=requirements.txt",
            "--package-manager=pip",
            "--severity-threshold=high",
            "--sarif-file-output=snyk-opensource.sarif",
        ]
    ]
    assert (tmp_path / "requirements.txt").read_text(encoding="utf-8") == freeze
    assert (tmp_path / "requirements-passkey.txt").read_text(encoding="utf-8") == HASHED_LOCK_2
    assert "from 2 requirements files" in res_sca.stdout


def test_snyk_install_rejects_unhashed_second_file(tmp_path):
    (tmp_path / "requirements.txt").write_text(HASHED_LOCK, encoding="utf-8")
    (tmp_path / "requirements-passkey.txt").write_text("fido2==2.0.0\n", encoding="utf-8")

    res, pip_calls = _run_snyk_install_step(tmp_path, "requirements.txt requirements-passkey.txt")
    assert res.returncode != 0
    assert "requirements-passkey.txt has no hashes" in res.stdout
    assert pip_calls == [], "pip must not run when any listed file lacks hashes"


@pytest.mark.parametrize("bad_input", [p for p in BAD_PATHS if p != ""])
def test_snyk_steps_reject_malicious_whitespace_and_missing_paths(tmp_path, bad_input):
    (tmp_path / "requirements.txt").write_text(HASHED_LOCK, encoding="utf-8")

    res_install, pip_calls = _run_snyk_install_step(tmp_path, bad_input, install_cmd="pip install .")
    assert res_install.returncode != 0, f"install should fail for {bad_input!r}"
    assert pip_calls == [], f"install must fail closed without falling back to INSTALL for {bad_input!r}"

    res_sca, snyk_calls = _run_snyk_sca_step(tmp_path, bad_input, install_cmd="pip install .")
    assert res_sca.returncode != 0, f"sca should fail for {bad_input!r}"
    assert snyk_calls == [], f"snyk must fail closed without falling back for {bad_input!r}"


def test_snyk_steps_preserve_empty_requirements_fallbacks(tmp_path):
    # Empty REQUIREMENTS + non-empty INSTALL -> runs INSTALL and freezes into pyproject.toml.
    (tmp_path / "pyproject.toml").write_text("[project]\nname = 'demo'\n", encoding="utf-8")
    res_install, pip_calls = _run_snyk_install_step(tmp_path, "", install_cmd="pip install .")
    assert res_install.returncode == 0, res_install.stdout + res_install.stderr
    assert pip_calls == [["install", "."]]

    res_sca, snyk_calls = _run_snyk_sca_step(tmp_path, "", install_cmd="pip install .", freeze_output="")
    assert res_sca.returncode == 0, res_sca.stdout + res_sca.stderr
    assert snyk_calls == [
        [
            "test",
            "--file=pyproject.toml",
            "--package-manager=pip",
            "--severity-threshold=high",
            "--sarif-file-output=snyk-opensource.sarif",
        ]
    ]

    # Empty REQUIREMENTS + empty INSTALL -> Snyk auto-discovery (--all-projects).
    res_auto, auto_calls = _run_snyk_sca_step(tmp_path, "", install_cmd="")
    assert res_auto.returncode == 0, res_auto.stdout + res_auto.stderr
    assert auto_calls == [
        [
            "test",
            "--all-projects",
            "--skip-unresolved=true",
            "--severity-threshold=high",
            "--sarif-file-output=snyk-opensource.sarif",
        ]
    ]


def test_snyk_sca_refuses_symlink_or_non_regular_pyproject_toml(tmp_path):
    outside = tmp_path / "outside.toml"
    outside.write_text("original\n", encoding="utf-8")
    (tmp_path / "pyproject.toml").symlink_to(outside)

    res, snyk_calls = _run_snyk_sca_step(tmp_path, "", install_cmd="pip install .")
    assert res.returncode != 0
    assert snyk_calls == []
    assert outside.read_text(encoding="utf-8") == "original\n"

    (tmp_path / "pyproject.toml").unlink()
    (tmp_path / "pyproject.toml").mkdir()
    res_dir, snyk_calls_dir = _run_snyk_sca_step(tmp_path, "", install_cmd="pip install .")
    assert res_dir.returncode != 0
    assert snyk_calls_dir == []


def test_snyk_steps_reject_symlinks_directories_and_over_100_files(tmp_path):
    outside = tmp_path / "outside.txt"
    outside.write_text(HASHED_LOCK, encoding="utf-8")
    (tmp_path / "link.txt").symlink_to(outside)
    real_dir = tmp_path / "realdir"
    real_dir.mkdir()
    (real_dir / "req.txt").write_text(HASHED_LOCK, encoding="utf-8")
    (tmp_path / "symdir").symlink_to(real_dir)

    for candidate in ("link.txt", "symdir/req.txt", "realdir"):
        res_i, pip_calls = _run_snyk_install_step(tmp_path, candidate)
        assert res_i.returncode != 0, f"install should fail for {candidate!r}"
        assert pip_calls == []
        res_s, snyk_calls = _run_snyk_sca_step(tmp_path, candidate)
        assert res_s.returncode != 0, f"sca should fail for {candidate!r}"
        assert snyk_calls == []

    many = []
    for n in range(101):
        name = f"req-{n}.txt"
        (tmp_path / name).write_text(HASHED_LOCK, encoding="utf-8")
        many.append(name)
    raw = "\n".join(many)
    res_i, pip_calls = _run_snyk_install_step(tmp_path, raw)
    assert res_i.returncode != 0 and "at most 100" in res_i.stdout and pip_calls == []
    res_s, snyk_calls = _run_snyk_sca_step(tmp_path, raw)
    assert res_s.returncode != 0 and "at most 100" in res_s.stdout and snyk_calls == []
    assert (tmp_path / "req-0.txt").read_text(encoding="utf-8") == HASHED_LOCK


def test_modified_security_steps_pass_shellcheck():
    if shutil.which("shellcheck") is None:
        pytest.skip("shellcheck is not installed")
    for step in (PIP_AUDIT_STEP, SNYK_INSTALL_STEP, SNYK_SCA_STEP):
        proc = subprocess.run(
            ["shellcheck", "-s", "bash", "-"],
            input=step["run"],
            capture_output=True,
            text=True,
            timeout=20,
        )
        assert proc.returncode == 0, f"{step['name']} failed shellcheck:\n{proc.stdout}\n{proc.stderr}"
