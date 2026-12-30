"""Tests for scripts/doppler-ci-set.sh run under bash against a stub doppler binary.

What is held still here (issue #448):
- argument validation (missing args, bad secret names including ones the old glob
  accepted, bad config and project names) fails closed with exit 2 before calling doppler;
- --from-file reads single-line and multi-line values (such as PEM keys) from a regular
  non-empty readable file, refuses missing, empty, newline-only, directory, symlink and
  unreadable paths with exit 1, and never falls back to prompting on an empty path;
- interactive mode reads hidden confirmation, refuses empty or mismatched input;
- the secret value reaches doppler only on stdin (never in argv), doppler's stdout table
  is discarded, and the secret value never appears in the script's stdout or stderr;
- default and custom projects/configs and partial failures across multiple projects.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "doppler-ci-set.sh"
SECRET_VALUE = "test-secret-value-never-print-9f3a1c"


def _make_stub_doppler(tmp_path: Path, *, fail_projects: set[str] | None = None) -> tuple[Path, Path]:
    """Create a stub `doppler` binary that logs argv+stdin to JSONL and echoes the value to stdout."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    log_file = tmp_path / "doppler-calls.jsonl"
    stub = bin_dir / "doppler"
    stub.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        "data = sys.stdin.read()\n"
        "argv = sys.argv[1:]\n"
        "with open(os.environ['STUB_LOG'], 'a', encoding='utf-8') as fh:\n"
        "    fh.write(json.dumps({'argv': argv, 'stdin': data}) + '\\n')\n"
        "# Real `doppler secrets set` prints a table containing the new value; verify the script drops stdout.\n"
        "print(f'NAME | VALUE\\n{argv[2] if len(argv) > 2 else \"\"} | {data}')\n"
        "fail = set(json.loads(os.environ['STUB_FAIL']))\n"
        "proj = argv[argv.index('--project') + 1] if '--project' in argv else ''\n"
        "if proj in fail:\n"
        "    # Simulate a doppler CLI error that echoes the submitted value on stderr.\n"
        "    print(f'stub error for {proj}: rejected value {data}', file=sys.stderr)\n"
        "    sys.exit(1)\n",
        encoding="utf-8",
    )
    stub.chmod(0o755)
    return bin_dir, log_file


def _run(
    tmp_path: Path,
    args: list[str],
    *,
    stdin: str = "",
    config: str | None = None,
    fail_projects: set[str] | None = None,
) -> tuple[subprocess.CompletedProcess[str], list[dict[str, object]]]:
    bin_dir, log_file = _make_stub_doppler(tmp_path, fail_projects=fail_projects)
    env = {
        "PATH": f"{bin_dir}:/usr/bin:/bin",
        "STUB_LOG": str(log_file),
        "STUB_FAIL": json.dumps(sorted(fail_projects or ())),
    }
    if config is not None:
        env["DOPPLER_CI_CONFIG"] = config
    result = subprocess.run(
        ["bash", "--noprofile", "--norc", str(SCRIPT), *args],
        input=stdin,
        env=env,
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    calls = (
        [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines() if line]
        if log_file.exists()
        else []
    )
    return result, calls


def test_script_has_valid_bash_syntax():
    res = subprocess.run(["bash", "-n", str(SCRIPT)], capture_output=True, text=True, timeout=10, check=False)
    assert res.returncode == 0, res.stderr


@pytest.mark.parametrize(
    "args",
    [
        [],
        ["--from-file"],
        ["--from-file", "key.pem"],
    ],
)
def test_missing_arguments_fail_with_usage_and_never_call_doppler(tmp_path: Path, args: list[str]):
    result, calls = _run(tmp_path, args)
    assert result.returncode == 2
    assert "usage:" in result.stderr
    assert calls == []


@pytest.mark.parametrize(
    "bad_name",
    [
        "",
        "1TOKEN",
        "snyk_token",
        "SNYK-TOKEN",
        "FOO_bar",
        "FOO;id",
        "FOO=bar",
        "FOO bar",
        "FOO\nBAR",
        "--help",
        "FOO/BAR",
    ],
)
def test_invalid_secret_names_are_rejected_before_calling_doppler(tmp_path: Path, bad_name: str):
    result, calls = _run(tmp_path, [bad_name], stdin=f"{SECRET_VALUE}\n{SECRET_VALUE}\n")
    assert result.returncode == 2
    assert "not a secret name:" in result.stderr
    assert calls == []


@pytest.mark.parametrize("bad_config", ["", "-prd", "--config", "prd;id", "prd dev", "prd/sub"])
def test_invalid_config_name_is_rejected(tmp_path: Path, bad_config: str):
    key = tmp_path / "secret.txt"
    key.write_text(SECRET_VALUE, encoding="utf-8")
    result, calls = _run(tmp_path, ["--from-file", str(key), "SNYK_TOKEN"], config=bad_config)
    assert result.returncode == 2
    assert "not a config name:" in result.stderr
    assert calls == []


@pytest.mark.parametrize("bad_project", ["", "-p", "--project", "proj;id", "proj name", "proj/sub"])
def test_invalid_project_name_is_rejected(tmp_path: Path, bad_project: str):
    key = tmp_path / "secret.txt"
    key.write_text(SECRET_VALUE, encoding="utf-8")
    result, calls = _run(tmp_path, ["--from-file", str(key), "SNYK_TOKEN", "ci", bad_project])
    assert result.returncode == 2
    assert "not a project name:" in result.stderr
    assert calls == []


def test_from_file_sets_multiline_secret_via_stdin_and_suppresses_doppler_stdout(tmp_path: Path):
    multiline = "multiline-header\nline-one-secret-abc\nline-two-secret-xyz\nmultiline-footer\n\n"
    key_file = tmp_path / "key.txt"
    key_file.write_text(multiline, encoding="utf-8")

    result, calls = _run(
        tmp_path,
        ["--from-file", str(key_file), "PROJECTS_APP_PRIVATE_KEY", "projects"],
        config="prd",
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == "set PROJECTS_APP_PRIVATE_KEY in projects/prd\n"
    assert result.stderr == ""
    assert "line-one-secret-abc" not in result.stdout + result.stderr
    assert "multiline-header" not in result.stdout + result.stderr
    assert len(calls) == 1
    assert calls[0]["argv"] == [
        "secrets",
        "set",
        "PROJECTS_APP_PRIVATE_KEY",
        "--project",
        "projects",
        "--config",
        "prd",
    ]
    assert calls[0]["stdin"] == multiline
    assert all("line-one-secret-abc" not in str(a) for a in calls[0]["argv"])


def test_from_file_defaults_to_ci_project_and_ci_config_and_accepts_single_char_name(tmp_path: Path):
    key_file = tmp_path / "val.txt"
    key_file.write_text(SECRET_VALUE, encoding="utf-8")

    result, calls = _run(tmp_path, ["--from-file", str(key_file), "A"])
    assert result.returncode == 0, result.stderr
    assert result.stdout == "set A in ci/ci\n"
    assert SECRET_VALUE not in result.stdout + result.stderr
    assert calls == [{"argv": ["secrets", "set", "A", "--project", "ci", "--config", "ci"], "stdin": SECRET_VALUE}]


def test_from_file_handles_multiple_projects(tmp_path: Path):
    key_file = tmp_path / "token.txt"
    key_file.write_text(SECRET_VALUE, encoding="utf-8")

    result, calls = _run(tmp_path, ["--from-file", str(key_file), "SNYK_TOKEN", "ci", "proj-a", "proj_b"])
    assert result.returncode == 0, result.stderr
    assert result.stdout == "set SNYK_TOKEN in ci/ci\nset SNYK_TOKEN in proj-a/ci\nset SNYK_TOKEN in proj_b/ci\n"
    assert [c["argv"] for c in calls] == [
        ["secrets", "set", "SNYK_TOKEN", "--project", "ci", "--config", "ci"],
        ["secrets", "set", "SNYK_TOKEN", "--project", "proj-a", "--config", "ci"],
        ["secrets", "set", "SNYK_TOKEN", "--project", "proj_b", "--config", "ci"],
    ]
    assert all(c["stdin"] == SECRET_VALUE for c in calls)


def test_from_file_rejects_missing_empty_newline_only_dir_symlink_and_empty_path(tmp_path: Path):
    empty_file = tmp_path / "empty.txt"
    empty_file.write_text("", encoding="utf-8")
    newline_only = tmp_path / "nl.txt"
    newline_only.write_text("\n\n", encoding="utf-8")
    real_file = tmp_path / "real.txt"
    real_file.write_text(SECRET_VALUE, encoding="utf-8")
    link = tmp_path / "link.txt"
    link.symlink_to(real_file)
    subdir = tmp_path / "adir"
    subdir.mkdir()

    for bad_path, expected_err in [
        ("", "not a readable, non-empty file:"),
        (str(tmp_path / "does-not-exist.pem"), "not a readable, non-empty file:"),
        (str(empty_file), "not a readable, non-empty file:"),
        (str(subdir), "not a readable, non-empty file:"),
        (str(link), "not a readable, non-empty file:"),
        (str(newline_only), "empty value, nothing set"),
    ]:
        result, calls = _run(
            tmp_path,
            ["--from-file", bad_path, "SNYK_TOKEN"],
            stdin=f"{SECRET_VALUE}\n{SECRET_VALUE}\n",
        )
        assert result.returncode == 1, f"{bad_path!r} should fail"
        assert expected_err in result.stderr, f"{bad_path!r}: {result.stderr!r}"
        assert calls == []


def test_from_file_rejects_unreadable_file(tmp_path: Path):
    if os.geteuid() == 0:
        pytest.skip("root bypasses chmod 000 read checks")
    secret_file = tmp_path / "unreadable.txt"
    secret_file.write_text(SECRET_VALUE, encoding="utf-8")
    secret_file.chmod(0)
    try:
        result, calls = _run(tmp_path, ["--from-file", str(secret_file), "SNYK_TOKEN"])
    finally:
        secret_file.chmod(stat.S_IRUSR | stat.S_IWUSR)
    assert result.returncode == 1
    assert "not a readable, non-empty file:" in result.stderr
    assert calls == []


def test_interactive_prompt_sets_secret_without_leaking_value(tmp_path: Path):
    result, calls = _run(tmp_path, ["SNYK_TOKEN"], stdin=f"{SECRET_VALUE}\n{SECRET_VALUE}\n")
    assert result.returncode == 0, result.stderr
    assert result.stdout == "set SNYK_TOKEN in ci/ci\n"
    assert SECRET_VALUE not in result.stdout + result.stderr
    assert calls == [
        {"argv": ["secrets", "set", "SNYK_TOKEN", "--project", "ci", "--config", "ci"], "stdin": SECRET_VALUE}
    ]


@pytest.mark.parametrize(
    ("stdin_data", "expected_err"),
    [
        ("", "empty value, nothing set"),
        ("\n", "empty value, nothing set"),
        (f"{SECRET_VALUE}\n", "values differ, nothing set"),
        (f"{SECRET_VALUE}\ndifferent-secret\n", "values differ, nothing set"),
    ],
)
def test_interactive_prompt_rejects_empty_eof_and_mismatch_without_leaking(
    tmp_path: Path, stdin_data: str, expected_err: str
):
    result, calls = _run(tmp_path, ["SNYK_TOKEN"], stdin=stdin_data)
    assert result.returncode == 1
    assert expected_err in result.stderr
    assert SECRET_VALUE not in result.stdout + result.stderr
    assert "different-secret" not in result.stdout + result.stderr
    assert calls == []


def test_partial_failure_reports_failed_project_continues_and_exits_nonzero(tmp_path: Path):
    key_file = tmp_path / "token.txt"
    key_file.write_text(SECRET_VALUE, encoding="utf-8")

    result, calls = _run(
        tmp_path,
        ["--from-file", str(key_file), "SNYK_TOKEN", "bad-proj", "good-proj"],
        fail_projects={"bad-proj"},
    )
    assert result.returncode == 1
    assert "FAILED SNYK_TOKEN in bad-proj/ci" in result.stderr
    assert "set SNYK_TOKEN in good-proj/ci" in result.stdout
    assert "rejected value" not in result.stdout + result.stderr
    assert SECRET_VALUE not in result.stdout + result.stderr
    assert len(calls) == 2


def test_from_file_rejects_fifo_nul_bytes_and_oversize_files(tmp_path: Path):
    fifo = tmp_path / "trap.fifo"
    os.mkfifo(fifo, 0o600)
    nul_file = tmp_path / "nul.bin"
    nul_file.write_bytes(b"abc\x00def")
    oversize = tmp_path / "big.txt"
    oversize.write_bytes(b"A" * (1024 * 1024 + 1))

    for bad_path, expected_err in [
        (str(fifo), "not a readable, non-empty file:"),
        (str(nul_file), "NUL byte is not allowed"),
        (str(oversize), "file exceeds size limit"),
    ]:
        result, calls = _run(tmp_path, ["--from-file", bad_path, "SNYK_TOKEN"])
        assert result.returncode == 1, f"{bad_path!r} should fail"
        assert expected_err in result.stderr, f"{bad_path!r}: {result.stderr!r}"
        assert calls == []


def test_from_file_uses_atomic_nofollow_open_without_separate_cat_race():
    source = SCRIPT.read_text(encoding="utf-8")
    assert "O_NOFOLLOW" in source and "O_NONBLOCK" in source and "os.fstat(" in source
    assert "cat --" not in source and 'cat "' not in source
