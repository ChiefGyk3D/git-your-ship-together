"""Every `pip install` a workflow runs is hash-checked, and the tool locks security.yml carries are the files'.

Scorecard's PinnedDependencies check (issue #87) flags a `pip install` that is
not pinned by hash. These reusable workflows are pinned by commit by every
repository that calls them, so an unhashed install here runs unchecked code in
all of them. pip-audit and Semgrep are installed from locks that travel inside
security.yml (a reusable workflow cannot check out its own commit); the source
of each is `.github/requirements/<tool>.{in,txt}`, and scripts/tool_locks.py
copies one into the other.
"""

from __future__ import annotations

import io
import json
import os
import re
import stat
import subprocess
import sys
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest
from test_workflows import ACTION_FILES, REPO, WORKFLOW_FILES, WORKFLOWS, jobs, load, steps_of

sys.path.insert(0, str(REPO / "scripts"))
import tool_locks  # noqa: E402  (scripts/ is not a package)

SCRIPT = REPO / "scripts" / "tool_locks.py"
REQS = REPO / ".github" / "requirements"
TOOLS = {
    "pip-audit": "Install pip-audit",
    "semgrep": "Install Semgrep",
    "cisco-ai-skill-scanner": "Install skill-scanner",
    "cisco-ai-mcp-scanner": "Install mcp-scanner",
}
JOBS = {
    "pip-audit": "dependency-audit",
    "semgrep": "semgrep",
    "cisco-ai-skill-scanner": "skill-scan",
    "cisco-ai-mcp-scanner": "mcp-scan",
}
# The workflow file that carries each tool's lock.
FILES = {
    "pip-audit": "security.yml",
    "semgrep": "security.yml",
    "cisco-ai-skill-scanner": "agent-scan.yml",
    "cisco-ai-mcp-scanner": "agent-scan.yml",
}
# An install at the start of a command, not the words "pip install" inside a docstring or an echo.
PIP_INSTALL = re.compile(r"(?:^|[;&|(!]|\b(?:then|do|else|sudo))\s*(?:python3?\s+-m\s+)?pip3?\s+install\b")


def run_steps():
    """Every shell step of every workflow and composite action: (file, step name, run text without comment lines)."""
    for path in [*WORKFLOW_FILES, *ACTION_FILES]:
        doc = load(path)
        job_steps = [s for j in jobs(doc).values() for s in steps_of(j)] or steps_of(doc.get("runs") or {})
        for step in job_steps:
            if "run" in step:
                text = "\n".join(line for line in str(step["run"]).splitlines() if not line.lstrip().startswith("#"))
                yield path.name, step.get("name", "(unnamed)"), text


def pip_installs():
    for file, name, text in run_steps():
        # A command may continue on the next line with a backslash; join them so --require-hashes is seen.
        for command in re.sub(r"\\\n\s*", " ", text).splitlines():
            if PIP_INSTALL.search(command):
                yield file, name, command.strip()


def test_the_scan_finds_the_installs_this_test_governs():
    """A scan that matches nothing would pass for ever; these are the steps known to install from pip."""
    found = {(file, name) for file, name, _ in pip_installs()}
    for expected in (
        ("security.yml", "Install pip-audit"),
        ("security.yml", "Install Semgrep"),
        ("agent-scan.yml", "Install skill-scanner"),
        ("agent-scan.yml", "Install mcp-scanner"),
        ("security.yml", "Install dependencies for Snyk Open Source"),
        ("python-fuzz.yml", "Install Atheris"),
        ("ci.yml", "Install test dependencies"),
    ):
        assert expected in found, f"{expected} no longer shows up as a pip install; update the scan or this list"


def test_no_workflow_runs_an_unhashed_pip_install():
    offenders = [
        f"{file} / {name}: {command}" for file, name, command in pip_installs() if "--require-hashes" not in command
    ]
    assert not offenders, (
        "pip install without --require-hashes (Scorecard PinnedDependencies, #87). Lock the package with "
        "scripts/tool_locks.py or `pip-compile --generate-hashes`:\n  " + "\n  ".join(offenders)
    )


@pytest.mark.parametrize("tool", TOOLS)
def test_the_workflow_carries_the_lock_file_verbatim(tool):
    step = next(s for s in steps_of(jobs(load(WORKFLOWS / FILES[tool]))[JOBS[tool]]) if s.get("name") == TOOLS[tool])
    assert step["env"]["REQUIREMENTS"] == (REQS / f"{tool}.txt").read_text(), (
        f"security.yml's {TOOLS[tool]!r} lock differs from .github/requirements/{tool}.txt; run scripts/tool_locks.py"
    )


def test_the_inline_script_check_agrees():
    result = subprocess.run([sys.executable, str(SCRIPT), "--check"], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("tool", TOOLS)
def test_the_install_is_hash_checked_binary_only_and_resolves_nothing(tool):
    job = JOBS[tool]
    step = next(s for s in steps_of(jobs(load(WORKFLOWS / FILES[tool]))[job]) if s.get("name") == TOOLS[tool])
    run = step["run"]
    assert "--require-hashes" in run and "--no-deps" in run and "--only-binary=:all:" in run
    assert "inputs." not in run, "inputs reach the shell through env, never by expansion"
    assert "REQUESTED_VERSION" not in str(step["env"].get("REQUIREMENTS")), "the lock is the lock, not an input"


@pytest.mark.parametrize("tool", TOOLS)
def test_the_lock_pins_the_version_the_in_file_names_and_hashes_every_line(tool):
    wanted = (REQS / f"{tool}.in").read_text().strip()
    assert re.fullmatch(rf"{tool}==\d+(\.\d+)+", wanted), f"{tool}.in must be the one exact pin, got {wanted!r}"
    lock = (REQS / f"{tool}.txt").read_text()
    assert f"\n{wanted} \\\n" in "\n" + lock or lock.startswith(f"{wanted} \\\n"), f"{tool}.txt does not lock {wanted}"
    entries = re.split(r"\n(?=[A-Za-z0-9])", "\n".join(line for line in lock.splitlines() if not line.startswith("#")))
    assert len(entries) > 3, "the lock lists the dependency tree, not only the tool"
    for entry in entries:
        assert re.match(r"[A-Za-z0-9_.\-]+==\S+", entry), f"not a pin: {entry!r}"
        assert re.search(r"--hash=sha256:[0-9a-f]{64}", entry), f"no hash: {entry.splitlines()[0]}"


def snyk_install_step():
    snyk = jobs(load(WORKFLOWS / "security.yml"))["snyk"]
    return next(s for s in steps_of(snyk) if s.get("name") == "Install dependencies for Snyk Open Source")


def run_snyk_install(tmp_path, requirements_text):
    """Run the real step under bash with a `pip` that records its arguments instead of installing."""
    stubs = tmp_path / "bin"
    stubs.mkdir()
    pip = stubs / "pip"
    pip.write_text('#!/bin/sh\necho "$@" >> "$PIP_LOG"\n')
    pip.chmod(pip.stat().st_mode | stat.S_IXUSR)
    lock = tmp_path / "requirements.txt"
    lock.write_text(requirements_text)
    log = tmp_path / "pip.log"
    env = {
        **os.environ,
        "PATH": f"{stubs}:{os.environ['PATH']}",
        "PIP_LOG": str(log),
        "REQUIREMENTS": "requirements.txt",
        "INSTALL": "",
    }
    result = subprocess.run(
        ["bash", "-e", "-c", snyk_install_step()["run"]],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
    )
    return result, log.read_text() if log.exists() else ""


def test_snyk_installs_a_hashed_lock_under_require_hashes(tmp_path):
    result, calls = run_snyk_install(tmp_path, "requests==2.0.0 \\\n    --hash=sha256:" + "a" * 64 + "\n")
    assert result.returncode == 0, result.stderr
    assert calls.strip() == "install --require-hashes -r requirements.txt"


def test_snyk_refuses_a_lock_without_hashes_and_installs_nothing(tmp_path):
    result, calls = run_snyk_install(tmp_path, "requests==2.0.0\n")
    assert result.returncode == 1
    assert "has no hashes" in result.stdout and "--generate-hashes" in result.stdout
    assert calls == "", "an unhashed pin list must never reach pip"


def semgrep_install_step():
    semgrep = jobs(load(WORKFLOWS / "security.yml"))["semgrep"]
    return next(s for s in steps_of(semgrep) if s.get("name") == "Install Semgrep")


def run_semgrep_install(tmp_path, requested):
    """Run the real step under bash with a `python` that records its arguments instead of installing."""
    stubs = tmp_path / "bin"
    stubs.mkdir()
    python = stubs / "python"
    python.write_text('#!/bin/sh\necho "$@" >> "$PY_LOG"\n')
    python.chmod(python.stat().st_mode | stat.S_IXUSR)
    step = semgrep_install_step()
    log = tmp_path / "python.log"
    env = {**os.environ, "PATH": f"{stubs}:{os.environ['PATH']}", "PY_LOG": str(log), "RUNNER_TEMP": str(tmp_path)}
    env.update(REQUIREMENTS=step["env"]["REQUIREMENTS"], REQUESTED_VERSION=requested)
    result = subprocess.run(["bash", "-e", "-c", step["run"]], env=env, capture_output=True, text=True)
    return result, log.read_text() if log.exists() else ""


def locked_semgrep():
    return re.search(r"^semgrep==(\S+) ", (REQS / "semgrep.txt").read_text(), re.M)[1]


@pytest.mark.parametrize("requested", ["", "LOCKED"])
def test_semgrep_version_empty_or_the_locked_one_installs(tmp_path, requested):
    result, calls = run_semgrep_install(tmp_path, locked_semgrep() if requested else "")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "--require-hashes" in calls and "-m pip install" in calls


def test_semgrep_version_other_than_the_locked_one_fails_naming_it_and_installs_nothing(tmp_path):
    result, calls = run_semgrep_install(tmp_path, "0.0.1")
    assert result.returncode == 1
    assert locked_semgrep() in result.stdout and "deprecated" in result.stdout and "will be removed" in result.stdout
    assert calls == ""


def override_pins(tool):
    path = REQS / f"{tool}.overrides"
    if not path.exists():
        return {}
    pins = {}
    for line in path.read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            name, version = line.split("==")
            pins[name] = version
    return pins


def locked_versions(tool):
    lock = (REQS / f"{tool}.txt").read_text()
    return {n: v for n, v in re.findall(r"^([A-Za-z0-9_.\-]+)==(\S+)", lock, re.M)}


@pytest.mark.parametrize("tool", TOOLS)
def test_every_override_is_what_the_lock_holds(tool):
    """An override replaces a version the tool itself pins (uv pip compile --overrides); the lock must carry it."""
    locked = locked_versions(tool)
    for name, version in override_pins(tool).items():
        assert locked.get(name) == version, (
            f"{tool}.overrides pins {name}=={version}; {tool}.txt has {locked.get(name)}"
        )


def test_the_semgrep_lock_holds_the_overridden_versions():
    """The guard bites: the override file must exist and name what the lock is meant to hold."""
    pins = override_pins("semgrep")
    assert pins, "semgrep.overrides is missing or empty"
    assert {"mcp", "opentelemetry-api"} <= set(pins)


def test_relock_hands_the_overrides_file_to_uv():
    assert '"--overrides"' in SCRIPT.read_text(), "scripts/tool_locks.py --relock ignores <tool>.overrides"


# --- --relock cooldown enforcement (issue #585) ------------------------------------------------------------------


def _install_fake_relock_boundaries(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> list[dict[str, object]]:
    """Stub only subprocess.run, urllib.request.urlopen, and the output dirs so real relock()/main() execute."""
    digest = "a" * 64
    calls: list[dict[str, object]] = []
    reqs_dir = tmp_path / "requirements"
    workflows_dir = tmp_path / "workflows"
    reqs_dir.mkdir()
    workflows_dir.mkdir()

    workflow_blocks: dict[str, list[str]] = {}
    for tool, (wf_name, step_name, _) in tool_locks.TOOLS.items():
        (reqs_dir / f"{tool}.in").write_text(f"{tool}==1.0.0\n")
        (reqs_dir / f"{tool}.txt").write_text("")
        workflow_blocks.setdefault(wf_name, []).append(
            f"      - name: {step_name}\n        env:\n          REQUIREMENTS: |\n            # stale\n"
        )
    for wf_name, snippets in workflow_blocks.items():
        (workflows_dir / wf_name).write_text("jobs:\n  job:\n    steps:\n" + "".join(snippets))

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append({"cmd": list(cmd), "kwargs": dict(kwargs)})
        out_path = Path(cmd[cmd.index("--output-file") + 1])
        out_path.write_text(f"demo-pkg==1.0.0 \\\n    --hash=sha256:{digest}\n")
        return subprocess.CompletedProcess(cmd, 0)

    class _FakeResponse(io.BytesIO):
        def __enter__(self) -> _FakeResponse:
            return self

        def __exit__(self, *exc: object) -> None:
            self.close()

    def fake_urlopen(url: str, timeout: int = 60) -> _FakeResponse:
        assert url == "https://pypi.org/pypi/demo-pkg/1.0.0/json"
        assert timeout > 0
        payload = {
            "urls": [
                {
                    "digests": {"sha256": digest},
                    "filename": "demo_pkg-1.0.0-py3-none-any.whl",
                }
            ]
        }
        return _FakeResponse(json.dumps(payload).encode("utf-8"))

    monkeypatch.setattr(tool_locks, "REQS", reqs_dir)
    monkeypatch.setattr(tool_locks, "WORKFLOWS", workflows_dir)
    monkeypatch.setattr(tool_locks.subprocess, "run", fake_run)
    monkeypatch.setattr(tool_locks.urllib.request, "urlopen", fake_urlopen)
    return calls


def _exclude_newer_value(cmd: list[str]) -> str:
    idx = cmd.index("--exclude-newer")
    return cmd[idx + 1]


def test_default_cooldown_constant_is_seven_days():
    assert tool_locks.DEFAULT_COOLDOWN_DAYS == 7


def test_relock_default_passes_seven_day_utc_cutoff_and_strips_ambient_uv_env(monkeypatch, tmp_path):
    calls = _install_fake_relock_boundaries(monkeypatch, tmp_path)
    monkeypatch.setenv("UV_EXCLUDE_NEWER", "2099-01-01T00:00:00Z")
    monkeypatch.setenv("UV_EXCLUDE_NEWER_PACKAGE", "demo-pkg=false")
    monkeypatch.setenv("UV_CONFIG_FILE", "/tmp/evil-uv.toml")
    monkeypatch.setenv("KEEP_ME_UNTOUCHED", "present")

    fixed_now = datetime(2026, 12, 29, 15, 30, 45, tzinfo=UTC)
    rc = tool_locks.main(["--relock"], now=fixed_now)

    assert rc == 0
    assert len(calls) == len(tool_locks.TOOLS)
    for call in calls:
        cmd = call["cmd"]
        kwargs = call["kwargs"]
        assert isinstance(cmd, list)
        assert isinstance(kwargs, dict)
        assert _exclude_newer_value(cmd) == "2026-12-22T15:30:45Z"
        assert "--no-config" in cmd
        assert cmd[-2] == "--"
        assert kwargs["check"] is True
        assert kwargs["stdin"] == subprocess.DEVNULL
        assert kwargs["timeout"] == tool_locks.SUBPROCESS_TIMEOUT_SECONDS
        env = kwargs["env"]
        assert isinstance(env, dict)
        assert "UV_EXCLUDE_NEWER" not in env
        assert "UV_EXCLUDE_NEWER_PACKAGE" not in env
        assert "UV_CONFIG_FILE" not in env
        assert env.get("KEEP_ME_UNTOUCHED") == "present"


def test_relock_direct_call_defaults_to_seven_day_cooldown_and_converts_non_utc_clock(monkeypatch, tmp_path):
    calls = _install_fake_relock_boundaries(monkeypatch, tmp_path)
    est = timezone(timedelta(hours=-5))
    fixed_now = datetime(2026, 12, 29, 10, 30, 45, tzinfo=est)  # 15:30:45Z

    lock_text = tool_locks.relock("pip-audit", now=fixed_now)

    assert "demo-pkg==1.0.0" in lock_text
    assert len(calls) == 1
    cmd = calls[0]["cmd"]
    assert isinstance(cmd, list)
    assert _exclude_newer_value(cmd) == "2026-12-22T15:30:45Z"


@pytest.mark.parametrize(
    ("cli_args", "expected_cutoff"),
    [
        (["--relock", "--cooldown-days", "14"], "2026-12-15T15:30:45Z"),
        (["--relock", "--cooldown-days", "0"], "2026-12-29T15:30:45Z"),
        (["--relock", "--exclude-newer", "2026-12-22T00:00:00Z"], "2026-12-22T00:00:00Z"),
        (["--relock", "--exclude-newer", "2026-12-22"], "2026-12-22T00:00:00Z"),
    ],
)
def test_relock_honors_explicit_cooldown_days_and_exclude_newer(monkeypatch, tmp_path, cli_args, expected_cutoff):
    calls = _install_fake_relock_boundaries(monkeypatch, tmp_path)
    fixed_now = datetime(2026, 12, 29, 15, 30, 45, tzinfo=UTC)

    rc = tool_locks.main(cli_args, now=fixed_now)

    assert rc == 0
    assert len(calls) == len(tool_locks.TOOLS)
    for call in calls:
        cmd = call["cmd"]
        assert isinstance(cmd, list)
        assert _exclude_newer_value(cmd) == expected_cutoff


def test_exclude_newer_date_only_is_normalized_to_utc_midnight_regardless_of_local_tz(monkeypatch, tmp_path):
    """Daybreak R1 finding #1: uv interprets bare YYYY-MM-DD in local time, so normalize to T00:00:00Z."""
    calls = _install_fake_relock_boundaries(monkeypatch, tmp_path)
    monkeypatch.setenv("TZ", "America/Los_Angeles")

    assert tool_locks.parse_exclude_newer("2026-12-22") == "2026-12-22T00:00:00Z"
    assert tool_locks.resolve_exclude_newer(exclude_newer="2026-12-22") == "2026-12-22T00:00:00Z"
    direct_cmd = tool_locks.build_compile_command("pip-audit", tmp_path / "out.txt", exclude_newer="2026-12-22")
    assert _exclude_newer_value(direct_cmd) == "2026-12-22T00:00:00Z"

    tool_locks.relock("pip-audit", exclude_newer="2026-12-22")
    assert len(calls) == 1
    cmd = calls[0]["cmd"]
    assert isinstance(cmd, list)
    assert _exclude_newer_value(cmd) == "2026-12-22T00:00:00Z"


@pytest.mark.parametrize(
    "bad_argv",
    [
        ["--relock", "--cooldown-days", "14", "--exclude-newer", "2026-12-22T00:00:00Z"],
        ["--relock", "--cooldown-days", "7", "--exclude-newer", "2026-12-22"],
        ["--check", "--relock"],
        ["--check", "--cooldown-days", "7"],
        ["--check", "--exclude-newer", "2026-12-22T00:00:00Z"],
        ["--cooldown-days", "7"],
        ["--exclude-newer", "2026-12-22T00:00:00Z"],
        ["--unknown-flag"],
    ],
)
def test_invalid_flag_combinations_fail_closed_with_exit_2_before_calling_uv(monkeypatch, bad_argv):
    invoked: list[object] = []
    monkeypatch.setattr(tool_locks.subprocess, "run", lambda *a, **kw: invoked.append((a, kw)))

    with pytest.raises(SystemExit) as exc:
        tool_locks.main(bad_argv)

    assert exc.value.code == 2
    assert invoked == []


@pytest.mark.parametrize(
    "bad_days",
    [
        "-1",
        "-7",
        "abc",
        "7.5",
        "",
        " ",
        "+7",
        "07",
        "1_000",
        "7\n",
        "3651",
        "9999999999999999999999999",
        "٧",
    ],
)
def test_invalid_cooldown_days_fails_closed_before_calling_uv(monkeypatch, capsys, bad_days):
    invoked: list[object] = []
    monkeypatch.setattr(tool_locks.subprocess, "run", lambda *a, **kw: invoked.append((a, kw)))

    with pytest.raises(SystemExit) as exc:
        tool_locks.main(["--relock", f"--cooldown-days={bad_days}"])

    assert exc.value.code == 2
    assert invoked == []
    assert "cooldown-days" in capsys.readouterr().err


@pytest.mark.parametrize(
    "bad_value",
    [
        "",
        "not-a-date",
        "-foo",
        "--help",
        "--exclude-newer=2099-01-01",
        "-2026-12-22",
        "2026-02-30",
        "2026-13-01",
        "2026-12-22T24:00:00Z",
        "2026-12-22T00:60:00Z",
        "2026-12-22T00:00:60Z",
        "1969-12-31",
        "1969-12-31T23:59:59Z",
        "0001-01-01",
        "2026-12-22T00:00:00+00:00",
        "2026-12-22T00:00:00+02:00",
        "2026-12-22 00:00:00Z",
        "2026-12-22t00:00:00z",
        "2026-12-22T00:00:00",
        "2026-12-22T00:00:00.000Z",
        "2026-12-22\n",
        "2026-12-22T00:00:00Z\n",
        "2026-12-22\r\n",
        "2026-12-22\x00",
        "\x1b[31m2026-12-22",
        " 2026-12-22",
        "2026-12-22 ",
        "٢٠٢٦-١٢-٢٢",
    ],
)
def test_invalid_exclude_newer_fails_closed_before_calling_uv(monkeypatch, capsys, bad_value):
    invoked: list[object] = []
    monkeypatch.setattr(tool_locks.subprocess, "run", lambda *a, **kw: invoked.append((a, kw)))

    with pytest.raises(SystemExit) as exc:
        tool_locks.main(["--relock", f"--exclude-newer={bad_value}"])

    assert exc.value.code == 2
    assert invoked == []
    err = capsys.readouterr().err
    assert "exclude-newer" in err
    assert "\x1b" not in err
    assert "\x00" not in err


def test_direct_python_api_validation_fails_closed():
    with pytest.raises(ValueError, match="mutually exclusive"):
        tool_locks.resolve_exclude_newer(cooldown_days=7, exclude_newer="2026-12-22")
    for bad_days in (True, False, -1, tool_locks.MAX_COOLDOWN_DAYS + 1):
        with pytest.raises(ValueError):
            tool_locks.validate_cooldown_days(bad_days)
    with pytest.raises(ValueError, match="timezone-aware"):
        tool_locks.compute_exclude_newer(now=datetime(2026, 12, 29, 0, 0, 0))
    with pytest.raises(ValueError):
        tool_locks.build_compile_command("pip-audit", Path("/tmp/out.txt"), exclude_newer="-foo")


@pytest.mark.parametrize(
    "cli_args",
    [
        ["--relock", "--cooldown-days=-1"],
        ["--relock", "--cooldown-days=abc"],
        ["--relock", "--cooldown-days=999999999"],
        ["--relock", "--exclude-newer=-foo"],
        ["--relock", "--exclude-newer=2026-02-30"],
        ["--relock", "--exclude-newer=2026-12-22\n"],
        ["--relock", "--cooldown-days", "7", "--exclude-newer", "2026-12-22T00:00:00Z"],
        ["--check", "--cooldown-days", "7"],
    ],
)
def test_cli_subprocess_rejects_invalid_cooldown_arguments_with_exit_2(cli_args):
    result = subprocess.run(
        [sys.executable, str(SCRIPT), *cli_args],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 2, result.stdout + result.stderr
