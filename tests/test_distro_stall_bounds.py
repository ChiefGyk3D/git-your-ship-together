"""Distro test leg stall bounds and diagnostics (issue #410).

Measured across 13 recent green CI runs (168 distro job samples, 2026-12-29), every distro leg
normally completes in 22-42 s (p50), and the image pull itself takes 1.6-2.0 s. The only
right-tail outlier is `ubuntu:24.04` on `ubuntu-24.04` (p95 99 s; historically p95 2.8 min,
max 4.8 min), caused by `apt-get` stalling silently on slow `archive.ubuntu.com` backend IPs
under APT's 120 s default socket timeout.

These tests exercise the real shell blocks extracted from `.github/workflows/python-ci.yml`
and `.github/workflows/bash-ci.yml` to verify:
- `distro-setup-command` fails closed when `timeout` is missing, passes explicit 30 s HTTP/HTTPS
  timeouts to `apt-get` (and `dnf`), wraps each package command with `timeout -k 10`, logs each
  failed attempt's exit code, and recovers from a timed-out `apt-get` (`124`) with
  `dpkg --configure -a` before retrying;
- `Record distro checkout start time` runs after `harden-runner` and before checkout so
  `Run the tests in the image` subtracts prior step duration from the job cap when deriving
  `DOCKER_TIMEOUT`, fails closed on invalid or exhausted budgets, names the container so
  confirmed timeouts (`124` or `137` with `elapsed >= DOCKER_TIMEOUT`) run bounded
  `docker rm -f` cleanup (verifying absence with `docker inspect` and reporting unexpected
  cleanup failures instead of discarding them) and emit a sanitized `::error title=distro timeout::`
  annotation without mislabeling fast caller `exit 124` or OOM `137` exits, and emits
  `[distro] phase=` markers around setup, install, and test;
- the fixture job timeout caps in `.github/workflows/ci.yml` are not blindly raised and the
  `distro` job keeps read-only permissions.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import time
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parent.parent
WORKFLOWS = ["python-ci.yml", "bash-ci.yml"]


def _load(name: str) -> dict:
    return yaml.safe_load((REPO / ".github" / "workflows" / name).read_text(encoding="utf-8"))


def _triggers(doc: dict) -> dict:
    return doc.get("on") or doc[True]


def _default_setup(workflow: str) -> str:
    return _triggers(_load(workflow))["workflow_call"]["inputs"]["distro-setup-command"]["default"]


def _distro_steps(workflow: str) -> list[dict]:
    return _load(workflow)["jobs"]["distro"]["steps"]


def _distro_run_step(workflow: str) -> dict:
    return next(s for s in _distro_steps(workflow) if s.get("name") == "Run the tests in the image")


def _write_exec(path: Path, body: str) -> None:
    path.write_text("#!/bin/bash\n" + body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


def _setup_env(
    tmp_path: Path,
    *,
    apt_body: str | None = None,
    dnf_body: str | None = None,
    timeout_body: str | None = None,
    isolate_path: bool = False,
) -> tuple[dict[str, str], Path]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    log = tmp_path / "calls.log"
    if apt_body is not None:
        _write_exec(bin_dir / "apt-get", apt_body)
    if dnf_body is not None:
        _write_exec(bin_dir / "dnf", dnf_body)
    if timeout_body is not None:
        _write_exec(bin_dir / "timeout", timeout_body)
    _write_exec(bin_dir / "sleep", f'echo "sleep $*" >> "{log}"\n')
    _write_exec(bin_dir / "rm", f'echo "rm $*" >> "{log}"\n')
    _write_exec(bin_dir / "dpkg", f'echo "dpkg $*" >> "{log}"\n')
    _write_exec(bin_dir / "sed", "exit 0\n")
    _write_exec(bin_dir / "grep", "exit 1\n")
    if isolate_path or apt_body is None:
        for tool in ("bash", "sh", "dirname", "basename", "cat", "tr"):
            real = Path("/usr/bin") / tool
            if not real.exists():
                real = Path("/bin") / tool
            if real.exists() and not (bin_dir / tool).exists():
                os.symlink(real, bin_dir / tool)
        path_val = str(bin_dir)
    else:
        path_val = f"{bin_dir}:/usr/bin:/bin"
    return {"PATH": path_val, "HOME": str(tmp_path), "LOG_FILE": str(log)}, log


@pytest.mark.parametrize("workflow", WORKFLOWS)
def test_distro_step_wiring_and_read_only_permissions(workflow: str) -> None:
    doc = _load(workflow)
    job = doc["jobs"]["distro"]
    assert job["permissions"] == {"contents": "read"}
    steps = _distro_steps(workflow)
    start_idx = next(i for i, s in enumerate(steps) if s.get("name") == "Record distro checkout start time")
    checkout_idx = next(i for i, s in enumerate(steps) if str(s.get("uses", "")).startswith("actions/checkout@"))
    run_idx = next(i for i, s in enumerate(steps) if s.get("name") == "Run the tests in the image")
    assert start_idx < checkout_idx < run_idx
    step = steps[run_idx]
    assert step["env"]["JOB_TIMEOUT_MINUTES"] == "${{ inputs.timeout-minutes }}"
    assert "${{" not in step["run"]
    assert "${{" not in steps[start_idx]["run"]


@pytest.mark.parametrize("workflow", WORKFLOWS)
def test_record_start_time_step_writes_epoch_to_github_env(tmp_path: Path, workflow: str) -> None:
    step = next(s for s in _distro_steps(workflow) if s.get("name") == "Record distro checkout start time")
    gh_env = tmp_path / "github_env"
    gh_env.write_text("", encoding="utf-8")
    before = int(time.time())
    proc = subprocess.run(
        ["bash", "-c", step["run"]],
        env={"PATH": "/usr/bin:/bin", "GITHUB_ENV": str(gh_env)},
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    after = int(time.time())
    assert proc.returncode == 0, proc.stderr
    lines = gh_env.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1 and lines[0].startswith("DISTRO_JOB_START_EPOCH=")
    epoch = int(lines[0].split("=", 1)[1])
    assert before <= epoch <= after


@pytest.mark.parametrize("workflow", WORKFLOWS)
@pytest.mark.parametrize("date_script", ["exit 1\n", "echo not-a-number\n", "echo ''\n"])
def test_record_start_time_step_fails_closed_when_date_fails(tmp_path: Path, workflow: str, date_script: str) -> None:
    step = next(s for s in _distro_steps(workflow) if s.get("name") == "Record distro checkout start time")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    _write_exec(bin_dir / "date", date_script)
    gh_env = tmp_path / "github_env"
    gh_env.write_text("", encoding="utf-8")
    proc = subprocess.run(
        ["bash", "-c", step["run"]],
        env={"PATH": f"{bin_dir}:/usr/bin:/bin", "GITHUB_ENV": str(gh_env)},
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode != 0
    assert gh_env.read_text(encoding="utf-8") == ""


def test_ci_fixture_distro_timeouts_are_not_raised() -> None:
    ci = _load("ci.yml")
    assert ci["jobs"]["fixture-ci"]["with"]["timeout-minutes"] == 10
    assert ci["jobs"]["fixture-bash"]["with"]["timeout-minutes"] == 5


@pytest.mark.parametrize("workflow", WORKFLOWS)
def test_setup_fails_closed_when_timeout_binary_is_missing(tmp_path: Path, workflow: str) -> None:
    env, log = _setup_env(
        tmp_path,
        apt_body='echo "apt-get $*" >> "$LOG_FILE"\nexit 0\n',
        dnf_body='echo "dnf $*" >> "$LOG_FILE"\nexit 0\n',
        timeout_body=None,
        isolate_path=True,
    )
    proc = subprocess.run(
        ["bash", "-eo", "pipefail", "-c", 'eval "$SETUP"'],
        env={**env, "SETUP": _default_setup(workflow)},
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode != 0
    assert "timeout" in proc.stderr
    calls = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
    assert calls == [], f"package manager must not run unbounded without timeout: {calls}"


@pytest.mark.parametrize("workflow", WORKFLOWS)
def test_setup_passes_apt_socket_timeouts_and_wall_clock_bounds(tmp_path: Path, workflow: str) -> None:
    env, log = _setup_env(
        tmp_path,
        apt_body='echo "apt-get $*" >> "$LOG_FILE"\nexit 0\n',
        timeout_body='echo "timeout $*" >> "$LOG_FILE"\nshift 3\nexec "$@"\n',
    )
    proc = subprocess.run(
        ["bash", "-eo", "pipefail", "-c", 'eval "$SETUP"'],
        env={**env, "SETUP": _default_setup(workflow)},
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    calls = log.read_text(encoding="utf-8").splitlines()
    timeout_calls = [c for c in calls if c.startswith("timeout ")]
    apt_calls = [c for c in calls if c.startswith("apt-get ")]
    assert len(timeout_calls) == 2, calls
    assert timeout_calls[0].startswith("timeout -k 10 90 apt-get ")
    assert timeout_calls[1].startswith("timeout -k 10 180 apt-get ")
    for call in apt_calls:
        assert "Acquire::http::Timeout=30" in call
        assert "Acquire::https::Timeout=30" in call
        assert "Acquire::Retries=3" in call


@pytest.mark.parametrize("workflow", WORKFLOWS)
def test_setup_recovers_from_apt_timeout_with_dpkg_configure_and_retry(tmp_path: Path, workflow: str) -> None:
    counter = tmp_path / "attempt.txt"
    counter.write_text("0", encoding="utf-8")
    env, log = _setup_env(
        tmp_path,
        apt_body='echo "apt-get $*" >> "$LOG_FILE"\nexit 0\n',
        timeout_body=f"""echo "timeout $*" >> "$LOG_FILE"
n=$(( $(cat "{counter}") + 1 ))
echo "$n" > "{counter}"
if [ "$n" -eq 1 ]; then
  exit 124
fi
shift 3
exec "$@"
""",
    )
    proc = subprocess.run(
        ["bash", "-eo", "pipefail", "-c", 'eval "$SETUP"'],
        env={**env, "SETUP": _default_setup(workflow)},
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    calls = log.read_text(encoding="utf-8").splitlines()
    assert "apt-get attempt 1 of 6 failed (exit 124)" in proc.stderr
    assert "timeout -k 10 60 dpkg --configure -a" in calls
    assert "dpkg --configure -a" in calls
    assert any(c.startswith("rm -rf /var/lib/apt/lists/") for c in calls)
    assert "sleep 20" in calls
    assert any(" install " in c for c in calls if c.startswith("apt-get "))


@pytest.mark.parametrize("workflow", WORKFLOWS)
def test_setup_continues_retrying_when_dpkg_recovery_itself_times_out(tmp_path: Path, workflow: str) -> None:
    counter = tmp_path / "attempt.txt"
    counter.write_text("0", encoding="utf-8")
    env, log = _setup_env(
        tmp_path,
        apt_body='echo "apt-get $*" >> "$LOG_FILE"\nexit 0\n',
        timeout_body=f"""echo "timeout $*" >> "$LOG_FILE"
if [ "${{4:-}}" = "dpkg" ]; then
  exit 124
fi
n=$(( $(cat "{counter}") + 1 ))
echo "$n" > "{counter}"
if [ "$n" -eq 1 ]; then
  exit 124
fi
shift 3
exec "$@"
""",
    )
    proc = subprocess.run(
        ["bash", "-eo", "pipefail", "-c", 'eval "$SETUP"'],
        env={**env, "SETUP": _default_setup(workflow)},
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    calls = log.read_text(encoding="utf-8").splitlines()
    assert "timeout -k 10 60 dpkg --configure -a" in calls
    assert any(c.startswith("rm -rf /var/lib/apt/lists/") for c in calls)
    assert "sleep 20" in calls
    assert any(" install " in c for c in calls if c.startswith("apt-get "))


@pytest.mark.parametrize("workflow", WORKFLOWS)
def test_setup_does_not_run_dpkg_configure_on_normal_apt_error(tmp_path: Path, workflow: str) -> None:
    counter = tmp_path / "attempt.txt"
    counter.write_text("0", encoding="utf-8")
    env, log = _setup_env(
        tmp_path,
        apt_body=f"""echo "apt-get $*" >> "$LOG_FILE"
case " $* " in
  *" update "*)
    n=$(( $(cat "{counter}") + 1 ))
    echo "$n" > "{counter}"
    if [ "$n" -eq 1 ]; then exit 100; fi ;;
esac
exit 0
""",
        timeout_body='shift 3\nexec "$@"\n',
    )
    proc = subprocess.run(
        ["bash", "-eo", "pipefail", "-c", 'eval "$SETUP"'],
        env={**env, "SETUP": _default_setup(workflow)},
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    calls = log.read_text(encoding="utf-8").splitlines()
    assert "apt-get attempt 1 of 6 failed (exit 100)" in proc.stderr
    assert not any(c.startswith("dpkg ") for c in calls)


@pytest.mark.parametrize("workflow", WORKFLOWS)
def test_setup_dnf_branch_is_bounded(tmp_path: Path, workflow: str) -> None:
    env, log = _setup_env(
        tmp_path,
        apt_body=None,
        dnf_body='echo "dnf $*" >> "$LOG_FILE"\nexit 0\n',
        timeout_body='echo "timeout $*" >> "$LOG_FILE"\nshift 3\nexec "$@"\n',
    )
    proc = subprocess.run(
        ["bash", "-eo", "pipefail", "-c", 'eval "$SETUP"'],
        env={**env, "SETUP": _default_setup(workflow)},
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    calls = log.read_text(encoding="utf-8").splitlines()
    assert len(calls) == 2, calls
    assert calls[0].startswith("timeout -k 10 180 dnf install ")
    assert "--setopt=timeout=30" in calls[1]
    assert "--setopt=retries=3" in calls[1]


def _run_step(
    tmp_path: Path,
    workflow: str,
    *,
    job_timeout_minutes: str | None = "10",
    job_start_epoch: str | None = None,
    image: str = "ubuntu:24.04",
    timeout_body: str | None = None,
    docker_body: str | None = None,
) -> tuple[subprocess.CompletedProcess[str], list[dict]]:
    step = _distro_run_step(workflow)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    log_file = tmp_path / "events.jsonl"
    if timeout_body is None:
        timeout_body = """python3 - "$LOG_FILE" "$@" <<'PY'
import json, sys
with open(sys.argv[1], "a", encoding="utf-8") as fh:
    fh.write(json.dumps({"cmd": "timeout", "argv": sys.argv[2:]}) + "\\n")
PY
shift 3
exec "$@"
"""
    _write_exec(bin_dir / "timeout", timeout_body)
    if docker_body is None:
        docker_body = """python3 - "$LOG_FILE" "$@" <<'PY'
import json, sys
with open(sys.argv[1], "a", encoding="utf-8") as fh:
    fh.write(json.dumps({"cmd": "docker", "argv": sys.argv[2:]}) + "\\n")
PY
"""
    _write_exec(bin_dir / "docker", docker_body)
    env = {
        "PATH": f"{bin_dir}:/usr/bin:/bin",
        "LOG_FILE": str(log_file),
        "GITHUB_WORKSPACE": str(tmp_path / "ws"),
        "IMAGE": image,
        "SETUP": "true",
        "INSTALL": "true",
        "TEST": "true",
        "DISTRO_USER": "",
    }
    if job_timeout_minutes is not None:
        env["JOB_TIMEOUT_MINUTES"] = job_timeout_minutes
    if job_start_epoch is not None:
        env["DISTRO_JOB_START_EPOCH"] = job_start_epoch
    proc = subprocess.run(
        ["bash", "-c", step["run"]],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    events = (
        [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()] if log_file.exists() else []
    )
    return proc, events


@pytest.mark.parametrize("workflow", WORKFLOWS)
@pytest.mark.parametrize(
    ("job_minutes", "expected_kill_grace", "expected_budget", "max_cleanup_grace"),
    [
        ("2", "5", "65", 15),
        ("3", "10", "120", 15),
        ("4", "10", "180", 15),
        ("5", "15", "210", 20),
        ("10", "15", "510", 20),
        ("15", "15", "810", 20),
        ("60", "15", "3510", 20),
    ],
)
def test_outer_docker_timeout_budget_tracks_job_timeout(
    tmp_path: Path,
    workflow: str,
    job_minutes: str,
    expected_kill_grace: str,
    expected_budget: str,
    max_cleanup_grace: int,
) -> None:
    proc, events = _run_step(tmp_path, workflow, job_timeout_minutes=job_minutes)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    timeout_ev = [e for e in events if e["cmd"] == "timeout"]
    docker_ev = [e for e in events if e["cmd"] == "docker"]
    assert len(timeout_ev) == 1
    assert timeout_ev[0]["argv"][:4] == ["-k", expected_kill_grace, expected_budget, "docker"]
    # Job-level boundary check (N1): even with 25 s spent in pre-steps before timestamp recording
    # plus 10 s for post-job steps, container budget + kill grace + cleanup grace stays within cap.
    worst_case_total = 35 + int(expected_budget) + int(expected_kill_grace) + max_cleanup_grace
    assert worst_case_total <= int(job_minutes) * 60
    assert len(docker_ev) == 1
    argv = docker_ev[0]["argv"]
    assert argv[0] == "run" and "--name" in argv
    name_val = argv[argv.index("--name") + 1]
    assert name_val.startswith("gyst-distro-")


@pytest.mark.parametrize("workflow", WORKFLOWS)
def test_outer_docker_timeout_subtracts_prior_job_elapsed_time(tmp_path: Path, workflow: str) -> None:
    # 5-minute job (300 s) with 90 s headroom and 100 s already spent -> budget ~110 s.
    start_epoch = str(int(time.time()) - 100)
    proc, events = _run_step(tmp_path, workflow, job_timeout_minutes="5", job_start_epoch=start_epoch)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    timeout_ev = [e for e in events if e["cmd"] == "timeout"]
    assert len(timeout_ev) == 1
    budget = int(timeout_ev[0]["argv"][2])
    assert 108 <= budget <= 110, budget


@pytest.mark.parametrize("workflow", WORKFLOWS)
def test_exhausted_prior_budget_fails_closed_before_docker(tmp_path: Path, workflow: str) -> None:
    # 5-minute job (300 s) with 90 s headroom and 220 s already spent -> no budget left.
    start_epoch = str(int(time.time()) - 220)
    proc, events = _run_step(tmp_path, workflow, job_timeout_minutes="5", job_start_epoch=start_epoch)
    assert proc.returncode == 124
    assert "::error title=distro timeout::no time remaining" in proc.stdout
    assert events == []


@pytest.mark.parametrize("workflow", WORKFLOWS)
@pytest.mark.parametrize("bad_epoch", ["", "0", "-10", "abc", "123\n456", "99999999999"])
def test_invalid_job_start_epoch_fails_closed(tmp_path: Path, workflow: str, bad_epoch: str) -> None:
    proc, events = _run_step(tmp_path, workflow, job_timeout_minutes="10", job_start_epoch=bad_epoch)
    assert proc.returncode != 0
    assert "::error title=distro timeout::" in proc.stdout
    assert events == []


@pytest.mark.parametrize(
    ("workflow", "expected_default_budget"),
    [("python-ci.yml", "810"), ("bash-ci.yml", "510")],
)
def test_outer_docker_timeout_defaults_when_env_unset(
    tmp_path: Path, workflow: str, expected_default_budget: str
) -> None:
    proc, events = _run_step(tmp_path, workflow, job_timeout_minutes=None)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    timeout_ev = [e for e in events if e["cmd"] == "timeout"]
    assert timeout_ev[0]["argv"][:3] == ["-k", "15", expected_default_budget]


@pytest.mark.parametrize("workflow", WORKFLOWS)
@pytest.mark.parametrize(
    "bad_timeout",
    ["0", "1", "-5", "010", "361", "9999", "abc", "10; id", "10\n20", "10\r20", " 10", "10 "],
)
def test_invalid_job_timeout_fails_closed_before_docker(tmp_path: Path, workflow: str, bad_timeout: str) -> None:
    proc, events = _run_step(tmp_path, workflow, job_timeout_minutes=bad_timeout)
    assert proc.returncode != 0
    assert "::error title=distro timeout::" in proc.stdout
    assert events == [], f"must not invoke timeout or docker for invalid value {bad_timeout!r}"


@pytest.mark.parametrize("workflow", WORKFLOWS)
@pytest.mark.parametrize("fast_exit", [124, 137])
def test_fast_124_or_137_exit_is_not_mislabeled_as_timeout(tmp_path: Path, workflow: str, fast_exit: int) -> None:
    # A caller's test-command returning 124 (inner timeout) or 137 (OOM) immediately must not
    # be mislabeled as a container timeout or trigger spurious cleanup.
    proc, events = _run_step(
        tmp_path,
        workflow,
        job_timeout_minutes="10",
        timeout_body=f"exit {fast_exit}\n",
    )
    assert proc.returncode == fast_exit
    assert "::error title=distro timeout::" not in proc.stdout
    assert not [e for e in events if e["cmd"] == "docker" and e["argv"][:2] == ["rm", "-f"]]


@pytest.mark.parametrize("workflow", WORKFLOWS)
def test_real_timeout_sigterm_124_cleans_up_and_sanitizes_annotation(tmp_path: Path, workflow: str) -> None:
    real_timeout = "/usr/bin/timeout"
    assert Path(real_timeout).exists()
    # JOB_TIMEOUT_MINUTES=2 (120 s, headroom 55 s) with 63 s elapsed -> real DOCKER_TIMEOUT=2 s.
    start_epoch = str(int(time.time()) - 63)
    proc, events = _run_step(
        tmp_path,
        workflow,
        job_timeout_minutes="2",
        job_start_epoch=start_epoch,
        image="ubuntu:24.04\n::notice::injected",
        timeout_body=f"""python3 - "$LOG_FILE" "$@" <<'PY'
import json, sys
with open(sys.argv[1], "a", encoding="utf-8") as fh:
    fh.write(json.dumps({{"cmd": "timeout", "argv": sys.argv[2:]}}) + "\\n")
PY
exec "{real_timeout}" "$@"
""",
        docker_body="""python3 - "$LOG_FILE" "$@" <<'PY'
import json, sys
with open(sys.argv[1], "a", encoding="utf-8") as fh:
    fh.write(json.dumps({"cmd": "docker", "argv": sys.argv[2:]}) + "\\n")
PY
if [ "${1:-}" = "run" ]; then
  sleep 10
fi
exit 0
""",
    )
    assert proc.returncode == 124
    assert "::error title=distro timeout::" in proc.stdout
    assert "::notice::injected" not in proc.stdout
    assert "::error title=distro cleanup::" not in proc.stdout
    cname = events[0]["argv"][events[0]["argv"].index("--name") + 1]
    docker_rm = [e for e in events if e["cmd"] == "docker" and e["argv"][:2] == ["rm", "-f"]]
    assert len(docker_rm) == 1 and docker_rm[0]["argv"] == ["rm", "-f", cname]


@pytest.mark.parametrize("workflow", WORKFLOWS)
def test_real_timeout_sigkill_137_triggers_cleanup_and_error(tmp_path: Path, workflow: str) -> None:
    real_timeout = "/usr/bin/timeout"
    assert Path(real_timeout).exists()
    # Real DOCKER_TIMEOUT=2 s via prior_s=63 (120 - 55 - 63 = 2 s); real -k 5 escalates to SIGKILL
    # after 2 s + 5 s, exercising the exact 137 cleanup + error branch with unmodified kill grace.
    start_epoch = str(int(time.time()) - 63)
    proc, events = _run_step(
        tmp_path,
        workflow,
        job_timeout_minutes="2",
        job_start_epoch=start_epoch,
        timeout_body=f"""python3 - "$LOG_FILE" "$@" <<'PY'
import json, sys
with open(sys.argv[1], "a", encoding="utf-8") as fh:
    fh.write(json.dumps({{"cmd": "timeout", "argv": sys.argv[2:]}}) + "\\n")
PY
exec "{real_timeout}" "$@"
""",
        docker_body="""python3 - "$LOG_FILE" "$@" <<'PY'
import json, sys
with open(sys.argv[1], "a", encoding="utf-8") as fh:
    fh.write(json.dumps({"cmd": "docker", "argv": sys.argv[2:]}) + "\\n")
PY
if [ "${1:-}" = "run" ]; then
  trap '' TERM
  sleep 10
fi
exit 0
""",
    )
    assert proc.returncode == 137
    assert "::error title=distro timeout::" in proc.stdout
    assert "::error title=distro cleanup::" not in proc.stdout
    cname = events[0]["argv"][events[0]["argv"].index("--name") + 1]
    docker_rm = [e for e in events if e["cmd"] == "docker" and e["argv"][:2] == ["rm", "-f"]]
    assert len(docker_rm) == 1 and docker_rm[0]["argv"] == ["rm", "-f", cname]


@pytest.mark.parametrize("workflow", WORKFLOWS)
def test_cleanup_failure_reports_error_while_no_such_container_is_clean(tmp_path: Path, workflow: str) -> None:
    real_timeout = "/usr/bin/timeout"
    assert Path(real_timeout).exists()
    # Case 1: docker rm -f and docker inspect both fail with a daemon error -> must emit ::error title=distro cleanup::
    proc_fail, _ = _run_step(
        tmp_path / "daemon_err",
        workflow,
        job_timeout_minutes="2",
        job_start_epoch=str(int(time.time()) - 63),
        timeout_body=f'exec "{real_timeout}" "$@"\n',
        docker_body="""if [ "${1:-}" = "run" ]; then
  sleep 10
fi
echo "Cannot connect to the Docker daemon ::notice::spoof" >&2
exit 1
""",
    )
    assert proc_fail.returncode == 124
    assert "::error title=distro cleanup::failed to confirm removal of timed-out container (docker rm exit 1)" in (
        proc_fail.stdout
    )
    assert "::notice::spoof" not in proc_fail.stdout
    assert "::error title=distro timeout::" in proc_fail.stdout

    # Case 2: docker rm -f fails and docker inspect emits mixed multi-line output containing "No such container"
    # alongside another error -> must NOT be treated as confirmed removal (N4).
    proc_mixed, _ = _run_step(
        tmp_path / "mixed_err",
        workflow,
        job_timeout_minutes="2",
        job_start_epoch=str(int(time.time()) - 63),
        timeout_body=f'exec "{real_timeout}" "$@"\n',
        docker_body="""if [ "${1:-}" = "run" ]; then
  sleep 10
elif [ "${1:-}" = "inspect" ]; then
  printf 'Error response from daemon: No such container: x\\nError: daemon failure\\n' >&2
  exit 1
fi
exit 1
""",
    )
    assert proc_mixed.returncode == 124
    assert "::error title=distro cleanup::failed to confirm removal of timed-out container (docker rm exit 1)" in (
        proc_mixed.stdout
    )

    # Case 3: docker rm -f fails and docker inspect confirms container still exists -> must emit cleanup error.
    proc_alive, _ = _run_step(
        tmp_path / "still_alive",
        workflow,
        job_timeout_minutes="2",
        job_start_epoch=str(int(time.time()) - 63),
        timeout_body=f'exec "{real_timeout}" "$@"\n',
        docker_body="""if [ "${1:-}" = "run" ]; then
  sleep 10
elif [ "${1:-}" = "inspect" ]; then
  echo "true"
  exit 0
fi
exit 1
""",
    )
    assert proc_alive.returncode == 124
    assert "::error title=distro cleanup::failed to confirm removal of timed-out container (docker rm exit 1)" in (
        proc_alive.stdout
    )

    # Case 4: docker rm -f fails because --rm already removed it, confirmed by single-line docker inspect error.
    proc_gone, _ = _run_step(
        tmp_path / "already_gone",
        workflow,
        job_timeout_minutes="2",
        job_start_epoch=str(int(time.time()) - 63),
        timeout_body=f'exec "{real_timeout}" "$@"\n',
        docker_body="""if [ "${1:-}" = "run" ]; then
  sleep 10
elif [ "${1:-}" = "inspect" ]; then
  echo "Error response from daemon: No such container: gyst-distro-test" >&2
  exit 1
fi
exit 1
""",
    )
    assert proc_gone.returncode == 124
    assert "::error title=distro cleanup::" not in proc_gone.stdout
    assert "::error title=distro timeout::" in proc_gone.stdout


@pytest.mark.parametrize("workflow", WORKFLOWS)
def test_container_script_emits_phase_markers_in_order(tmp_path: Path, workflow: str) -> None:
    proc, events = _run_step(tmp_path, workflow, job_timeout_minutes="10")
    assert proc.returncode == 0
    docker_ev = [e for e in events if e["cmd"] == "docker"][0]
    container_script = docker_ev["argv"][-1]
    for marker in (
        "[distro] phase=setup",
        "[distro] phase=install",
        "[distro] phase=test",
        "[distro] phase=done",
    ):
        assert marker in container_script
    idx_setup = container_script.index("[distro] phase=setup")
    idx_eval_setup = container_script.index('eval "$SETUP"')
    idx_install = container_script.index("[distro] phase=install")
    idx_eval_install = container_script.index('eval "$INSTALL"')
    idx_test = container_script.index("[distro] phase=test")
    idx_eval_test = container_script.index('eval "$TEST"')
    idx_done = container_script.index("[distro] phase=done")
    assert idx_setup < idx_eval_setup < idx_install < idx_eval_install < idx_test < idx_eval_test < idx_done
