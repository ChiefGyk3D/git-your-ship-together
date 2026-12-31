"""Hygiene the shared workflows hold to: no sudo, hash-checked cached tools, a type check, a coverage floor.

Each assertion was broken on purpose once to confirm it goes red with a message
naming the fix.
"""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

import pytest
import yaml
from test_new_repo import DAEMON, adopt, caller_text, write
from test_workflows import (
    HARDEN_RUNNER,
    REUSABLE,
    WORKFLOW_FILES,
    WORKFLOWS,
    all_steps,
    jobs,
    load,
    steps_of,
    triggers,
)

HYGIENE_FILES = [
    "python-ci.yml",
    "python-fuzz.yml",
    "bash-ci.yml",
    "tofu-ci.yml",
    "arduino-ci.yml",
    "python-package-release.yml",
    "artifact-release.yml",
    "dast.yml",
]
# Jobs that run a caller's own install command on the host. The documented
# example of each is `sudo apt-get install ...`, so they cannot lose sudo
# without breaking the callers that follow the README. Nothing else may.
SUDO_EXEMPT = {
    ("bash-ci.yml", "test"): "test-install-command",
    ("arduino-ci.yml", "test"): "test-install-command",
    ("artifact-release.yml", "build"): "build-install-command",
}
CACHE = "actions/cache@"
# The tools fetched by URL, and the inputs naming their pinned version and hash.
CACHED_DOWNLOADS = {
    "bash-ci.yml": {"shellcheck": "shellcheck-version", "shfmt": "shfmt-version"},
    "tofu-ci.yml": {"tofu": "tofu-version", "tflint": "tflint-version", "opa": "opa-version"},
    "arduino-ci.yml": {"arduino-cli": "arduino-cli-version"},
    "markdown-lint.yml": {"rumdl": "rumdl-version"},
}


def run_text(job: dict) -> str:
    return "\n".join(str(s.get("run", "")) for s in steps_of(job))


def harden_step(job: dict) -> dict:
    first = steps_of(job)[0]
    assert str(first.get("uses", "")).startswith(HARDEN_RUNNER)
    return first


# --- disable-sudo -----------------------------------------------------------


@pytest.mark.parametrize("name", [p.name for p in WORKFLOW_FILES])
def test_every_harden_runner_disables_sudo_unless_the_job_needs_it(name):
    """A compromised step that can sudo owns the runner; a job that never sudoes should not be able to."""
    for job_name, job in jobs(load(WORKFLOWS / name)).items():
        if not steps_of(job):
            continue
        disabled = (harden_step(job).get("with") or {}).get("disable-sudo") is True
        needs_sudo = "sudo" in run_text(job) or (name, job_name) in SUDO_EXEMPT
        assert disabled != needs_sudo, f"{name}: job {job_name!r} " + (
            "needs sudo but disables it" if needs_sudo else "never uses sudo; set `disable-sudo: true`"
        )


@pytest.mark.parametrize(("name", "job_name"), sorted(SUDO_EXEMPT))
def test_a_job_that_keeps_sudo_runs_a_caller_install_command(name, job_name):
    """An exemption has to stay true: the job must really be the one that runs the caller's install command."""
    job = jobs(load(WORKFLOWS / name))[job_name]
    uses = [s for s in steps_of(job) if f"inputs.{SUDO_EXEMPT[(name, job_name)]}" in str(s.get("env", ""))]
    assert uses, f"{name}: job {job_name!r} no longer runs {SUDO_EXEMPT[(name, job_name)]}; drop the exemption"


# --- concurrency ------------------------------------------------------------


# The one exception: a job that publishes to a single shared destination names
# a literal group for it, so two publishes never overlap whichever workflow
# started them, and never cancels one halfway through. The group is a fixed
# word, not built from `github.workflow` or the ref, so it cannot collide with
# the caller's own; a test below holds that.
FIXED_GROUPS = {
    ("docs-pages.yml", "deploy"): "pages",
    ("wiki-publish.yml", "publish"): "wiki",
    # One Pages deploy of a repository at a time, whichever project it targets; a second queues behind the first.
    ("pages-deploy.yml", "deploy"): "pages-deploy",
    # Keyed on the GHCR image only (the plan's serialize output), never on the ref, github.workflow or the commit.
    ("container-release.yml", "merge"): "container-release-${{ needs.plan.outputs.serialize }}",
}


# Pull-request automation that mutates PR state (enabling/disabling auto-merge)
# must serialize per PR and cancel superseded runs so an older run cannot finish
# cleanup after a newer run has already authorized the updated head. Keyed with
# a fixed prefix rather than `github.workflow` so it never collides with the
# caller's own concurrency group.
PR_CONCURRENCY_GROUPS = {
    (
        "dependabot-auto-merge.yml",
        "auto-merge",
    ): "dependabot-auto-merge-${{ github.repository }}-${{ github.event.pull_request.number || github.ref }}",
}


@pytest.mark.parametrize("path", REUSABLE, ids=lambda p: p.name)
def test_a_reusable_workflow_does_not_declare_concurrency(path):
    """In a called workflow `github.workflow` is the caller's name: the same group would cancel the caller."""
    doc = load(path)
    assert "concurrency" not in doc, f"{path.name}: concurrency belongs to the caller"
    for job_name, job in jobs(doc).items():
        if (path.name, job_name) in FIXED_GROUPS or (path.name, job_name) in PR_CONCURRENCY_GROUPS:
            continue
        assert "concurrency" not in job, f"{path.name}: job {job_name!r} declares concurrency"


@pytest.mark.parametrize(("name", "job_name"), sorted(FIXED_GROUPS))
def test_a_fixed_concurrency_group_is_a_literal_and_never_cancels(name, job_name):
    declared = jobs(load(WORKFLOWS / name))[job_name]["concurrency"]
    assert declared == {"group": FIXED_GROUPS[(name, job_name)], "cancel-in-progress": False}, (
        f"{name}: job {job_name!r} must use the literal group {FIXED_GROUPS[(name, job_name)]!r} and never cancel"
    )


@pytest.mark.parametrize(("name", "job_name"), sorted(PR_CONCURRENCY_GROUPS))
def test_a_pr_concurrency_group_serializes_per_pr_and_cancels_superseded_runs(name, job_name):
    declared = jobs(load(WORKFLOWS / name))[job_name]["concurrency"]
    expected = PR_CONCURRENCY_GROUPS[(name, job_name)]
    assert "github.workflow" not in expected
    assert declared == {"group": expected, "cancel-in-progress": True}, (
        f"{name}: job {job_name!r} must serialize per PR with group {expected!r} and cancel-in-progress: true"
    )


CONCURRENCY = {
    "group": "${{ github.workflow }}-${{ github.ref }}",
    "cancel-in-progress": "${{ github.event_name == 'pull_request' }}",
}


def test_the_fixture_caller_cancels_superseded_pull_request_runs_only():
    assert load(WORKFLOWS / "ci.yml")["concurrency"] == CONCURRENCY


def test_the_generated_caller_cancels_superseded_pull_request_runs_only(tmp_path):
    out = tmp_path / "out"
    adopt(write(tmp_path / "tree", DAEMON), out)
    assert yaml.safe_load(caller_text(out, "ci.yml"))["concurrency"] == CONCURRENCY


# --- cached downloads -------------------------------------------------------


def downloads() -> list:
    found = []
    for name, tools in CACHED_DOWNLOADS.items():
        for job_name, job in jobs(load(WORKFLOWS / name)).items():
            steps = steps_of(job)
            for index, step in enumerate(steps):
                body = step.get("run")
                if isinstance(body, str) and "curl" in body:
                    found.append(pytest.param(name, job_name, steps, index, tools, id=f"{name}:{job_name}"))
    return found


@pytest.mark.parametrize(("name", "job_name", "steps", "index", "tools"), downloads())
def test_every_download_restores_a_cache_first_and_hashes_what_is_on_disk(name, job_name, steps, index, tools):
    step = steps[index]
    env = step["env"]
    version_input = next(i for i in tools.values() if f"inputs.{i} " in env["VERSION"])
    tool = next(t for t, i in tools.items() if i == version_input)
    sha_input = version_input.removesuffix("-version") + "-sha256"
    caches = [s for s in steps[:index] if str(s.get("uses", "")).startswith(CACHE)]
    assert caches, f"{name}: job {job_name!r} downloads {tool} without restoring a cache first"
    assert "restore-keys" not in caches[0]["with"], f"{name}: {tool} cache must not use restore-keys"
    key = caches[0]["with"]["key"]
    for part in (tool, f"inputs.{version_input}", f"inputs.{sha_input}", "runner.os", "runner.arch"):
        assert part in key, f"{name}: the {tool} cache key {key!r} lacks {part}"
    assert caches[0]["with"]["path"] == env["CACHE_DIR"], f"{name}: {tool} caches a different path than it reads"
    body = step["run"]
    # the download is the fetch_release call (scripts/fetch-release.sh, inlined above it), not the curl inside it
    curl_line = next(line for line in body.splitlines() if line.lstrip().startswith("fetch_release "))
    # The last hash check runs unconditionally after fetch_release (at the same or outer indent),
    # so it runs on the cached archive and the fresh one alike.
    check_lines = [line for line in body.splitlines() if re.search(r"sha256sum -c -$", line)]
    last = check_lines[-1]
    assert body.index(last) > body.index(curl_line)
    assert "--status" not in last, f"{name}: the final hash check must be the one that fails the job"
    indent = lambda line: len(line) - len(line.lstrip())  # noqa: E731
    assert indent(last) <= indent(curl_line), f"{name}: the hash check of {tool} is nested deeper than fetch_release"
    assert "SHA256" in last and "$CACHE_DIR/" in last


def test_the_cache_action_is_pinned_and_never_reaches_a_publishing_workflow():
    for name in ("python-package-release.yml", "artifact-release.yml"):
        assert CACHE not in (WORKFLOWS / name).read_text(), f"{name} publishes; it must not restore a cache"
    for path in WORKFLOW_FILES:
        for line in path.read_text().splitlines():
            if CACHE in line:
                assert re.search(r"actions/cache@[0-9a-f]{40} # v\d+\.\d+\.\d+$", line.strip().removeprefix("uses: "))


# --- type check -------------------------------------------------------------


def test_python_ci_type_checks_only_when_asked_and_the_gate_waits_for_it():
    doc = load(WORKFLOWS / "python-ci.yml")
    inputs = triggers(doc)["workflow_call"]["inputs"]
    assert inputs["typecheck-command"]["default"] == ""
    assert inputs["typecheck-install-command"]["default"] == ""
    job = jobs(doc)["typecheck"]
    assert job["name"] == "Type check"
    assert job["if"] == "inputs.typecheck-command != ''"
    assert "typecheck" in jobs(doc)["ci-green"]["needs"]
    install = next(s for s in steps_of(job) if s.get("name") == "Install the type checker")
    assert install["if"] == "inputs.typecheck-install-command != ''", "an empty install command installs nothing"
    ran = next(s for s in steps_of(job) if s.get("name") == "Type check")
    assert ran["env"]["COMMAND"] == "${{ inputs.typecheck-command }}"
    assert "id-token" not in (job.get("permissions") or {})


def test_the_fixture_runs_the_type_check_with_a_pinned_checker():
    with_ = jobs(load(WORKFLOWS / "ci.yml"))["fixture-ci"]["with"]
    assert with_["typecheck-command"] == "mypy fixture/src"
    assert re.fullmatch(r"pip install mypy==\d+\.\d+\.\d+", with_["typecheck-install-command"])


# --- coverage threshold -----------------------------------------------------


def test_the_coverage_threshold_is_checked_on_the_leg_that_uploads_the_report():
    doc = load(WORKFLOWS / "python-ci.yml")
    assert triggers(doc)["workflow_call"]["inputs"]["coverage-threshold"]["default"] == ""
    step = next(s for s in steps_of(jobs(doc)["test"]) if s.get("name") == "Check the coverage threshold")
    condition = step["if"]
    assert "inputs.coverage-threshold != ''" in condition
    assert "matrix.python-version == inputs.coverage-python-version" in condition
    assert "fromJSON(inputs.runners)[0]" in condition
    assert step["env"]["THRESHOLD"] == "${{ inputs.coverage-threshold }}"
    assert "line-rate" in step["run"] and "sys.exit(1)" in step["run"]
    names = [s.get("name") for s in steps_of(jobs(doc)["test"])]
    assert names.index("Run tests") < names.index("Check the coverage threshold")


def test_the_fixture_produces_a_report_and_meets_a_threshold_below_what_it_measures():
    with_ = jobs(load(WORKFLOWS / "ci.yml"))["fixture-ci"]["with"]
    assert "--cov" not in with_["test-command"], "non-coverage legs should skip coverage overhead"
    assert "--cov-report=xml" in with_["coverage-test-command"], "the threshold reads the XML the coverage leg writes"
    threshold = float(with_["coverage-threshold"])
    assert 0 < threshold < 76.4, "measured 76.47% line coverage on 2026-10-02; keep a few points of slack"
    assert "pytest-cov==" in (WORKFLOWS.parent.parent / "fixture" / "requirements.in").read_text()
    assert "--hash=sha256:" in (WORKFLOWS.parent.parent / "fixture" / "requirements.txt").read_text()


def test_every_run_block_here_reads_inputs_through_env():
    """The new steps join the rule test_workflows enforces for the rest; this names the two that carry data."""
    for name in ("python-ci.yml",):
        for job_name, step in all_steps(WORKFLOWS / name):
            if step.get("name") in ("Check the coverage threshold", "Type check"):
                assert "${{" not in str(step.get("run")), f"{job_name}: {step.get('name')} interpolates into run:"


@pytest.mark.parametrize("path", [WORKFLOWS / "python-ci.yml", WORKFLOWS / "bash-ci.yml"], ids=lambda p: p.name)
def test_the_distro_job_marks_the_mounted_checkout_safe_for_git(path):
    """The image runs as root over a checkout owned by the runner's user; git refuses that until told."""
    steps = load(path)["jobs"]["distro"]["steps"]
    run = next(s["run"] for s in steps if s.get("name") == "Run the tests in the image")
    assert "git config --global --add safe.directory /src" in run
    assert run.index('eval "$SETUP"') < run.index("safe.directory") < run.index('eval "$TEST"')


# --- python-ci distro-user (#526) -------------------------------------------


def _distro_run_step() -> dict:
    doc = load(WORKFLOWS / "python-ci.yml")
    return next(s for s in steps_of(jobs(doc)["distro"]) if s.get("name") == "Run the tests in the image")


def _write_exec(path: Path, body: str) -> None:
    path.write_text("#!/bin/bash\n" + body, encoding="utf-8")
    path.chmod(0o700)


def _run_distro_step(
    tmp_path: Path,
    *,
    distro_user: str,
    fake_id: tuple[str, str] | None = None,
) -> tuple[subprocess.CompletedProcess[str], list[dict]]:
    step = _distro_run_step()
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    log_file = tmp_path / "docker.jsonl"
    _write_exec(
        bin_dir / "docker",
        """python3 - "$LOG_FILE" "$@" <<'PY'
import json, os, sys
record = {
    "argv": sys.argv[2:],
    "DISTRO_UID": os.environ.get("DISTRO_UID"),
    "DISTRO_GID": os.environ.get("DISTRO_GID"),
}
with open(sys.argv[1], "a", encoding="utf-8") as fh:
    fh.write(json.dumps(record) + "\\n")
PY
""",
    )
    if fake_id is not None:
        uid_s, gid_s = fake_id
        _write_exec(
            bin_dir / "id",
            f'if [ "${{1:-}}" = "-u" ]; then echo "{uid_s}"; '
            f'elif [ "${{1:-}}" = "-g" ]; then echo "{gid_s}"; else exit 1; fi\n',
        )
    env = {
        "PATH": f"{bin_dir}:/usr/bin:/bin",
        "LOG_FILE": str(log_file),
        "GITHUB_WORKSPACE": str(tmp_path / "ws"),
        "IMAGE": "debian:13",
        "SETUP": "true",
        "INSTALL": "true",
        "TEST": "true",
        "DISTRO_USER": distro_user,
    }
    proc = subprocess.run(["bash", "-c", step["run"]], env=env, capture_output=True, text=True, timeout=30, check=False)
    records = (
        [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()] if log_file.exists() else []
    )
    return proc, records


def test_python_ci_distro_user_input_and_wiring():
    doc = load(WORKFLOWS / "python-ci.yml")
    spec = triggers(doc)["workflow_call"]["inputs"].get("distro-user")
    assert spec is not None
    assert spec["type"] == "string"
    assert spec["default"] == ""
    step = _distro_run_step()
    assert step["shell"] == "bash"
    assert step["env"]["DISTRO_USER"] == "${{ inputs.distro-user }}"
    assert "${{" not in step["run"]
    assert "sudo" not in step["run"]


@pytest.mark.parametrize(
    ("distro_user", "expected_uid", "expected_gid"),
    [
        ("", "", ""),
        ("runner", str(os.getuid()), str(os.getgid())),
        ("1000:1000", "1000", "1000"),
        ("65532:65532", "65532", "65532"),
        ("2147483647:2147483647", "2147483647", "2147483647"),
    ],
)
def test_distro_user_valid_values_reach_docker(tmp_path, distro_user, expected_uid, expected_gid):
    proc, calls = _run_distro_step(tmp_path, distro_user=distro_user)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert len(calls) == 1
    assert calls[0]["DISTRO_UID"] == expected_uid
    assert calls[0]["DISTRO_GID"] == expected_gid
    argv = calls[0]["argv"]
    assert "-e" in argv and "DISTRO_UID" in argv and "DISTRO_GID" in argv


@pytest.mark.parametrize("fake_id", [("0", "1000"), ("1000", "0"), ("0", "0")])
def test_distro_user_runner_refuses_zero_host_ids(tmp_path, fake_id):
    proc, calls = _run_distro_step(tmp_path, distro_user="runner", fake_id=fake_id)
    assert proc.returncode != 0
    assert "::error title=distro-user::" in proc.stdout
    assert calls == [], "docker must never be invoked when runner resolves to UID or GID 0"


@pytest.mark.parametrize(
    "bad_value",
    [
        "0:0",
        "0:1000",
        "1000:0",
        "root",
        "nobody",
        "1000",
        "01000:1000",
        "1000:01000",
        "-1:1000",
        "1000:-1",
        "2147483648:1000",
        "1000:2147483648",
        "999999999999:1000",
        "1000:1000; id",
        "$(id)",
        "`id`",
        "1000:1000\nfoo",
        "1000:1000\rfoo",
        " 1000:1000",
        "1000:1000 ",
    ],
)
def test_distro_user_rejects_invalid_and_hostile_values(tmp_path, bad_value):
    proc, calls = _run_distro_step(tmp_path, distro_user=bad_value)
    assert proc.returncode != 0, f"expected refusal for {bad_value!r}"
    assert "::error title=distro-user::" in proc.stdout
    assert calls == [], f"docker must not run for invalid distro-user {bad_value!r}"
    assert "uid=" not in proc.stdout + proc.stderr


def _extract_distro_container_python(tmp_path: Path) -> str:
    proc, calls = _run_distro_step(tmp_path, distro_user="1000:1000")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    container_script = calls[0]["argv"][-1]
    marker = "exec python3 -I - <<'PY'\n"
    assert marker in container_script
    return container_script.split(marker, 1)[1].rsplit("\nPY", 1)[0]


def test_distro_container_privilege_drop_handles_root_passwd_dirs_and_fail_closed(tmp_path, monkeypatch):
    py_body = _extract_distro_container_python(tmp_path)
    # R1 regression guard: directory setup must use atomic mkdtemp + O_NOFOLLOW + fchown/fchmod (no path chown/chmod).
    assert "os.O_NOFOLLOW" in py_body and "os.O_DIRECTORY" in py_body
    assert "os.fchown(" in py_body and "os.fchmod(" in py_body
    assert "dir_fd=" in py_body
    assert "os.chown(" not in py_body and "os.chmod(" not in py_body

    etc_dir = tmp_path / "etc"
    etc_dir.mkdir()
    passwd_file = etc_dir / "passwd"
    group_file = etc_dir / "group"
    # Deliberately omit trailing newline to verify append_line adds one.
    passwd_file.write_text("root:x:0:0:root:/root:/bin/bash", encoding="utf-8")
    group_file.write_text("root:x:0:", encoding="utf-8")
    tmp_root = tmp_path / "ctmp"
    tmp_root.mkdir()

    def remap(path: str) -> str:
        mapping = {
            "/etc/passwd": str(passwd_file),
            "/etc/group": str(group_file),
        }
        return mapping.get(path, path)

    real_open = open
    real_exists = os.path.exists
    real_getsize = os.path.getsize
    real_mkdtemp = tempfile.mkdtemp
    real_os_open = os.open

    state = {"uid": 0, "euid": 0, "gid": 0, "egid": 0, "events": [], "last_env": {}, "last_root": ""}

    def run_drop(
        env_overrides: dict[str, str],
        *,
        fail_drop: bool = False,
        plant_root_symlink: bool = False,
        existing_nss: bool = False,
    ) -> None:
        state["events"].clear()
        fake_env = {
            "PATH": os.environ["PATH"],
            "DISTRO_UID": "1001",
            "DISTRO_GID": "127",
            "POST_SETUP": "echo ok",
            **env_overrides,
        }
        state["last_env"] = fake_env

        class FakeGrp:
            @staticmethod
            def getgrgid(_gid):
                if existing_nss and _gid == 127:
                    return type("Grp", (), {"gr_name": "ci"})()
                raise KeyError(_gid)

            @staticmethod
            def getgrall():
                return []

        class FakePwd:
            @staticmethod
            def getpwuid(_uid):
                if existing_nss and _uid == 1001:
                    return type("Pwd", (), {"pw_name": "ci"})()
                raise KeyError(_uid)

            @staticmethod
            def getpwall():
                return []

        def fake_mkdtemp(prefix="", dir=None):
            created = real_mkdtemp(prefix=prefix, dir=str(tmp_root))
            state["last_root"] = created
            if plant_root_symlink:
                target = tmp_root / "symlink-target"
                target.mkdir(exist_ok=True)
                os.rmdir(created)
                os.symlink(target, created)
            return created

        monkeypatch.setattr(os, "environ", fake_env)
        monkeypatch.setattr(os, "getuid", lambda: state["uid"])
        monkeypatch.setattr(os, "geteuid", lambda: state["euid"])
        monkeypatch.setattr(os, "getgid", lambda: state["gid"])
        monkeypatch.setattr(os, "getegid", lambda: state["egid"])
        monkeypatch.setattr(os.path, "exists", lambda p: real_exists(remap(str(p))))
        monkeypatch.setattr(os.path, "getsize", lambda p: real_getsize(remap(str(p))))
        monkeypatch.setattr(tempfile, "mkdtemp", fake_mkdtemp)
        monkeypatch.setattr(os, "open", real_os_open)
        monkeypatch.setattr(os, "fchown", lambda fd, u, g: state["events"].append(("fchown", fd, u, g)))
        monkeypatch.setattr(os, "setgroups", lambda groups: state["events"].append(("setgroups", list(groups))))

        def fake_setresgid(r, e, s):
            state["events"].append(("setresgid", r, e, s))
            if not fail_drop:
                state["gid"], state["egid"] = r, e

        def fake_setresuid(r, e, s):
            state["events"].append(("setresuid", r, e, s))
            if not fail_drop:
                state["uid"], state["euid"] = r, e

        monkeypatch.setattr(os, "setresgid", fake_setresgid)
        monkeypatch.setattr(os, "setresuid", fake_setresuid)
        monkeypatch.setattr(os, "execv", lambda exe, argv: state["events"].append(("execv", exe, argv)))

        import grp as real_grp
        import pwd as real_pwd

        monkeypatch.setattr(real_grp, "getgrgid", FakeGrp.getgrgid)
        monkeypatch.setattr(real_grp, "getgrall", FakeGrp.getgrall)
        monkeypatch.setattr(real_pwd, "getpwuid", FakePwd.getpwuid)
        monkeypatch.setattr(real_pwd, "getpwall", FakePwd.getpwall)

        ns = {"__builtins__": {**__builtins__, "open": lambda p, *a, **k: real_open(remap(str(p)), *a, **k)}}
        exec(compile(py_body, "<distro-drop>", "exec"), ns)

    # 1. Root -> non-root drop succeeds, prepares atomic 0700 dirs via fchown/fchmod, appends passwd/group, drops privs.
    run_drop({})
    assert state["uid"] == 1001 and state["gid"] == 127
    created_root = Path(state["last_root"])
    expected_home = str(created_root / "home")
    assert f"ci:x:1001:127:CI User:{expected_home}:/bin/bash\n" in passwd_file.read_text(encoding="utf-8")
    assert "ci:x:127:\n" in group_file.read_text(encoding="utf-8")
    assert stat.S_IMODE(created_root.stat().st_mode) == 0o700
    for sub in ("home", "tmp", "venv"):
        assert stat.S_IMODE((created_root / sub).stat().st_mode) == 0o700
    assert state["last_env"]["HOME"] == expected_home
    assert state["last_env"]["TMPDIR"] == str(created_root / "tmp")
    assert state["last_env"]["DISTRO_VENV"] == str(created_root / "venv")
    assert sum(1 for e in state["events"] if e[0] == "fchown" and e[2:] == (1001, 127)) == 4
    event_names = [e[0] for e in state["events"]]
    assert (
        event_names.index("fchown")
        < event_names.index("setgroups")
        < event_names.index("setresgid")
        < event_names.index("setresuid")
        < event_names.index("execv")
    )
    assert ("setgroups", []) in state["events"]
    assert ("setresgid", 127, 127, 127) in state["events"]
    assert ("setresuid", 1001, 1001, 1001) in state["events"]

    # 2. Failed privilege drop refuses to exec.
    state.update(uid=0, euid=0, gid=0, egid=0)
    with pytest.raises(SystemExit, match="failed to drop privileges"):
        run_drop({}, fail_drop=True)
    assert not any(e[0] == "execv" for e in state["events"])

    # 3. Non-root container with mismatched UID:GID fails closed.
    state.update(uid=2000, euid=2000, gid=2000, egid=2000)
    with pytest.raises(SystemExit, match="already running as 2000:2000"):
        run_drop({})

    # 4. Non-root container already running as exact requested UID:GID succeeds when NSS entries exist.
    state.update(uid=1001, euid=1001, gid=127, egid=127)
    run_drop({}, existing_nss=True)
    assert any(e[0] == "execv" for e in state["events"])
    assert not any(e[0] == "setresuid" for e in state["events"])

    # 4b. Non-root container matching UID:GID but lacking /etc/passwd or /etc/group entries fails closed.
    with pytest.raises(SystemExit, match="without required /etc/passwd and /etc/group entries"):
        run_drop({}, existing_nss=False)
    assert not any(e[0] == "execv" for e in state["events"])

    # 5. R1 TOCTOU regression: symlink replacing temp root is refused by O_NOFOLLOW | O_DIRECTORY before fchown/execv.
    state.update(uid=0, euid=0, gid=0, egid=0)
    with pytest.raises(SystemExit, match="refusing unsafe container temp dir"):
        run_drop({}, plant_root_symlink=True)
    assert not any(e[0] in ("fchown", "execv") for e in state["events"])

    # 6. Partial / invalid IDs fail closed inside container.
    with pytest.raises(SystemExit, match="invalid DISTRO_GID"):
        run_drop({"DISTRO_UID": "1001", "DISTRO_GID": ""})
    with pytest.raises(SystemExit, match="invalid DISTRO_UID"):
        run_drop({"DISTRO_UID": "0", "DISTRO_GID": "1001"})


# --- python-ci non-group-writable-python (#459) -----------------------------


def _clean_python_step() -> dict:
    doc = load(WORKFLOWS / "python-ci.yml")
    return next(s for s in steps_of(jobs(doc)["test"]) if s.get("name") == "Prepare non-group-writable Python")


def _clean_chain_ok(path: Path) -> bool:
    cur = path.resolve()
    for p in (cur, *cur.parents):
        if os.lstat(p).st_mode & 0o022:
            return False
    return True


def _pick_clean_base_dir() -> Path:
    for candidate in (Path.home(), WORKFLOWS.parent.parent, Path.cwd()):
        if candidate.is_dir() and os.access(candidate, os.W_OK | os.X_OK) and _clean_chain_ok(candidate):
            return candidate
    pytest.skip("no writable directory with a non-group-writable ancestor chain on this host")


def _run_clean_python_step(
    *,
    home: str | None,
    runner_os: str = "Linux",
    expected_version: str = "",
    path_prefix: str = "",
    gh_path: Path | None = None,
    gh_env: Path | None = None,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    step = _clean_python_step()
    base_path = os.environ["PATH"]
    env = {
        "PATH": f"{path_prefix}:{base_path}" if path_prefix else base_path,
        "RUNNER_OS_NAME": runner_os,
        "EXPECTED_PYTHON_VERSION": expected_version,
    }
    if home is not None:
        env["HOME"] = home
    if gh_path is not None:
        env["GITHUB_PATH"] = str(gh_path)
    if gh_env is not None:
        env["GITHUB_ENV"] = str(gh_env)
    if extra_env:
        env.update(extra_env)
    return subprocess.run(["bash", "-c", step["run"]], env=env, capture_output=True, text=True, timeout=60, check=False)


def test_python_ci_non_group_writable_python_input_and_wiring():
    doc = load(WORKFLOWS / "python-ci.yml")
    spec = triggers(doc)["workflow_call"]["inputs"].get("non-group-writable-python")
    assert spec is not None
    assert spec["type"] == "boolean"
    assert spec["default"] is False

    test_steps = steps_of(jobs(doc)["test"])
    step = _clean_python_step()
    assert step["if"] == "inputs.non-group-writable-python"
    assert step["shell"] == "bash"
    assert step["env"] == {
        "RUNNER_OS_NAME": "${{ runner.os }}",
        "EXPECTED_PYTHON_VERSION": "${{ matrix.python-version }}",
    }
    assert "${{" not in step["run"]
    assert "sudo" not in step["run"]

    setup_idx = next(i for i, s in enumerate(test_steps) if str(s.get("uses", "")).startswith("actions/setup-python@"))
    prep_idx = next(i for i, s in enumerate(test_steps) if s.get("name") == "Prepare non-group-writable Python")
    install_idx = next(i for i, s in enumerate(test_steps) if s.get("name") == "Install dependencies")
    run_idx = next(i for i, s in enumerate(test_steps) if s.get("name") == "Run tests")
    assert setup_idx < prep_idx < install_idx < run_idx


def test_non_group_writable_python_rejects_windows(tmp_path):
    proc = _run_clean_python_step(home=str(tmp_path), runner_os="Windows")
    assert proc.returncode != 0
    assert "::error title=non-group-writable-python::" in proc.stdout
    assert "POSIX" in proc.stdout


def test_non_group_writable_python_rejects_missing_relative_and_writable_homes(tmp_path):
    # Unset HOME
    unset = _run_clean_python_step(home=None)
    assert unset.returncode != 0 and "::error title=non-group-writable-python::" in unset.stdout

    # Relative HOME
    rel = _run_clean_python_step(home="relative/home")
    assert rel.returncode != 0 and "::error title=non-group-writable-python::" in rel.stdout

    # HOME under /tmp (1777 world/group-writable ancestor)
    tmp_home = tmp_path / "home"
    tmp_home.mkdir(mode=0o700)
    under_tmp = _run_clean_python_step(home=str(tmp_home))
    assert under_tmp.returncode != 0
    assert "::error title=non-group-writable-python::" in under_tmp.stdout

    base = _pick_clean_base_dir()
    with tempfile.TemporaryDirectory(prefix=".pytest-clean-py-", dir=base) as raw_root:
        root = Path(raw_root)
        root.chmod(0o700)
        # Group-writable HOME (0770)
        gw_home = root / "gw-home"
        gw_home.mkdir()
        gw_home.chmod(0o770)
        gw = _run_clean_python_step(home=str(gw_home))
        assert gw.returncode != 0 and "unsafe mode" in gw.stdout

        # Symlink planted at $HOME/.gyst-clean-python
        sym_home = root / "sym-home"
        sym_home.mkdir()
        sym_home.chmod(0o700)
        (sym_home / ".gyst-clean-python").symlink_to(root)
        sym = _run_clean_python_step(home=str(sym_home))
        assert sym.returncode != 0 and "refusing non-directory or symlink" in sym.stdout


def _write_fake_python_prefix(prefix: Path, *, mode: int) -> None:
    (prefix / "bin").mkdir(parents=True)
    (prefix / "lib" / "pkgconfig").mkdir(parents=True)
    for d in (prefix, prefix / "bin", prefix / "lib", prefix / "lib" / "pkgconfig"):
        d.chmod(mode)
    real_sys_py = os.path.realpath(sys.executable)
    wrapper = prefix / "bin" / "python3.real"
    wrapper.write_text(
        f"""#!{real_sys_py}
import os, sys, subprocess
from pathlib import Path

SELF = Path(__file__).resolve()
BASE = SELF.parent.parent

if len(sys.argv) >= 4 and sys.argv[1:3] == ["-m", "venv"]:
    venv_dir = Path(sys.argv[3])
    (venv_dir / "bin").mkdir(parents=True, exist_ok=True)
    (venv_dir / "bin" / "python").symlink_to(SELF)
    (venv_dir / "bin" / "python3").symlink_to("python")
    sys.exit(0)

if "-c" in sys.argv:
    code = sys.argv[sys.argv.index("-c") + 1]
    if "real_base_prefix" in code or "base_prefix" in code:
        import json
        invoked = Path(os.path.abspath(sys.argv[0]))
        prefix_dir = invoked.parent.parent
        print(json.dumps({{
            "executable": str(invoked),
            "real_executable": str(SELF),
            "prefix": str(prefix_dir),
            "base_prefix": str(BASE),
            "real_base_prefix": str(BASE),
            "version": [sys.version_info.major, sys.version_info.minor],
        }}))
        sys.exit(0)
sys.exit(subprocess.call(["{real_sys_py}", *sys.argv[1:]]))
""",
        encoding="utf-8",
    )
    wrapper.chmod(mode)
    (prefix / "bin" / "python").symlink_to("python3.real")
    (prefix / "bin" / "python3").symlink_to("python3.real")


def test_non_group_writable_python_prepares_verified_venv_from_clean_interpreter(tmp_path):
    base = _pick_clean_base_dir()
    with tempfile.TemporaryDirectory(prefix=".pytest-clean-py-", dir=base) as raw_root:
        root = Path(raw_root)
        root.chmod(0o700)
        home = root / "home"
        home.mkdir()
        home.chmod(0o700)
        clean_prefix = root / "clean-python"
        _write_fake_python_prefix(clean_prefix, mode=0o700)
        gh_path = tmp_path / "github_path"
        gh_env = tmp_path / "github_env"
        ver = f"{sys.version_info.major}.{sys.version_info.minor}"

        proc = _run_clean_python_step(
            home=str(home),
            expected_version=ver,
            path_prefix=str(clean_prefix / "bin"),
            gh_path=gh_path,
            gh_env=gh_env,
        )
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert "clean python ready:" in proc.stdout

        bin_dir = Path(gh_path.read_text(encoding="utf-8").strip())
        assert bin_dir.is_dir()
        assert (bin_dir / "python").exists()
        assert _clean_chain_ok(bin_dir / "python")
        assert str(bin_dir).startswith(str(home / ".gyst-clean-python"))
        # Already-clean prefix must be used in-place rather than copied into work_dir/python.
        assert not (bin_dir.parent.parent / "python").exists()

        env_lines = dict(line.split("=", 1) for line in gh_env.read_text(encoding="utf-8").splitlines())
        assert env_lines["VIRTUAL_ENV"] == str(bin_dir.parent)
        assert env_lines["pythonLocation"] == str(clean_prefix)

        # Version mismatch must fail closed before copying anything.
        bad_ver = _run_clean_python_step(
            home=str(home),
            expected_version="3.99",
            path_prefix=str(clean_prefix / "bin"),
        )
        assert bad_ver.returncode != 0
        assert "expected 3.99" in bad_ver.stdout


def test_non_group_writable_python_copies_group_writable_toolcache_and_refuses_fifo(tmp_path):
    """Simulate a group-writable hosted toolcache prefix (0775) and verify copying + chmod go-w + FIFO refusal."""
    base = _pick_clean_base_dir()
    with tempfile.TemporaryDirectory(prefix=".pytest-clean-py-", dir=base) as raw_root:
        root = Path(raw_root)
        root.chmod(0o700)
        home = root / "home"
        home.mkdir()
        home.chmod(0o700)

        # Build a synthetic group-writable toolcache directory (0775) with a self-reporting wrapper interpreter.
        toolcache = root / "hostedtoolcache"
        toolcache.mkdir()
        toolcache.chmod(0o775)
        prefix = toolcache / "Python" / "3.x" / "x64"
        _write_fake_python_prefix(prefix, mode=0o775)
        for d in (toolcache / "Python", toolcache / "Python" / "3.x"):
            d.chmod(0o775)
        (prefix / "lib" / "dummy.so").write_text("placeholder", encoding="utf-8")
        (prefix / "lib" / "dummy.so").chmod(0o664)
        # Internal absolute symlink pointing inside the toolcache prefix must be rewritten to the clean copy.
        (prefix / "lib" / "dummy-link.so").symlink_to(prefix / "lib" / "dummy.so")

        gh_path = tmp_path / "github_path"
        gh_env = tmp_path / "github_env"
        ver = f"{sys.version_info.major}.{sys.version_info.minor}"

        # Clean external file symlink (non-group-writable chain) is verified and rewritten to its absolute path.
        clean_ext = root / "clean-ext"
        clean_ext.mkdir()
        clean_ext.chmod(0o700)
        clean_cert = clean_ext / "cert.pem"
        clean_cert.write_text("cert", encoding="utf-8")
        clean_cert.chmod(0o644)
        (prefix / "lib" / "cert-link.pem").symlink_to(clean_cert)

        proc = _run_clean_python_step(
            home=str(home),
            expected_version=ver,
            path_prefix=str(prefix / "bin"),
            gh_path=gh_path,
            gh_env=gh_env,
            extra_env={"LD_LIBRARY_PATH": f"{prefix / 'lib'}:/other/lib"},
        )
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert "clean python ready:" in proc.stdout

        bin_dir = Path(gh_path.read_text(encoding="utf-8").strip())
        copied_prefix = bin_dir.parent.parent / "python"
        assert copied_prefix.is_dir(), "dirty toolcache prefix must be copied into $HOME/.gyst-clean-python"
        assert not (os.lstat(copied_prefix / "lib" / "dummy.so").st_mode & 0o022)
        assert os.readlink(copied_prefix / "lib" / "dummy-link.so") == str(copied_prefix / "lib" / "dummy.so")
        assert os.readlink(copied_prefix / "lib" / "cert-link.pem") == str(clean_cert)
        assert _clean_chain_ok(bin_dir / "python")

        env_lines = dict(line.split("=", 1) for line in gh_env.read_text(encoding="utf-8").splitlines())
        assert env_lines["pythonLocation"] == str(copied_prefix)
        assert env_lines["LD_LIBRARY_PATH"] == f"{copied_prefix / 'lib'}:/other/lib"
        assert env_lines["PKG_CONFIG_PATH"] == str(copied_prefix / "lib" / "pkgconfig")

        # R2 regression: escaping directory symlink pointing to a group-writable external directory must fail closed.
        ext_gw_dir = root / "external-gw"
        ext_gw_dir.mkdir()
        ext_gw_dir.chmod(0o775)
        (ext_gw_dir / "secret.txt").write_text("x", encoding="utf-8")
        (ext_gw_dir / "secret.txt").chmod(0o644)

        esc_dir = prefix / "lib" / "escape-dir"
        esc_dir.symlink_to(ext_gw_dir)
        esc_dir_proc = _run_clean_python_step(home=str(home), expected_version=ver, path_prefix=str(prefix / "bin"))
        esc_dir.unlink()
        assert esc_dir_proc.returncode != 0
        assert "refusing escaping directory symlink" in esc_dir_proc.stdout

        # R2 regression: escaping file symlink to a group-writable external ancestor must fail closed.
        esc_file = prefix / "lib" / "escape-file"
        esc_file.symlink_to(ext_gw_dir / "secret.txt")
        esc_file_proc = _run_clean_python_step(home=str(home), expected_version=ver, path_prefix=str(prefix / "bin"))
        esc_file.unlink()
        assert esc_file_proc.returncode != 0
        assert "unsafe mode" in esc_file_proc.stdout

        # Escaping symlink pointing to a non-regular file (FIFO under a clean directory) must fail closed.
        clean_fifo = clean_ext / "ext.fifo"
        os.mkfifo(clean_fifo, 0o600)
        esc_fifo = prefix / "lib" / "escape-fifo"
        esc_fifo.symlink_to(clean_fifo)
        esc_fifo_proc = _run_clean_python_step(home=str(home), expected_version=ver, path_prefix=str(prefix / "bin"))
        esc_fifo.unlink()
        assert esc_fifo_proc.returncode != 0
        assert "refusing escaping non-regular symlink" in esc_fifo_proc.stdout

        # R2 regression: broken escaping symlink must fail closed.
        esc_broken = prefix / "lib" / "escape-broken"
        esc_broken.symlink_to(root / "does-not-exist")
        esc_broken_proc = _run_clean_python_step(home=str(home), expected_version=ver, path_prefix=str(prefix / "bin"))
        esc_broken.unlink()
        assert esc_broken_proc.returncode != 0
        assert "::error title=non-group-writable-python::" in esc_broken_proc.stdout

        # Planting a FIFO inside the dirty prefix must fail closed.
        os.mkfifo(prefix / "lib" / "trap.fifo")
        fifo_proc = _run_clean_python_step(
            home=str(home),
            expected_version=ver,
            path_prefix=str(prefix / "bin"),
        )
        assert fifo_proc.returncode != 0
        assert "refusing to copy special file" in fifo_proc.stdout


# --- self-audit: GYST coverage gate and mypy for scripts/ (issue #448) -----------------------------------------


def test_pyproject_declares_mypy_and_coverage_threshold_for_scripts():
    config = tomllib.loads((WORKFLOWS.parent.parent / "pyproject.toml").read_text(encoding="utf-8"))
    mypy_cfg = config["tool"]["mypy"]
    assert mypy_cfg["files"] == ["scripts"]
    assert mypy_cfg["check_untyped_defs"] is True

    cov_run = config["tool"]["coverage"]["run"]
    assert cov_run["source"] == ["scripts"]
    assert cov_run["relative_files"] is True

    fail_under = config["tool"]["coverage"]["report"]["fail_under"]
    assert isinstance(fail_under, (int, float)) and not isinstance(fail_under, bool)
    assert 0 < fail_under < 67.1, "measured 67.1% across scripts/ on 2026-12-29; keep a few points of slack"


def test_ci_locks_and_runs_mypy_and_sharded_coverage_gate():
    repo_root = WORKFLOWS.parent.parent
    dev_in = (repo_root / "requirements-dev.in").read_text(encoding="utf-8")
    dev_lock = (repo_root / "requirements-dev.txt").read_text(encoding="utf-8")
    for pkg in ("mypy==", "pytest-cov=="):
        assert pkg in dev_in, f"{pkg} missing from requirements-dev.in"
        assert pkg in dev_lock, f"{pkg} missing from requirements-dev.txt"

    ci_doc = load(WORKFLOWS / "ci.yml")
    ci_jobs = jobs(ci_doc)
    test_job = ci_jobs["test"]
    shards = test_job["strategy"]["matrix"]["shard"]

    lint_step = next(s for s in steps_of(test_job) if s.get("name") == "Lint and type-check")
    lint_run = str(lint_step["run"])
    assert "ruff check tests/ scripts/" in lint_run
    assert "ruff format --check tests/ scripts/" in lint_run
    assert re.search(r"^mypy\b", lint_run, re.M)

    run_step = next(s for s in steps_of(test_job) if s.get("name") == "Run the tests")
    assert "--cov=scripts" in str(run_step["run"])
    assert "--cov-fail-under=0" in str(run_step["run"])
    assert "coverage combine" in str(run_step["run"])
    assert run_step["env"]["COVERAGE_FILE"] == "${{ runner.temp }}/coverage/coverage.db"

    upload_step = next(s for s in steps_of(test_job) if s.get("name") == "Upload shard coverage")
    assert str(upload_step["uses"]).startswith("actions/upload-artifact@")
    assert upload_step["with"]["name"] == "coverage-shard-${{ matrix.shard }}"
    assert upload_step["with"]["path"] == "${{ runner.temp }}/coverage/coverage.db"
    assert upload_step["with"]["include-hidden-files"] is False
    assert upload_step["with"]["if-no-files-found"] == "error"

    cov_job = ci_jobs["coverage"]
    assert cov_job["needs"] == ["test"]
    assert cov_job["permissions"] == {"contents": "read"}
    combine_step = next(s for s in steps_of(cov_job) if s.get("name") == "Combine shard coverage and check threshold")
    assert combine_step["env"]["EXPECTED_SHARDS"] == str(len(shards))
    assert "${{" not in str(combine_step["run"])
    assert "coverage combine" in str(combine_step["run"])
    assert "coverage report" in str(combine_step["run"])
    assert "coverage" in ci_jobs["ci-green"]["needs"]


def test_ci_test_step_normalizes_suffixed_xdist_coverage_files_before_upload(tmp_path: Path):
    """Run the real `Run the tests` step from ci.yml when pytest-cov+xdist writes suffixed files."""
    ci_doc = load(WORKFLOWS / "ci.yml")
    run_step = next(s for s in steps_of(jobs(ci_doc)["test"]) if s.get("name") == "Run the tests")

    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    log_file = tmp_path / "cov.log"
    (fake_bin / "pytest").write_text(
        "#!/usr/bin/env bash\n"
        'case "$STUB_MODE" in\n'
        "  suffixed_only)\n"
        '    printf "w1" > "${COVERAGE_FILE}.host.101.aa"\n'
        '    printf "w2" > "${COVERAGE_FILE}.host.102.bb"\n'
        "    ;;\n"
        "  base_and_suffixed)\n"
        '    printf "base" > "$COVERAGE_FILE"\n'
        '    printf "sub" > "${COVERAGE_FILE}.host.103.cc"\n'
        "    ;;\n"
        "  empty)\n"
        "    ;;\n"
        "esac\n"
        "exit 0\n",
        encoding="utf-8",
    )
    (fake_bin / "pytest").chmod(0o755)
    (fake_bin / "coverage").write_text(
        "#!/usr/bin/env bash\n"
        'printf "%s\\n" "$*" >> "$COV_LOG"\n'
        'if [ "$1" = "combine" ]; then\n'
        '  printf "combined" >> "$COVERAGE_FILE"\n'
        "fi\n"
        "exit 0\n",
        encoding="utf-8",
    )
    (fake_bin / "coverage").chmod(0o755)

    def run_mode(mode: str, subdir: str) -> tuple[subprocess.CompletedProcess[str], Path, list[str]]:
        rtemp = tmp_path / subdir
        rtemp.mkdir()
        cov_file = rtemp / "coverage" / "coverage.db"
        if log_file.exists():
            log_file.unlink()
        env = {
            "PATH": f"{fake_bin}:/usr/bin:/bin",
            "RUNNER_TEMP": str(rtemp),
            "COVERAGE_FILE": str(cov_file),
            "STUB_MODE": mode,
            "COV_LOG": str(log_file),
        }
        proc = subprocess.run(
            ["bash", "--noprofile", "--norc", "-c", str(run_step["run"])],
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
            stdin=subprocess.DEVNULL,
        )
        lines = log_file.read_text(encoding="utf-8").splitlines() if log_file.exists() else []
        return proc, cov_file, lines

    proc_s, cov_s, lines_s = run_mode("suffixed_only", "run-suffixed")
    assert proc_s.returncode == 0, proc_s.stdout + proc_s.stderr
    assert cov_s.is_file() and cov_s.stat().st_size > 0
    assert len(lines_s) == 1 and lines_s[0].startswith("combine ") and "--append" not in lines_s[0]
    assert "coverage.db.host.101.aa" in lines_s[0] and "coverage.db.host.102.bb" in lines_s[0]

    proc_b, cov_b, lines_b = run_mode("base_and_suffixed", "run-both")
    assert proc_b.returncode == 0, proc_b.stdout + proc_b.stderr
    assert cov_b.is_file() and cov_b.stat().st_size > 0
    assert len(lines_b) == 1 and lines_b[0].startswith("combine --append ")
    assert "coverage.db.host.103.cc" in lines_b[0]

    proc_e, cov_e, lines_e = run_mode("empty", "run-empty")
    assert proc_e.returncode != 0
    assert "no coverage data written" in proc_e.stdout
    assert not cov_e.exists()
    assert lines_e == []


def test_ci_coverage_combine_step_fails_closed_when_a_shard_is_missing(tmp_path: Path):
    """Run the real coverage combine step from ci.yml against a stub `coverage` binary."""
    ci_doc = load(WORKFLOWS / "ci.yml")
    cov_job = jobs(ci_doc)["coverage"]
    combine_step = next(s for s in steps_of(cov_job) if s.get("name") == "Combine shard coverage and check threshold")

    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    log_file = tmp_path / "cov.log"
    stub = fake_bin / "coverage"
    stub.write_text(
        '#!/usr/bin/env bash\nprintf "%s\\n" "$*" >> "$COV_LOG"\nexit 0\n',
        encoding="utf-8",
    )
    stub.chmod(0o755)

    cov_dir = tmp_path / "cov"
    for i in range(3):
        shard_dir = cov_dir / f"coverage-shard-{i}"
        shard_dir.mkdir(parents=True)
        if i != 1:
            (shard_dir / "coverage.db").write_text("stub", encoding="utf-8")

    env = {
        "PATH": f"{fake_bin}:/usr/bin:/bin",
        "COVERAGE_DIR": str(cov_dir),
        "EXPECTED_SHARDS": "3",
        "COVERAGE_FILE": str(tmp_path / "combined.coverage"),
        "COV_LOG": str(log_file),
    }
    missing = subprocess.run(
        ["bash", "--noprofile", "--norc", "-c", str(combine_step["run"])],
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
        stdin=subprocess.DEVNULL,
    )
    assert missing.returncode != 0
    assert "missing coverage data for shard 1" in missing.stdout
    assert not log_file.exists(), "coverage must not run when a shard file is missing"

    # Provide the missing shard and confirm combine + report both run with all 3 files.
    (cov_dir / "coverage-shard-1" / "coverage.db").write_text("stub", encoding="utf-8")
    present = subprocess.run(
        ["bash", "--noprofile", "--norc", "-c", str(combine_step["run"])],
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
        stdin=subprocess.DEVNULL,
    )
    assert present.returncode == 0, present.stdout + present.stderr
    lines = log_file.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    assert lines[0].startswith("combine --keep ")
    assert all(f"coverage-shard-{i}/coverage.db" in lines[0] for i in range(3))
    assert lines[1] == "report"
