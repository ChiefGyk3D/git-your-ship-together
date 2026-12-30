"""node-ci.yml: Node.js LTS test matrix, input validation, least privilege, and strict CI green gate."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parent.parent
PATH = REPO / ".github" / "workflows" / "node-ci.yml"
FIXTURE = REPO / "fixture" / "node-ci"
WORKFLOW = yaml.safe_load(PATH.read_text())
JOBS = WORKFLOW["jobs"]
ON = WORKFLOW.get("on") or WORKFLOW[True]
INPUTS = ON["workflow_call"]["inputs"]


def _step(job_name: str, step_name: str) -> dict:
    return next(s for s in JOBS[job_name]["steps"] if s.get("name") == step_name)


def _run_validation(job_name: str, directory: str, node: str) -> subprocess.CompletedProcess[str]:
    step = _step(job_name, "Validate the directory and Node version inputs")
    env = {**os.environ, "IN_DIR": directory, "IN_NODE": node}
    return subprocess.run(
        ["bash", "-eo", "pipefail", "-c", step["run"]],
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )


def _run_workspace_check(job_name: str, directory: str, workspace: Path) -> subprocess.CompletedProcess[str]:
    step = _step(job_name, "Verify working-directory stays inside the workspace")
    env = {**os.environ, "IN_DIR": directory}
    return subprocess.run(
        ["bash", "-eo", "pipefail", "-c", step["run"]],
        cwd=workspace,
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )


def _run_test_step(command: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    step = _step("test", "Run tests")
    env = {**os.environ, "COMMAND": command}
    return subprocess.run(
        ["bash", "-eo", "pipefail", "-c", step["run"]],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def _run_gate(
    needs: dict,
    *,
    lint_requested: bool = False,
    typecheck_requested: bool = False,
    workflow_lint_requested: bool = True,
) -> subprocess.CompletedProcess[str]:
    step = _step("ci-green", "Every job passed or was deliberately skipped")
    env = {
        **os.environ,
        "NEEDS": json.dumps(needs),
        "EXPECTED": step["env"]["EXPECTED"],
        "SKIP_LINT": "false" if lint_requested else "true",
        "SKIP_TYPECHECK": "false" if typecheck_requested else "true",
        "SKIP_WORKFLOW_LINT": "false" if workflow_lint_requested else "true",
    }
    return subprocess.run(
        ["bash", "-eo", "pipefail", "-c", step["run"]],
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )


def test_defaults_and_matrix_shape():
    assert json.loads(INPUTS["node-versions"]["default"]) == ["22", "24"]
    assert json.loads(INPUTS["runners"]["default"]) == ["ubuntu-24.04"]
    assert INPUTS["working-directory"]["default"] == "."
    assert INPUTS["install-command"]["default"] == ""
    assert INPUTS["test-command"]["default"] == "node --test"
    assert INPUTS["lint-node-version"]["default"] == "22"
    assert INPUTS["lint-command"]["default"] == ""
    assert INPUTS["typecheck-command"]["default"] == ""
    assert INPUTS["workflow-lint"]["default"] is True
    assert INPUTS["egress-policy"]["default"] == "block"
    assert INPUTS["egress-policy-secretless"]["default"] == "block"
    assert INPUTS["allow-self-hosted"]["default"] is False

    test_job = JOBS["test"]
    assert test_job["runs-on"] == "${{ matrix.runner }}"
    assert test_job["strategy"]["fail-fast"] is False
    assert test_job["strategy"]["matrix"] == {
        "runner": "${{ fromJSON(inputs.runners) }}",
        "node-version": "${{ fromJSON(inputs.node-versions) }}",
    }


def test_least_privilege_no_secrets_and_no_interpolation_in_run():
    assert WORKFLOW["permissions"] == {}
    assert JOBS["ci-green"]["permissions"] == {}
    for name in ("test", "lint", "typecheck", "workflow-lint"):
        assert JOBS[name]["permissions"] == {"contents": "read"}
    text = PATH.read_text()
    assert "secrets." not in text and "github.token" not in text
    assert "\u2014" not in text

    for job_name, job in JOBS.items():
        for step in job["steps"]:
            assert "${{" not in str(step.get("run", "")), f"{job_name}:{step.get('name')}"
            uses = str(step.get("uses", ""))
            if uses.startswith("actions/checkout@"):
                assert step["with"]["persist-credentials"] is False
            if uses.startswith("actions/setup-node@"):
                assert step["with"]["package-manager-cache"] is False


def test_ci_green_needs_every_other_job():
    gate = JOBS["ci-green"]
    assert gate["name"] == "CI green"
    assert gate["if"] == "always()"
    assert set(gate["needs"]) == set(JOBS) - {"ci-green"}


@pytest.mark.parametrize("job_name", ["test", "lint", "typecheck"])
@pytest.mark.parametrize(
    ("directory", "node"),
    [(".", "22"), ("fixture/node-ci", "24"), ("packages/a_b-c.d/e", "22.23.5"), ("src", "24.1")],
)
def test_validation_accepts_good_values(job_name, directory, node):
    done = _run_validation(job_name, directory, node)
    assert done.returncode == 0, done.stdout + done.stderr


@pytest.mark.parametrize("job_name", ["test", "lint", "typecheck"])
@pytest.mark.parametrize(
    ("directory", "node"),
    [
        ("/etc", "22"),
        ("..", "22"),
        ("../x", "22"),
        ("a/../b", "22"),
        ("a/..", "22"),
        ("-rf", "22"),
        ("a b", "22"),
        ("a;id", "22"),
        ("$(id)", "22"),
        ("a\nb", "22"),
        ("", "22"),
        (".", "22; id"),
        (".", "lts/*"),
        (".", "v22"),
        (".", ""),
        (".", "22.1.2.3"),
        (".", "22\n24"),
    ],
)
def test_validation_rejects_hostile_values(job_name, directory, node):
    done = _run_validation(job_name, directory, node)
    assert done.returncode == 1, f"expected refusal for ({directory!r}, {node!r})"


@pytest.mark.parametrize("job_name", ["test", "lint", "typecheck"])
def test_workspace_confinement_accepts_real_dirs_and_rejects_symlinks_and_files(job_name, tmp_path):
    workspace = tmp_path / "workspace"
    outside = tmp_path / "outside"
    workspace.mkdir()
    outside.mkdir()
    (workspace / "packages" / "app").mkdir(parents=True)
    (workspace / "escape").symlink_to(outside)
    (workspace / "nested").mkdir()
    (workspace / "nested" / "link").symlink_to(outside)
    (workspace / "intra").symlink_to(workspace / "packages")
    (workspace / "dangling").symlink_to(tmp_path / "does-not-exist")
    (workspace / "regular.txt").write_text("not a dir\n")

    assert _run_workspace_check(job_name, ".", workspace).returncode == 0
    assert _run_workspace_check(job_name, "packages/app", workspace).returncode == 0

    for bad in ("escape", "nested/link", "intra/app", "dangling", "regular.txt", "missing", "../outside"):
        done = _run_workspace_check(job_name, bad, workspace)
        assert done.returncode == 1, f"{job_name}: expected refusal for {bad!r}: {done.stdout}{done.stderr}"

    steps = JOBS[job_name]["steps"]
    checkout_idx = next(i for i, s in enumerate(steps) if str(s.get("uses", "")).startswith("actions/checkout@"))
    verify_idx = next(
        i for i, s in enumerate(steps) if s.get("name") == "Verify working-directory stays inside the workspace"
    )
    first_wd_idx = next(
        i for i, s in enumerate(steps) if s.get("working-directory") == "${{ inputs.working-directory }}"
    )
    assert checkout_idx < verify_idx < first_wd_idx


def test_run_tests_step_executes_fixture_and_fails_closed():
    ok = _run_test_step("node --test", FIXTURE)
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert "greet returns a formatted greeting" in ok.stdout

    empty = _run_test_step("", FIXTURE)
    assert empty.returncode == 1
    assert "test-command must not be empty" in empty.stdout

    spaces = _run_test_step("   \t\n  ", FIXTURE)
    assert spaces.returncode == 1

    failing = _run_test_step("node -e 'process.exit(1)'", FIXTURE)
    assert failing.returncode == 1


def test_ci_green_gate_accepts_passing_and_deliberately_skipped_optional_jobs():
    all_ok = {
        "test": {"result": "success"},
        "lint": {"result": "success"},
        "typecheck": {"result": "success"},
        "workflow-lint": {"result": "success"},
    }
    done_ok = _run_gate(all_ok, lint_requested=True, typecheck_requested=True, workflow_lint_requested=True)
    assert done_ok.returncode == 0, done_ok.stdout + done_ok.stderr

    optional_skipped = {
        "test": {"result": "success"},
        "lint": {"result": "skipped"},
        "typecheck": {"result": "skipped"},
        "workflow-lint": {"result": "skipped"},
    }
    done = _run_gate(optional_skipped, lint_requested=False, typecheck_requested=False, workflow_lint_requested=False)
    assert done.returncode == 0, done.stdout + done.stderr


@pytest.mark.parametrize(
    ("needs", "kwargs", "expected_token"),
    [
        (
            {
                "test": {"result": "skipped"},
                "lint": {"result": "skipped"},
                "typecheck": {"result": "skipped"},
                "workflow-lint": {"result": "skipped"},
            },
            {"workflow_lint_requested": False},
            "test",
        ),
        (
            {
                "test": {"result": "failure"},
                "lint": {"result": "skipped"},
                "typecheck": {"result": "skipped"},
                "workflow-lint": {"result": "success"},
            },
            {},
            "test",
        ),
        (
            {
                "test": {"result": "cancelled"},
                "lint": {"result": "skipped"},
                "typecheck": {"result": "skipped"},
                "workflow-lint": {"result": "success"},
            },
            {},
            "test",
        ),
        (
            {
                "test": {"result": "success"},
                "lint": {"result": "skipped"},
                "typecheck": {"result": "skipped"},
                "workflow-lint": {"result": "success"},
            },
            {"lint_requested": True},
            "lint",
        ),
        (
            {
                "test": {"result": "success"},
                "lint": {"result": "skipped"},
                "typecheck": {"result": "skipped"},
                "workflow-lint": {"result": "success"},
            },
            {"typecheck_requested": True},
            "typecheck",
        ),
        (
            {
                "test": {"result": "success"},
                "lint": {"result": "skipped"},
                "typecheck": {"result": "skipped"},
                "workflow-lint": {"result": "skipped"},
            },
            {"workflow_lint_requested": True},
            "workflow-lint",
        ),
        (
            {
                "lint": {"result": "skipped"},
                "typecheck": {"result": "skipped"},
                "workflow-lint": {"result": "success"},
            },
            {},
            'expected job "test" is missing from NEEDS',
        ),
    ],
)
def test_ci_green_gate_fails_on_red_cancelled_missing_or_unexpected_skip(needs, kwargs, expected_token):
    done = _run_gate(needs, **kwargs)
    assert done.returncode == 1, done.stdout + done.stderr
    assert expected_token in done.stdout


def _run_self_hosted_guard(
    job_name: str,
    *,
    runner_env: str,
    event_name: str,
    head_repo: str = "",
    this_repo: str = "ChiefGyk3D/example",
    allow_self_hosted: str = "false",
) -> subprocess.CompletedProcess[str]:
    step = _step(job_name, "Refuse an untrusted self-hosted runner")
    env = {
        **os.environ,
        "RUNNER_ENV": runner_env,
        "EVENT_NAME": event_name,
        "HEAD_REPO": head_repo,
        "THIS_REPO": this_repo,
        "ALLOW_SELF_HOSTED": allow_self_hosted,
    }
    return subprocess.run(
        ["bash", "-eo", "pipefail", "-c", step["run"]],
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )


def test_every_job_has_the_canonical_self_hosted_guard_third():
    bash_ci = yaml.safe_load((REPO / ".github" / "workflows" / "bash-ci.yml").read_text())
    canonical = next(
        s["run"] for s in bash_ci["jobs"]["test"]["steps"] if s.get("name") == "Refuse an untrusted self-hosted runner"
    )
    expected_env = {
        "RUNNER_ENV": "${{ runner.environment }}",
        "EVENT_NAME": "${{ github.event_name }}",
        "HEAD_REPO": "${{ github.event.pull_request.head.repo.full_name }}",
        "THIS_REPO": "${{ github.repository }}",
        "ALLOW_SELF_HOSTED": "${{ inputs.allow-self-hosted }}",
    }
    for job_name, job in JOBS.items():
        steps = job["steps"]
        assert steps[2]["name"] == "Refuse an untrusted self-hosted runner", job_name
        guard = steps[2]
        assert guard["shell"] == "bash"
        assert guard["timeout-minutes"] == 1
        assert "if" not in guard
        assert guard.get("continue-on-error") in (None, False)
        assert guard["env"] == expected_env
        assert guard["run"] == canonical


@pytest.mark.parametrize(
    ("runner_env", "event_name", "head_repo", "allow_self_hosted", "expected_rc"),
    [
        ("github-hosted", "pull_request", "fork/example", "false", 0),
        ("GitHub-Hosted", "pull_request_target", "fork/example", "false", 0),
        ("self-hosted", "push", "", "false", 1),
        ("self-hosted", "push", "", "true", 0),
        ("self-hosted", "schedule", "", "true", 0),
        ("self-hosted", "workflow_dispatch", "", "true", 0),
        ("self-hosted", "release", "", "true", 0),
        ("self-hosted", "pull_request", "ChiefGyk3D/example", "true", 0),
        ("self-hosted", "pull_request", "chiefgyk3d/EXAMPLE", "true", 0),
        ("self-hosted", "pull_request", "ChiefGyk3D/example", "false", 1),
        ("self-hosted", "pull_request", "fork/example", "true", 1),
        ("self-hosted", "pull_request", "", "true", 1),
        ("self-hosted", "pull_request_target", "ChiefGyk3D/example", "true", 1),
        ("self-hosted", "workflow_run", "ChiefGyk3D/example", "true", 1),
        ("self-hosted", "issue_comment", "ChiefGyk3D/example", "true", 1),
        ("self-hosted", "merge_group", "", "true", 1),
        ("", "push", "", "false", 1),
    ],
)
def test_self_hosted_guard_behavior(runner_env, event_name, head_repo, allow_self_hosted, expected_rc):
    done = _run_self_hosted_guard(
        "test",
        runner_env=runner_env,
        event_name=event_name,
        head_repo=head_repo,
        allow_self_hosted=allow_self_hosted,
    )
    assert done.returncode == expected_rc, done.stdout + done.stderr


def test_ci_yml_dogfoods_node_ci_and_gates_on_it():
    ci = yaml.safe_load((REPO / ".github" / "workflows" / "ci.yml").read_text())
    caller = ci["jobs"]["fixture-node-ci"]
    assert caller["uses"] == "./.github/workflows/node-ci.yml"
    assert caller["permissions"] == {"contents": "read"}
    assert caller["with"]["working-directory"] == "fixture/node-ci"
    assert "fixture-node-ci" in ci["jobs"]["ci-green"]["needs"]
