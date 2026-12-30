"""scripts/parallel_ci_gate.py and the reusable workflows that inline it: the gate fails on anything but a real pass.

The gate is the one check branch protection reads, so the cases that matter are the quiet ones: a job that
was skipped because something upstream failed, a cancelled job, a result nobody expected, a missing job, or a
typo in the list of deliberate skips. Every refusal has a passing twin, so a gate that fails everything cannot
pass this file.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from workflow_files import REPO, WORKFLOWS_DIR, collect_workflows

SCRIPT = REPO / "scripts" / "parallel_ci_gate.py"
WORKFLOWS = WORKFLOWS_DIR
PURE_GATE_WORKFLOWS = ["parallel-ci.yml", "ci-gate.yml"]
LANGUAGE_GATE_WORKFLOWS = [
    "python-ci.yml",
    "bash-ci.yml",
    "tofu-ci.yml",
    "arduino-ci.yml",
    "node-ci.yml",
]
GATE_WORKFLOWS = [*PURE_GATE_WORKFLOWS, *LANGUAGE_GATE_WORKFLOWS]
FIXED_JOB_WORKFLOWS = ["parallel-ci.yml", *LANGUAGE_GATE_WORKFLOWS]

# Per-workflow contract: always-required jobs (no `if:`) vs conditional jobs (`job_id -> SKIP_* env var`).
WORKFLOW_SKIP_CONTRACTS: dict[str, tuple[set[str], dict[str, str]]] = {
    "arduino-ci.yml": (
        {"compile"},
        {"test": "SKIP_TEST", "workflow-lint": "SKIP_WORKFLOW_LINT"},
    ),
    "node-ci.yml": (
        {"test"},
        {
            "lint": "SKIP_LINT",
            "typecheck": "SKIP_TYPECHECK",
            "workflow-lint": "SKIP_WORKFLOW_LINT",
        },
    ),
    "python-ci.yml": (
        {"lint"},
        {
            "classify": "SKIP_CLASSIFY",
            "typecheck": "SKIP_TYPECHECK",
            "workflow-lint": "SKIP_WORKFLOW_LINT",
            "test": "SKIP_TEST",
            "distro": "SKIP_DISTRO",
            "coverage": "SKIP_COVERAGE",
            "smoke": "SKIP_SMOKE",
            "docker": "SKIP_DOCKER",
            "fragment-check": "SKIP_FRAGMENT_CHECK",
            "commit-claims": "SKIP_COMMIT_CLAIMS",
        },
    ),
    "bash-ci.yml": (
        {"shellcheck"},
        {
            "classify": "SKIP_CLASSIFY",
            "shfmt": "SKIP_SHFMT",
            "test": "SKIP_TEST",
            "distro": "SKIP_DISTRO",
            "config-lint": "SKIP_CONFIG_LINT",
            "workflow-lint": "SKIP_WORKFLOW_LINT",
            "fragment-check": "SKIP_FRAGMENT_CHECK",
            "commit-claims": "SKIP_COMMIT_CLAIMS",
        },
    ),
    "tofu-ci.yml": (
        {"fmt", "validate"},
        {
            "classify": "SKIP_CLASSIFY",
            "test-dirs": "SKIP_TEST_DIRS",
            "test": "SKIP_TEST",
            "tflint": "SKIP_TFLINT",
            "trivy": "SKIP_TRIVY",
            "policy": "SKIP_POLICY",
            "plan": "SKIP_PLAN",
            "workflow-lint": "SKIP_WORKFLOW_LINT",
        },
    ),
}

DOCS_ONLY_SKIP_JOBS: dict[str, set[str]] = {
    "python-ci.yml": {"test", "distro"},
    "bash-ci.yml": {"test", "distro"},
    "tofu-ci.yml": {"test-dirs", "test"},
}


def run(needs, deliberate=None, expected=None, tmp_path: Path | None = None):
    env = {"PATH": "/usr/bin:/bin", "NEEDS": needs if isinstance(needs, str) else json.dumps(needs)}
    if deliberate is not None:
        env["DELIBERATE"] = deliberate if isinstance(deliberate, str) else json.dumps(deliberate)
    if expected is not None:
        env["EXPECTED"] = expected if isinstance(expected, str) else json.dumps(expected)
    out = (tmp_path / "out") if tmp_path else None
    args = [sys.executable, "-I", str(SCRIPT)] + (["--output", str(out)] if out else [])
    done = subprocess.run(args, env=env, capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
    return done, (out.read_text() if out and out.exists() else "")


def green(needs, deliberate=None, expected=None):
    done, _ = run(needs, deliberate, expected)
    return done.returncode == 0


def test_every_job_successful_is_green():
    assert green({"a": {"result": "success"}, "b": {"result": "success"}})


def test_a_plain_map_of_results_is_read_too():
    assert green({"a": "success"})
    assert not green({"a": "failure"})


@pytest.mark.parametrize("result", ["failure", "cancelled", "skipped", "", "pending", "SUCCESS", "Success", "ok"])
def test_anything_but_success_is_red(result):
    assert not green({"a": {"result": "success"}, "b": {"result": result}})


def test_a_job_with_no_result_is_red():
    assert not green({"a": {"outputs": {}}})
    assert not green({"a": None})
    assert not green({"a": 1})


def test_a_deliberate_skip_is_green_and_an_undeclared_one_is_not():
    needs = {"a": {"result": "success"}, "b": {"result": "skipped"}}
    assert green(needs, ["b"])
    assert not green(needs, [])
    assert not green(needs)
    assert not green(needs, ["a"])  # the wrong job named: b's skip is still unexplained (and a was not skipped)


def test_a_deliberate_skip_does_not_excuse_a_failure_or_a_cancellation():
    for result in ("failure", "cancelled"):
        assert not green({"a": {"result": result}}, ["a"])


def test_a_deliberate_skip_that_names_no_needed_job_is_red():
    """A typo there would otherwise leave the real skip unexplained, or hide that the skip list is stale."""
    assert not green({"a": {"result": "success"}}, ["typo"])


def test_a_gate_over_nothing_is_red():
    assert not green({})
    assert not green({}, [])


@pytest.mark.parametrize(
    "needs", ["", "not json", "[]", '"success"', "null", "1", '{"a": ', '{"a": "success", "a": "success"}']
)
def test_unreadable_needs_are_red(needs):
    assert not green(needs)


@pytest.mark.parametrize("deliberate", ["not json", "{}", '"a"', '["a", 1]', '["a b"]', '["a", "a"', '["bad\\nid"]'])
def test_unreadable_deliberate_skips_are_red(deliberate):
    assert not green({"a": {"result": "success"}}, deliberate)


def test_an_empty_deliberate_value_means_none():
    assert green({"a": {"result": "success"}}, "")


def test_a_job_id_that_is_not_a_plain_id_is_red_and_is_never_echoed_raw():
    forged = "a\n::error::forged"
    done, _ = run({forged: {"result": "success"}})
    assert done.returncode == 1
    assert "\n::error::forged" not in done.stdout
    assert "forged" not in done.stdout or '"' in done.stdout  # at most inside a JSON-quoted string


def test_the_failure_is_named_and_printed_as_an_error_annotation():
    done, _ = run({"build": {"result": "failure"}, "ok": {"result": "success"}})
    assert done.returncode == 1
    assert '::error title=CI gate::"build" is "failure"' in done.stdout
    assert "ok" in done.stdout


def test_the_verdict_is_written_to_the_output_file(tmp_path):
    done, out = run({"a": {"result": "success"}}, tmp_path=tmp_path)
    assert done.returncode == 0 and out == "result=success\n"
    bad = tmp_path / "bad"
    bad.mkdir()
    done, out = run({"a": {"result": "failure"}}, tmp_path=bad)
    assert done.returncode == 1 and out == "result=failure\n"


def test_an_unreadable_input_still_writes_a_failure(tmp_path):
    done, out = run("not json", tmp_path=tmp_path)
    assert done.returncode == 1 and out == "result=failure\n"


def test_expected_jobs_enforce_presence_and_reject_missing_or_extra_skips():
    needs = {"a": {"result": "success"}, "b": {"result": "skipped"}}
    assert green(needs, ["b"], ["a", "b"])
    done, _ = run({"a": {"result": "success"}}, [], ["a", "b"])
    assert done.returncode == 1
    assert 'expected job "b" is missing from NEEDS' in done.stdout
    # An extra job not in EXPECTED still passes only on `success` and cannot be skipped via DELIBERATE.
    assert green({"a": {"result": "success"}, "extra": {"result": "success"}}, [], ["a"])
    assert not green({"a": {"result": "success"}, "extra": {"result": "skipped"}}, [], ["a"])
    done_extra, _ = run({"a": {"result": "success"}, "extra": {"result": "skipped"}}, ["extra"], ["a"])
    assert done_extra.returncode == 1
    assert 'deliberate skip "extra" is not in EXPECTED' in done_extra.stdout


@pytest.mark.parametrize(
    "expected",
    ["[]", "not json", "{}", '"a"', '["a", 1]', '["a b"]', '["a", "a"]', "   "],
)
def test_invalid_or_empty_expected_is_red(expected):
    assert not green({"a": {"result": "success"}}, [], expected)


def test_duplicate_deliberate_entries_are_red():
    assert not green({"a": {"result": "skipped"}}, '["a", "a"]')


def test_deliberate_cli_flags_work_and_reject_invalid_or_duplicate_entries():
    needs = json.dumps({"a": {"result": "success"}, "b": {"result": "skipped"}})
    env = {"PATH": "/usr/bin:/bin", "NEEDS": needs}
    ok = subprocess.run(
        [sys.executable, "-I", str(SCRIPT), "--deliberate", "b"],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        stdin=subprocess.DEVNULL,
    )
    assert ok.returncode == 0, ok.stdout + ok.stderr

    dup = subprocess.run(
        [sys.executable, "-I", str(SCRIPT), "--deliberate", "b", "--deliberate", "b"],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        stdin=subprocess.DEVNULL,
    )
    assert dup.returncode == 1

    overlap = subprocess.run(
        [sys.executable, "-I", str(SCRIPT), "--deliberate", "b"],
        env={**env, "DELIBERATE": '["b"]'},
        capture_output=True,
        text=True,
        timeout=30,
        stdin=subprocess.DEVNULL,
    )
    assert overlap.returncode == 1

    bad_id = subprocess.run(
        [sys.executable, "-I", str(SCRIPT), "--deliberate", "bad id"],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        stdin=subprocess.DEVNULL,
    )
    assert bad_id.returncode == 1


# --- the workflows -------------------------------------------------------------------------------------------


def reusable_ci_green_workflows() -> list[Path]:
    """Collect every reusable workflow defining a `ci-green` job (excluding this repo's own `ci.yml`)."""
    found: list[Path] = []
    for path in collect_workflows(WORKFLOWS):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        triggers = doc.get(True) or doc.get("on") or {}
        if isinstance(triggers, dict) and "workflow_call" in triggers and "ci-green" in (doc.get("jobs") or {}):
            found.append(path)
    return found


def inlined(path: Path, job: str) -> str:
    """The script a job's gate step feeds to `python3 -I -` through a quoted heredoc."""
    steps = yaml.safe_load(path.read_text(encoding="utf-8"))["jobs"][job]["steps"]
    body = next(s["run"] for s in steps if s.get("id") == "gate")
    lines = body.splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith("python3 -I - ") and line.endswith("<<'PY'"))
    end = max(i for i, line in enumerate(lines) if line == "PY")
    return "\n".join(lines[start + 1 : end]) + "\n"


def test_every_reusable_ci_green_workflow_is_discovered_and_in_scope():
    discovered = [p.name for p in reusable_ci_green_workflows()]
    assert discovered, "collector found no reusable workflows with ci-green"
    assert set(discovered) == set(GATE_WORKFLOWS)


@pytest.mark.parametrize("name", GATE_WORKFLOWS)
def test_the_inlined_gate_is_the_script_byte_for_byte(name):
    assert inlined(WORKFLOWS / name, "ci-green") == SCRIPT.read_text(encoding="utf-8")


@pytest.mark.parametrize("name", GATE_WORKFLOWS)
def test_the_gate_job_is_named_ci_green_and_holds_nothing(name):
    text = (WORKFLOWS / name).read_text(encoding="utf-8")
    job = yaml.safe_load(text)["jobs"]["ci-green"]
    assert job["name"] == "CI green"
    assert job["permissions"] == {}
    assert "continue-on-error" not in job
    assert all("continue-on-error" not in step for step in job["steps"])
    if name in PURE_GATE_WORKFLOWS:
        assert "continue-on-error" not in text


def test_the_gate_workflow_asks_for_no_token_scope_at_any_level():
    # A caller grants the gate `permissions: {}`. GitHub rejects the whole run as a startup_failure (no check run,
    # no job) when the called workflow requests more than the caller grants, and the requirement is read from the
    # workflow's top level too, not only from its jobs. ci-gate.yml holds nothing, so it must request nothing.
    doc = yaml.safe_load((WORKFLOWS / "ci-gate.yml").read_text(encoding="utf-8"))
    assert doc["permissions"] == {}
    assert all(job.get("permissions") == {} for job in doc["jobs"].values())
    assert doc["jobs"], "the guard collected no job"


def test_the_gate_permission_guard_bites():
    bad = yaml.safe_load("permissions:\n  contents: read\njobs:\n  g:\n    permissions: {}\n")
    assert bad["permissions"] != {}


@pytest.mark.parametrize("name", FIXED_JOB_WORKFLOWS)
def test_every_fixed_job_gate_runs_always_needs_every_job_and_declares_expected(name):
    doc = yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))
    gate = doc["jobs"]["ci-green"]
    other_jobs = set(doc["jobs"]) - {"ci-green"}
    assert other_jobs
    assert gate["if"] == "always()"
    assert set(gate["needs"]) == other_jobs
    step = next(s for s in gate["steps"] if s.get("id") == "gate")
    assert "${{" not in step["run"], f"{name}: gate run block must not interpolate expressions"
    expected = json.loads(step["env"]["EXPECTED"])
    assert isinstance(expected, list) and len(expected) == len(set(expected))
    assert set(expected) == other_jobs


def test_the_parallel_gate_excuses_only_the_checks_job_and_only_when_changes_chose_nothing():
    gate = yaml.safe_load((WORKFLOWS / "parallel-ci.yml").read_text(encoding="utf-8"))["jobs"]["ci-green"]
    step = next(s for s in gate["steps"] if s.get("id") == "gate")
    assert step["env"]["DELIBERATE"] == (
        "${{ (needs.changes.result == 'success' && needs.changes.outputs.count == '0') && '[\"checks\"]' || '[]' }}"
    )
    results = json.loads(
        step["env"]["NEEDS"]
        .replace("${{ needs.changes.result }}", "x")
        .replace("${{ needs.build.result }}", "x")
        .replace("${{ needs.checks.result }}", "x")
    )
    assert set(results) == {"changes", "build", "checks"}


def test_the_standalone_gate_has_no_default_excuse():
    doc = yaml.safe_load((WORKFLOWS / "ci-gate.yml").read_text(encoding="utf-8"))
    call = (doc.get(True) or doc.get("on"))["workflow_call"]["inputs"]
    assert call["deliberate-skips"]["default"] == "[]"
    assert call["needs-json"].get("required") is True
    step = next(s for s in doc["jobs"]["ci-green"]["steps"] if s.get("id") == "gate")
    assert step["env"] == {"NEEDS": "${{ inputs.needs-json }}", "DELIBERATE": "${{ inputs.deliberate-skips }}"}
    assert "inputs." not in step["run"], "an input must reach the script through env, not the shell text"


def test_the_ci_gate_fixture_runs_always_so_it_can_judge_a_red_job():
    jobs = yaml.safe_load((WORKFLOWS / "ci.yml").read_text(encoding="utf-8"))["jobs"]
    gate = jobs["fixture-gate"]
    # `changes` joins its needs (#307): the fixture is left out with the job it judges on a docs-only change.
    assert gate["if"] == "always() && needs.changes.outputs.docs-only != 'true'"
    assert gate["needs"] == ["changes", "fixture-parallel"]
    assert gate["with"] == {"needs-json": "${{ toJSON(needs) }}"}


# --- unified language-workflow CI green gate contracts (#305) ------------------------------------------------


def _run_workflow_gate(name: str, needs: dict | str, skip_flags: dict[str, str] | None = None):
    doc = yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))
    step = next(s for s in doc["jobs"]["ci-green"]["steps"] if s.get("id") == "gate")
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "NEEDS": needs if isinstance(needs, str) else json.dumps(needs),
        "EXPECTED": step["env"]["EXPECTED"],
    }
    for key in step["env"]:
        if key.startswith("SKIP_"):
            env[key] = "false"
    if skip_flags:
        env.update(skip_flags)
    return subprocess.run(
        ["bash", "-eo", "pipefail", "-c", step["run"]],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        stdin=subprocess.DEVNULL,
    )


@pytest.mark.parametrize("name", LANGUAGE_GATE_WORKFLOWS)
def test_language_workflow_required_and_optional_job_split_matches_job_conditions(name):
    """Every job without an `if:` is strictly required; every conditional job maps 1:1 to a SKIP_* env var."""
    doc = yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))
    jobs_map = doc["jobs"]
    step = next(s for s in jobs_map["ci-green"]["steps"] if s.get("id") == "gate")
    expected_required, expected_conditional = WORKFLOW_SKIP_CONTRACTS[name]

    actual_required = {jid for jid, body in jobs_map.items() if jid != "ci-green" and "if" not in body}
    actual_conditional = {jid for jid, body in jobs_map.items() if jid != "ci-green" and "if" in body}
    assert actual_required == expected_required, f"{name}: always-required jobs drifted"
    assert actual_conditional == set(expected_conditional), f"{name}: conditional jobs drifted"

    skip_env_keys = {k for k in step["env"] if k.startswith("SKIP_")}
    assert skip_env_keys == set(expected_conditional.values()), f"{name}: SKIP_* env vars drifted"

    add_skip_calls = re.findall(r'add_skip\s+([A-Za-z0-9_-]+)\s+"\$\{([A-Z0-9_]+):-\}"', step["run"])
    assert len(add_skip_calls) == len(set(add_skip_calls))
    assert dict(add_skip_calls) == expected_conditional, f"{name}: add_skip wiring drifted"
    for req_job in actual_required:
        assert req_job not in dict(add_skip_calls), f"{name}: required job {req_job} must never enter DELIBERATE"

    for docs_job in DOCS_ONLY_SKIP_JOBS.get(name, set()):
        expr = step["env"][expected_conditional[docs_job]]
        assert "needs.classify.result == 'success'" in expr, f"{name}:{docs_job} must require classify success"
        assert "needs.classify.outputs.docs-only == 'true'" in expr, f"{name}:{docs_job} must require docs-only=true"


@pytest.mark.parametrize("name", LANGUAGE_GATE_WORKFLOWS)
def test_language_workflow_gate_all_success_passes(name):
    required, conditional = WORKFLOW_SKIP_CONTRACTS[name]
    all_jobs = required | set(conditional)
    needs = {jid: {"result": "success"} for jid in all_jobs}
    done = _run_workflow_gate(name, needs)
    assert done.returncode == 0, done.stdout + done.stderr


@pytest.mark.parametrize("name", LANGUAGE_GATE_WORKFLOWS)
def test_language_workflow_gate_fails_when_any_required_job_is_skipped(name):
    required, conditional = WORKFLOW_SKIP_CONTRACTS[name]
    all_jobs = required | set(conditional)
    # Even when every optional SKIP_* flag is true, skipping a required job MUST fail.
    all_skips_true = {env_var: "true" for env_var in conditional.values()}
    for req_job in sorted(required):
        needs = {jid: {"result": "success"} for jid in all_jobs}
        needs[req_job] = {"result": "skipped"}
        done = _run_workflow_gate(name, needs, all_skips_true)
        assert done.returncode == 1, f"{name}: skipped required job {req_job} must fail"
        assert f'"{req_job}" was skipped and nothing said it should be' in done.stdout


@pytest.mark.parametrize("name", LANGUAGE_GATE_WORKFLOWS)
def test_language_workflow_gate_conditional_jobs_skip_only_when_excused(name):
    required, conditional = WORKFLOW_SKIP_CONTRACTS[name]
    all_jobs = required | set(conditional)
    for opt_job, env_var in sorted(conditional.items()):
        needs = {jid: {"result": "success"} for jid in all_jobs}
        needs[opt_job] = {"result": "skipped"}
        # Excused by governing condition -> passes.
        ok = _run_workflow_gate(name, needs, {env_var: "true"})
        assert ok.returncode == 0, f"{name}:{opt_job} excused skip failed: {ok.stdout}{ok.stderr}"
        # Not excused (false or non-true truthy-looking string) -> fails closed.
        for non_true in ("false", "", "TRUE", "1", "yes"):
            bad = _run_workflow_gate(name, needs, {env_var: non_true})
            assert bad.returncode == 1, f"{name}:{opt_job} unexcused skip ({non_true!r}) must fail"
            assert f'"{opt_job}" was skipped and nothing said it should be' in bad.stdout


@pytest.mark.parametrize("name", LANGUAGE_GATE_WORKFLOWS)
@pytest.mark.parametrize("bad_result", ["failure", "cancelled", "", "pending", "SUCCESS", None])
def test_language_workflow_gate_fails_on_bad_or_unknown_result_even_when_skippable(name, bad_result):
    required, conditional = WORKFLOW_SKIP_CONTRACTS[name]
    all_jobs = required | set(conditional)
    all_skips_true = {env_var: "true" for env_var in conditional.values()}
    # Test one always-required job and one conditional job (with its skip flag set to true).
    sample_jobs = [sorted(required)[0], sorted(conditional)[0]]
    for target in sample_jobs:
        needs: dict[str, dict[str, object]] = {jid: {"result": "success"} for jid in all_jobs}
        needs[target] = {"result": bad_result}
        done = _run_workflow_gate(name, needs, all_skips_true)
        assert done.returncode == 1, f"{name}:{target}={bad_result!r} must fail"
        assert "::error title=CI gate::" in done.stdout


@pytest.mark.parametrize("name", LANGUAGE_GATE_WORKFLOWS)
def test_language_workflow_gate_fails_on_missing_or_empty_needs(name):
    required, conditional = WORKFLOW_SKIP_CONTRACTS[name]
    all_jobs = required | set(conditional)
    drop = sorted(required)[0]
    partial = {jid: {"result": "success"} for jid in all_jobs if jid != drop}
    done = _run_workflow_gate(name, partial)
    assert done.returncode == 1
    assert f'expected job "{drop}" is missing from NEEDS' in done.stdout

    empty = _run_workflow_gate(name, {})
    assert empty.returncode == 1
    assert "no needed jobs" in empty.stdout
