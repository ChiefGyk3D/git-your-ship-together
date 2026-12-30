"""The docs-only fast path, the tofu test matrix and the opt-in pytest-xdist.

Three things share this file because they ship together (issue #331) and one rule runs through all of them:
nothing a caller does not ask for changes, and `CI green` stays honest. Every script is run for real with the
inputs a runner would give it; the workflow YAML is read, and the shell it carries is executed where a test needs
its verdict.
"""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))

import ci_gate  # noqa: E402
import classify_changes as cc  # noqa: E402

WORKFLOWS = REPO / ".github" / "workflows"
CLASSIFY = REPO / "scripts" / "classify_changes.py"
GATE = REPO / "scripts" / "ci_gate.py"
DOCS = "docs/**\ntests/**\n*.md"


def load(path: Path) -> dict:
    return yaml.safe_load(path.read_text())


def step_named(job: dict, prefix: str) -> dict:
    return next(s for s in job["steps"] if str(s.get("name", "")).startswith(prefix))


# --- the glob rules --------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("pattern", "path", "expected"),
    [
        ("docs/**", "docs/a.md", True),
        ("docs/**", "docs/deep/er/a.png", True),
        ("docs/**", "docsx/a.md", False),
        ("docs/**", "stacks/docs/a.md", False),
        ("*.md", "README.md", True),
        ("*.md", "docs/README.md", False),
        ("**/*.md", "docs/a/README.md", True),
        ("**/*.md", "README.md", True),
        ("*.md", "README.md.tf", False),
        ("tests/*.py", "tests/a.py", True),
        ("tests/*.py", "tests/sub/a.py", False),
        ("a?.md", "ab.md", True),
        ("a?.md", "a/.md", False),
        ("a.b", "aXb", False),
        ("docs/(x)+.md", "docs/(x)+.md", True),
    ],
)
def test_glob_semantics(pattern, path, expected):
    assert bool(cc.glob_to_regex(pattern).fullmatch(path)) is expected


@pytest.mark.parametrize("bad", ["**", "*", "**/*", "/docs/**", "!docs/**", "docs/../stacks/**", "#x", "**/**"])
def test_unsafe_patterns_are_refused(bad):
    with pytest.raises(cc.UsageError):
        cc.compile_patterns(bad, "patterns", True)


def files(*names, **renames):
    out = [{"filename": n, "status": "modified"} for n in names]
    out += [{"filename": new, "previous_filename": old, "status": "renamed"} for new, old in renames.items()]
    return out


def classify(file_list, patterns=DOCS, never=""):
    return cc.classify(
        file_list, cc.compile_patterns(patterns, "patterns", True), cc.compile_patterns(never, "never-skip", False)
    )


def test_docs_and_tests_and_markdown_only_is_docs_only():
    ok, _ = classify(files("docs/a.md", "docs/img/x.png", "tests/test_a.py", "README.md"))
    assert ok


@pytest.mark.parametrize(
    "changed",
    [
        ["docs/a.md", "stacks/00-foundation/main.tf"],  # a mixed PR must run tofu
        ["docs/a.md", "modules/vpc/main.tf"],
        ["stacks/10-access/tests/a.tftest.hcl"],
        ["docs/a.md", ".github/workflows/ci.yml"],  # the rule file itself changed
        [".github/CODEOWNERS"],
        ["docs/a.md", ".github/actions/x/action.yml"],
        ["docs/a.md", "scripts/gen.py"],
        ["docs/a.md", "Makefile"],
        ["docs/../stacks/a.tf"],
    ],
)
def test_anything_else_runs_every_job(changed):
    ok, reason = classify(files(*changed))
    assert not ok, reason


def test_a_rename_out_of_a_code_directory_is_not_docs_only():
    """`git mv stacks/a/main.tf docs/main.tf` deletes code: the old path counts."""
    ok, reason = classify(files(**{"docs/main.tf": "stacks/a/main.tf"}))
    assert not ok and "stacks/a/main.tf" in reason


def test_a_rename_within_docs_is_docs_only():
    ok, _ = classify(files(**{"docs/b.md": "docs/a.md"}))
    assert ok


def test_the_github_directory_is_never_docs_only_even_when_the_patterns_cover_it():
    ok, _ = classify(files(".github/notes.md"), patterns="**/*.md\n.github/**")
    assert not ok


def test_the_callers_never_skip_list_wins_over_the_docs_list():
    ok, _ = classify(files("docs/rules.yaml"), patterns="docs/**", never="docs/rules.yaml")
    assert not ok


def test_no_patterns_and_no_files_are_never_docs_only():
    assert not classify(files("docs/a.md"), patterns="")[0]
    assert not classify([])[0]


def test_a_filename_cannot_break_out_of_the_output_file(tmp_path):
    out = tmp_path / "out"
    os.environ["GITHUB_OUTPUT"] = str(out)
    try:
        ok, reason = classify(files("a.tf\ndocs-only=true"))
        cc.write_outputs(ok, reason, 1)
    finally:
        del os.environ["GITHUB_OUTPUT"]
    lines = out.read_text().splitlines()
    assert [ln.split("=")[0] for ln in lines] == ["docs-only", "reason", "changed"]
    assert lines[0] == "docs-only=false"


# --- the script as the step runs it, with a fake gh ------------------------------------------------------------


def fake_gh(
    tmp_path: Path,
    pr_head: str,
    listing: list[dict],
    fail: bool = False,
    later_head: str | None = None,
    later_changed: int | None = None,
) -> dict:
    """A `gh` on PATH that answers the calls the script makes.

    The pull request metadata is read twice (before and after the file pages); `later_head` and `later_changed`
    are what the second and later reads return, to model a push or a rewrite during the listing."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    first = {"head": {"sha": pr_head}, "changed_files": len(listing)}
    later = {
        "head": {"sha": later_head or pr_head},
        "changed_files": len(listing) if later_changed is None else later_changed,
    }
    (tmp_path / "meta1.json").write_text(json.dumps(first))
    (tmp_path / "meta2.json").write_text(json.dumps(later))
    (tmp_path / "files.json").write_text(json.dumps([listing]))  # --slurp: a list of pages
    gh = bindir / "gh"
    gh.write_text(
        "#!/bin/sh\n"
        + ("echo boom >&2; exit 1\n" if fail else "")
        + 'case "$*" in *--slurp*) cat "$FAKE_DIR/files.json"; exit 0 ;; esac\n'
        + 'n=$(cat "$FAKE_DIR/meta.count" 2>/dev/null || echo 0); n=$((n+1)); echo $n > "$FAKE_DIR/meta.count"\n'
        + 'if [ "$n" -eq 1 ]; then cat "$FAKE_DIR/meta1.json"; else cat "$FAKE_DIR/meta2.json"; fi\n'
    )
    gh.chmod(gh.stat().st_mode | stat.S_IXUSR)
    return {"PATH": f"{bindir}:{os.environ['PATH']}", "FAKE_DIR": str(tmp_path)}


def run_classify(
    tmp_path,
    listing,
    *,
    event="pull_request",
    head="a" * 40,
    pr_head="a" * 40,
    count=None,
    fail=False,
    later_head=None,
    later_changed=None,
    extra_env=None,
):
    extra = fake_gh(tmp_path, pr_head, listing, fail, later_head, later_changed)
    out = tmp_path / "gh_output"
    env = {
        **extra,
        "GITHUB_OUTPUT": str(out),
        "CC_EVENT_NAME": event,
        "CC_REPO": "o/r",
        "CC_PR": "7",
        "CC_HEAD_SHA": head,
        "CC_CHANGED_FILES": str(len(listing) if count is None else count),
        "CC_PATTERNS": DOCS,
        "CC_NEVER_SKIP": "",
        "GH_TOKEN": "x",
        **(extra_env or {}),
    }
    done = subprocess.run([sys.executable, "-I", str(CLASSIFY)], env=env, capture_output=True, text=True, timeout=60)
    values = dict(ln.split("=", 1) for ln in out.read_text().splitlines()) if out.exists() else {}
    return done, values


def test_script_docs_only_pull_request(tmp_path):
    done, out = run_classify(tmp_path, files("docs/a.md", "tests/t.py"))
    assert done.returncode == 0 and out["docs-only"] == "true" and out["changed"] == "2"


def test_script_mixed_pull_request_runs_tofu(tmp_path):
    done, out = run_classify(tmp_path, files("docs/a.md", "stacks/00-foundation/main.tf"))
    assert done.returncode == 0 and out["docs-only"] == "false"


@pytest.mark.parametrize("event", ["push", "workflow_dispatch", "schedule", "merge_group", "pull_request_target"])
def test_script_only_a_pull_request_event_can_be_docs_only(tmp_path, event):
    done, out = run_classify(tmp_path, files("docs/a.md"), event=event)
    assert done.returncode == 0 and out["docs-only"] == "false"


def test_script_a_head_that_moved_runs_everything(tmp_path):
    done, out = run_classify(tmp_path, files("docs/a.md"), pr_head="b" * 40)
    assert out["docs-only"] == "false" and "head" in done.stdout


def test_script_a_count_that_disagrees_with_the_event_runs_everything(tmp_path):
    """The event says 3 files changed; the API listed 1: something is hidden, so nothing is skipped."""
    done, out = run_classify(tmp_path, files("docs/a.md"), count=3)
    assert out["docs-only"] == "false"


def test_script_an_unreadable_api_runs_everything_and_does_not_fail_the_job(tmp_path):
    done, out = run_classify(tmp_path, files("docs/a.md"), fail=True)
    assert done.returncode == 0 and out["docs-only"] == "false" and "::warning" in done.stdout


@pytest.mark.parametrize(
    "bad_listing",
    [
        [None],
        ["docs/a.md"],
        [{"status": "modified"}],
        [{"filename": None}],
        [{"filename": 123}],
        [{"filename": ""}],
        [{"filename": "docs/a.md", "status": "modified", "previous_filename": 123}],
        [{"filename": "docs/a.md", "status": "modified", "previous_filename": ""}],
        [{"filename": "docs/a.md", "status": "modified", "previous_filename": []}],
        [{"filename": "docs/new.md"}],
        [{"filename": "docs/new.md", "status": None}],
        [{"filename": "docs/new.md", "status": ""}],
        [{"filename": "docs/new.md", "status": "RENAMED"}],
        [{"filename": "docs/new.md", "status": "moved"}],
        [{"filename": "docs/new.md", "status": 123}],
        [{"filename": "docs/new.md", "status": "renamed"}],
        [{"filename": "docs/new.md", "status": "renamed", "previous_filename": None}],
    ],
)
def test_script_malformed_file_entries_fail_closed_with_docs_only_false(tmp_path, bad_listing):
    """Malformed file entries in API pages (e.g. [[null]]) must fail closed, never raise uncaught exceptions."""
    done, out = run_classify(tmp_path, bad_listing)
    assert done.returncode == 0, done.stderr
    assert out["docs-only"] == "false"
    assert "::warning title=classify-changes::" in done.stdout


@pytest.mark.parametrize("status", ["added", "removed", "modified", "copied", "changed", "unchanged"])
def test_script_accepts_valid_non_rename_statuses_and_null_previous_filename(tmp_path, status):
    done, out = run_classify(tmp_path, [{"filename": "docs/a.md", "previous_filename": None, "status": status}])
    assert done.returncode == 0, done.stderr
    assert out["docs-only"] == "true" and out["changed"] == "1"


def test_script_a_head_that_moves_during_the_listing_runs_everything(tmp_path):
    """The head read before the pages was right; a push landed while they were fetched: the list is of no commit."""
    done, out = run_classify(tmp_path, files("docs/a.md"), later_head="b" * 40)
    assert out["docs-only"] == "false" and "head" in done.stdout


def test_script_same_count_and_paths_on_a_different_final_head_still_fails_closed(tmp_path):
    listing = files("docs/a.md", "tests/t.py")
    done, out = run_classify(tmp_path, listing, later_head="c" * 40, later_changed=len(listing))
    assert out["docs-only"] == "false"


def test_script_a_final_count_that_differs_from_the_listing_runs_everything(tmp_path):
    done, out = run_classify(tmp_path, files("docs/a.md"), later_changed=2)
    assert out["docs-only"] == "false" and "files" in done.stdout


def test_script_the_test_only_files_override_is_gone(tmp_path):
    """CC_FILES_JSON used to replace the API answer; it must now be ignored, so the real (fake gh) answer decides."""
    forged = tmp_path / "forged.json"
    forged.write_text(json.dumps(files("docs/a.md")))
    done, out = run_classify(
        tmp_path, files("docs/a.md", "stacks/00-foundation/main.tf"), extra_env={"CC_FILES_JSON": str(forged)}
    )
    assert out["docs-only"] == "false"
    assert "CC_FILES_JSON" not in CLASSIFY.read_text()


def test_script_a_list_at_the_api_limit_runs_everything(tmp_path):
    listing = files(*[f"docs/{i}.md" for i in range(cc.API_FILE_LIMIT)])
    done, out = run_classify(tmp_path, listing)
    assert out["docs-only"] == "false"


def test_script_a_bad_pattern_is_a_loud_failure(tmp_path):
    env = {**os.environ, "CC_PATTERNS": "**", "CC_EVENT_NAME": "pull_request", "GITHUB_OUTPUT": str(tmp_path / "o")}
    done = subprocess.run([sys.executable, "-I", str(CLASSIFY)], env=env, capture_output=True, text=True, timeout=60)
    assert done.returncode == 1 and "matches every path" in done.stdout


# --- the gate --------------------------------------------------------------------------------------------------


def needs(**results):
    out = {}
    for name, value in results.items():
        if isinstance(value, tuple):
            out[name] = {"result": value[0], "outputs": {"docs-only": value[1]}}
        else:
            out[name] = {"result": value, "outputs": {}}
    return out


def gate(n, required="", skippable="tofu", classifier="classify"):
    return ci_gate.verdict(n, required.split(), skippable.split(), classifier)[0]


def test_gate_all_success_is_green():
    assert gate(needs(classify=("success", "false"), tofu="success", python="success")) == []


def test_gate_a_docs_only_skip_of_the_named_job_is_green():
    problems, notes = ci_gate.verdict(
        needs(classify=("success", "true"), tofu="skipped", python="success"), [], ["tofu"], "classify"
    )
    assert problems == [] and any("tofu" in n for n in notes)


def test_gate_a_skip_without_a_docs_only_verdict_fails():
    assert gate(needs(classify=("success", "false"), tofu="skipped", python="success"))


def test_gate_a_skip_when_the_classifier_failed_or_was_skipped_fails():
    assert gate(needs(classify=("failure", "true"), tofu="skipped"))
    assert gate(needs(classify=("skipped", "true"), tofu="skipped"))
    assert gate(needs(classify=("cancelled", "true"), tofu="skipped"))


def test_gate_a_skip_of_any_other_job_fails_even_on_a_docs_only_change():
    assert gate(needs(classify=("success", "true"), tofu="skipped", python="skipped"))
    assert gate(needs(classify=("success", "true"), tofu="skipped", security="skipped"))


@pytest.mark.parametrize("bad", ["failure", "cancelled", "skipped", None])
def test_gate_any_non_success_result_fails(bad):
    assert gate(needs(classify=("success", "false"), tofu=bad if bad else "failure", python="success")) != []
    assert gate(needs(classify=("success", "false"), tofu="success", python=bad if bad else "failure")) != []


def test_gate_a_failing_tofu_on_a_docs_only_verdict_still_fails():
    assert gate(needs(classify=("success", "true"), tofu="failure"))
    assert gate(needs(classify=("success", "true"), tofu="cancelled"))


def test_gate_a_required_job_missing_from_needs_fails():
    assert gate(needs(classify=("success", "false"), tofu="success"), required="tofu python")


def test_gate_skippable_jobs_without_a_classifier_in_needs_fail():
    assert gate(needs(tofu="skipped"), classifier="")
    assert gate(needs(tofu="success"), classifier="classify")


def test_gate_the_classifier_cannot_skip_itself():
    assert gate(needs(classify=("skipped", "true")), skippable="classify")


def test_gate_without_skippable_jobs_it_is_the_plain_all_success_gate():
    assert gate(needs(a="success", b="skipped"), skippable="", classifier="") != []
    assert gate(needs(a="success", b="success"), skippable="", classifier="") == []


def run_gate(n, **env):
    full = {**os.environ, "GATE_NEEDS": json.dumps(n), **env}
    return subprocess.run([sys.executable, "-I", str(GATE)], env=full, capture_output=True, text=True, timeout=60)


def test_gate_exit_codes():
    ok = run_gate(
        needs(classify=("success", "true"), tofu="skipped"), GATE_SKIPPABLE="tofu", GATE_CLASSIFIER="classify"
    )
    assert ok.returncode == 0
    bad = run_gate(
        needs(classify=("success", "false"), tofu="skipped"), GATE_SKIPPABLE="tofu", GATE_CLASSIFIER="classify"
    )
    assert bad.returncode == 1 and "tofu: skipped" in bad.stdout
    assert run_gate({}).returncode == 1
    assert (
        subprocess.run(
            [sys.executable, "-I", str(GATE)], env={"PATH": os.environ["PATH"]}, capture_output=True, timeout=60
        ).returncode
        == 1
    )


# --- the composite actions are thin wrappers that pass everything by env ---------------------------------------


@pytest.mark.parametrize("name", ["classify-changes", "ci-gate"])
def test_the_actions_pass_inputs_by_env_and_call_their_script(name):
    doc = load(REPO / ".github" / "actions" / name / "action.yml")
    (step,) = doc["runs"]["steps"]
    assert "${{" not in step["run"]
    script = "classify_changes.py" if name == "classify-changes" else "ci_gate.py"
    assert script in step["run"] and "python3 -I" in step["run"]


# --- tofu-ci: the matrix is opt-in and the gate stays honest ---------------------------------------------------


def tofu():
    return load(WORKFLOWS / "tofu-ci.yml")


def test_tofu_matrix_is_off_by_default_and_test_still_is():
    inputs = tofu()[True]["workflow_call"]["inputs"]
    assert inputs["test-matrix"]["default"] is False and inputs["test-matrix"]["type"] == "boolean"
    assert inputs["test"]["default"] is False


def test_tofu_test_job_is_a_matrix_that_never_cancels_its_legs_and_keeps_its_name():
    jobs = tofu()["jobs"]
    test = jobs["test"]
    assert test["strategy"]["fail-fast"] is False
    assert test["needs"] == ["classify", "test-dirs"], "the docs-only skip reads the classifier and the leg list"
    assert test["name"] == "${{ matrix.leg.name }}"
    assert test["permissions"] == {"contents": "read"}
    assert jobs["test-dirs"]["permissions"] == {}


def run_plan(directories: str, per_directory: str, tmp_path: Path):
    step = step_named(tofu()["jobs"]["test-dirs"], "List the legs")
    out = tmp_path / "out"
    env = {**os.environ, "DIRECTORIES": directories, "PER_DIRECTORY": per_directory, "GITHUB_OUTPUT": str(out)}
    done = subprocess.run(["bash", "-c", step["run"]], env=env, capture_output=True, text=True, timeout=60)
    legs = None
    if out.exists():
        legs = json.loads(out.read_text().split("legs=", 1)[1].splitlines()[0])
    return done, legs


@pytest.mark.parametrize("per_directory", ["true", "false"])
@pytest.mark.parametrize("bad", ["/tmp", "..", "a/../b", "./a/..", "a//b", "-x", "ok /tmp", "a/"])
def test_tofu_directories_must_stay_inside_the_repository_in_both_modes(tmp_path, bad, per_directory):
    done, legs = run_plan(bad, per_directory, tmp_path)
    assert done.returncode != 0 and legs is None and "::error::" in done.stdout


def test_tofu_the_default_and_nested_directories_are_accepted(tmp_path):
    done, legs = run_plan(". stacks/aws/00-foundation modules/a_b.c", "true", tmp_path)
    assert done.returncode == 0 and [leg["dirs"] for leg in legs] == [".", "stacks/aws/00-foundation", "modules/a_b.c"]


def test_tofu_off_is_one_leg_named_test_holding_every_directory(tmp_path):
    done, legs = run_plan("a b  c", "false", tmp_path)
    assert done.returncode == 0 and legs == [{"dirs": "a b c", "name": "test"}]


def test_tofu_on_is_one_leg_per_directory(tmp_path):
    done, legs = run_plan("stacks/a modules/b", "true", tmp_path)
    assert done.returncode == 0
    assert legs == [
        {"dirs": "stacks/a", "name": "test (stacks/a)"},
        {"dirs": "modules/b", "name": "test (modules/b)"},
    ]


@pytest.mark.parametrize("bad", ["", "   ", "-rf", "a;b", "a$(x)", 'a"b'])
def test_tofu_a_bad_directory_list_fails_the_job(tmp_path, bad):
    done, legs = run_plan(bad, "true", tmp_path)
    assert done.returncode != 0 and legs is None


def run_tofu_gate(results: dict, test_requested: bool):
    step = step_named(tofu()["jobs"]["ci-green"], "Every job passed")
    needs_json = {k: {"result": v, "outputs": {}} for k, v in results.items()}
    skip_tests = "false" if test_requested else "true"
    env = {
        **os.environ,
        "NEEDS": json.dumps(needs_json),
        "EXPECTED": step["env"]["EXPECTED"],
        "SKIP_CLASSIFY": "true",
        "SKIP_TEST_DIRS": skip_tests,
        "SKIP_TEST": skip_tests,
        "SKIP_TFLINT": "false",
        "SKIP_TRIVY": "false",
        "SKIP_POLICY": "true",
        "SKIP_PLAN": "true",
        "SKIP_WORKFLOW_LINT": "false",
    }
    return subprocess.run(["bash", "-c", step["run"]], env=env, capture_output=True, text=True, timeout=60)


BASE = {
    "classify": "skipped",
    "fmt": "success",
    "validate": "success",
    "tflint": "success",
    "trivy": "success",
    "policy": "skipped",
    "plan": "skipped",
    "workflow-lint": "success",
}


def test_tofu_gate_green_when_every_leg_passed():
    assert run_tofu_gate({**BASE, "test-dirs": "success", "test": "success"}, True).returncode == 0


@pytest.mark.parametrize("bad", ["failure", "cancelled", "skipped"])
def test_tofu_gate_fails_on_a_failed_cancelled_or_missing_matrix_result(bad):
    """GitHub reports a matrix job as failure when any leg failed and cancelled when any was cancelled; a leg that
    never ran leaves the job skipped (list job failed) or absent. None may pass when tests were asked for."""
    done = run_tofu_gate({**BASE, "test-dirs": "success", "test": bad}, True)
    assert done.returncode == 1 and "test" in done.stdout
    done = run_tofu_gate({**BASE, "test-dirs": bad, "test": "skipped"}, True)
    assert done.returncode == 1


def test_tofu_gate_a_skipped_test_is_fine_only_when_tests_were_not_asked_for():
    assert run_tofu_gate({**BASE, "test-dirs": "skipped", "test": "skipped"}, False).returncode == 0
    assert run_tofu_gate({**BASE, "test-dirs": "skipped", "test": "skipped"}, True).returncode == 1


def test_tofu_gate_a_job_missing_from_the_needs_cannot_hide():
    gate_job = tofu()["jobs"]["ci-green"]
    assert set(gate_job["needs"]) == set(tofu()["jobs"]) - {"ci-green"}
    assert "test-dirs" in gate_job["needs"]


def test_tofu_gate_other_failures_still_fail():
    assert (
        run_tofu_gate({**BASE, "validate": "failure", "test-dirs": "success", "test": "success"}, True).returncode == 1
    )


# --- python-ci: xdist is on by default and touches only pytest -------------------------------------------------


def python_ci():
    return load(WORKFLOWS / "python-ci.yml")


def test_xdist_is_on_by_default_with_a_pinned_version():
    inputs = python_ci()[True]["workflow_call"]["inputs"]
    assert inputs["xdist"]["default"] is True and inputs["xdist"]["type"] == "boolean"
    assert inputs["xdist-workers"]["default"] == "auto"
    assert "xdist-version" not in inputs, "a free-form version cannot coexist with the hash lock"


def test_xdist_reaches_pytest_through_the_environment_not_the_callers_command():
    job = python_ci()["jobs"]["test"]
    run = step_named(job, "Run tests")
    expected_run = (
        'if [ "$IS_COVERAGE_LEG" = true ] && [ -n "$COVERAGE_TEST_COMMAND" ]; then\n'
        "  COMMAND=$COVERAGE_TEST_COMMAND\n"
        "fi\n"
        'bash -eo pipefail -c "$COMMAND"'
    )
    assert run["run"].strip() == expected_run, "the caller's command must run exactly as written"
    assert run["env"]["COMMAND"] == "${{ inputs.test-command }}"
    assert run["env"]["COVERAGE_TEST_COMMAND"] == "${{ inputs.coverage-test-command }}"
    assert "PYTEST_ADDOPTS" not in run["run"] and "xdist" not in run["run"]
    expr = run["env"]["PYTEST_ADDOPTS"]
    assert "inputs.xdist" in expr and "format('-n {0}', inputs.xdist-workers)" in expr and expr.endswith("|| '' }}")
    install = step_named(job, "Install pytest-xdist")
    assert install["if"] == "inputs.xdist"
    names = [s.get("name") for s in job["steps"]]
    assert names.index("Install dependencies") < names.index("Install pytest-xdist") < names.index("Run tests")


def run_xdist_install(tmp_path, workers):
    """The real step under bash, with a `python` that records its arguments and the requirements file it was given."""
    step = step_named(python_ci()["jobs"]["test"], "Install pytest-xdist")
    stub = 'python() { echo "pip: $*"; cat "$RUNNER_TEMP/xdist-requirements.txt"; }; export -f python;'
    env = {**os.environ, **step["env"], "WORKERS": workers, "RUNNER_TEMP": str(tmp_path)}
    return subprocess.run(["bash", "-c", stub + step["run"]], env=env, capture_output=True, text=True, timeout=60)


@pytest.mark.parametrize("workers", ["auto", "logical", "4", "16"])
def test_xdist_accepts_a_worker_count_and_installs_only_from_the_hash_lock(tmp_path, workers):
    done = run_xdist_install(tmp_path, workers)
    assert done.returncode == 0
    assert "pip: -m pip install --require-hashes --no-deps --only-binary=:all: -r" in done.stdout
    pinned = (REPO / ".github" / "requirements" / "pytest-xdist.in").read_text().strip()
    assert pinned in done.stdout and "execnet==" in done.stdout


@pytest.mark.parametrize("workers", ["0", "auto --foo", "-n 4", "", "4;id", "$(id)"])
def test_xdist_refuses_anything_pytest_could_read_as_another_option(tmp_path, workers):
    done = run_xdist_install(tmp_path, workers)
    assert done.returncode == 1 and "pip:" not in done.stdout


def test_xdist_is_installed_with_require_hashes_from_the_lock_and_no_input_reaches_pip():
    step = step_named(python_ci()["jobs"]["test"], "Install pytest-xdist")
    run = step["run"]
    assert "--require-hashes" in run and "--no-deps" in run and "--only-binary=:all:" in run
    assert "inputs." not in run and "VERSION" not in str(step["env"]) and "REQUESTED" not in str(step["env"])
    lock = (REPO / ".github" / "requirements" / "pytest-xdist.txt").read_text()
    assert step["env"]["REQUIREMENTS"] == lock, "run scripts/tool_locks.py"
    pinned = (REPO / ".github" / "requirements" / "pytest-xdist.in").read_text().strip()
    assert re.fullmatch(r"pytest-xdist==\d+(\.\d+)+", pinned), f"unexpected pytest-xdist.in pin: {pinned!r}"
    assert f"\n{pinned} \\\n" in "\n" + lock, f"pytest-xdist.txt does not lock {pinned}"
    entries = [e for e in re.split(r"\n(?=[A-Za-z0-9])", "\n".join(ln for ln in lock.splitlines() if ln[:1] != "#"))]
    assert {e.split("==")[0] for e in entries} == {"pytest-xdist", "execnet"}, "xdist and its one dependency, no pytest"
    for entry in entries:
        assert re.search(r"--hash=sha256:[0-9a-f]{64}", entry), f"no hash: {entry.splitlines()[0]}"


def test_opting_out_of_xdist_leaves_addopts_empty():
    """With xdist set to false the expression is `false && ... || ''`, so PYTEST_ADDOPTS adds nothing."""
    expr = step_named(python_ci()["jobs"]["test"], "Run tests")["env"]["PYTEST_ADDOPTS"]
    assert expr.startswith("${{ inputs.xdist && ") and expr.endswith(" || '' }}")


def test_gate_an_empty_or_malformed_needs_input_fails_with_a_clear_message():
    for raw, words in [
        ("", "is empty"),
        ("   ", "is empty"),
        ("not json", "cannot read"),
        ("[]", "JSON object"),
        ("{}", "JSON object"),
    ]:
        done = subprocess.run(
            [sys.executable, "-I", str(GATE)],
            env={"PATH": os.environ["PATH"], "GATE_NEEDS": raw},
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert done.returncode == 1 and "::error title=ci-gate::" in done.stdout and words in done.stdout, raw


def test_gate_a_needs_entry_that_is_not_an_object_fails_without_a_traceback():
    done = run_gate({"a": "success"})
    assert done.returncode == 1 and "Traceback" not in done.stderr


def test_the_ci_gate_needs_input_has_no_default_and_no_expression():
    doc = load(REPO / ".github" / "actions" / "ci-gate" / "action.yml")
    spec = doc["inputs"]["needs"]
    assert spec["required"] is True and "default" not in spec
    assert "${{" not in spec["description"]


# --- per-area conditional skip support in scripts/ci_gate.py (#554) -------------------------------------------


def area_needs(classifier_result: str = "success", outputs: object = None, **jobs: str) -> dict:
    out: dict = {"changes": {"result": classifier_result, "outputs": {} if outputs is None else outputs}}
    for name, result in jobs.items():
        out[name] = {"result": result, "outputs": {}}
    return out


def test_area_skip_unchanged_area_allows_mapped_job_and_emits_notice():
    n = area_needs(outputs={"docs-only": "false", "tofu": "false", "python": "true"}, tofu="skipped", py="success")
    problems, notes = ci_gate.verdict(
        n,
        required=["changes", "tofu", "py"],
        skippable=[],
        classifier="changes",
        area_skippable=["tofu:tofu", "py:python"],
    )
    assert problems == []
    assert notes == ["tofu: skipped on purpose (area tofu unchanged)"]


def test_area_skip_multiple_jobs_can_share_one_area_output_key():
    n = area_needs(outputs={"dast": "false"}, fixture_dast="skipped", dast_live="skipped", test="success")
    problems, notes = ci_gate.verdict(
        n,
        required=["changes", "fixture_dast", "dast_live", "test"],
        skippable=[],
        classifier="changes",
        area_skippable=["fixture_dast:dast", "dast_live:dast"],
    )
    assert problems == []
    assert notes == [
        "fixture_dast: skipped on purpose (area dast unchanged)",
        "dast_live: skipped on purpose (area dast unchanged)",
    ]


def test_area_skip_mapped_job_that_runs_and_succeeds_is_green_without_skip_notice():
    n = area_needs(outputs={"tofu": "false"}, tofu="success")
    problems, notes = ci_gate.verdict(n, ["changes", "tofu"], [], "changes", area_skippable=["tofu:tofu"])
    assert problems == [] and notes == []


def test_area_skip_accepts_valid_gha_identifiers_with_hyphens_underscores_and_digits():
    n = area_needs(outputs={"Area_2-b": "false"}, **{"_Job_1-a": "skipped"})
    problems, notes = ci_gate.verdict(n, [], [], "changes", area_skippable=["_Job_1-a:Area_2-b"])
    assert problems == [] and notes == ["_Job_1-a: skipped on purpose (area Area_2-b unchanged)"]


@pytest.mark.parametrize(
    "bad_val",
    ["true", "", "False", "FALSE", "false ", " false", "0", "no", None, False, 0, ["false"], {}],
)
def test_area_skip_requires_exact_string_false_and_fails_closed_otherwise(bad_val):
    n = area_needs(outputs={"tofu": bad_val}, tofu="skipped")
    problems, notes = ci_gate.verdict(n, [], [], "changes", area_skippable=["tofu:tofu"])
    assert problems == ["tofu: skipped"] and notes == []


def test_area_skip_fails_closed_when_output_key_is_missing():
    n = area_needs(outputs={"python": "false"}, tofu="skipped")
    problems, notes = ci_gate.verdict(n, [], [], "changes", area_skippable=["tofu:tofu"])
    assert problems == ["tofu: skipped"] and notes == []


@pytest.mark.parametrize("bad_outputs", ["false", ["false"], 123, None])
def test_area_skip_fails_closed_on_non_dict_classifier_outputs_without_traceback(bad_outputs):
    n = {"changes": {"result": "success", "outputs": bad_outputs}, "tofu": {"result": "skipped", "outputs": {}}}
    problems, notes = ci_gate.verdict(n, [], [], "changes", area_skippable=["tofu:tofu"])
    assert problems == ["tofu: skipped"] and notes == []


@pytest.mark.parametrize("cls_result", ["failure", "skipped", "cancelled"])
def test_area_skip_fails_closed_when_classifier_did_not_succeed(cls_result):
    n = area_needs(classifier_result=cls_result, outputs={"tofu": "false"}, tofu="skipped")
    problems, notes = ci_gate.verdict(n, [], [], "changes", area_skippable=["tofu:tofu"])
    assert f"changes: {cls_result}" in problems and "tofu: skipped" in problems and notes == []


def test_area_skip_requires_classifier_in_needs_even_when_all_jobs_succeed():
    n = {"tofu": {"result": "success", "outputs": {}}}
    assert ci_gate.verdict(n, [], [], "", area_skippable=["tofu:tofu"])[0]
    assert ci_gate.verdict(n, [], [], "changes", area_skippable=["tofu:tofu"])[0]


@pytest.mark.parametrize("mapping", ["changes:tofu", "Changes:tofu"])
def test_area_skip_classifier_cannot_skip_itself(mapping):
    n_skipped = area_needs(classifier_result="skipped", outputs={"tofu": "false"})
    problems_skipped, notes_skipped = ci_gate.verdict(n_skipped, [], [], "changes", area_skippable=[mapping])
    assert any("cannot skip itself" in p for p in problems_skipped) and notes_skipped == []

    # Even if the classifier succeeded, mapping it in area_skippable is a configuration error.
    n_ok = area_needs(outputs={"tofu": "false"}, tofu="skipped")
    problems_ok, notes_ok = ci_gate.verdict(n_ok, [], [], "changes", area_skippable=[mapping, "tofu:tofu"])
    assert any("cannot skip itself" in p for p in problems_ok) and notes_ok == []


@pytest.mark.parametrize(
    "bad_token",
    [
        "",
        "no-colon",
        "a:b:c",
        ":key",
        "job:",
        ":",
        "::",
        "1job:key",
        "-job:key",
        "job:1key",
        "job:-key",
        "job.a:key",
        "job:key.a",
        "job/a:key",
        "job:key/a",
        "job$a:key",
        "job:key;id",
        "job:key\x00",
        "job:key\n::notice::injected",
        "job:key\x0b",
        "job:key\u00a0",
        "job:docs-only",
        "job:DOCS-ONLY",
        f"{'a' * 129}:key",
        f"job:{'k' * 129}",
    ],
)
def test_area_skip_rejects_malformed_and_unsafe_tokens(bad_token):
    # Fails closed even when every job succeeded (config errors are never silently ignored).
    n = area_needs(outputs={"tofu": "false"}, tofu="success")
    problems, notes = ci_gate.verdict(n, [], [], "changes", area_skippable=[bad_token])
    assert problems and notes == []


def test_area_skip_invalid_token_beside_valid_token_still_fails_and_emits_no_notice():
    n = area_needs(outputs={"tofu": "false"}, tofu="skipped")
    problems, notes = ci_gate.verdict(n, [], [], "changes", area_skippable=["tofu:tofu", "badtoken"])
    assert any("invalid token" in p for p in problems)
    assert "tofu: skipped" in problems
    assert notes == []


@pytest.mark.parametrize(
    "dup_tokens",
    [
        ["tofu:tofu", "tofu:tofu"],
        ["tofu:tofu", "tofu:python"],
        ["tofu:tofu", "TOFU:python"],
    ],
)
def test_area_skip_rejects_duplicate_job_mappings(dup_tokens):
    n = area_needs(outputs={"tofu": "false", "python": "false"}, tofu="skipped")
    problems, notes = ci_gate.verdict(n, [], [], "changes", area_skippable=dup_tokens)
    assert any("duplicate mapping" in p for p in problems)
    assert notes == []


def test_area_skip_rejects_excessive_mapping_count_and_non_string_or_non_list_inputs():
    n = area_needs(outputs={"a": "false"}, job_0="success")
    too_many = [f"job_{i}:a" for i in range(ci_gate._MAX_AREA_MAPPINGS + 1)]
    assert any("too many entries" in p for p in ci_gate.verdict(n, [], [], "changes", area_skippable=too_many)[0])
    bad_items: list = [123]
    bad_str: object = "job_0:a"
    assert ci_gate.verdict(n, [], [], "changes", area_skippable=bad_items)[0]
    assert ci_gate.parse_area_skippable(bad_str)[2]
    assert ci_gate.verdict(n, [], [], "changes", area_skippable=bad_str)[0]


@pytest.mark.parametrize("bad_result", ["failure", "cancelled"])
def test_area_skip_never_excuses_failure_or_cancellation(bad_result):
    n = area_needs(outputs={"tofu": "false"}, tofu=bad_result)
    problems, notes = ci_gate.verdict(n, ["changes", "tofu"], [], "changes", area_skippable=["tofu:tofu"])
    assert problems == [f"tofu: {bad_result}"] and notes == []


def test_area_skip_never_excuses_a_missing_required_job():
    n = area_needs(outputs={"tofu": "false"})
    problems, _ = ci_gate.verdict(n, ["changes", "tofu"], [], "changes", area_skippable=["tofu:tofu"])
    assert problems == ["tofu: required but not in needs"]


def test_area_skip_never_excuses_unmapped_or_case_mismatched_job():
    n = area_needs(outputs={"tofu": "false"}, other="skipped", tofu="skipped")
    problems, notes = ci_gate.verdict(n, [], [], "changes", area_skippable=["Tofu:tofu"])
    assert "other: skipped" in problems and "tofu: skipped" in problems and notes == []


def test_area_skip_preserves_docs_only_and_fork_skip_semantics():
    # Non-fork, not docs-only: dast=true fails unless fork_pr=True; tofu=false skips via area.
    n = area_needs(outputs={"docs-only": "false", "tofu": "false", "dast": "true"}, tofu="skipped", dast="skipped")
    problems, _ = ci_gate.verdict(
        n,
        required=["changes", "tofu", "dast"],
        skippable=["tofu", "dast"],
        classifier="changes",
        fork_skippable=["dast"],
        fork_pr=False,
        area_skippable=["tofu:tofu", "dast:dast"],
    )
    assert problems == ["dast: skipped"]

    # Same inputs on a fork PR: dast is excused by fork_skippable, tofu by area_skippable.
    problems_fork, notes_fork = ci_gate.verdict(
        n,
        required=["changes", "tofu", "dast"],
        skippable=["tofu", "dast"],
        classifier="changes",
        fork_skippable=["dast"],
        fork_pr=True,
        area_skippable=["tofu:tofu", "dast:dast"],
    )
    assert problems_fork == []
    assert any("tofu: skipped on purpose (area tofu unchanged)" in note for note in notes_fork)
    assert any("dast: skipped on purpose (a pull request from a fork" in note for note in notes_fork)

    # Docs-only PR still excuses skippable jobs even when area output is "true".
    n_docs = area_needs(
        outputs={"docs-only": "true", "reason": "docs only", "dast": "true"},
        dast="skipped",
    )
    problems_docs, notes_docs = ci_gate.verdict(
        n_docs,
        required=["changes", "dast"],
        skippable=["dast"],
        classifier="changes",
        area_skippable=["dast:dast"],
    )
    assert problems_docs == []
    assert any("docs only" in note for note in notes_docs)


def test_area_skip_unset_or_blank_env_is_backward_compatible():
    plain = {"a": {"result": "success", "outputs": {}}, "b": {"result": "success", "outputs": {}}}
    for env_val in ("", "   \n\t  "):
        done = run_gate(plain, GATE_AREA_SKIPPABLE=env_val)
        assert done.returncode == 0
    skipped = {"a": {"result": "success", "outputs": {}}, "b": {"result": "skipped", "outputs": {}}}
    assert run_gate(skipped, GATE_AREA_SKIPPABLE="").returncode == 1


def test_area_skip_subprocess_end_to_end_and_workflow_command_escaping():
    n_ok = area_needs(
        outputs={"docs-only": "false", "tofu": "false", "arduino": "true"},
        **{"fixture-tofu": "skipped", "fixture-arduino": "success"},
    )
    ok = run_gate(
        n_ok,
        GATE_REQUIRED="changes fixture-tofu fixture-arduino",
        GATE_CLASSIFIER="changes",
        GATE_AREA_SKIPPABLE="  fixture-tofu:tofu\n\tfixture-arduino:arduino  ",
    )
    assert ok.returncode == 0
    assert "::notice title=ci-gate::fixture-tofu: skipped on purpose (area tofu unchanged)" in ok.stdout

    # Changed area skipped -> fails closed.
    n_bad = area_needs(outputs={"tofu": "true"}, **{"fixture-tofu": "skipped"})
    bad = run_gate(n_bad, GATE_CLASSIFIER="changes", GATE_AREA_SKIPPABLE="fixture-tofu:tofu")
    assert bad.returncode == 1 and "::error title=ci-gate::" in bad.stdout and "fixture-tofu: skipped" in bad.stdout

    # Exotic whitespace in GATE_AREA_SKIPPABLE fails closed.
    for exotic in ("\x0b", "\u00a0", "fixture-tofu:tofu\x0bfixture-arduino:arduino"):
        res = run_gate(n_ok, GATE_CLASSIFIER="changes", GATE_AREA_SKIPPABLE=exotic)
        assert res.returncode == 1 and "::error title=ci-gate::" in res.stdout

    # Malformed token with workflow-command injection payload cannot break out onto its own command line.
    inj = run_gate(
        n_ok,
        GATE_CLASSIFIER="changes",
        GATE_AREA_SKIPPABLE="bad\n::add-mask::secret",
    )
    assert inj.returncode == 1
    assert not any(line.startswith("::add-mask::") for line in inj.stdout.splitlines())


def test_ci_gate_action_wires_optional_area_skippable_jobs_input_via_env():
    doc = load(REPO / ".github" / "actions" / "ci-gate" / "action.yml")
    spec = doc["inputs"]["area-skippable-jobs"]
    assert spec["required"] is False and spec["default"] == ""
    assert "${{" not in spec["description"]
    (step,) = doc["runs"]["steps"]
    assert step["env"]["GATE_AREA_SKIPPABLE"] == "${{ inputs.area-skippable-jobs }}"
    assert "${{" not in step["run"]


def test_classifier_cannot_skip_itself_via_fork_skippable_or_excuse_docs_only_when_skipped():
    # Regression for R1: classifier skipped with docs-only="true" and named in fork_skippable
    # on a fork PR must fail closed for both the classifier and the dependent skipped job.
    n = area_needs(classifier_result="skipped", outputs={"docs-only": "true", "tofu": "false"}, build="skipped")
    problems, notes = ci_gate.verdict(
        n,
        required=["changes", "build"],
        skippable=["build"],
        classifier="changes",
        fork_skippable=["changes"],
        fork_pr=True,
    )
    assert any("cannot skip itself" in p for p in problems)
    assert "changes: skipped" in problems
    assert "build: skipped" in problems
    assert notes == []

    # Same overlap with area_skippable instead of docs-only skippable also fails closed.
    problems_area, notes_area = ci_gate.verdict(
        n,
        required=["changes", "build"],
        skippable=[],
        classifier="changes",
        fork_skippable=["changes"],
        fork_pr=True,
        area_skippable=["build:tofu"],
    )
    assert any("cannot skip itself" in p for p in problems_area)
    assert "changes: skipped" in problems_area
    assert "build: skipped" in problems_area
    assert notes_area == []

    # Naming the classifier in fork_skippable fails closed even if all other jobs succeeded.
    n_ok = area_needs(classifier_result="skipped", outputs={}, build="success")
    problems_fork_only, notes_fork_only = ci_gate.verdict(
        n_ok,
        required=["changes", "build"],
        skippable=[],
        classifier="changes",
        fork_skippable=["changes"],
        fork_pr=True,
    )
    assert any("cannot skip itself" in p for p in problems_fork_only)
    assert "changes: skipped" in problems_fork_only
    assert notes_fork_only == []

    # Case-folded classifier in fork_skippable also fails closed even on a non-fork PR.
    n_non_fork = area_needs(classifier_result="success", outputs={"docs-only": "true"}, build="skipped")
    problems_case, notes_case = ci_gate.verdict(
        n_non_fork,
        required=["changes", "build"],
        skippable=["build"],
        classifier="changes",
        fork_skippable=["Changes"],
        fork_pr=False,
    )
    assert any("cannot skip itself" in p for p in problems_case)
    assert "build: skipped" in problems_case
    assert notes_case == []
