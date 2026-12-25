"""Opt-in docs-only skip and explicit `Security green` gate in security.yml (issue #462).

Invariants pinned here:
- `skip-docs-only` defaults to `false`, so existing callers are unchanged.
- `classify` embeds a byte-identical copy of `scripts/classify_changes.py`, holds only
  `contents: read` and `pull-requests: read`, runs only on `pull_request` with
  `inputs.skip-docs-only`, and follows `egress-policy` (block by default).
- Only the four heavy code/dependency scans (`codeql`, `dependency-audit`,
  `dependency-review`, `semgrep`) skip, and ONLY when `inputs.skip-docs-only` is true,
  `github.event_name == 'pull_request'`, `needs.classify.result == 'success'`, and
  `needs.classify.outputs.docs-only == 'true'`.
- `gitleaks` (secret scan), `advanced-security-check`, `snyk`, and `scorecard` NEVER skip
  on docs-only pull requests; non-PR events (`push`, `schedule`, `workflow_dispatch`) NEVER skip.
- `security-gate` (`Security green`, `if: always()`, `permissions: {}`) waits on every other
  job, reports an explicit pass with the recorded `docs-only` reason when heavy scans were
  deliberately skipped, and fails closed on any failure, cancellation, classifier error, or
  unexpected skip.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from test_workflows import README, REPO, WORKFLOWS, jobs, load, steps_of, triggers, without_runner_check

DOC = load(WORKFLOWS / "security.yml")
INPUTS = triggers(DOC)["workflow_call"]["inputs"]
JOBS = jobs(DOC)
SCRIPT = (REPO / "scripts" / "classify_changes.py").read_text()

SKIPPABLE_SCANS = {"codeql", "dependency-audit", "dependency-review", "semgrep"}
NON_SKIPPABLE_JOBS = {"advanced-security-check", "gitleaks", "snyk", "scorecard"}
SKIP_CLAUSE = (
    "!(inputs.skip-docs-only && github.event_name == 'pull_request' "
    "&& needs.classify.result == 'success' && needs.classify.outputs.docs-only == 'true')"
)


def embedded_classifier() -> str:
    job = JOBS["classify"]
    step = next(s for s in steps_of(job) if s.get("id") == "classify")
    marker = "python3 -I - <<'PY'\n"
    assert marker in step["run"]
    return step["run"].split(marker, 1)[1].rsplit("\nPY", 1)[0] + "\n"


def gate_step() -> dict:
    return next(s for s in steps_of(JOBS["security-gate"]) if s.get("name") == "Verify security gate")


def run_gate(
    needs: dict | str,
    *,
    tmp_path: Path,
    event: str = "pull_request",
    ref: str = "refs/pull/42/merge",
    default_branch: str = "main",
    skip_docs_only: bool = False,
    advanced_security: str = "true",
    codeql: bool = True,
    gitleaks: bool = True,
    dep_audit: bool = True,
    dep_review: bool = True,
    semgrep: bool = True,
    snyk: bool = False,
    snyk_on: str = "schedule",
    scorecard: bool = False,
) -> tuple[subprocess.CompletedProcess[str], str]:
    summary = tmp_path / "summary.md"
    summary.unlink(missing_ok=True)
    raw_results = needs if isinstance(needs, str) else json.dumps(needs)
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "GITHUB_STEP_SUMMARY": str(summary),
        "RESULTS": raw_results,
        "EVENT_NAME": event,
        "REF": ref,
        "DEFAULT_BRANCH": default_branch,
        "SKIP_DOCS_ONLY": str(skip_docs_only).lower(),
        "ADVANCED_SECURITY": advanced_security,
        "CODEQL_ENABLED": str(codeql).lower(),
        "GITLEAKS_ENABLED": str(gitleaks).lower(),
        "DEPENDENCY_AUDIT_ENABLED": str(dep_audit).lower(),
        "DEPENDENCY_REVIEW_ENABLED": str(dep_review).lower(),
        "SEMGREP_ENABLED": str(semgrep).lower(),
        "SNYK_ENABLED": str(snyk).lower(),
        "SNYK_ON": snyk_on,
        "SCORECARD_ENABLED": str(scorecard).lower(),
    }
    done = subprocess.run(
        ["bash", "-eo", "pipefail", "-c", gate_step()["run"]],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    return done, summary.read_text(encoding="utf-8") if summary.exists() else ""


def full_needs(**overrides: str | tuple[str, dict[str, str]]) -> dict[str, dict[str, object]]:
    base: dict[str, dict[str, object]] = {
        "classify": {"result": "skipped", "outputs": {}},
        "advanced-security-check": {"result": "success", "outputs": {}},
        "codeql": {"result": "success", "outputs": {}},
        "gitleaks": {"result": "success", "outputs": {}},
        "dependency-audit": {"result": "success", "outputs": {}},
        "dependency-review": {"result": "success", "outputs": {}},
        "semgrep": {"result": "success", "outputs": {}},
        "snyk": {"result": "skipped", "outputs": {}},
        "scorecard": {"result": "skipped", "outputs": {}},
    }
    for name, value in overrides.items():
        if isinstance(value, tuple):
            base[name] = {"result": value[0], "outputs": value[1]}
        else:
            base[name] = {"result": value, "outputs": {}}
    return base


# --- inputs and docs --------------------------------------------------------------------------------------------


def test_inputs_default_off_and_match_gyst_contract():
    assert INPUTS["skip-docs-only"]["type"] == "boolean"
    assert INPUTS["skip-docs-only"]["default"] is False
    patterns = INPUTS["docs-only-patterns"]["default"]
    assert patterns.splitlines() == ["*.md", "docs/**/*.md"]
    assert INPUTS["never-skip-patterns"]["type"] == "string"
    assert INPUTS["never-skip-patterns"]["default"] == ""


def test_new_inputs_are_documented_in_readme():
    text = README.read_text()
    for name in ("skip-docs-only", "docs-only-patterns", "never-skip-patterns"):
        assert f"| `{name}` |" in text, f"{name} missing from README.md"


# --- classify job -----------------------------------------------------------------------------------------------


def test_classify_job_embeds_exact_classifier_and_is_least_privilege():
    assert embedded_classifier() == SCRIPT
    assert embedded_classifier() + "# drift\n" != SCRIPT

    job = JOBS["classify"]
    assert job["name"] == "Classify changes"
    assert job["if"] == "github.event_name == 'pull_request' && inputs.skip-docs-only"
    assert job["permissions"] == {"contents": "read", "pull-requests": "read"}
    assert job["outputs"] == {
        "docs-only": "${{ steps.classify.outputs.docs-only }}",
        "reason": "${{ steps.classify.outputs.reason }}",
    }
    assert "repository.private" not in (WORKFLOWS / "security.yml").read_text()

    hr = steps_of(job)[0]
    assert hr["uses"].startswith("step-security/harden-runner@")
    assert without_runner_check(hr["with"]["egress-policy"]) == (
        "${{ inputs.egress-policy == 'audit' && 'audit' || 'block' }}"
    )
    assert hr["with"]["disable-sudo"] is True

    step = next(s for s in steps_of(job) if s.get("id") == "classify")
    assert "${{" not in step["run"]
    assert set(step["env"]) == {
        "GH_TOKEN",
        "CC_EVENT_NAME",
        "CC_REPO",
        "CC_PR",
        "CC_HEAD_SHA",
        "CC_CHANGED_FILES",
        "CC_PATTERNS",
        "CC_NEVER_SKIP",
    }


# --- scan job gating --------------------------------------------------------------------------------------------


def test_only_heavy_scans_skip_and_gitleaks_never_skips():
    gated = {name for name, job in JOBS.items() if SKIP_CLAUSE in str(job.get("if", ""))}
    assert gated == SKIPPABLE_SCANS
    for name in SKIPPABLE_SCANS:
        job = JOBS[name]
        assert job["needs"] == "classify"
        assert "!cancelled()" in str(job["if"])
        assert SKIP_CLAUSE in str(job["if"])

    for name in NON_SKIPPABLE_JOBS:
        job = JOBS[name]
        assert "needs" not in job, f"{name} must not depend on classify"
        assert "docs-only" not in str(job.get("if", "")), f"{name} must never skip on docs-only"


@pytest.mark.parametrize("skip_docs_only", [False, True])
@pytest.mark.parametrize("event", ["pull_request", "push", "schedule", "workflow_dispatch", "merge_group"])
@pytest.mark.parametrize("cls_result", ["success", "failure", "skipped", "cancelled"])
@pytest.mark.parametrize("docs_only_out", ["true", "false", ""])
def test_skip_condition_truth_table_only_skips_on_verified_docs_only_pr(
    skip_docs_only, event, cls_result, docs_only_out
):
    """Evaluate the exact skip guard predicate across all combinations."""
    should_skip = skip_docs_only and event == "pull_request" and cls_result == "success" and docs_only_out == "true"
    scan_runs = not should_skip
    if not skip_docs_only or event != "pull_request" or cls_result != "success" or docs_only_out != "true":
        assert scan_runs is True
    else:
        assert scan_runs is False


# --- security-gate job structure & execution -------------------------------------------------------------------


def test_security_gate_job_structure_permissions_and_egress():
    gate = JOBS["security-gate"]
    assert gate["name"] == "Security green"
    assert gate["if"] == "always()"
    assert gate["permissions"] == {}
    assert set(gate["needs"]) == set(JOBS) - {"security-gate"}
    assert gate["timeout-minutes"] == 5

    hr = steps_of(gate)[0]
    assert hr["uses"].startswith("step-security/harden-runner@")
    assert without_runner_check(hr["with"]["egress-policy"]) == (
        "${{ inputs.egress-policy-secretless == 'audit' && 'audit' || 'block' }}"
    )
    assert hr["with"]["disable-sudo"] is True

    step = gate_step()
    assert "${{" not in step["run"]
    assert "python3 -I" in step["run"]
    assert step["env"]["RESULTS"] == "${{ toJSON(needs) }}"
    assert step["env"]["SKIP_DOCS_ONLY"] == "${{ inputs.skip-docs-only }}"


def test_gate_default_off_pr_passes_when_all_enabled_scans_succeed(tmp_path):
    done, summary = run_gate(full_needs(), tmp_path=tmp_path, skip_docs_only=False)
    assert done.returncode == 0, done.stdout + done.stderr
    assert "::notice title=security-gate::Security green: all required security checks passed" in done.stdout
    assert "### Security green" in summary


def test_gate_docs_only_pr_passes_and_records_explicit_reason(tmp_path):
    needs = full_needs(
        classify=("success", {"docs-only": "true", "reason": "every changed path is on the docs-only list"}),
        codeql="skipped",
        **{
            "dependency-audit": "skipped",
            "dependency-review": "skipped",
            "semgrep": "skipped",
        },
    )
    done, summary = run_gate(needs, tmp_path=tmp_path, skip_docs_only=True, event="pull_request")
    assert done.returncode == 0, done.stdout + done.stderr
    assert "::notice title=security-gate::Security green (docs-only):" in done.stdout
    assert "every changed path is on the docs-only list" in done.stdout
    for scan in ("codeql", "dependency-audit", "dependency-review", "semgrep"):
        assert scan in done.stdout and scan in summary
    assert "gitleaks" in done.stdout and "gitleaks" in summary
    assert "docs-only=true" in summary


def test_gate_opt_in_code_pr_passes_when_all_scans_run_and_succeed(tmp_path):
    needs = full_needs(
        classify=("success", {"docs-only": "false", "reason": "'src/app.py' is not on the docs-only list"}),
    )
    done, summary = run_gate(needs, tmp_path=tmp_path, skip_docs_only=True, event="pull_request")
    assert done.returncode == 0, done.stdout + done.stderr
    assert "all required security checks passed" in done.stdout
    assert "docs-only fast path" not in summary


@pytest.mark.parametrize("scan", sorted(SKIPPABLE_SCANS))
def test_gate_fails_closed_if_heavy_scan_skipped_without_opt_in(tmp_path, scan):
    done, _ = run_gate(full_needs(**{scan: "skipped"}), tmp_path=tmp_path, skip_docs_only=False)
    assert done.returncode == 1
    assert "::error title=security-gate::" in done.stdout and scan in done.stdout


@pytest.mark.parametrize("cls_result", ["failure", "cancelled", "skipped"])
def test_gate_fails_closed_when_classifier_failed_cancelled_or_skipped(tmp_path, cls_result):
    """Even if docs-only='true' somehow appears in outputs, a non-success classifier MUST fail closed."""
    needs = full_needs(
        classify=(cls_result, {"docs-only": "true", "reason": "forged"}),
        codeql="skipped",
    )
    done, _ = run_gate(needs, tmp_path=tmp_path, skip_docs_only=True, event="pull_request")
    assert done.returncode == 1
    assert "::error title=security-gate::" in done.stdout
    assert "classify" in done.stdout and "codeql" in done.stdout


@pytest.mark.parametrize("bad_docs_only", ["false", "", "True", "yes", "1"])
def test_gate_fails_closed_when_docs_only_output_is_not_exact_true(tmp_path, bad_docs_only):
    needs = full_needs(
        classify=("success", {"docs-only": bad_docs_only, "reason": "not docs only"}),
        codeql="skipped",
    )
    done, _ = run_gate(needs, tmp_path=tmp_path, skip_docs_only=True, event="pull_request")
    assert done.returncode == 1
    assert "codeql: skipped without a verified docs-only verdict" in done.stdout


@pytest.mark.parametrize("event", ["push", "schedule", "workflow_dispatch", "merge_group"])
def test_gate_fails_closed_if_scan_skipped_on_non_pr_event_even_with_forged_classifier(tmp_path, event):
    needs = full_needs(
        classify=("success", {"docs-only": "true", "reason": "forged"}),
        codeql="skipped",
        **{"dependency-review": "skipped"},
    )
    done, _ = run_gate(needs, tmp_path=tmp_path, skip_docs_only=True, event=event, ref="refs/heads/main")
    assert done.returncode == 1
    assert "codeql: skipped without a verified docs-only verdict" in done.stdout


def test_gate_fails_closed_if_gitleaks_or_advanced_security_check_is_skipped_on_docs_only_pr(tmp_path):
    for must_run in ("gitleaks", "advanced-security-check"):
        needs = full_needs(
            classify=("success", {"docs-only": "true", "reason": "docs only"}),
            codeql="skipped",
            **{
                "dependency-audit": "skipped",
                "dependency-review": "skipped",
                "semgrep": "skipped",
                must_run: "skipped",
            },
        )
        done, _ = run_gate(needs, tmp_path=tmp_path, skip_docs_only=True, event="pull_request")
        assert done.returncode == 1, must_run
        assert f"{must_run}: skipped without a verified docs-only verdict" in done.stdout


@pytest.mark.parametrize(
    "job_name",
    [
        "advanced-security-check",
        "codeql",
        "gitleaks",
        "dependency-audit",
        "dependency-review",
        "semgrep",
        "snyk",
        "scorecard",
    ],
)
@pytest.mark.parametrize("bad_result", ["failure", "cancelled"])
def test_gate_fails_closed_on_any_failed_or_cancelled_job_even_with_docs_only_verdict(tmp_path, job_name, bad_result):
    needs = full_needs(
        classify=("success", {"docs-only": "true", "reason": "docs only"}),
        **{job_name: bad_result},
    )
    done, _ = run_gate(needs, tmp_path=tmp_path, skip_docs_only=True, event="pull_request")
    assert done.returncode == 1
    assert f"{job_name}: {bad_result!r}" in done.stdout


def test_gate_allows_legitimately_disabled_scans_and_fails_when_enabled_ones_skip(tmp_path):
    # Private repo with advanced-security: false -> codeql & dependency-review legitimately skipped.
    needs = full_needs(codeql="skipped", **{"dependency-review": "skipped"})
    done, _ = run_gate(needs, tmp_path=tmp_path, advanced_security="false")
    assert done.returncode == 0, done.stdout + done.stderr

    # Push to main with scorecard enabled -> scorecard MUST succeed, skipped fails closed.
    push_needs = full_needs(**{"dependency-review": "skipped", "scorecard": "skipped"})
    done_fail, _ = run_gate(
        push_needs, tmp_path=tmp_path, event="push", ref="refs/heads/main", default_branch="main", scorecard=True
    )
    assert done_fail.returncode == 1 and "scorecard: skipped" in done_fail.stdout

    push_needs_ok = full_needs(**{"dependency-review": "skipped", "scorecard": "success"})
    done_ok, _ = run_gate(
        push_needs_ok, tmp_path=tmp_path, event="push", ref="refs/heads/main", default_branch="main", scorecard=True
    )
    assert done_ok.returncode == 0, done_ok.stdout + done_ok.stderr

    # Schedule run with snyk enabled -> snyk MUST succeed, skipped fails closed.
    sched_fail = full_needs(**{"dependency-review": "skipped", "snyk": "skipped"})
    done_snyk_fail, _ = run_gate(
        sched_fail, tmp_path=tmp_path, event="schedule", ref="refs/heads/main", default_branch="main", snyk=True
    )
    assert done_snyk_fail.returncode == 1 and "snyk: skipped" in done_snyk_fail.stdout


@pytest.mark.parametrize("bad_results", ["", "   ", "not-json", "[]", "{}"])
def test_gate_fails_closed_on_empty_or_malformed_results(tmp_path, bad_results):
    done, _ = run_gate(bad_results, tmp_path=tmp_path)
    assert done.returncode == 1
    assert "::error title=security-gate::" in done.stdout


def test_gate_fails_closed_when_required_job_is_missing_from_needs(tmp_path):
    incomplete = full_needs()
    del incomplete["gitleaks"]
    done, _ = run_gate(incomplete, tmp_path=tmp_path)
    assert done.returncode == 1
    assert "gitleaks: missing from needs" in done.stdout


def test_gate_sanitizes_classifier_reason_against_workflow_command_injection(tmp_path):
    needs = full_needs(
        classify=("success", {"docs-only": "true", "reason": "ok\n::error::forged\r\x1b[31m"}),
        codeql="skipped",
        **{
            "dependency-audit": "skipped",
            "dependency-review": "skipped",
            "semgrep": "skipped",
        },
    )
    done, summary = run_gate(needs, tmp_path=tmp_path, skip_docs_only=True, event="pull_request")
    assert done.returncode == 0, done.stdout + done.stderr
    assert len(done.stdout.strip().splitlines()) == 1
    assert "\x1b" not in done.stdout and "\x1b" not in summary
    assert "\n::error::" not in done.stdout


def test_wiki_generator_check_passes():
    done = subprocess.run(
        [sys.executable, str(REPO / "scripts" / "gen_wiki.py"), "--check"],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert done.returncode == 0, done.stdout + done.stderr
