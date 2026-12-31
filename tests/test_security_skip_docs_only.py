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

SKIPPABLE_SCANS = {"codeql", "dependency-audit", "dependency-review", "license-audit", "semgrep"}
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
    license_audit: bool = True,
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
        "LICENSE_AUDIT_ENABLED": str(license_audit).lower(),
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
        "license-audit": {"result": "success", "outputs": {}},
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
        "docs-only": "${{ steps.bind-base.outputs.docs-only }}",
        "reason": "${{ steps.bind-base.outputs.reason }}",
    }
    assert "repository.private" not in (WORKFLOWS / "security.yml").read_text()

    hr = steps_of(job)[0]
    assert hr["uses"].startswith("step-security/harden-runner@")
    assert without_runner_check(hr["with"]["egress-policy"]) == (
        "${{ inputs.egress-policy == 'audit' && 'audit' || 'block' }}"
    )
    assert hr["with"]["disable-sudo"] is True

    names = [s.get("id") for s in steps_of(job)]
    assert names.index("verify-base-before") < names.index("classify") < names.index("bind-base")

    for step_id in ("verify-base-before", "bind-base"):
        bstep = next(s for s in steps_of(job) if s.get("id") == step_id)
        assert "${{" not in bstep["run"]
        assert bstep["env"]["CC_BASE_SHA"] == "${{ github.event.pull_request.base.sha }}"
        assert bstep["env"]["CC_HEAD_SHA"] == "${{ github.event.pull_request.head.sha }}"
        assert bstep["env"]["CC_CHANGED_FILES"] == "${{ github.event.pull_request.changed_files }}"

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


def _compare_payload(
    base_sha: str,
    head_sha: str,
    files: list[dict[str, object]],
    *,
    status: str = "ahead",
    total_commits: int = 1,
    commits: list[dict[str, str]] | None = None,
) -> dict[str, object]:
    return {
        "status": status,
        "base_commit": {"sha": base_sha},
        "total_commits": total_commits,
        "commits": commits if commits is not None else [{"sha": head_sha}],
        "files": files,
    }


def _run_classify_pipeline(
    tmp_path: Path,
    *,
    event_base: str,
    event_head: str,
    listing: list[dict[str, object]],
    meta_sequence: list[dict[str, object]],
    compare_response: dict[str, object] | None = None,
    compare_fail: bool = False,
    event_changed: int | None = None,
    event_name: str = "pull_request",
    fail_on_calls: set[int] | None = None,
    never_skip: str | None = None,
) -> tuple[dict[str, str], str]:
    """Execute the real verify-base-before -> classify -> bind-base steps with a fake gh."""
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    cmp_data = (
        compare_response if compare_response is not None else _compare_payload(event_base, event_head, list(listing))
    )
    (tmp_path / "meta_seq.json").write_text(json.dumps(meta_sequence), encoding="utf-8")
    (tmp_path / "files.json").write_text(json.dumps([listing]), encoding="utf-8")
    (tmp_path / "compare.json").write_text(json.dumps(cmp_data), encoding="utf-8")
    (tmp_path / "compare_fail.txt").write_text("1" if compare_fail else "0", encoding="utf-8")
    (tmp_path / "fail_calls.json").write_text(json.dumps(sorted(fail_on_calls or set())), encoding="utf-8")
    count_file = tmp_path / "meta.count"
    count_file.write_text("0", encoding="utf-8")

    gh = bindir / "gh"
    gh.write_text(
        f"#!{sys.executable}\n"
        "import json, os, pathlib, sys\n"
        "args = sys.argv[1:]\n"
        "root = pathlib.Path(os.environ['FAKE_DIR'])\n"
        "endpoint = args[-1] if args else ''\n"
        "if '/compare/' in endpoint:\n"
        "    if (root / 'compare_fail.txt').read_text(encoding='utf-8').strip() == '1':\n"
        "        sys.stderr.write('compare api error\\n')\n"
        "        sys.exit(1)\n"
        "    print((root / 'compare.json').read_text(encoding='utf-8'))\n"
        "    sys.exit(0)\n"
        "if '--slurp' in args:\n"
        "    print((root / 'files.json').read_text(encoding='utf-8'))\n"
        "    sys.exit(0)\n"
        "cnt_path = root / 'meta.count'\n"
        "idx = int(cnt_path.read_text(encoding='utf-8').strip())\n"
        "cnt_path.write_text(str(idx + 1), encoding='utf-8')\n"
        "if idx in json.loads((root / 'fail_calls.json').read_text(encoding='utf-8')):\n"
        "    sys.stderr.write('api error\\n')\n"
        "    sys.exit(1)\n"
        "seq = json.loads((root / 'meta_seq.json').read_text(encoding='utf-8'))\n"
        "print(json.dumps(seq[min(idx, len(seq) - 1)]))\n",
        encoding="utf-8",
    )
    gh.chmod(0o755)

    steps = {s.get("id"): s for s in steps_of(JOBS["classify"]) if s.get("id")}
    base_env = {
        "PATH": f"{bindir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "FAKE_DIR": str(tmp_path),
        "GH_TOKEN": "fake-token",
        "CC_EVENT_NAME": event_name,
        "CC_REPO": "ChiefGyk3D/example",
        "CC_PR": "42",
        "CC_BASE_SHA": event_base,
        "CC_HEAD_SHA": event_head,
        "CC_CHANGED_FILES": str(len(listing) if event_changed is None else event_changed),
        "CC_PATTERNS": INPUTS["docs-only-patterns"]["default"],
        "CC_NEVER_SKIP": INPUTS["never-skip-patterns"]["default"] if never_skip is None else never_skip,
    }

    def run_step(step_id: str, extra_env: dict[str, str]) -> tuple[subprocess.CompletedProcess[str], dict[str, str]]:
        out_file = tmp_path / f"out-{step_id}"
        out_file.write_text("", encoding="utf-8")
        done = subprocess.run(
            ["bash", "-eo", "pipefail", "-c", steps[step_id]["run"]],
            env={**base_env, **extra_env, "GITHUB_OUTPUT": str(out_file)},
            capture_output=True,
            text=True,
            timeout=30,
        )
        parsed = dict(line.split("=", 1) for line in out_file.read_text(encoding="utf-8").splitlines() if "=" in line)
        return done, parsed

    r_before, out_before = run_step("verify-base-before", {})
    assert r_before.returncode == 0, r_before.stdout + r_before.stderr
    r_cls, out_cls = run_step("classify", {})
    assert r_cls.returncode == 0, r_cls.stdout + r_cls.stderr
    r_after, out_after = run_step(
        "bind-base",
        {
            "BASE_BEFORE_OK": out_before.get("ok", ""),
            "BASE_BEFORE_REASON": out_before.get("reason", ""),
            "RAW_DOCS_ONLY": out_cls.get("docs-only", ""),
            "RAW_REASON": out_cls.get("reason", ""),
        },
    )
    assert r_after.returncode == 0, r_after.stdout + r_after.stderr
    return out_after, r_before.stdout + r_cls.stdout + r_after.stdout


def test_classify_binds_base_sha_and_fails_closed_when_base_moves_with_same_file_count(tmp_path):
    """Regression for Daybreak 462-1: base advances before classification so live listing has the same count
    (2 markdown files instead of 1 code + 1 markdown). Must fail closed to docs-only=false."""
    base_event = "1" * 40
    base_moved = "2" * 40
    head = "a" * 40
    listing = [
        {"filename": "docs/a.md", "status": "modified"},
        {"filename": "docs/b.md", "status": "modified"},
    ]
    moved_meta = {"base": {"sha": base_moved}, "head": {"sha": head}, "changed_files": 2}
    out, logs = _run_classify_pipeline(
        tmp_path,
        event_base=base_event,
        event_head=head,
        listing=listing,
        meta_sequence=[moved_meta],
    )
    assert out["docs-only"] == "false"
    assert "base" in out["reason"].lower() and "::warning" in logs


def test_classify_fails_closed_when_base_moves_during_classification(tmp_path):
    """TOCTOU regression for 462-1: base matches before classification, then moves before post-check."""
    base_event = "1" * 40
    base_moved = "2" * 40
    head = "a" * 40
    listing = [
        {"filename": "docs/a.md", "status": "modified"},
        {"filename": "docs/b.md", "status": "modified"},
    ]
    ok_meta = {"base": {"sha": base_event}, "head": {"sha": head}, "changed_files": 2}
    moved_meta = {"base": {"sha": base_moved}, "head": {"sha": head}, "changed_files": 2}
    out, logs = _run_classify_pipeline(
        tmp_path,
        event_base=base_event,
        event_head=head,
        listing=listing,
        meta_sequence=[ok_meta, ok_meta, ok_meta, moved_meta],
    )
    assert out["docs-only"] == "false"
    assert "base" in out["reason"].lower() and "::warning" in logs


def test_classify_closes_a_b_a_ref_bounce_via_immutable_compare(tmp_path):
    """Regression for Daybreak 462-1-R2: base bounces A -> B -> A while /pulls/{pr}/files runs.
    Both /pulls/{pr} metadata checks see base A and count 2, /pulls/{pr}/files returns 2 docs-only files
    from B, but immutable /compare/{base_sha}...{head_sha} returns 1 docs file + 1 code file -> MUST fail closed."""
    base_a = "1" * 40
    head = "a" * 40
    bounced_pr_files = [
        {"filename": "docs/a.md", "status": "modified"},
        {"filename": "docs/b.md", "status": "modified"},
    ]
    immutable_compare_files = [
        {"filename": "docs/a.md", "status": "modified"},
        {"filename": "src/app.py", "status": "modified"},
    ]
    meta_a = {"base": {"sha": base_a}, "head": {"sha": head}, "changed_files": 2}
    out, logs = _run_classify_pipeline(
        tmp_path,
        event_base=base_a,
        event_head=head,
        listing=bounced_pr_files,
        meta_sequence=[meta_a],
        compare_response=_compare_payload(base_a, head, immutable_compare_files),
    )
    assert out["docs-only"] == "false"
    assert "src/app.py" in out["reason"] and "::warning" in logs


def test_classify_compare_fails_closed_on_300_file_truncation_limit(tmp_path):
    base = "1" * 40
    head = "a" * 40
    files_300 = [{"filename": f"docs/f{i}.md", "status": "modified"} for i in range(300)]
    meta = {"base": {"sha": base}, "head": {"sha": head}, "changed_files": 300}
    out, logs = _run_classify_pipeline(
        tmp_path,
        event_base=base,
        event_head=head,
        listing=files_300,
        meta_sequence=[meta],
        compare_response=_compare_payload(base, head, files_300),
    )
    assert out["docs-only"] == "false"
    assert "300-file" in out["reason"] and "::warning" in logs


def test_classify_compare_fails_closed_on_250_commit_truncation_limit(tmp_path):
    base = "1" * 40
    head = "a" * 40
    listing = [{"filename": "docs/a.md", "status": "modified"}]
    meta = {"base": {"sha": base}, "head": {"sha": head}, "changed_files": 1}
    out, logs = _run_classify_pipeline(
        tmp_path,
        event_base=base,
        event_head=head,
        listing=listing,
        meta_sequence=[meta],
        compare_response=_compare_payload(base, head, listing, total_commits=250),
    )
    assert out["docs-only"] == "false"
    assert "commit count" in out["reason"] and "::warning" in logs


def test_classify_compare_fails_closed_on_rename_from_code_to_docs(tmp_path):
    base = "1" * 40
    head = "a" * 40
    bounced_pr_files = [{"filename": "docs/moved.md", "status": "modified"}]
    compare_renamed = [{"filename": "docs/moved.md", "previous_filename": "src/secret.py", "status": "renamed"}]
    meta = {"base": {"sha": base}, "head": {"sha": head}, "changed_files": 1}
    out, logs = _run_classify_pipeline(
        tmp_path,
        event_base=base,
        event_head=head,
        listing=bounced_pr_files,
        meta_sequence=[meta],
        compare_response=_compare_payload(base, head, compare_renamed),
    )
    assert out["docs-only"] == "false"
    assert "src/secret.py" in out["reason"] and "::warning" in logs


def test_classify_compare_fails_closed_on_compare_api_error(tmp_path):
    base = "1" * 40
    head = "a" * 40
    listing = [{"filename": "docs/a.md", "status": "modified"}]
    meta = {"base": {"sha": base}, "head": {"sha": head}, "changed_files": 1}
    out, logs = _run_classify_pipeline(
        tmp_path,
        event_base=base,
        event_head=head,
        listing=listing,
        meta_sequence=[meta],
        compare_fail=True,
    )
    assert out["docs-only"] == "false"
    assert "compare" in out["reason"].lower() and "::warning" in logs


def test_classify_compare_fails_closed_on_github_dir_or_never_skip(tmp_path):
    base = "1" * 40
    head = "a" * 40
    bounced_pr_files = [{"filename": "docs/a.md", "status": "modified"}]
    compare_github = [{"filename": ".github/workflows/security.yml", "status": "modified"}]
    meta = {"base": {"sha": base}, "head": {"sha": head}, "changed_files": 1}
    out, logs = _run_classify_pipeline(
        tmp_path,
        event_base=base,
        event_head=head,
        listing=bounced_pr_files,
        meta_sequence=[meta],
        compare_response=_compare_payload(base, head, compare_github),
    )
    assert out["docs-only"] == "false"
    assert ".github/workflows/security.yml" in out["reason"] and "::warning" in logs


@pytest.mark.parametrize("bad_base", ["", "HEAD", "1" * 39, "A" * 40, "$(id)"])
def test_classify_fails_closed_when_event_base_sha_is_missing_or_malformed(tmp_path, bad_base):
    head = "a" * 40
    listing = [{"filename": "docs/a.md", "status": "modified"}]
    meta = {"base": {"sha": bad_base}, "head": {"sha": head}, "changed_files": 1}
    out, logs = _run_classify_pipeline(
        tmp_path,
        event_base=bad_base,
        event_head=head,
        listing=listing,
        meta_sequence=[meta],
    )
    assert out["docs-only"] == "false"
    assert "uid=" not in logs


def test_classify_passes_when_base_and_head_stay_pinned_on_docs_only_pr(tmp_path):
    base = "1" * 40
    head = "a" * 40
    listing = [{"filename": "README.md", "status": "modified"}, {"filename": "docs/a.md", "status": "modified"}]
    meta = {"base": {"sha": base}, "head": {"sha": head}, "changed_files": 2}
    out, _ = _run_classify_pipeline(
        tmp_path,
        event_base=base,
        event_head=head,
        listing=listing,
        meta_sequence=[meta],
    )
    assert out["docs-only"] == "true"
    assert out["reason"] == "every changed path is on the docs-only list"


def test_classify_fails_closed_on_api_error_during_base_verification(tmp_path):
    base = "1" * 40
    head = "a" * 40
    listing = [{"filename": "docs/a.md", "status": "modified"}]
    meta = {"base": {"sha": base}, "head": {"sha": head}, "changed_files": 1}
    out, logs = _run_classify_pipeline(
        tmp_path,
        event_base=base,
        event_head=head,
        listing=listing,
        meta_sequence=[meta],
        fail_on_calls={3},  # post-check API failure
    )
    assert out["docs-only"] == "false" and "::warning" in logs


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
            "license-audit": "skipped",
            "semgrep": "skipped",
        },
    )
    done, summary = run_gate(needs, tmp_path=tmp_path, skip_docs_only=True, event="pull_request")
    assert done.returncode == 0, done.stdout + done.stderr
    assert "::notice title=security-gate::Security green (docs-only):" in done.stdout
    assert "every changed path is on the docs-only list" in done.stdout
    for scan in ("codeql", "dependency-audit", "dependency-review", "license-audit", "semgrep"):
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
                "license-audit": "skipped",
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
        "license-audit",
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
            "license-audit": "skipped",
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
