"""Caller-workflow lint checks in scripts/audit_baseline.py (issue #251).

Covers both fail-closed structural rules enforced by `workflow_findings` and `check_workflows`:
1. No untrusted steps before the SAFO Action (`ChiefGyk3D/scrum-around-and-find-out`), allowing
   only `step-security/harden-runner` (or SAFO Action as step 0) in caller jobs.
2. No `actions/checkout` in any job of a workflow whose triggers include `pull_request_target`.
"""

from __future__ import annotations

import pytest
from test_audit_baseline import LOCAL_WORKFLOWS, PIN, REPO_NAME, SHARED, audit, by_check, encoded, fetcher, good_answers
from workflow_files import WORKFLOWS_DIR, collect_workflows

SAFO_PIN = "180002332e359b883c33aa4d512b5ba29b2c7657"
HARDEN_PIN = "a0aec960f8e7f7f2a0335a089fb53d28a4bedeab"
CHECKOUT_PIN = "11bd71901bbe5b1630ceea73d27597364c9af683"
THIRD_PARTY_PIN = "b2b4eeeab4991d60546bcba16f46a189eda9e764"


def _audit_single_workflow(text: str, *, repo: str = REPO_NAME, filename: str = "sync.yml") -> tuple[str, str]:
    answers = {
        f"/repos/{repo}/contents/.github/workflows": (200, [{"name": filename}]),
        f"/repos/{repo}/contents/.github/workflows/{filename}": (200, encoded(text)),
    }
    results, _, _, _ = audit.check_workflows(repo, fetcher(answers))
    return by_check(results)["workflows-pinned"]


# --- Rule A: untrusted steps before SAFO Action -------------------------------------------------


def test_safo_action_as_step_zero_passes():
    wf = (
        "name: Sync\n"
        "on: [issues, schedule]\n"
        "permissions:\n  contents: read\n"
        "jobs:\n"
        "  sync:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        f"      - uses: ChiefGyk3D/scrum-around-and-find-out@{SAFO_PIN} # v0.2.0\n"
    )
    assert audit.workflow_findings("sync.yml", wf) == []
    assert _audit_single_workflow(wf)[0] == audit.PASS


def test_safo_action_with_only_harden_runner_before_it_passes():
    wf = (
        "name: Sync\n"
        "on:\n  issues:\n    types: [opened]\n"
        "permissions:\n  contents: read\n"
        "jobs:\n"
        "  sync:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        f"      - uses: step-security/harden-runner@{HARDEN_PIN} # v2.24.0\n"
        "        with:\n          egress-policy: block\n"
        f"      - uses: ChiefGyk3D/scrum-around-and-find-out@{SAFO_PIN} # v0.2.0\n"
    )
    assert audit.workflow_findings("sync.yml", wf) == []
    assert _audit_single_workflow(wf)[0] == audit.PASS


def test_step_after_safo_action_is_not_flagged_by_preamble_rule():
    wf = (
        "name: Sync\n"
        "on: [issues]\n"
        "permissions:\n  contents: read\n"
        "jobs:\n"
        "  sync:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        f"      - uses: step-security/harden-runner@{HARDEN_PIN} # v2.24.0\n"
        f"      - uses: ChiefGyk3D/scrum-around-and-find-out@{SAFO_PIN} # v0.2.0\n"
        "      - name: Summarize\n"
        "        run: echo done\n"
    )
    assert audit.workflow_findings("sync.yml", wf) == []
    assert _audit_single_workflow(wf)[0] == audit.PASS


@pytest.mark.parametrize(
    ("safo_uses", "bad_step", "expect"),
    [
        (
            f"ChiefGyk3D/scrum-around-and-find-out@{SAFO_PIN}",
            "      - name: Prep\n        run: echo hello\n",
            "run: Prep",
        ),
        (
            f"ChiefGyk3D/scrum-around-and-find-out@{SAFO_PIN}",
            "      - run: echo unnamed\n",
            "(run)",
        ),
        (
            f"ChiefGyk3D/scrum-around-and-find-out@{SAFO_PIN}",
            f"      - uses: actions/checkout@{CHECKOUT_PIN} # v4\n",
            "actions/checkout",
        ),
        (
            f"ChiefGyk3D/scrum-around-and-find-out@{SAFO_PIN}",
            f"      - uses: dopplerhq/secrets-fetch-action@{THIRD_PARTY_PIN} # v2.0.1\n",
            "dopplerhq/secrets-fetch-action",
        ),
        (
            f"ChiefGyk3D/scrum-around-and-find-out@{SAFO_PIN}",
            "      - uses: ./local-helper\n",
            "./local-helper",
        ),
        (
            f"chiefgyk3d/scrum-around-and-find-out/subaction@{SAFO_PIN}",
            "      - run: echo subpath\n",
            "before SAFO Action",
        ),
        (
            f"ChiefGyk3D/scrum-around-and-find-out@{SAFO_PIN}",
            f"      - uses: step-security/harden-runner@{HARDEN_PIN}\n        run: echo smuggled\n",
            "before SAFO Action",
        ),
        (
            f"ChiefGyk3D/scrum-around-and-find-out@{SAFO_PIN}",
            "      - uses: step-security/harden-runner@v2\n",
            "before SAFO Action",
        ),
    ],
    ids=[
        "named-run",
        "unnamed-run",
        "checkout-before-safo",
        "third-party-action-before-safo",
        "local-action-before-safo",
        "safo-subpath-case-insensitive",
        "harden-runner-with-run",
        "unpinned-harden-runner",
    ],
)
def test_untrusted_step_before_safo_action_fails(safo_uses, bad_step, expect):
    wf = (
        "name: Sync\n"
        "on: [issues]\n"
        "permissions:\n  contents: read\n"
        "jobs:\n"
        "  sync:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        f"{bad_step}"
        f"      - uses: {safo_uses}\n"
    )
    findings = audit.workflow_findings("sync.yml", wf)
    assert any("before SAFO Action" in item and expect in item for item in findings), findings
    status, detail = _audit_single_workflow(wf)
    assert status == audit.FAIL and "before SAFO Action" in detail and "sync.yml: jobs.sync" in detail


def test_untrusted_step_between_two_safo_steps_fails():
    wf = (
        "name: Sync\n"
        "on: [issues]\n"
        "jobs:\n"
        "  sync:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        f"      - uses: ChiefGyk3D/scrum-around-and-find-out@{SAFO_PIN}\n"
        "      - run: echo between\n"
        f"      - uses: ChiefGyk3D/scrum-around-and-find-out@{SAFO_PIN}\n"
    )
    findings = audit.workflow_findings("sync.yml", wf)
    assert len(findings) == 1 and "step #2 (run) runs before SAFO Action" in findings[0]
    assert _audit_single_workflow(wf)[0] == audit.FAIL


def test_caller_cannot_borrow_shared_project_sync_wrapper_preamble():
    wf = (WORKFLOWS_DIR / "project-sync.yml").read_text(encoding="utf-8")
    # In a caller repository, even a file named project-sync.yml is held to the strict allowlist.
    status, detail = _audit_single_workflow(wf, repo=REPO_NAME, filename="project-sync.yml")
    assert status == audit.FAIL and "before SAFO Action" in detail


# --- Rule B: pull_request_target paired with actions/checkout -----------------------------------


@pytest.mark.parametrize(
    "trigger_block",
    [
        "on: pull_request_target\n",
        '"on": pull_request_target\n',
        "on: [issues, pull_request_target]\n",
        "on:\n  issues:\n    types: [opened]\n  pull_request_target:\n    types: [opened, synchronize]\n",
        "on:\n  pull_request_target:\n",
        "on:\n  PULL_REQUEST_TARGET:\n",
    ],
    ids=["scalar", "quoted-on-scalar", "list", "mapping-with-types", "mapping-null", "uppercase"],
)
@pytest.mark.parametrize(
    "checkout_uses",
    [
        f"actions/checkout@{CHECKOUT_PIN}",
        f"Actions/Checkout@{CHECKOUT_PIN}",
        f"actions/checkout/sub@{CHECKOUT_PIN}",
    ],
    ids=["standard", "mixed-case", "subpath"],
)
def test_pull_request_target_with_checkout_fails(trigger_block, checkout_uses):
    wf = (
        "name: Risky\n"
        f"{trigger_block}"
        "permissions:\n  contents: read\n"
        "jobs:\n"
        "  check:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        f"      - uses: {checkout_uses}\n"
        "        with:\n          ref: main\n"
    )
    findings = audit.workflow_findings("risky.yml", wf)
    assert any("pull_request_target" in item and "actions/checkout" in item for item in findings), findings
    status, detail = _audit_single_workflow(wf, filename="risky.yml")
    assert status == audit.FAIL and "pull_request_target" in detail and "actions/checkout" in detail


def test_pull_request_target_with_checkout_in_second_job_fails():
    wf = (
        "name: Sync\n"
        "on:\n  pull_request_target:\n    types: [opened]\n"
        "jobs:\n"
        "  sync:\n"
        f"    uses: {SHARED}project-sync.yml@{PIN} # v1.0.0\n"
        "  helper:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        f"      - uses: actions/checkout@{CHECKOUT_PIN}\n"
    )
    findings = audit.workflow_findings("sync.yml", wf)
    assert any("jobs.helper" in item and "pull_request_target" in item for item in findings), findings


def test_pull_request_target_without_checkout_passes():
    reusable_caller = (
        "name: Sync\n"
        "on:\n  issues:\n    types: [opened]\n  pull_request_target:\n    types: [opened]\n"
        "permissions:\n  contents: read\n"
        "jobs:\n"
        "  sync:\n"
        f"    uses: {SHARED}project-sync.yml@{PIN} # v1.0.0\n"
    )
    assert audit.workflow_findings("sync.yml", reusable_caller) == []
    answers = {
        LOCAL_WORKFLOWS: (200, [{"name": "sync.yml"}]),
        f"{LOCAL_WORKFLOWS}/sync.yml": (200, encoded(reusable_caller)),
        f"/repos/{audit.SHARED_REPO}/contents/.github/workflows/project-sync.yml?ref={PIN}": (
            200,
            encoded((WORKFLOWS_DIR / "project-sync.yml").read_text()),
        ),
    }
    results, _, _, _ = audit.check_workflows(REPO_NAME, fetcher(answers))
    assert by_check(results)["workflows-pinned"][0] == audit.PASS

    direct_safo = (
        "name: Sync\n"
        "on: [pull_request_target]\n"
        "permissions:\n  contents: read\n"
        "jobs:\n"
        "  sync:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        f"      - uses: step-security/harden-runner@{HARDEN_PIN} # v2.24.0\n"
        f"      - uses: ChiefGyk3D/scrum-around-and-find-out@{SAFO_PIN} # v0.2.0\n"
    )
    assert audit.workflow_findings("sync.yml", direct_safo) == []
    assert _audit_single_workflow(direct_safo)[0] == audit.PASS


def test_pull_request_target_reusable_callee_with_checkout_fails_and_unverifiable_is_unknown():
    caller = (
        "name: Sync\n"
        "on: pull_request_target\n"
        "permissions:\n  contents: read\n"
        "jobs:\n"
        "  helper:\n"
        "    uses: ./.github/workflows/helper.yml\n"
    )
    helper_with_checkout = (
        "on:\n  workflow_call:\n"
        "jobs:\n"
        "  run:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        f"      - uses: actions/checkout@{CHECKOUT_PIN}\n"
        "        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"
    )
    answers = {
        LOCAL_WORKFLOWS: (200, [{"name": "sync.yml"}, {"name": "helper.yml"}]),
        f"{LOCAL_WORKFLOWS}/sync.yml": (200, encoded(caller)),
        f"{LOCAL_WORKFLOWS}/helper.yml": (200, encoded(helper_with_checkout)),
    }
    results, _, _, _ = audit.check_workflows(REPO_NAME, fetcher(answers))
    status, detail = by_check(results)["workflows-pinned"]
    assert status == audit.FAIL and "pull_request_target" in detail and "actions/checkout" in detail

    # Nested reusable call chain (sync.yml -> mid.yml -> helper.yml) still catches checkout.
    mid = "on:\n  workflow_call:\njobs:\n  inner:\n    uses: ./.github/workflows/helper.yml\n"
    nested_caller = caller.replace("helper.yml", "mid.yml")
    nested_answers = {
        LOCAL_WORKFLOWS: (200, [{"name": "sync.yml"}, {"name": "mid.yml"}, {"name": "helper.yml"}]),
        f"{LOCAL_WORKFLOWS}/sync.yml": (200, encoded(nested_caller)),
        f"{LOCAL_WORKFLOWS}/mid.yml": (200, encoded(mid)),
        f"{LOCAL_WORKFLOWS}/helper.yml": (200, encoded(helper_with_checkout)),
    }
    nested_results, _, _, _ = audit.check_workflows(REPO_NAME, fetcher(nested_answers))
    assert by_check(nested_results)["workflows-pinned"][0] == audit.FAIL

    # Unreadable local callee, cyclic local callee, and third-party remote callee all fail closed as UNKNOWN.
    missing_answers = {
        LOCAL_WORKFLOWS: (200, [{"name": "sync.yml"}]),
        f"{LOCAL_WORKFLOWS}/sync.yml": (200, encoded(caller)),
        f"{LOCAL_WORKFLOWS}/helper.yml": (404, {}),
    }
    assert (
        by_check(audit.check_workflows(REPO_NAME, fetcher(missing_answers))[0])["workflows-pinned"][0] == audit.UNKNOWN
    )

    cyclic = "on:\n  workflow_call:\njobs:\n  loop:\n    uses: ./.github/workflows/helper.yml\n"
    cyclic_answers = {
        LOCAL_WORKFLOWS: (200, [{"name": "sync.yml"}, {"name": "helper.yml"}]),
        f"{LOCAL_WORKFLOWS}/sync.yml": (200, encoded(caller)),
        f"{LOCAL_WORKFLOWS}/helper.yml": (200, encoded(cyclic)),
    }
    assert (
        by_check(audit.check_workflows(REPO_NAME, fetcher(cyclic_answers))[0])["workflows-pinned"][0] == audit.UNKNOWN
    )

    remote_caller = f"on: pull_request_target\njobs:\n  ext:\n    uses: Other/Repo/.github/workflows/ci.yml@{PIN}\n"
    assert _audit_single_workflow(remote_caller)[0] == audit.UNKNOWN

    # A pinned callee that calls a nested GYST workflow at a mutable ref (`@main`) fails closed (R8-1).
    pinned_caller = f"on: pull_request_target\njobs:\n  sync:\n    uses: {SHARED}parent.yml@{PIN} # v1.0.0\n"
    parent_wf = f"on:\n  workflow_call:\njobs:\n  nested:\n    uses: {SHARED}child.yml@main\n"
    clean_child = (
        "on:\n  workflow_call:\njobs:\n  noop:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n"
    )
    mutable_answers = {
        LOCAL_WORKFLOWS: (200, [{"name": "sync.yml"}]),
        f"{LOCAL_WORKFLOWS}/sync.yml": (200, encoded(pinned_caller)),
        f"/repos/{audit.SHARED_REPO}/contents/.github/workflows/parent.yml?ref={PIN}": (200, encoded(parent_wf)),
        f"/repos/{audit.SHARED_REPO}/contents/.github/workflows/child.yml?ref=main": (200, encoded(clean_child)),
    }
    mutable_results, _, _, _ = audit.check_workflows(REPO_NAME, fetcher(mutable_answers))
    mutable_status, mutable_detail = by_check(mutable_results)["workflows-pinned"]
    assert mutable_status == audit.UNKNOWN and "mutable" in mutable_detail

    # Diamond DAG of repeated callees is memoized (linear work) and huge distinct fan-out hits visit budget (B1-1).
    fan_jobs = "".join(f"  j{i}:\n    uses: ./.github/workflows/lvl2.yml\n" for i in range(40))
    lvl2_jobs = "".join(f"  k{i}:\n    uses: ./.github/workflows/leaf.yml\n" for i in range(40))
    leaf_wf = "on:\n  workflow_call:\njobs:\n  ok:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n"
    dag_answers = {
        LOCAL_WORKFLOWS: (
            200,
            [{"name": "sync.yml"}, {"name": "lvl1.yml"}, {"name": "lvl2.yml"}, {"name": "leaf.yml"}],
        ),
        f"{LOCAL_WORKFLOWS}/sync.yml": (200, encoded(caller.replace("helper.yml", "lvl1.yml"))),
        f"{LOCAL_WORKFLOWS}/lvl1.yml": (200, encoded("on:\n  workflow_call:\njobs:\n" + fan_jobs)),
        f"{LOCAL_WORKFLOWS}/lvl2.yml": (200, encoded("on:\n  workflow_call:\njobs:\n" + lvl2_jobs)),
        f"{LOCAL_WORKFLOWS}/leaf.yml": (200, encoded(leaf_wf)),
    }
    dag_results, _, _, _ = audit.check_workflows(REPO_NAME, fetcher(dag_answers))
    assert by_check(dag_results)["workflows-pinned"][0] == audit.PASS

    distinct_count = audit.MAX_CALLEE_VISITS + 2
    wide_jobs = "".join(f"  j{i}:\n    uses: ./.github/workflows/w{i}.yml\n" for i in range(distinct_count))
    wide_answers: dict[str, tuple[int, dict | list]] = {
        LOCAL_WORKFLOWS: (200, [{"name": "sync.yml"}, {"name": "wide.yml"}]),
        f"{LOCAL_WORKFLOWS}/sync.yml": (200, encoded(caller.replace("helper.yml", "wide.yml"))),
        f"{LOCAL_WORKFLOWS}/wide.yml": (200, encoded("on:\n  workflow_call:\njobs:\n" + wide_jobs)),
    }
    for i in range(distinct_count):
        wide_answers[f"{LOCAL_WORKFLOWS}/w{i}.yml"] = (200, encoded(leaf_wf))
    wide_results, _, _, _ = audit.check_workflows(REPO_NAME, fetcher(wide_answers))
    wide_status, wide_detail = by_check(wide_results)["workflows-pinned"]
    assert wide_status == audit.UNKNOWN and "budget" in wide_detail


def test_pull_request_with_checkout_passes():
    wf = (
        "name: CI\n"
        "on:\n  pull_request:\n  push:\n"
        "permissions:\n  contents: read\n"
        "jobs:\n"
        "  test:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        f"      - uses: actions/checkout@{CHECKOUT_PIN} # v4\n"
    )
    assert audit.workflow_findings("ci.yml", wf) == []
    assert _audit_single_workflow(wf, filename="ci.yml")[0] == audit.PASS


def test_both_rules_fire_together_on_prt_with_checkout_before_safo():
    wf = (
        "name: Sync\n"
        "on: pull_request_target\n"
        "jobs:\n"
        "  sync:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        f"      - uses: actions/checkout@{CHECKOUT_PIN}\n"
        f"      - uses: ChiefGyk3D/scrum-around-and-find-out@{SAFO_PIN}\n"
    )
    findings = audit.workflow_findings("sync.yml", wf)
    assert any("pull_request_target" in item for item in findings), findings
    assert any("before SAFO Action" in item for item in findings), findings


def test_ambiguous_on_and_quoted_on_still_flags_prt_checkout_and_fails_closed():
    wf = (
        "on: push\n"
        '"on": pull_request_target\n'
        "jobs:\n"
        "  build:\n"
        "    steps:\n"
        f"      - uses: actions/checkout@{CHECKOUT_PIN}\n"
    )
    findings = audit.workflow_findings("ambig.yml", wf)
    assert any("pull_request_target" in item for item in findings), findings
    status, detail = _audit_single_workflow(wf, filename="ambig.yml")
    assert status == audit.FAIL and "pull_request_target" in detail

    no_checkout = 'on: push\n"on": schedule\njobs: {}\n'
    status, detail = _audit_single_workflow(no_checkout, filename="ambig.yml")
    assert status == audit.UNKNOWN and "ambiguous workflow triggers" in detail


def test_integer_key_one_does_not_collide_with_boolean_on_key():
    # Quoted "on" beside integer key 1 does not collide and still catches pull_request_target.
    quoted = (
        "1: not-triggers\n"
        '"on": pull_request_target\n'
        "jobs:\n"
        "  check:\n"
        "    steps:\n"
        f"      - uses: actions/checkout@{CHECKOUT_PIN}\n"
    )
    findings = audit.workflow_findings("intkey.yml", quoted)
    assert any("pull_request_target" in item for item in findings), findings
    assert _audit_single_workflow(quoted, filename="intkey.yml")[0] == audit.FAIL

    # Integer key 1 alone is not treated as `on:`, and fails closed as missing triggers.
    only_int = f"1: pull_request_target\njobs:\n  check:\n    steps:\n      - uses: actions/checkout@{CHECKOUT_PIN}\n"
    assert audit.workflow_findings("intkey.yml", only_int) == []
    status, detail = _audit_single_workflow(only_int, filename="intkey.yml")
    assert status == audit.UNKNOWN and "missing workflow triggers" in detail

    # Bare `on` (True) alongside integer key 1 is rejected by _safe_loader as duplicate key -> UNKNOWN.
    colliding = (
        "1: not-triggers\n"
        "on: pull_request_target\n"
        "jobs:\n"
        "  check:\n"
        "    steps:\n"
        f"      - uses: actions/checkout@{CHECKOUT_PIN}\n"
    )
    status, _ = _audit_single_workflow(colliding, filename="intkey.yml")
    assert status == audit.UNKNOWN


# --- Malformed and hostile YAML shapes: never crash, fail closed in check_workflows -------------


@pytest.mark.parametrize(
    "bad_yaml",
    [
        "jobs: [\n",
        "on: push\njobs: []\n",
        "on: push\njobs: null\n",
        "on: push\njobs:\n  build: null\n",
        "on: push\njobs:\n  build: scalar\n",
        "on: push\njobs:\n  build:\n    steps: not-a-list\n",
        "on: push\njobs:\n  build:\n    steps: null\n",
        "on: push\njobs:\n  build:\n    steps:\n      - null\n      - 42\n",
        "on: pull_request_target\njobs:\n  build:\n    steps:\n      - uses: 123\n",
        "on: 123\njobs: {}\n",
        "on: null\njobs: {}\n",
        "on: []\njobs: {}\n",
        "on: {}\njobs: {}\n",
        "jobs: {}\n",
        "on: [push, 42]\njobs: {}\n",
        "on: &a\n  push:\njobs: {}\n",
        "on: push\njobs:\n  a: {}\n  a: {}\n",
        "on: push\njobs: {}\n#" + "x" * (audit.MAX_WORKFLOW_BYTES + 1),
    ],
    ids=[
        "syntax-error",
        "jobs-list",
        "jobs-null",
        "job-null",
        "job-scalar",
        "steps-scalar",
        "steps-null",
        "step-null-and-int",
        "non-string-uses",
        "on-int",
        "on-null",
        "on-empty-list",
        "on-empty-dict",
        "on-missing",
        "on-list-non-str",
        "yaml-anchor",
        "duplicate-job-key",
        "oversize",
    ],
)
def test_malformed_yaml_shapes_never_crash_and_fail_closed_in_check_workflows(bad_yaml):
    # Direct workflow_findings call must never raise AttributeError/TypeError/YAMLError.
    result = audit.workflow_findings("bad.yml", bad_yaml)
    assert isinstance(result, list)
    # Full check_workflows must fail closed (UNKNOWN or FAIL, never PASS).
    status, _ = _audit_single_workflow(bad_yaml, filename="bad.yml")
    assert status in {audit.UNKNOWN, audit.FAIL}


def test_null_or_non_string_step_before_safo_action_is_flagged_as_fail():
    wf = (
        "on: [issues]\n"
        "jobs:\n"
        "  sync:\n"
        "    steps:\n"
        "      - null\n"
        "      - uses: 123\n"
        f"      - uses: ChiefGyk3D/scrum-around-and-find-out@{SAFO_PIN}\n"
    )
    findings = audit.workflow_findings("bad.yml", wf)
    assert len(findings) == 2
    assert any("step #1 (malformed step) runs before SAFO Action" in f for f in findings)
    assert any("step #2 (unrecognized step) runs before SAFO Action" in f for f in findings)
    assert _audit_single_workflow(wf, filename="bad.yml")[0] == audit.FAIL


def test_hostile_names_and_uses_are_sanitized_in_findings():
    wf = (
        "on: pull_request_target\n"
        "jobs:\n"
        '  "bad\\n::error::forged":\n'
        "    steps:\n"
        '      - name: "prep\\n::error::step"\n'
        "        run: echo secret\n"
        f"      - uses: actions/checkout@{CHECKOUT_PIN}\n"
        f"      - uses: ChiefGyk3D/scrum-around-and-find-out@{SAFO_PIN}\n"
    )
    findings = audit.workflow_findings("bad\n::error::file.yml", wf)
    assert findings
    joined = "; ".join(findings)
    assert "\n" not in joined and "\r" not in joined and "::" not in joined
    assert "echo secret" not in joined


# --- Integration with audit_repo and GYST's own workflows ---------------------------------------


def test_audit_repo_fails_workflows_pinned_on_caller_lint_violation():
    answers = good_answers()
    bad_caller = (
        "name: Sync\n"
        "on: pull_request_target\n"
        "permissions:\n  contents: read\n"
        "jobs:\n"
        "  sync:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        f"      - uses: actions/checkout@{CHECKOUT_PIN}\n"
    )
    answers[LOCAL_WORKFLOWS] = (200, [{"name": "ci.yml"}, {"name": "sync.yml"}])
    answers[f"{LOCAL_WORKFLOWS}/sync.yml"] = (200, encoded(bad_caller))
    status, detail = by_check(audit.audit_repo(REPO_NAME, fetcher(answers)))["workflows-pinned"]
    assert status == audit.FAIL and "pull_request_target" in detail


def test_every_gyst_workflow_passes_shared_repo_audit_and_mutated_project_sync_fails():
    shared = audit.SHARED_REPO
    workflows = collect_workflows(WORKFLOWS_DIR)
    assert workflows, "expected GYST workflows"
    answers: dict[str, tuple[int, dict | list]] = {
        f"/repos/{shared}/contents/.github/workflows": (200, [{"name": p.name} for p in workflows]),
    }
    for path in workflows:
        answers[f"/repos/{shared}/contents/.github/workflows/{path.name}"] = (200, encoded(path.read_text()))

    results, _, _, _ = audit.check_workflows(shared, fetcher(answers))
    status, detail = by_check(results)["workflows-pinned"]
    assert status == audit.PASS, detail

    # Mutation proof: adding actions/checkout before SAFO even in GYST's project-sync.yml fails.
    original = (WORKFLOWS_DIR / "project-sync.yml").read_text()
    mutated = original.replace(
        "      - name: Sync the project\n",
        f"      - uses: actions/checkout@{CHECKOUT_PIN}\n      - name: Sync the project\n",
        1,
    )
    assert mutated != original
    answers[f"/repos/{shared}/contents/.github/workflows/project-sync.yml"] = (200, encoded(mutated))
    mut_results, _, _, _ = audit.check_workflows(shared, fetcher(answers))
    mut_status, mut_detail = by_check(mut_results)["workflows-pinned"]
    assert mut_status == audit.FAIL and "before SAFO Action" in mut_detail

    # Daybreak finding 1 regression: mutating the run command under an allowed step name must fail.
    mutated_run = original.replace('          exit "$bad"\n', '          echo tampered\n          exit "$bad"\n', 1)
    assert mutated_run != original
    answers[f"/repos/{shared}/contents/.github/workflows/project-sync.yml"] = (200, encoded(mutated_run))
    run_results, _, _, _ = audit.check_workflows(shared, fetcher(answers))
    run_status, run_detail = by_check(run_results)["workflows-pinned"]
    assert run_status == audit.FAIL and "before SAFO Action" in run_detail

    # Mutating Doppler inject-env-vars in GYST's project-sync.yml (including bool False -> int 0) must fail.
    for bad_value in ("inject-env-vars: true", "inject-env-vars: 0"):
        mutated_doppler = original.replace("inject-env-vars: false", bad_value, 1)
        assert mutated_doppler != original
        answers[f"/repos/{shared}/contents/.github/workflows/project-sync.yml"] = (200, encoded(mutated_doppler))
        dop_results, _, _, _ = audit.check_workflows(shared, fetcher(answers))
        dop_status, dop_detail = by_check(dop_results)["workflows-pinned"]
        assert dop_status == audit.FAIL and "before SAFO Action" in dop_detail, bad_value

    # A second job in GYST's project-sync.yml cannot borrow the sync wrapper preamble.
    second_job = (
        original
        + "\n  other:\n    runs-on: ubuntu-latest\n    steps:\n"
        + "      - name: Validate the egress policy inputs\n        run: echo nope\n"
        + f"      - uses: ChiefGyk3D/scrum-around-and-find-out@{SAFO_PIN}\n"
    )
    answers[f"/repos/{shared}/contents/.github/workflows/project-sync.yml"] = (200, encoded(second_job))
    other_results, _, _, _ = audit.check_workflows(shared, fetcher(answers))
    other_status, other_detail = by_check(other_results)["workflows-pinned"]
    assert other_status == audit.FAIL and "jobs.other" in other_detail and "before SAFO Action" in other_detail


def test_shared_project_sync_fails_closed_when_local_reference_is_missing_or_symlink(tmp_path, monkeypatch):
    shared = audit.SHARED_REPO
    original = (WORKFLOWS_DIR / "project-sync.yml").read_text()

    missing = tmp_path / "missing-project-sync.yml"
    monkeypatch.setattr(audit, "SHARED_PROJECT_SYNC", missing)
    status, detail = _audit_single_workflow(original, repo=shared, filename="project-sync.yml")
    assert status == audit.FAIL and "before SAFO Action" in detail

    symlink = tmp_path / "link-project-sync.yml"
    symlink.symlink_to(WORKFLOWS_DIR / "project-sync.yml")
    monkeypatch.setattr(audit, "SHARED_PROJECT_SYNC", symlink)
    status, detail = _audit_single_workflow(original, repo=shared, filename="project-sync.yml")
    assert status == audit.FAIL and "before SAFO Action" in detail


def test_check_workflows_hardens_listing_errors_and_comment_only_shared_prefix():
    # Malformed listing with no readable workflows fails closed as UNKNOWN.
    results, _, _, _ = audit.check_workflows(REPO_NAME, fetcher({LOCAL_WORKFLOWS: (200, [{"name": 7}])}))
    assert by_check(results)["workflows-pinned"][0] == audit.UNKNOWN

    # Malformed listing alongside a valid workflow still fails closed as UNKNOWN (5103318928).
    clean_wf = f"name: CI\non: [push]\njobs:\n  ci:\n    uses: {SHARED}python-ci.yml@{PIN} # v1.0.0\n"
    mixed_answers = {
        LOCAL_WORKFLOWS: (200, [{"name": "ci.yml"}, {"name": 7}]),
        f"{LOCAL_WORKFLOWS}/ci.yml": (200, encoded(clean_wf)),
        f"/repos/{audit.SHARED_REPO}/contents/.github/workflows/python-ci.yml?ref={PIN}": (
            200,
            encoded("on:\n  workflow_call: {}\njobs: {}\n"),
        ),
    }
    mixed_status, mixed_detail = by_check(audit.check_workflows(REPO_NAME, fetcher(mixed_answers))[0])[
        "workflows-pinned"
    ]
    assert mixed_status == audit.UNKNOWN and "malformed" in mixed_detail

    # Real findings still take precedence as FAIL over malformed listing entries.
    bad_wf = f"name: CI\non: [push]\njobs:\n  ci:\n    uses: {SHARED}python-ci.yml@main\n"
    mixed_answers[f"{LOCAL_WORKFLOWS}/ci.yml"] = (200, encoded(bad_wf))
    assert by_check(audit.check_workflows(REPO_NAME, fetcher(mixed_answers))[0])["workflows-pinned"][0] == audit.FAIL

    # Transport exception on directory listing returns UNKNOWN instead of raising.
    def boom(_path: str, _payload=None):
        raise TimeoutError("timed out")

    results, _, _, _ = audit.check_workflows(REPO_NAME, boom)
    checks = by_check(results)
    assert checks["workflows-pinned"][0] == audit.UNKNOWN
    assert checks["caller-opt-outs"][0] == audit.UNKNOWN

    # A comment mentioning the shared workflow prefix does not satisfy uses-shared-workflows.
    comment_only = f"name: CI\non: [push]\n# uses: {SHARED}python-ci.yml@{PIN} # v1.0.0\njobs: {{}}\n"
    answers = {
        LOCAL_WORKFLOWS: (200, [{"name": "ci.yml"}]),
        f"{LOCAL_WORKFLOWS}/ci.yml": (200, encoded(comment_only)),
    }
    results, _, _, _ = audit.check_workflows(REPO_NAME, fetcher(answers))
    assert by_check(results)["uses-shared-workflows"][0] == audit.FAIL

    # A valid YAML flow-mapping shared workflow call still satisfies uses-shared-workflows.
    flow_caller = f"on: [push]\njobs: {{ci: {{uses: {SHARED}python-ci.yml@{PIN}}}}}\n"
    answers[f"{LOCAL_WORKFLOWS}/ci.yml"] = (200, encoded(flow_caller))
    answers[f"/repos/{audit.SHARED_REPO}/contents/.github/workflows/python-ci.yml?ref={PIN}"] = (
        200,
        encoded("on:\n  workflow_call: {}\njobs: {}\n"),
    )
    results, _, _, _ = audit.check_workflows(REPO_NAME, fetcher(answers))
    assert by_check(results)["uses-shared-workflows"][0] == audit.PASS

    # A non-workflow path under the shared repository prefix does not satisfy uses-shared-workflows.
    non_workflow = f"on: [push]\njobs:\n  ci:\n    uses: {audit.SHARED_REPO}/README.md@{PIN}\n"
    answers[f"{LOCAL_WORKFLOWS}/ci.yml"] = (200, encoded(non_workflow))
    results, _, _, _ = audit.check_workflows(REPO_NAME, fetcher(answers))
    assert by_check(results)["uses-shared-workflows"][0] == audit.FAIL


def test_flow_style_unpinned_step_and_job_uses_fail_workflows_pinned():
    flow_step = (
        "on: [issues]\n"
        'jobs: {sync: {runs-on: ubuntu-latest, steps: [{uses: "ChiefGyk3D/scrum-around-and-find-out@main"}]}}\n'
    )
    findings = audit.workflow_findings("sync.yml", flow_step)
    assert any("not a commit SHA" in item for item in findings), findings
    status, detail = _audit_single_workflow(flow_step)
    assert status == audit.FAIL and "not a commit SHA" in detail

    flow_job = f'on: [push]\njobs: {{ci: {{uses: "{SHARED}python-ci.yml@main"}}}}\n'
    findings = audit.workflow_findings("ci.yml", flow_job)
    assert any("not a commit SHA" in item for item in findings), findings
    status, detail = _audit_single_workflow(flow_job, filename="ci.yml")
    assert status == audit.FAIL and "not a commit SHA" in detail

    # Flow-style secrets: inherit is caught on parsed job mappings (R5-1).
    flow_inherit = f"on: [push]\njobs: {{ci: {{uses: {SHARED}python-ci.yml@{PIN}, secrets: inherit}}}}\n"
    findings = audit.workflow_findings("ci.yml", flow_inherit)
    assert any("secrets: inherit" in item for item in findings), findings
    status, detail = _audit_single_workflow(flow_inherit, filename="ci.yml")
    assert status == audit.FAIL and "secrets: inherit" in detail

    # Flow-style GYST reusable workflow call without a `# vX.Y.Z` tag comment fails (R5-2).
    flow_no_comment = f"on: [push]\njobs: {{ci: {{uses: {SHARED}python-ci.yml@{PIN}}}}}\n"
    findings = audit.workflow_findings("ci.yml", flow_no_comment)
    assert any("no `# vX.Y.Z` comment" in item for item in findings), findings
    status, detail = _audit_single_workflow(flow_no_comment, filename="ci.yml")
    assert status == audit.FAIL and "no `# vX.Y.Z` comment" in detail

    # Spoofing a commented `uses:` line inside `env:` cannot satisfy a flow-style job's tag comment (R6-1).
    spoofed_env = (
        "on: [push]\n"
        "env:\n"
        f"  uses: {SHARED}python-ci.yml@{PIN} # v1.0.0\n"
        f"jobs: {{ci: {{uses: {SHARED}python-ci.yml@{PIN}}}}}\n"
    )
    findings = audit.workflow_findings("ci.yml", spoofed_env)
    assert any("no `# vX.Y.Z` comment" in item for item in findings), findings
    status, detail = _audit_single_workflow(spoofed_env, filename="ci.yml")
    assert status == audit.FAIL and "no `# vX.Y.Z` comment" in detail

    # Valid flow-style GYST reusable workflow call WITH a line-bound `# vX.Y.Z` comment passes (5103318956).
    flow_with_comment = f"on: [push]\njobs: {{ci: {{uses: {SHARED}python-ci.yml@{PIN}}}}} # v1.45.0\n"
    assert audit.workflow_findings("ci.yml", flow_with_comment) == []
    assert _audit_single_workflow(flow_with_comment, filename="ci.yml")[0] == audit.PASS

    # Multi-line flow mapping with comma and `# vX.Y.Z` comment on the `uses:` line passes.
    flow_multiline = f"on: [push]\njobs:\n  ci: {{\n    uses: {SHARED}python-ci.yml@{PIN}, # v1.45.0\n  }}\n"
    assert audit.workflow_findings("ci.yml", flow_multiline) == []
    assert _audit_single_workflow(flow_multiline, filename="ci.yml")[0] == audit.PASS

    # Two flow-style jobs sharing one trailing comment still flag the first job as missing its own comment.
    two_flow_one_comment = (
        f"on: [push]\njobs: {{a: {{uses: {SHARED}python-ci.yml@{PIN}}}, "
        f"b: {{uses: {SHARED}security.yml@{PIN}}}}} # v1.45.0\n"
    )
    findings = audit.workflow_findings("ci.yml", two_flow_one_comment)
    assert any("jobs.a" in item and "no `# vX.Y.Z` comment" in item for item in findings), findings
    assert not any("jobs.b" in item for item in findings), findings
