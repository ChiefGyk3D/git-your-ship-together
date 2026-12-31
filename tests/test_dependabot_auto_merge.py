"""Contract and behavior tests for `.github/workflows/dependabot-auto-merge.yml` (issue #200).

Held still here:
- Optional GitHub App credentials (`client-id` input defaulting empty, `AUTO_MERGE_APP_PRIVATE_KEY`
  secret with `required: false`) mint a repository-scoped one-hour installation token carrying
  `contents: write`, `pull-requests: write` and `workflows: write` via pinned
  `actions/create-github-app-token` only when a verified Dependabot bump within `max-update-type`
  touches `.github/workflows/`.
- Default behavior without the App is unchanged: `GITHUB_TOKEN` is used with zero extra API calls
  and `dependabot/fetch-metadata` never sees the App key or App token.
- Job gate requires `dependabot[bot]` and a same-repository head; no checkout; `harden-runner`
  stays in place; zero `${{ }}` template interpolation inside `run:`; every `run:` step passes
  `shellcheck -s bash`.
- Both bash steps (`decide` and `Merge it when the required checks pass`) are executed under bash
  against a stub `gh` (backed by real `jq`) covering normal bumps, workflow-touching bumps,
  multi-page file listings, renames, mixed case, look-alike paths, half-configured App warnings,
  API failures, empty/non-array/3000-file truncation responses, missing minted token fail-closed,
  and hostile inputs.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

import pytest
import yaml
from workflow_files import WORKFLOWS_DIR

WORKFLOW = WORKFLOWS_DIR / "dependabot-auto-merge.yml"
REPIN = WORKFLOWS_DIR / "repin.yml"
AUDIT = WORKFLOWS_DIR / "audit.yml"


def _load(path: Path = WORKFLOW) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _triggers(doc: dict) -> dict:
    return doc.get("on") if "on" in doc else doc[True]


def _step(name_or_id: str) -> dict:
    steps = _load()["jobs"]["auto-merge"]["steps"]
    for step in steps:
        if step.get("id") == name_or_id or step.get("name") == name_or_id:
            return step
    raise AssertionError(f"step {name_or_id!r} not found in {WORKFLOW.name}")


def _make_stub_gh(
    tmp_path: Path,
    *,
    api_pages: list[str] | None = None,
    api_exit: int = 0,
    merge_exit: int = 0,
    raw_api_stdout: str | None = None,
) -> tuple[Path, Path]:
    """Create a stub `gh` executable in `tmp_path/bin` and return `(bin_dir, call_log)`."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    log_file = tmp_path / "gh_calls.log"
    pages_dir = tmp_path / "pages"
    pages_dir.mkdir(parents=True, exist_ok=True)
    if api_pages is not None:
        for idx, page in enumerate(api_pages):
            (pages_dir / f"page_{idx:03d}.json").write_text(page, encoding="utf-8")

    jq_bin = shutil.which("jq")
    assert jq_bin is not None, "jq must be installed to test the dependabot-auto-merge jq filter"

    raw_file = tmp_path / "raw_api_stdout.txt"
    if raw_api_stdout is not None:
        raw_file.write_text(raw_api_stdout, encoding="utf-8")

    stub = bin_dir / "gh"
    stub.write_text(
        f"""#!/usr/bin/env bash
set -euo pipefail
printf 'TOKEN=%s ARGS=%s\\n' "${{GH_TOKEN-}}" "$*" >> {str(log_file)!r}
cmd="${{1-}}"
shift || true
if [ "$cmd" = "api" ]; then
  jq_expr=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --jq)
        jq_expr="${{2-}}"
        shift 2
        ;;
      --paginate)
        shift
        ;;
      *)
        shift
        ;;
    esac
  done
  if [ "{api_exit}" -ne 0 ]; then
    echo "stub gh api failure" >&2
    exit "{api_exit}"
  fi
  if [ -f {str(raw_file)!r} ]; then
    cat {str(raw_file)!r}
    exit 0
  fi
  for page in {str(pages_dir)!r}/page_*.json; do
    [ -e "$page" ] || continue
    if [ -n "$jq_expr" ]; then
      {jq_bin!r} -r "$jq_expr" "$page"
    else
      cat "$page"
    fi
  done
  exit 0
elif [ "$cmd" = "pr" ]; then
  exit "{merge_exit}"
fi
echo "unexpected gh subcommand: $cmd" >&2
exit 2
""",
        encoding="utf-8",
    )
    stub.chmod(stub.stat().st_mode | stat.S_IXUSR)
    return bin_dir, log_file


def _run_step(
    step_key: str,
    tmp_path: Path,
    env_overrides: dict[str, str],
    *,
    api_pages: list[str] | None = None,
    api_exit: int = 0,
    merge_exit: int = 0,
    raw_api_stdout: str | None = None,
) -> tuple[subprocess.CompletedProcess[str], dict[str, str], list[str]]:
    bin_dir, log_file = _make_stub_gh(
        tmp_path,
        api_pages=api_pages,
        api_exit=api_exit,
        merge_exit=merge_exit,
        raw_api_stdout=raw_api_stdout,
    )
    gh_output = tmp_path / "github_output.txt"
    gh_output.write_text("", encoding="utf-8")

    env = {
        "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "GITHUB_OUTPUT": str(gh_output),
    }
    env.update(env_overrides)

    script = _step(step_key)["run"]
    proc = subprocess.run(
        ["bash", "-c", script],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    outputs: dict[str, str] = {}
    for line in gh_output.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            outputs[k] = v
    calls = log_file.read_text(encoding="utf-8").splitlines() if log_file.exists() else []
    return proc, outputs, calls


# --- workflow contract and security invariants -------------------------------


def test_optional_app_input_and_secret_are_declared_and_optional():
    call = _triggers(_load())["workflow_call"]
    inputs = call["inputs"]
    assert "client-id" in inputs
    assert inputs["client-id"]["type"] == "string"
    assert inputs["client-id"]["default"] == ""
    assert inputs["client-id"].get("required") is not True
    assert inputs["client-id"].get("description")

    secrets = call.get("secrets") or {}
    assert list(secrets.keys()) == ["AUTO_MERGE_APP_PRIVATE_KEY"]
    spec = secrets["AUTO_MERGE_APP_PRIVATE_KEY"]
    assert spec.get("required") is False
    assert spec.get("description")


def test_job_gate_permissions_no_checkout_and_harden_runner_intact():
    doc = _load()
    assert doc["permissions"] == {"contents": "read"}
    job = doc["jobs"]["auto-merge"]
    assert job["permissions"] == {"contents": "write", "pull-requests": "write"}
    assert "id-token" not in job["permissions"]
    assert (
        job["if"] == "github.event.pull_request.user.login == 'dependabot[bot]' "
        "&& github.event.pull_request.head.repo.full_name == github.repository"
    )

    steps = job["steps"]
    assert not any("actions/checkout" in str(s.get("uses", "")) for s in steps)
    assert steps[0]["name"] == "Validate the egress policy inputs"
    assert re.fullmatch(r"step-security/harden-runner@[0-9a-f]{40}", steps[1]["uses"])
    assert steps[1]["with"]["egress-policy"] == "${{ inputs.egress-policy == 'audit' && 'audit' || 'block' }}"
    assert steps[1]["with"]["disable-sudo"] is True


def test_app_mint_step_is_pinned_scoped_and_only_used_for_workflow_updates():
    fetch_step = _step("metadata")
    assert fetch_step["with"] == {"github-token": "${{ secrets.GITHUB_TOKEN }}"}

    app_step = _step("app")
    assert app_step["if"] == "steps.decide.outputs.merge == 'true' && steps.decide.outputs.mint-app-token == 'true'"
    assert re.fullmatch(r"actions/create-github-app-token@[0-9a-f]{40}", app_step["uses"])

    repin_uses = next(
        s["uses"]
        for s in _load(REPIN)["jobs"]["repin"]["steps"]
        if str(s.get("uses", "")).startswith("actions/create-github-app-token@")
    )
    audit_uses = next(
        s["uses"]
        for s in _load(AUDIT)["jobs"]["audit"]["steps"]
        if str(s.get("uses", "")).startswith("actions/create-github-app-token@")
    )
    assert app_step["uses"] == repin_uses == audit_uses

    assert app_step["with"] == {
        "client-id": "${{ inputs.client-id }}",
        "private-key": "${{ secrets.AUTO_MERGE_APP_PRIVATE_KEY }}",
        "owner": "${{ github.repository_owner }}",
        "repositories": "${{ github.event.repository.name }}",
        "permission-contents": "write",
        "permission-pull-requests": "write",
        "permission-workflows": "write",
    }

    merge_step = _step("Merge it when the required checks pass")
    assert merge_step["if"] == "steps.decide.outputs.merge == 'true'"
    assert merge_step["env"]["GH_TOKEN"] == "${{ steps.app.outputs.token || secrets.GITHUB_TOKEN }}"
    assert merge_step["env"]["MINT_APP_TOKEN"] == "${{ steps.decide.outputs.mint-app-token }}"
    assert merge_step["env"]["APP_TOKEN_SET"] == "${{ steps.app.outputs.token != '' }}"


def test_private_key_is_never_exposed_outside_app_mint_and_zero_template_interpolation_in_run():
    steps = _load()["jobs"]["auto-merge"]["steps"]
    for step in steps:
        run_block = step.get("run")
        if run_block is not None:
            assert step.get("shell") == "bash", f"step {step.get('name')!r} must set shell: bash"
            assert "${{" not in run_block, f"step {step.get('name')!r} must not interpolate expressions in run:"
            assert "AUTO_MERGE_APP_PRIVATE_KEY" not in run_block or "warning" in run_block

        step_id = step.get("id")
        dumped_env = yaml.safe_dump(step.get("env") or {})
        dumped_with = yaml.safe_dump(step.get("with") or {})
        if step_id == "app":
            assert "AUTO_MERGE_APP_PRIVATE_KEY" in dumped_with
            assert "AUTO_MERGE_APP_PRIVATE_KEY" not in dumped_env
        elif step_id == "decide":
            assert step["env"]["APP_KEY_SET"] == "${{ secrets.AUTO_MERGE_APP_PRIVATE_KEY != '' }}"
            assert all("AUTO_MERGE_APP_PRIVATE_KEY" not in str(v) for k, v in step["env"].items() if k != "APP_KEY_SET")
            assert "AUTO_MERGE_APP_PRIVATE_KEY" not in dumped_with
        else:
            assert "AUTO_MERGE_APP_PRIVATE_KEY" not in dumped_env
            assert "AUTO_MERGE_APP_PRIVATE_KEY" not in dumped_with


def test_all_run_steps_pass_shellcheck_bash():
    shellcheck = shutil.which("shellcheck")
    assert shellcheck is not None, "shellcheck must be installed"
    for step in _load()["jobs"]["auto-merge"]["steps"]:
        run_block = step.get("run")
        if run_block is None:
            continue
        proc = subprocess.run(
            [shellcheck, "-s", "bash", "-"],
            input=run_block,
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        assert proc.returncode == 0, f"shellcheck failed on {step.get('name')!r}:\n{proc.stdout}{proc.stderr}"


# --- decide step behavior under bash ----------------------------------------


def _decide_env(**overrides: str) -> dict[str, str]:
    base = {
        "UPDATE_TYPE": "version-update:semver-patch",
        "NAMES": "actions/download-artifact",
        "MAX": "minor",
        "METHOD": "squash",
        "CLIENT_ID": "",
        "APP_KEY_SET": "false",
        "GH_TOKEN": "ghs_default_github_token",
        "REPO": "ChiefGyk3D/typo-sniper",
        "PR_NUMBER": "73",
    }
    base.update(overrides)
    return base


def test_decide_default_without_app_keeps_existing_behavior_with_zero_api_calls(tmp_path):
    proc, outputs, calls = _run_step("decide", tmp_path, _decide_env())
    assert proc.returncode == 0, proc.stderr
    assert outputs == {"merge": "true", "mint-app-token": "false"}
    assert calls == []


@pytest.mark.parametrize(
    ("update_type", "max_type"),
    [
        ("version-update:semver-major", "minor"),
        ("version-update:semver-minor", "patch"),
        ("", "major"),
        ("unknown-type", "major"),
    ],
)
def test_decide_refuses_unapproved_or_unknown_updates_without_checking_files(tmp_path, update_type, max_type):
    proc, outputs, calls = _run_step(
        "decide",
        tmp_path,
        _decide_env(
            UPDATE_TYPE=update_type,
            MAX=max_type,
            CLIENT_ID="Iv1.1234567890abcdef",
            APP_KEY_SET="true",
        ),
        api_pages=['[{"filename": ".github/workflows/release.yml"}]'],
    )
    assert proc.returncode == 0, proc.stderr
    assert outputs == {"merge": "false", "mint-app-token": "false"}
    assert calls == []


@pytest.mark.parametrize(
    "pages",
    [
        ['[{"filename": ".github/workflows/release.yml"}]'],
        ['[{"filename": "README.md"}]', '[{"filename": ".github/workflows/ci.yml"}]'],
        ['[{"filename": "old/ci.yml", "previous_filename": ".github/workflows/ci.yml"}]'],
        ['[{"filename": ".GitHub/Workflows/Release.yml"}]'],
        ['[{"filename": ".github/workflows/nested/ci.yml"}]'],
    ],
)
def test_decide_mints_app_token_when_app_configured_and_pr_touches_workflows(tmp_path, pages):
    proc, outputs, calls = _run_step(
        "decide",
        tmp_path,
        _decide_env(CLIENT_ID="Iv1.1234567890abcdef", APP_KEY_SET="true"),
        api_pages=pages,
    )
    assert proc.returncode == 0, proc.stderr
    assert outputs == {"merge": "true", "mint-app-token": "true"}
    assert len(calls) == 1
    assert calls[0].startswith("TOKEN=ghs_default_github_token ")
    assert "repos/ChiefGyk3D/typo-sniper/pulls/73/files?per_page=100" in calls[0]


@pytest.mark.parametrize(
    "pages",
    [
        ['[{"filename": "requirements.txt"}, {"filename": "pyproject.toml"}]'],
        ['[{"filename": ".github/workflows-backup/ci.yml"}]'],
        ['[{"filename": "docs/.github/workflows/ci.yml"}]'],
        ['[{"filename": ".github/dependabot.yml"}]'],
        ['[{"filename": ".github/workflows"}]'],
    ],
)
def test_decide_skips_app_token_when_pr_does_not_touch_workflows(tmp_path, pages):
    proc, outputs, calls = _run_step(
        "decide",
        tmp_path,
        _decide_env(CLIENT_ID="Iv1.1234567890abcdef", APP_KEY_SET="true"),
        api_pages=pages,
    )
    assert proc.returncode == 0, proc.stderr
    assert outputs == {"merge": "true", "mint-app-token": "false"}
    assert len(calls) == 1


def test_decide_warns_and_falls_back_when_app_is_half_configured(tmp_path):
    p1, out1, calls1 = _run_step("decide", tmp_path / "c1", _decide_env(CLIENT_ID="Iv1.abc", APP_KEY_SET="false"))
    assert p1.returncode == 0, p1.stderr
    assert out1 == {"merge": "true", "mint-app-token": "false"}
    assert "::warning title=Auto-merge::client-id is set without AUTO_MERGE_APP_PRIVATE_KEY" in p1.stdout
    assert "Dependabot secrets" in p1.stdout
    assert calls1 == []

    p2, out2, calls2 = _run_step("decide", tmp_path / "c2", _decide_env(CLIENT_ID="", APP_KEY_SET="true"))
    assert p2.returncode == 0, p2.stderr
    assert out2 == {"merge": "true", "mint-app-token": "false"}
    assert "::warning title=Auto-merge::AUTO_MERGE_APP_PRIVATE_KEY is set without client-id" in p2.stdout
    assert calls2 == []


@pytest.mark.parametrize(
    "bad_env",
    [
        {"METHOD": "fast-forward"},
        {"MAX": "all"},
        {"CLIENT_ID": "Iv1.bad space"},
        {"CLIENT_ID": "Iv1;id"},
        {"CLIENT_ID": "Iv1\nnext"},
        {"CLIENT_ID": "a" * 129},
        {"CLIENT_ID": "Iv1.ok", "APP_KEY_SET": "true", "REPO": "owner/repo/../../evil"},
        {"CLIENT_ID": "Iv1.ok", "APP_KEY_SET": "true", "PR_NUMBER": "73/commits"},
    ],
)
def test_decide_rejects_invalid_or_hostile_inputs_fail_closed(tmp_path, bad_env):
    proc, _outputs, calls = _run_step(
        "decide",
        tmp_path,
        _decide_env(**bad_env),
        api_pages=['[{"filename": "README.md"}]'],
    )
    assert proc.returncode != 0
    assert calls == []


def test_decide_fails_closed_on_api_error_empty_list_malformed_json_or_truncation(tmp_path):
    env = _decide_env(CLIENT_ID="Iv1.1234567890abcdef", APP_KEY_SET="true")

    # API error
    p_err, _, _ = _run_step("decide", tmp_path / "err", env, api_exit=1)
    assert p_err.returncode != 0

    # Empty array (0 files)
    p_empty, _, _ = _run_step("decide", tmp_path / "empty", env, api_pages=["[]"])
    assert p_empty.returncode != 0

    # Non-array JSON object
    p_obj, _, _ = _run_step("decide", tmp_path / "obj", env, api_pages=['{"message": "not found"}'])
    assert p_obj.returncode != 0

    # Malformed stdout from API
    p_raw, _, _ = _run_step("decide", tmp_path / "raw", env, raw_api_stdout="not-a-count maybe\n")
    assert p_raw.returncode != 0

    # 3000-file truncation without a workflow match fails closed
    p_trunc, _, _ = _run_step("decide", tmp_path / "trunc", env, raw_api_stdout="1500 false\n1500 false\n")
    assert p_trunc.returncode != 0
    assert "3000-file API limit" in p_trunc.stdout

    # 3000-file listing that DID find a workflow match succeeds and mints the App token
    p_trunc_hit, out_hit, _ = _run_step("decide", tmp_path / "trunc_hit", env, raw_api_stdout="1500 false\n1500 true\n")
    assert p_trunc_hit.returncode == 0, p_trunc_hit.stderr
    assert out_hit == {"merge": "true", "mint-app-token": "true"}


# --- merge step behavior under bash -----------------------------------------


@pytest.mark.parametrize("method", ["squash", "merge", "rebase"])
def test_merge_step_runs_gh_pr_merge_with_selected_token(tmp_path, method):
    proc, _, calls = _run_step(
        "Merge it when the required checks pass",
        tmp_path,
        {
            "GH_TOKEN": "ghs_minted_app_token",
            "MINT_APP_TOKEN": "true",
            "APP_TOKEN_SET": "true",
            "PR_URL": "https://github.com/ChiefGyk3D/typo-sniper/pull/73",
            "METHOD": method,
        },
    )
    assert proc.returncode == 0, proc.stderr
    assert calls == [
        f"TOKEN=ghs_minted_app_token ARGS=pr merge --auto --{method} https://github.com/ChiefGyk3D/typo-sniper/pull/73"
    ]


def test_merge_step_fails_closed_when_app_token_expected_but_missing(tmp_path):
    proc, _, calls = _run_step(
        "Merge it when the required checks pass",
        tmp_path,
        {
            "GH_TOKEN": "ghs_default_github_token",
            "MINT_APP_TOKEN": "true",
            "APP_TOKEN_SET": "false",
            "PR_URL": "https://github.com/ChiefGyk3D/typo-sniper/pull/73",
            "METHOD": "squash",
        },
    )
    assert proc.returncode != 0
    assert "expected a GitHub App installation token" in proc.stdout
    assert calls == []


@pytest.mark.parametrize(
    ("pr_url", "method"),
    [
        ("--delete-branch", "squash"),
        ("http://github.com/ChiefGyk3D/typo-sniper/pull/73", "squash"),
        ("https://github.com/ChiefGyk3D/typo-sniper/issues/73", "squash"),
        ("https://github.com/ChiefGyk3D/typo-sniper/pull/73 --admin", "squash"),
        ("https://github.com/ChiefGyk3D/typo-sniper/pull/73", "invalid"),
    ],
)
def test_merge_step_rejects_bad_pr_url_or_method(tmp_path, pr_url, method):
    proc, _, calls = _run_step(
        "Merge it when the required checks pass",
        tmp_path,
        {
            "GH_TOKEN": "ghs_default_github_token",
            "MINT_APP_TOKEN": "false",
            "APP_TOKEN_SET": "false",
            "PR_URL": pr_url,
            "METHOD": method,
        },
    )
    assert proc.returncode != 0
    assert calls == []
