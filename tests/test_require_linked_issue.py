"""Pull request linked-issue check behavior and the reusable workflow that carries it."""

from __future__ import annotations

import importlib.util
import os
import re
import shutil
import subprocess
import sys
import time

import pytest
import yaml
from workflow_files import REPO, WORKFLOWS_DIR

SCRIPT = REPO / "scripts" / "check_linked_issue.py"
WORKFLOW = WORKFLOWS_DIR / "require-linked-issue.yml"

_spec = importlib.util.spec_from_file_location("check_linked_issue", SCRIPT)
assert _spec is not None and _spec.loader is not None
mod = importlib.util.module_from_spec(_spec)
sys.modules["check_linked_issue"] = mod
_spec.loader.exec_module(mod)


def run_check(
    *,
    title: str = "Update workflow checks",
    body: str = "",
    number: str | int | None = 50,
    repo: str | None = "ChiefGyk3D/git-your-ship-together",
    author: str = "octocat",
    author_type: str = "User",
    exempt_authors: str = "",
    exempt_repos: str = "",
    allow_jira: str | None = None,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    for key in (
        "PR_TITLE",
        "PR_BODY",
        "PR_NUMBER",
        "PR_REPO",
        "PR_AUTHOR",
        "PR_AUTHOR_TYPE",
        "EXEMPT_AUTHORS",
        "EXEMPT_REPOS",
        "ALLOW_JIRA",
    ):
        env.pop(key, None)
    env["PR_TITLE"] = title
    env["PR_BODY"] = body
    if number is not None:
        env["PR_NUMBER"] = str(number)
    if repo is not None:
        env["PR_REPO"] = repo
    env["PR_AUTHOR"] = author
    env["PR_AUTHOR_TYPE"] = author_type
    env["EXEMPT_AUTHORS"] = exempt_authors
    env["EXEMPT_REPOS"] = exempt_repos
    if allow_jira is not None:
        env["ALLOW_JIRA"] = allow_jira
    return subprocess.run(
        [sys.executable, "-I", str(SCRIPT)],
        cwd=REPO,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=5,
    )


# --- valid links -------------------------------------------------------------


@pytest.mark.parametrize(
    ("body", "expected_match"),
    [
        ("Closes #12", "#12"),
        ("close #12", "#12"),
        ("Closed: #12", "#12"),
        ("Fixes #42", "#42"),
        ("fix #42", "#42"),
        ("FIXED: #42", "#42"),
        ("Resolves #7", "#7"),
        ("resolve #7", "#7"),
        ("resolved #7", "#7"),
        ("Refs #99", "#99"),
        ("ref #99", "#99"),
        ("Reference #99", "#99"),
        ("References: #99", "#99"),
        ("Part of #164", "#164"),
        ("part of: #164", "#164"),
        ("Refs ChiefGyk3D/scrum-around-and-find-out#54", "ChiefGyk3D/scrum-around-and-find-out#54"),
        ("Closes owner/repo.name#99", "owner/repo.name#99"),
        ("Fixes a/b#1", "a/b#1"),
        # Same number as this PR (50) in a different repository is NOT a self-reference.
        ("Refs other-org/other-repo#50", "other-org/other-repo#50"),
        (
            "Closes https://github.com/ChiefGyk3D/git-your-ship-together/issues/164",
            "ChiefGyk3D/git-your-ship-together#164",
        ),
        (
            "Refs HTTPS://GitHub.com/owner/repo/issues/42#issuecomment-12345",
            "owner/repo#42",
        ),
        # CRLF line endings from GitHub web UI.
        ("Summary\r\n\r\nCloses #164\r\n", "#164"),
        # Valid link after an ignored self-reference.
        ("Refs #50\nCloses #164", "#164"),
        # Valid link after HTML comment and fenced code block.
        ("<!-- Closes #1 -->\nCloses #164", "#164"),
        ("```text\n<!--\n```\nCloses #164", "#164"),
        ("<!--\n```\n-->\nCloses #164", "#164"),
        ("`<!--` Closes #164", "#164"),
        ("> ```\n> Closes #1\nCloses #164", "#164"),
        ("- ```\n  Closes #1\n  ```\n- Closes #164", "#164"),
        ("Closes https://github.com/owner/repo/issues/164.", "owner/repo#164"),
        ("(Closes https://github.com/owner/repo/issues/164)", "owner/repo#164"),
        ("Closes #164.", "#164"),
        # Daybreak R164-05: 4-space or tab-indented fence marker is code content, not a fence opener.
        ("    ~~~\nCloses #164", "#164"),
        ("\t~~~\nCloses #164", "#164"),
    ],
)
def test_accepts_valid_github_links_in_body(body, expected_match):
    result = run_check(body=body, number=50)
    assert result.returncode == 0, result.stdout + result.stderr
    assert f"match={expected_match}" in result.stdout
    assert "::notice title=Require linked issue::" in result.stdout


@pytest.mark.parametrize(
    ("title", "expected_match"),
    [
        ("Implement linked issue check (Closes #164)", "#164"),
        ("Fix parser bug (Refs owner/repo#99)", "owner/repo#99"),
        ("PROJ-42 Fix parser bug", "PROJ-42"),
        ("Update auth [SEC2-7]", "SEC2-7"),
    ],
)
def test_accepts_valid_links_in_title(title, expected_match):
    result = run_check(title=title, body="", number=50)
    assert result.returncode == 0, result.stdout + result.stderr
    assert f"match={expected_match}" in result.stdout


def test_jira_keys_can_be_disabled_via_allow_jira_false():
    allowed = run_check(title="PROJ-123 Add check", allow_jira="true")
    assert allowed.returncode == 0, allowed.stdout + allowed.stderr

    rejected = run_check(title="PROJ-123 Add check", allow_jira="false")
    assert rejected.returncode == 1, rejected.stdout + rejected.stderr
    assert "::error title=Require linked issue::" in rejected.stdout


# --- rejected / missing / fake / comment / code-fenced links -----------------


@pytest.mark.parametrize(
    "body",
    [
        "",
        "Refactored helper functions without linking an issue.",
        "Updated step #12 in the guide.",
        "Closes #0",
        "Closes #012",
        "Closes #N",
        "Closes #12abc",
        "Closes https://github.com/ChiefGyk3D/git-your-ship-together/pull/164",
        "Closes https://evil.example/github.com/owner/repo/issues/164",
        "Closes http://github.com/owner/repo/issues/164",
        "Closes https://github.com/owner/repo/issues/164/extra",
        "Closes https://github.com/owner/repo/issues/164.evil",
        "Closes https://github.com/owner/repo/issues/164?foo=bar",
        "Closes https://github.com/owner/repo/issues/164-evil",
        "Closes #164.evil",
        "Closes owner/..#12",
        "Closes owner/.#12",
        "Closes https://github.com/owner/../issues/12",
        # Non-Jira technical identifiers must not falsely satisfy Jira key matching.
        "Support UTF-8 and SHA-256 hashing",
        "Fix CWE-79 and CVE-2026-12345 per RFC-9110 and ISO-8601",
        "Document EX-0001 and PEP-8 under TLS-1 and HTTP-2",
        "Lowercase proj-123 and one-letter A-1 and path/PROJ-123 and PROJ-123-extra",
        # HTML comments (single-line, multi-line, unclosed, token-splitting).
        "<!-- Closes #164 -->",
        "<!--\nFixes #164\n-->",
        "<!-- unclosed template comment\nCloses #164",
        "Closes<!-- comment -->#164",
        "PRO<!-- comment -->J-42",
        # Fenced code blocks (backticks, tildes, nested fence lengths, unclosed, blockquoted).
        "```\nCloses #164\n```",
        "```markdown\nFixes owner/repo#164\n```",
        "~~~\nResolves #164\n~~~",
        # Daybreak R164-04: 4-space or tab-indented closer inside a fence is code content, not a closer.
        "~~~\n    ~~~\nCloses #164\n~~~",
        "~~~\n\t~~~\nCloses #164\n~~~",
        "- ```\n      ```\n  Closes #164\n  ```",
        "````\n```\nCloses #164\n````",
        "```\nCloses #164",
        "> ```\n> Closes #164\n> ```",
        "> ```\n> > ```\n> Closes #164\n> ```",
        "```\n> ```\nCloses #164\n```",
        "- ```\n  Closes #164\n  ```",
        "1. ```\n   Closes #164\n   ```",
        "- > ```\n  > Closes #164\n  > ```",
        "```\nfoo\n``` Closes #164",
        # Inline code spans (single, double, triple backtick, split keyword/target).
        "`Closes #164`",
        "``Closes ` #164``",
        "```Closes #164```",
        "Closes `#164`",
        "`PROJ-42`",
        # CommonMark differential: unmatched backtick before fence must not skip fence opener.
        "`\n```\nfoo\n`\nCloses #164\n```",
    ],
)
def test_rejects_missing_fake_commented_and_code_fenced_links(body):
    result = run_check(title="Update workflow checks", body=body, number=50)
    assert result.returncode == 1, f"unexpected pass for body={body!r}: {result.stdout}"
    assert "::error title=Require linked issue::" in result.stdout


@pytest.mark.parametrize(
    "body",
    [
        "Closes #50",
        "Refs ChiefGyk3D/git-your-ship-together#50",
        "Fixes chiefgyk3d/GIT-YOUR-SHIP-TOGETHER#50",
        "Resolves https://github.com/ChiefGyk3D/git-your-ship-together/issues/50",
    ],
)
def test_rejects_self_reference_only_pull_requests(body):
    result = run_check(title="Update workflow checks", body=body, number=50)
    assert result.returncode == 1, result.stdout + result.stderr
    assert "only self-reference found" in result.stdout


# --- exemptions --------------------------------------------------------------


@pytest.mark.parametrize(
    ("exempt_authors", "author"),
    [
        ("dependabot[bot]", "dependabot[bot]"),
        ("dependabot", "dependabot[bot]"),
        ("Renovate[bot], Dependabot[bot]", "dependabot[bot]"),
    ],
)
def test_exempt_bot_author_passes_without_issue_link(exempt_authors, author):
    result = run_check(
        title="Bump ruff from 0.17.3 to 0.17.4",
        body="Automated dependency bump.",
        author=author,
        author_type="Bot",
        exempt_authors=exempt_authors,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "exempt bot author" in result.stdout


@pytest.mark.parametrize("author_type", ["User", "Organization", "", "bot", "BOT"])
def test_non_bot_author_never_bypasses_exempt_authors(author_type):
    result = run_check(
        title="Sneaky commit",
        body="No issue here",
        author="dependabot",
        author_type=author_type,
        exempt_authors="dependabot[bot]",
    )
    assert result.returncode == 1, result.stdout + result.stderr


def test_bot_author_is_not_exempt_by_default_or_when_unlisted():
    default_res = run_check(author="dependabot[bot]", author_type="Bot", exempt_authors="")
    assert default_res.returncode == 1

    unlisted_res = run_check(author="other-app[bot]", author_type="Bot", exempt_authors="dependabot[bot]")
    assert unlisted_res.returncode == 1


def test_exempt_repos_matches_case_insensitively_and_requires_exact_match():
    matched = run_check(
        repo="ChiefGyk3D/git-your-ship-together",
        exempt_repos="other/repo, chiefgyk3d/GIT-YOUR-SHIP-TOGETHER",
    )
    assert matched.returncode == 0, matched.stdout + matched.stderr
    assert "exempt repository" in matched.stdout

    unmatched = run_check(
        repo="ChiefGyk3D/git-your-ship-together",
        exempt_repos="ChiefGyk3D/git-your-ship-together-extra",
    )
    assert unmatched.returncode == 1


def test_config_errors_fail_closed_even_when_repo_or_bot_would_be_exempt():
    bad_jira = run_check(
        author="dependabot[bot]",
        author_type="Bot",
        exempt_authors="dependabot[bot]",
        allow_jira="maybe",
    )
    assert bad_jira.returncode == 2

    bad_authors = run_check(
        repo="ChiefGyk3D/git-your-ship-together",
        exempt_repos="ChiefGyk3D/git-your-ship-together",
        exempt_authors="*",
    )
    assert bad_authors.returncode == 2


# --- security: injection, bounds, malformed config, O(N) runtime -------------


def test_workflow_command_injection_and_bidi_are_neutralized_and_body_is_never_echoed():
    evil = "Intro\n::error::forged\r\n%0A::add-mask::secret\x07\u202e$(touch /tmp/rli-pwned)"
    result = run_check(title="Evil title\n::warning::forged", body=evil, number=50)
    assert result.returncode == 1
    assert result.stdout.count("\n") == 1
    assert "::error::forged" not in result.stdout
    assert "::warning::forged" not in result.stdout
    assert "add-mask" not in result.stdout
    assert not (REPO / "/tmp/rli-pwned").exists()

    escaped = mod.workflow_escape("a%b\rc\nd\x00e\u202ef")
    assert escaped == "a%25b%0Dc%0Ad e f"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"number": None},
        {"number": "0"},
        {"number": "-5"},
        {"number": "abc"},
        {"number": "1" * 21},
        {"repo": None},
        {"repo": "no-slash"},
        {"repo": "owner/.."},
        {"repo": "owner/repo with space"},
        {"exempt_authors": "*"},
        {"exempt_authors": "bad user"},
        {"exempt_authors": ",".join(f"bot{i}[bot]" for i in range(101))},
        {"exempt_authors": "a" * 4097},
        {"exempt_repos": "ChiefGyk3D/*"},
        {"exempt_repos": "owner/.."},
        {"exempt_repos": ",".join(f"org/r{i}" for i in range(101))},
        {"exempt_repos": "a/b," * 1500},
        {"allow_jira": "yes"},
        {"allow_jira": ""},
        {"title": "x" * (mod.MAX_TITLE_CHARS + 1)},
        {"body": "x" * (mod.MAX_BODY_CHARS + 1)},
    ],
)
def test_malformed_or_oversized_inputs_fail_closed_with_exit_2(kwargs):
    if len(str(kwargs.get("body", ""))) > 100_000:
        # Exercise evaluate_pull_request directly for >128 KiB bodies so Linux MAX_ARG_STRLEN does not preempt Python.
        env = {
            "PR_REPO": "ChiefGyk3D/git-your-ship-together",
            "PR_NUMBER": "50",
            "PR_TITLE": "Test",
            "PR_BODY": kwargs["body"],
            "PR_AUTHOR": "octocat",
            "PR_AUTHOR_TYPE": "User",
            "EXEMPT_AUTHORS": "",
            "EXEMPT_REPOS": "",
        }
        code, level, msg = mod.evaluate_pull_request(env)
        assert code == 2 and level == "error" and "PR_BODY" in msg
        return

    result = run_check(**kwargs)
    assert result.returncode == 2, f"expected exit 2 for {kwargs!r}: rc={result.returncode} out={result.stdout}"
    assert "Traceback" not in result.stdout + result.stderr


def test_nul_byte_inputs_fail_closed_with_exit_2():
    for field in ("PR_TITLE", "PR_BODY", "PR_REPO", "PR_NUMBER", "PR_AUTHOR", "EXEMPT_AUTHORS", "EXEMPT_REPOS"):
        env = {
            "PR_REPO": "ChiefGyk3D/git-your-ship-together",
            "PR_NUMBER": "50",
            "PR_TITLE": "Closes #12",
            "PR_BODY": "Closes #12",
            "PR_AUTHOR": "octocat",
            "PR_AUTHOR_TYPE": "User",
            "EXEMPT_AUTHORS": "",
            "EXEMPT_REPOS": "",
        }
        env[field] = env[field] + "\x00"
        code, level, _ = mod.evaluate_pull_request(env)
        assert code == 2 and level == "error", f"NUL byte in {field} did not fail closed"


def test_adversarial_backtick_body_runs_in_linear_time():
    adversarial = ("` `` ``` " * 6000) + "\nCloses #164"
    started = time.monotonic()
    result = run_check(body=adversarial, number=50)
    elapsed = time.monotonic() - started
    assert result.returncode == 0, result.stdout + result.stderr
    assert elapsed < 1.5, f"strip_non_prose took {elapsed:.2f}s on adversarial backticks"


def test_adversarial_nested_blockquote_lines_run_in_linear_time():
    adversarial = (">   " * 2000) + "not a fence\nCloses #164"
    started = time.monotonic()
    result = run_check(body=adversarial, number=50)
    elapsed = time.monotonic() - started
    assert result.returncode == 0, result.stdout + result.stderr
    assert elapsed < 1.5, f"strip_non_prose took {elapsed:.2f}s on nested blockquotes"


# --- workflow contract, parity, shellcheck, and dogfooding -------------------


def test_workflow_reads_event_through_env_never_checks_out_and_holds_no_token():
    doc = yaml.safe_load(WORKFLOW.read_text())
    assert doc["permissions"] == {}
    job = doc["jobs"]["check"]
    assert job["permissions"] == {}
    assert not any("actions/checkout@" in str(step.get("uses", "")) for step in job["steps"])

    harden = next(step for step in job["steps"] if str(step.get("uses", "")).startswith("step-security/harden-runner@"))
    assert re.search(r"@[0-9a-f]{40}$", harden["uses"])
    assert harden["with"]["disable-sudo"] is True

    check = next(step for step in job["steps"] if step.get("name") == "Check that the pull request links an issue")
    assert check["if"] == "github.event_name == 'pull_request'"
    assert check["shell"] == "bash"
    assert "${{" not in check["run"]
    assert "set -euo pipefail" in check["run"]
    assert check["env"] == {
        "PR_TITLE": "${{ github.event.pull_request.title }}",
        "PR_BODY": "${{ github.event.pull_request.body }}",
        "PR_NUMBER": "${{ github.event.pull_request.number }}",
        "PR_AUTHOR": "${{ github.event.pull_request.user.login }}",
        "PR_AUTHOR_TYPE": "${{ github.event.pull_request.user.type }}",
        "PR_REPO": "${{ github.repository }}",
        "EXEMPT_AUTHORS": "${{ inputs.exempt-authors }}",
        "EXEMPT_REPOS": "${{ inputs.exempt-repos }}",
        "ALLOW_JIRA": "${{ inputs.allow-jira }}",
    }

    notice = next(step for step in job["steps"] if step.get("name") == "Notice unsupported event")
    assert notice["if"] == "github.event_name != 'pull_request'"
    assert "::notice" in notice["run"]
    assert "${{" not in notice["run"]


def test_workflow_carries_the_script_byte_for_byte():
    text = WORKFLOW.read_text()
    match = re.search(r"          #!/usr/bin/env python3\n(?P<body>.*?)\n          PY\n", text, re.DOTALL)
    assert match, "require-linked-issue.yml has no inlined check_linked_issue.py"
    inlined = "\n".join(line.removeprefix("          ") for line in match.group("body").splitlines())
    assert "#!/usr/bin/env python3\n" + inlined + "\n" == SCRIPT.read_text()


def test_workflow_run_steps_pass_shellcheck():
    shellcheck = shutil.which("shellcheck")
    if shellcheck is None:
        if os.environ.get("CI"):
            pytest.fail("shellcheck is required in CI")
        pytest.skip("shellcheck not installed locally")
    doc = yaml.safe_load(WORKFLOW.read_text())
    checked = 0
    for step in doc["jobs"]["check"]["steps"]:
        run_script = step.get("run")
        if not run_script:
            continue
        checked += 1
        res = subprocess.run(
            [shellcheck, "-s", "bash", "-"],
            input=run_script,
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        assert res.returncode == 0, f"shellcheck failed on step {step.get('name')!r}:\n{res.stdout}\n{res.stderr}"
    assert checked == 3


def test_ci_dogfoods_require_linked_issue_and_gates_on_it():
    doc = yaml.safe_load((WORKFLOWS_DIR / "ci.yml").read_text())
    jobs = doc["jobs"]
    fixture = jobs["fixture-require-linked-issue"]
    assert fixture["uses"] == "./.github/workflows/require-linked-issue.yml"
    assert fixture["needs"] == "changes"
    assert fixture["if"] == "needs.changes.outputs.docs-only != 'true'"
    assert fixture["permissions"] == {}
    assert fixture["with"]["timeout-minutes"] == 5
    assert fixture["with"]["egress-policy-secretless"] == "block"
    assert fixture["with"]["exempt-authors"] == "dependabot[bot]"

    gate = jobs["ci-green"]
    assert "fixture-require-linked-issue" in gate["needs"]
    gate_step = next(step for step in gate["steps"] if step.get("name") == "Every job passed")
    assert "fixture-require-linked-issue" in gate_step["with"]["required-jobs"].split()
    assert "fixture-require-linked-issue" in gate_step["with"]["skippable-jobs"].split()
