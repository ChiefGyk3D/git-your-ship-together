"""Contract and behavioral tests for scripts/check-claude-gitlinks.sh and workflow integration (#217)."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml
from test_new_repo import STDLIB_NON_PACKAGE, adopt, write
from workflow_files import REPO, WORKFLOWS_DIR, collect_workflows

SCRIPT = REPO / "scripts" / "check-claude-gitlinks.sh"
BASELINE = REPO / "BASELINE.md"
GITIGNORE = REPO / ".gitignore"
EM_DASH = "\u2014"

# Always-required job in each shared language CI workflow that runs the check right after checkout.
WORKFLOW_JOBS: dict[str, str] = {
    "python-ci.yml": "lint",
    "bash-ci.yml": "shellcheck",
    "tofu-ci.yml": "fmt",
    "node-ci.yml": "test",
    "arduino-ci.yml": "compile",
}


def _git(cwd: Path, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    run_env = os.environ.copy()
    if env:
        run_env.update(env)
    done = subprocess.run(
        ["git", *args],
        cwd=cwd,
        env=run_env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert done.returncode == 0, f"git {' '.join(args)} failed: {done.stdout}{done.stderr}"
    return done


def _init_repo(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    _git(path, "init", "-q")
    _git(path, "config", "user.email", "test@example.invalid")
    _git(path, "config", "user.name", "Test User")
    (path / "README.md").write_text("# test\n", encoding="utf-8")
    _git(path, "add", "README.md")
    _git(path, "commit", "-q", "-m", "initial")
    return path


def _make_nested_commit(path: Path) -> str:
    _init_repo(path)
    return _git(path, "rev-parse", "HEAD").stdout.strip()


def _stage_gitlink(repo: Path, rel_path: str, commit_sha: str) -> None:
    _git(repo, "update-index", "--add", "--cacheinfo", f"160000,{commit_sha},{rel_path}")


def _run_script(
    cwd: Path,
    *args: str,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    run_env = os.environ.copy()
    if env:
        run_env.update(env)
    return subprocess.run(
        [str(SCRIPT), *args],
        cwd=cwd,
        env=run_env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def _workflow_doc(name: str) -> dict:
    workflows = {p.name: p for p in collect_workflows(WORKFLOWS_DIR)}
    assert name in workflows
    return yaml.safe_load(workflows[name].read_text(encoding="utf-8"))


def _inlined_script(step_run: str) -> str:
    lines = step_run.splitlines()
    start = next(i for i, line in enumerate(lines) if line == "bash -s -- \"$@\" <<'SH'")
    end = max(i for i, line in enumerate(lines) if line == "SH")
    return "\n".join(lines[start + 1 : end]) + "\n"


# --- static hygiene ----------------------------------------------------------


def test_script_exists_is_executable_and_passes_bash_and_shellcheck():
    assert SCRIPT.is_file()
    assert os.access(SCRIPT, os.X_OK), "scripts/check-claude-gitlinks.sh must be executable"
    assert EM_DASH not in SCRIPT.read_text(encoding="utf-8")

    syntax = subprocess.run(["bash", "-n", str(SCRIPT)], capture_output=True, text=True, timeout=15, check=False)
    assert syntax.returncode == 0, syntax.stderr

    sc = shutil.which("shellcheck")
    if sc is None:
        if os.environ.get("CI"):
            pytest.fail("shellcheck must be available in CI")
        pytest.skip("shellcheck not installed locally")
    lint = subprocess.run([sc, "-s", "bash", str(SCRIPT)], capture_output=True, text=True, timeout=30, check=False)
    assert lint.returncode == 0, lint.stdout + lint.stderr


def test_help_and_bad_arguments(tmp_path):
    help_res = _run_script(tmp_path, "--help")
    assert help_res.returncode == 0
    assert "--require-ignore" in help_res.stdout

    bad_opt = _run_script(tmp_path, "--bogus\n::error::forged")
    assert bad_opt.returncode == 2
    assert "\n::error::forged" not in bad_opt.stderr
    assert "unknown option" in bad_opt.stderr

    extra_arg = _run_script(tmp_path, "--require-ignore", "extra")
    assert extra_arg.returncode == 2
    assert "unexpected extra argument" in extra_arg.stderr


# --- real git repository behavior --------------------------------------------


def test_clean_repo_and_regular_claude_files_pass(tmp_path):
    repo = _init_repo(tmp_path / "repo")
    (repo / ".claude").mkdir()
    (repo / ".claude" / "settings.json").write_text("{}\n", encoding="utf-8")
    _git(repo, "add", ".claude/settings.json")

    res = _run_script(repo)
    assert res.returncode == 0, res.stdout + res.stderr
    assert "ok: no gitlink under .claude/" in res.stdout


def test_embedded_gitlink_under_claude_fails(tmp_path):
    repo = _init_repo(tmp_path / "repo")
    wt = repo / ".claude" / "worktrees" / "agent-1"
    _make_nested_commit(wt)
    _git(repo, "add", ".claude/worktrees/agent-1")

    res = _run_script(repo)
    assert res.returncode == 1, res.stdout + res.stderr
    assert "gitlink" in res.stderr
    assert ".claude/worktrees/agent-1" in res.stderr


@pytest.mark.parametrize("rel_path", [".claude", ".claude/worktrees/wt", "packages/app/.claude/worktrees/wt"])
def test_staged_mode_160000_gitlinks_at_or_under_claude_fail(tmp_path, rel_path):
    repo = _init_repo(tmp_path / "repo")
    sha = _make_nested_commit(tmp_path / "sub")
    _stage_gitlink(repo, rel_path, sha)

    res = _run_script(repo)
    assert res.returncode == 1, res.stdout + res.stderr
    assert rel_path in res.stderr


def test_ignored_untracked_files_and_worktree_under_claude_worktrees_pass(tmp_path):
    repo = _init_repo(tmp_path / "repo")
    (repo / ".gitignore").write_text(".claude/worktrees/\n", encoding="utf-8")
    _git(repo, "add", ".gitignore")
    _git(repo, "commit", "-q", "-m", "ignore claude worktrees")

    # Create an untracked nested git repo and files under .claude/worktrees/
    _make_nested_commit(repo / ".claude" / "worktrees" / "wt-1")
    (repo / ".claude" / "worktrees" / "notes.txt").write_text("untracked\n", encoding="utf-8")
    _git(repo, "add", "-A")

    res = _run_script(repo, "--require-ignore")
    assert res.returncode == 0, res.stdout + res.stderr
    assert "ok: no gitlink under .claude/" in res.stdout


def test_normal_submodule_outside_claude_passes(tmp_path):
    repo = _init_repo(tmp_path / "repo")
    sha = _make_nested_commit(tmp_path / "sub")
    _stage_gitlink(repo, "vendor/lib", sha)
    _stage_gitlink(repo, ".claude-other/sub", sha)

    res = _run_script(repo)
    assert res.returncode == 0, res.stdout + res.stderr


def test_require_ignore_enforces_repo_gitignore_and_rejects_bypasses(tmp_path):
    # No .gitignore -> fails
    repo = _init_repo(tmp_path / "no-ignore")
    res = _run_script(repo, "--require-ignore")
    assert res.returncode == 1
    assert ".claude/worktrees/" in res.stderr

    # Root .gitignore with .claude/worktrees/ -> passes
    (repo / ".gitignore").write_text(".claude/worktrees/\n", encoding="utf-8")
    assert _run_script(repo, "--require-ignore").returncode == 0

    # Root .gitignore with .claude/ -> passes
    (repo / ".gitignore").write_text(".claude/\n", encoding="utf-8")
    assert _run_script(repo, "--require-ignore").returncode == 0

    # Nested .claude/.gitignore with worktrees/ -> passes
    (repo / ".gitignore").unlink()
    (repo / ".claude").mkdir()
    (repo / ".claude" / ".gitignore").write_text("worktrees/\n", encoding="utf-8")
    assert _run_script(repo, "--require-ignore").returncode == 0
    (repo / ".claude" / ".gitignore").unlink()

    # Narrow ignore matching only probe -> fails
    (repo / ".gitignore").write_text(".claude/worktrees/probe\n", encoding="utf-8")
    assert _run_script(repo, "--require-ignore").returncode == 1

    # Negated ignore rule -> fails
    (repo / ".gitignore").write_text(".claude/worktrees/*\n!.claude/worktrees/probe\n", encoding="utf-8")
    assert _run_script(repo, "--require-ignore").returncode == 1

    # Ignored ONLY in .git/info/exclude (not committed to .gitignore) -> fails
    (repo / ".gitignore").unlink()
    (repo / ".git" / "info").mkdir(parents=True, exist_ok=True)
    (repo / ".git" / "info" / "exclude").write_text(".claude/worktrees/\n", encoding="utf-8")
    assert _run_script(repo, "--require-ignore").returncode == 1
    (repo / ".git" / "info" / "exclude").write_text("", encoding="utf-8")

    # Ignored ONLY in global core.excludesFile -> fails
    global_ignore = tmp_path / "global-ignore"
    global_ignore.write_text(".claude/worktrees/\n", encoding="utf-8")
    _git(repo, "config", "core.excludesFile", str(global_ignore))
    assert _run_script(repo, "--require-ignore").returncode == 1

    # Symlinked .gitignore -> fails
    (repo / ".gitignore").symlink_to(global_ignore)
    assert _run_script(repo, "--require-ignore").returncode == 1

    # Even with valid .gitignore, an already-staged gitlink under .claude/ still fails
    (repo / ".gitignore").unlink()
    (repo / ".gitignore").write_text(".claude/worktrees/\n", encoding="utf-8")
    sha = _make_nested_commit(tmp_path / "sub")
    _stage_gitlink(repo, ".claude/worktrees/leaked", sha)
    both = _run_script(repo, "--require-ignore")
    assert both.returncode == 1
    assert ".claude/worktrees/leaked" in both.stderr


def test_outside_git_repo_and_bare_repo_exit_two(tmp_path):
    plain = tmp_path / "not-a-repo"
    plain.mkdir()
    res = _run_script(plain)
    assert res.returncode == 2
    assert "not inside a git checkout" in res.stderr

    bare = tmp_path / "bare.git"
    bare.mkdir()
    _git(bare, "init", "--bare", "-q")
    res_bare = _run_script(bare)
    assert res_bare.returncode == 2
    assert "not inside a git checkout" in res_bare.stderr


def test_spaces_newlines_and_workflow_command_text_in_paths(tmp_path):
    repo = _init_repo(tmp_path / "repo")
    # Regular file with spaces and newline under .claude/ passes
    weird_dir = repo / ".claude" / "dir with space"
    weird_dir.mkdir(parents=True)
    weird_file = weird_dir / "file\nwith\nnewlines.txt"
    weird_file.write_text("ok\n", encoding="utf-8")
    _git(repo, "add", ".claude")
    ok = _run_script(repo)
    assert ok.returncode == 0, ok.stdout + ok.stderr

    # Gitlink with spaces, newline and forged workflow command fails cleanly on one sanitized line
    sha = _make_nested_commit(tmp_path / "sub")
    evil_path = ".claude/worktrees/wt with space\n::error::forged"
    _stage_gitlink(repo, evil_path, sha)
    bad = _run_script(repo)
    assert bad.returncode == 1
    assert "\n::error::forged" not in bad.stderr
    assert len(bad.stderr.strip().splitlines()) == 1
    assert ".claude/worktrees/wt with space?::error::forged" in bad.stderr


def test_fail_closed_on_malformed_ls_files_or_check_ignore_fatal(tmp_path):
    repo = _init_repo(tmp_path / "repo")
    fake_bin = tmp_path / "fake-bin"
    fake_bin.mkdir()
    real_git = shutil.which("git")
    assert real_git is not None

    # Fake git returning malformed ls-files entries (missing tab, bogus header, empty path,
    # bad stage, trailing newline in header, or non-NUL-terminated tail) -> all exit 2
    sha40 = "a" * 40
    sha64 = "b" * 64
    malformed_payloads = [
        ("missing-tab", b"160000 " + sha40.encode() + b" 0 no-tab-here\0"),
        ("bogus-header", b"bogus\t.claude/link\0"),
        ("empty-path", b"160000 " + sha40.encode() + b" 0\t\0"),
        ("bad-stage", b"160000 " + sha40.encode() + b" 4\t.claude/link\0"),
        ("header-newline", b"160000 " + sha40.encode() + b" 0\n\t.claude/link\0"),
        ("bad-oid-len", b"160000 " + (b"c" * 50) + b" 0\t.claude/link\0"),
        ("unterminated-tail", b"160000 " + sha40.encode() + b" 0\t.claude/link"),
        (
            "valid-then-unterminated-tail",
            b"100644 " + sha40.encode() + b" 0\tREADME.md\0" + b"160000 " + sha40.encode() + b" 0\t.claude/link",
        ),
    ]
    payload_file = tmp_path / "ls-files.bin"
    fake_git = fake_bin / "git"
    fake_git.write_text(
        f"""#!/usr/bin/env bash
for a in "$@"; do
  if [ "$a" = "ls-files" ]; then
    cat {str(payload_file)!r}
    exit 0
  fi
done
exec {real_git!r} "$@"
""",
        encoding="utf-8",
    )
    fake_git.chmod(0o700)
    fake_env = {"PATH": f"{fake_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}"}

    for label, data in malformed_payloads:
        payload_file.write_bytes(data)
        res_malformed = _run_script(repo, env=fake_env)
        assert res_malformed.returncode == 2, f"{label}: expected exit 2, got {res_malformed.returncode}"
        assert "malformed git ls-files" in res_malformed.stderr, label

    # Positive control: valid SHA-256 (64-hex) normal entry passes, SHA-256 .claude/ gitlink fails with exit 1
    payload_file.write_bytes(b"100644 " + sha64.encode() + b" 0\tREADME.md\0")
    res_sha256_ok = _run_script(repo, env=fake_env)
    assert res_sha256_ok.returncode == 0, res_sha256_ok.stdout + res_sha256_ok.stderr

    payload_file.write_bytes(b"160000 " + sha64.encode() + b" 0\t.claude/worktrees/wt\0")
    res_sha256_fail = _run_script(repo, env=fake_env)
    assert res_sha256_fail.returncode == 1, res_sha256_fail.stdout + res_sha256_fail.stderr

    # Fake git returning 128 on check-ignore -> exit 2
    fake_git.write_text(
        f"""#!/usr/bin/env bash
for a in "$@"; do
  if [ "$a" = "check-ignore" ]; then
    exit 128
  fi
done
exec {real_git!r} "$@"
""",
        encoding="utf-8",
    )
    res_fatal = _run_script(
        repo, "--require-ignore", env={"PATH": f"{fake_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}"}
    )
    assert res_fatal.returncode == 2
    assert "cannot evaluate git ignore rules" in res_fatal.stderr


# --- workflow contract and byte-for-byte parity ------------------------------


@pytest.mark.parametrize(("wf_name", "job_name"), sorted(WORKFLOW_JOBS.items()))
def test_workflow_inputs_step_wiring_and_byte_for_byte_parity(wf_name: str, job_name: str):
    doc = _workflow_doc(wf_name)
    triggers = doc.get("on") or doc.get(True)
    inputs = triggers["workflow_call"]["inputs"]

    assert inputs["claude-gitlink-check"]["type"] == "boolean"
    assert inputs["claude-gitlink-check"]["default"] is True
    assert inputs["require-claude-worktrees-ignore"]["type"] == "boolean"
    assert inputs["require-claude-worktrees-ignore"]["default"] is False

    job = doc["jobs"][job_name]
    assert "if" not in job, f"{wf_name}:{job_name} must remain always-required"
    steps = job["steps"]

    checkout_idx = next(i for i, s in enumerate(steps) if str(s.get("uses", "")).startswith("actions/checkout@"))
    check_idx = next(i for i, s in enumerate(steps) if s.get("name") == "Check for .claude/ gitlinks")
    assert check_idx == checkout_idx + 1, f"{wf_name}:{job_name} must run the check right after checkout"

    step = steps[check_idx]
    assert step["if"] == "inputs.claude-gitlink-check"
    assert step["timeout-minutes"] == 1
    assert step["shell"] == "bash"
    assert step["working-directory"] == "${{ github.workspace }}"
    assert step["env"] == {"REQUIRE_IGNORE": "${{ inputs.require-claude-worktrees-ignore }}"}
    assert "continue-on-error" not in step
    assert "${{" not in step["run"], f"{wf_name}:{job_name} must not interpolate expressions into run:"

    inlined = _inlined_script(step["run"])
    assert inlined == SCRIPT.read_text(encoding="utf-8"), (
        f"{wf_name}:{job_name} inlined script drifted from scripts/check-claude-gitlinks.sh"
    )

    # Ensure no other job in the workflow carries a stale duplicate copy
    all_hits = [j for j, body in doc["jobs"].items() for s in body.get("steps", []) if s.get("name") == step["name"]]
    assert all_hits == [job_name]


@pytest.mark.parametrize(("wf_name", "job_name"), sorted(WORKFLOW_JOBS.items()))
def test_workflow_step_executes_under_bash_with_env_flags(wf_name: str, job_name: str, tmp_path: Path):
    doc = _workflow_doc(wf_name)
    step = next(s for s in doc["jobs"][job_name]["steps"] if s.get("name") == "Check for .claude/ gitlinks")

    repo = _init_repo(tmp_path / wf_name.removesuffix(".yml"))
    base_env = {**os.environ, "REQUIRE_IGNORE": "false"}
    ok = subprocess.run(
        ["bash", "-eo", "pipefail", "-c", step["run"]],
        cwd=repo,
        env=base_env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert ok.returncode == 0, ok.stdout + ok.stderr

    # REQUIRE_IGNORE=true fails without .gitignore and passes with .claude/worktrees/
    req_fail = subprocess.run(
        ["bash", "-eo", "pipefail", "-c", step["run"]],
        cwd=repo,
        env={**os.environ, "REQUIRE_IGNORE": "true"},
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert req_fail.returncode == 1

    (repo / ".gitignore").write_text(".claude/worktrees/\n", encoding="utf-8")
    req_ok = subprocess.run(
        ["bash", "-eo", "pipefail", "-c", step["run"]],
        cwd=repo,
        env={**os.environ, "REQUIRE_IGNORE": "true"},
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert req_ok.returncode == 0, req_ok.stdout + req_ok.stderr

    # Invalid boolean fails closed with exit 2
    bad_bool = subprocess.run(
        ["bash", "-eo", "pipefail", "-c", step["run"]],
        cwd=repo,
        env={**os.environ, "REQUIRE_IGNORE": "maybe"},
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert bad_bool.returncode == 2
    assert "::error title=claude-gitlink-check::" in bad_bool.stdout


def test_ci_yml_dogfoods_require_claude_worktrees_ignore():
    ci_doc = _workflow_doc("ci.yml")
    assert ci_doc["jobs"]["fixture-ci"]["with"]["require-claude-worktrees-ignore"] is True


# --- repo baseline, GYST .gitignore, and new-repo.sh -------------------------


def test_gyst_own_repo_ignores_claude_worktrees_and_passes_strict_check():
    assert ".claude/worktrees/" in GITIGNORE.read_text(encoding="utf-8").splitlines()
    assert ".claude/worktrees/" in BASELINE.read_text(encoding="utf-8")
    assert "claude-gitlink-check" in BASELINE.read_text(encoding="utf-8")

    res = _run_script(REPO, "--require-ignore")
    assert res.returncode == 0, res.stdout + res.stderr


def test_new_repo_sh_writes_or_updates_gitignore_safely(tmp_path):
    # Repo without .gitignore gets one with .claude/worktrees/
    out_new = tmp_path / "out_new"
    adopt(write(tmp_path / "tree_new", STDLIB_NON_PACKAGE), out_new)
    gi_new = (out_new / ".gitignore").read_text(encoding="utf-8")
    assert ".claude/worktrees/" in gi_new.splitlines()

    # Repo with existing .gitignore lacking .claude/worktrees/ gets it appended
    out_append = tmp_path / "out_append"
    adopt(write(tmp_path / "tree_append", {**STDLIB_NON_PACKAGE, ".gitignore": "*.pyc\n"}), out_append)
    gi_append = (out_append / ".gitignore").read_text(encoding="utf-8")
    assert "*.pyc" in gi_append.splitlines()
    assert ".claude/worktrees/" in gi_append.splitlines()

    # Repo whose .gitignore already ignores .claude/worktrees/ is left alone
    out_keep = tmp_path / "out_keep"
    adopt(write(tmp_path / "tree_keep", {**STDLIB_NON_PACKAGE, ".gitignore": ".claude/worktrees/\n"}), out_keep)
    assert not (out_keep / ".gitignore").exists()

    # Daybreak R1-01: leading space in .gitignore is literal in Git (does NOT ignore .claude/worktrees/)
    out_lead = tmp_path / "out_lead"
    adopt(write(tmp_path / "tree_lead", {**STDLIB_NON_PACKAGE, ".gitignore": " .claude/worktrees/\n"}), out_lead)
    gi_lead = (out_lead / ".gitignore").read_text(encoding="utf-8")
    assert ".claude/worktrees/" in gi_lead.splitlines()

    # Negated rule does not effectively ignore .claude/worktrees/probe, so rule is appended
    out_neg = tmp_path / "out_neg"
    adopt(
        write(
            tmp_path / "tree_neg",
            {**STDLIB_NON_PACKAGE, ".gitignore": ".claude/worktrees/*\n!.claude/worktrees/probe\n"},
        ),
        out_neg,
    )
    gi_neg = (out_neg / ".gitignore").read_text(encoding="utf-8")
    assert ".claude/worktrees/" in gi_neg.splitlines()

    # Daybreak R1-02: symlinked, FIFO, oversized, or non-UTF-8 .gitignore fails closed
    new_repo_script = REPO / "scripts" / "new-repo.sh"
    outside = tmp_path / "outside.ignore"
    outside.write_text("secret\n", encoding="utf-8")
    tree_sym = write(tmp_path / "tree_sym", STDLIB_NON_PACKAGE)
    (tree_sym / ".gitignore").symlink_to(outside)
    out_sym = tmp_path / "out_sym"
    out_sym.mkdir()
    res_sym = subprocess.run(
        [
            str(new_repo_script),
            "ChiefGyk3D/example",
            "--dry-run",
            "--path",
            str(tree_sym),
            "--out",
            str(out_sym),
            "--pin",
            "v9.9.9",
            "--sha",
            "d5d9556afeeb06f78419b91ecb5d146e789c6d51",
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert res_sym.returncode != 0
    assert ".gitignore" in res_sym.stderr
    assert not (out_sym / ".gitignore").exists()
    assert outside.read_text(encoding="utf-8") == "secret\n"

    tree_big = write(tmp_path / "tree_big", STDLIB_NON_PACKAGE)
    (tree_big / ".gitignore").write_bytes(b"a" * (1024 * 1024 + 1))
    out_big = tmp_path / "out_big"
    out_big.mkdir()
    res_big = subprocess.run(
        [
            str(new_repo_script),
            "ChiefGyk3D/example",
            "--dry-run",
            "--path",
            str(tree_big),
            "--out",
            str(out_big),
            "--pin",
            "v9.9.9",
            "--sha",
            "d5d9556afeeb06f78419b91ecb5d146e789c6d51",
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert res_big.returncode != 0
    assert "1 MiB" in res_big.stderr

    if hasattr(os, "mkfifo"):
        tree_fifo = write(tmp_path / "tree_fifo", STDLIB_NON_PACKAGE)
        os.mkfifo(tree_fifo / ".gitignore")
        out_fifo = tmp_path / "out_fifo"
        out_fifo.mkdir()
        res_fifo = subprocess.run(
            [
                str(new_repo_script),
                "ChiefGyk3D/example",
                "--dry-run",
                "--path",
                str(tree_fifo),
                "--out",
                str(out_fifo),
                "--pin",
                "v9.9.9",
                "--sha",
                "d5d9556afeeb06f78419b91ecb5d146e789c6d51",
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert res_fifo.returncode != 0
        assert ".gitignore" in res_fifo.stderr
