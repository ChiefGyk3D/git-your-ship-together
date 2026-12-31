"""PR-unwritable fuzz corpus persistence for python-fuzz.yml (issue #120).

Holds still:
- Trust boundary: pull requests and non-default branches NEVER restore or save
  the Actions corpus cache (preventing both PR cache writes and PR-scope cache
  shadowing). Only trusted default-branch runs (`push`, `schedule`,
  `workflow_dispatch` on `refs/heads/<default_branch>`) restore via
  `actions/cache/restore`, and only passing runs minimize and save via
  `actions/cache/save`.
- Audit-mode isolation: when the effective egress policy is `audit`, no cache
  is restored or saved.
- Sanitization and bounds: `O_NOFOLLOW` regular-file-only reads/writes with
  streaming `os.scandir` reject symlinks, FIFOs, non-hex target directories
  (even >500 invalid entries sorting before valid targets), and oversized files
  both before fuzzing, before `-merge=1`, and before saving; per-target file
  count and fair-share total byte budgets are enforced deterministically.
- Fail-closed minimization: if `-merge=1` fails or yields no regular files for
  a target, that target is skipped rather than saving an unminimized corpus.
- Hygiene: `shell: bash`, zero `${{ }}` in `run:`, `env:`-only wiring,
  `harden-runner` `block` default with `disable-sudo: true`, SHA-pinned
  `actions/cache/restore` and `actions/cache/save` matching the repo's
  `actions/cache` pin, `shellcheck -s bash`, and `zizmor --persona pedantic`.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from workflow_files import REPO, WORKFLOWS_DIR, collect_workflows

WORKFLOW = WORKFLOWS_DIR / "python-fuzz.yml"
EX0001_RECORD = REPO / "docs" / "security" / "exceptions" / "EX-0001-harden-runner-block-westus2.md"
SHA_COMMENT_RE = re.compile(r"^actions/cache(?:/(?:restore|save))?@([0-9a-f]{40})\s+#\s+(v\d+\.\d+\.\d+)$")


def _load_workflow() -> dict:
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))


def _fuzz_job() -> dict:
    return _load_workflow()["jobs"]["fuzz"]


def _fuzz_inputs() -> dict:
    doc = _load_workflow()
    on = doc.get("on") if "on" in doc else doc.get(True)
    return on["workflow_call"]["inputs"]


def _step_by_name(name: str) -> dict:
    for step in _fuzz_job()["steps"]:
        if step.get("name") == name:
            return step
    raise AssertionError(f"python-fuzz.yml has no step named {name!r}")


def _hosted_labels() -> list[str]:
    text = EX0001_RECORD.read_text(encoding="utf-8")
    block = text.split("<!-- hosted-runner-labels:begin -->")[1].split("<!-- hosted-runner-labels:end -->")[0]
    return [line.strip() for line in block.splitlines() if line.strip() and not line.startswith("```")]


def _target_key(target: str) -> str:
    norm = target.removeprefix("./")
    while "//" in norm:
        norm = norm.replace("//", "/")
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()


def _eval_gh_expr(
    expr: str,
    *,
    egress_policy_secretless: str = "block",
    runner: str = "ubuntu-24.04",
    runner_env: str = "github-hosted",
    corpus_cache: bool = True,
    event_name: str = "push",
    ref_type: str = "branch",
    ref: str = "refs/heads/main",
    default_branch: str = "main",
    finalize_save: str = "true",
) -> bool:
    """Evaluate python-fuzz.yml's corpus `if:` expressions with GitHub Actions semantics."""
    m = re.fullmatch(r"\$\{\{\s*(.*?)\s*\}\}", expr, re.DOTALL)
    assert m, f"expression must be wrapped in ${{{{ ... }}}}: {expr!r}"
    body = m.group(1)

    hosted_list = [x.lower() for x in _hosted_labels()]

    def _replace_contains(match: re.Match[str]) -> str:
        embedded = json.loads(match.group(1))
        assert [x.lower() for x in embedded] == hosted_list
        return "IS_HOSTED"

    body = re.sub(r"contains\(fromJSON\('(\[[^']*\])'\), inputs\.runner\)", _replace_contains, body)
    body = body.replace(
        "format('refs/heads/{0}', github.event.repository.default_branch)",
        "FMT_DEFAULT_REF",
    )

    tokens = {
        "inputs.egress-policy-secretless": "IN_POLICY",
        "inputs.corpus-cache": "IN_CORPUS_CACHE",
        "runner.environment": "RUNNER_ENV",
        "github.event_name": "GH_EVENT",
        "github.ref_type": "GH_REF_TYPE",
        "github.ref": "GH_REF",
        "github.event.repository.default_branch": "GH_DEFAULT_BRANCH",
        "steps.corpus-finalize.outputs.save": "STEP_SAVE",
    }
    for gh_name, py_name in sorted(tokens.items(), key=lambda kv: -len(kv[0])):
        body = body.replace(gh_name, py_name)

    def _eq(a, b) -> bool:
        if isinstance(a, str) and isinstance(b, str):
            return a.lower() == b.lower()
        return a == b

    env = {
        "IS_HOSTED": isinstance(runner, str) and runner.lower() in hosted_list,
        "IN_POLICY": egress_policy_secretless,
        "IN_CORPUS_CACHE": corpus_cache,
        "RUNNER_ENV": runner_env,
        "GH_EVENT": event_name,
        "GH_REF_TYPE": ref_type,
        "GH_REF": ref,
        "GH_DEFAULT_BRANCH": default_branch,
        "FMT_DEFAULT_REF": f"refs/heads/{default_branch}",
        "STEP_SAVE": finalize_save,
    }

    # Linear-time recursive-descent parser for GitHub Actions expressions (no regex backtracking).
    tok_re = re.compile(r"\s*(?:(&&|\|\||==|!=|[()])|'([^']*)'|([A-Z_][A-Z0-9_]*))")
    tokens_list: list[tuple[str, str]] = []
    pos = 0
    while pos < len(body):
        if body[pos].isspace():
            pos += 1
            continue
        tm = tok_re.match(body, pos)
        assert tm, f"unexpected token at offset {pos}: {body[pos:]!r}"
        if tm.group(1) is not None:
            tokens_list.append(("OP", tm.group(1)))
        elif tm.group(2) is not None:
            tokens_list.append(("STR", tm.group(2)))
        else:
            tokens_list.append(("ID", tm.group(3)))
        pos = tm.end()

    cursor = 0

    def peek() -> tuple[str, str] | None:
        return tokens_list[cursor] if cursor < len(tokens_list) else None

    def consume() -> tuple[str, str]:
        nonlocal cursor
        tok = tokens_list[cursor]
        cursor += 1
        return tok

    def parse_or():
        val = parse_and()
        while peek() == ("OP", "||"):
            consume()
            rhs = parse_and()
            val = val if val else rhs
        return val

    def parse_and():
        val = parse_eq()
        while peek() == ("OP", "&&"):
            consume()
            rhs = parse_eq()
            val = rhs if val else val
        return val

    def parse_eq():
        val = parse_primary()
        while peek() in (("OP", "=="), ("OP", "!=")):
            _, op = consume()
            rhs = parse_primary()
            val = _eq(val, rhs) if op == "==" else (not _eq(val, rhs))
        return val

    def parse_primary():
        tok = consume()
        if tok == ("OP", "("):
            val = parse_or()
            assert consume() == ("OP", ")")
            return val
        if tok[0] == "STR":
            return tok[1]
        if tok[0] == "ID":
            assert tok[1] in env, f"unknown identifier {tok[1]!r}"
            return env[tok[1]]
        raise AssertionError(f"unexpected token {tok!r}")

    result = parse_or()
    assert cursor == len(tokens_list), f"trailing tokens: {tokens_list[cursor:]!r}"
    return bool(result)


# --- structural contract, pins, hygiene, and static linters -----------------


def test_corpus_inputs_are_declared_with_safe_defaults():
    inputs = _fuzz_inputs()
    assert inputs["corpus-cache"]["type"] == "boolean"
    assert inputs["corpus-cache"]["default"] is True
    assert inputs["corpus-max-files"]["type"] == "number"
    assert inputs["corpus-max-files"]["default"] == 1000
    assert inputs["corpus-max-file-bytes"]["type"] == "number"
    assert inputs["corpus-max-file-bytes"]["default"] == 65536
    assert inputs["corpus-max-total-bytes"]["type"] == "number"
    assert inputs["corpus-max-total-bytes"]["default"] == 20971520


def test_cache_restore_and_save_are_separate_sha_pinned_and_match_repo_cache_pin():
    """Pull requests must only ever hit restore-only; save is a separate gated step sharing the repo's cache SHA."""
    restore = _step_by_name("Restore the fuzz corpus cache")
    save = _step_by_name("Save the minimized fuzz corpus cache")

    # Collect raw lines from all repo workflows via workflow_files.py (no ad-hoc globs).
    repo_cache_pins: set[tuple[str, str]] = set()
    for wf in collect_workflows(WORKFLOWS_DIR):
        for line in wf.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if stripped.startswith("- "):
                stripped = stripped[2:].strip()
            if not stripped.startswith("uses:"):
                continue
            target = stripped.removeprefix("uses:").strip()
            if target.startswith("actions/cache@"):
                m = SHA_COMMENT_RE.fullmatch(target)
                assert m, f"{wf.name}: unpinned actions/cache line: {target!r}"
                repo_cache_pins.add((m.group(1), m.group(2)))
    assert len(repo_cache_pins) == 1, f"expected one canonical actions/cache pin across repo, got {repo_cache_pins}"
    expected_sha, expected_ver = next(iter(repo_cache_pins))

    raw_text = WORKFLOW.read_text(encoding="utf-8")
    assert f"actions/cache/restore@{expected_sha} # {expected_ver}" in raw_text
    assert f"actions/cache/save@{expected_sha} # {expected_ver}" in raw_text
    assert "actions/cache@" not in raw_text, "must use split restore/save so PRs never run an implicit post-step save"

    assert restore["uses"] == f"actions/cache/restore@{expected_sha}"
    assert save["uses"] == f"actions/cache/save@{expected_sha}"
    assert restore["with"]["path"] == save["with"]["path"] == "${{ runner.temp }}/fuzz-corpus"
    assert restore["with"]["key"] == save["with"]["key"]
    assert "${{ github.run_id }}-${{ github.run_attempt }}" in restore["with"]["key"]
    assert "restore-keys" in restore["with"]
    assert "restore-keys" not in save["with"]


def test_python_fuzz_keeps_read_only_permissions_block_egress_env_only_and_bash_shell():
    job = _fuzz_job()
    assert job["permissions"] == {"contents": "read"}
    harden = next(s for s in job["steps"] if str(s.get("uses", "")).startswith("step-security/harden-runner@"))
    assert harden["with"]["disable-sudo"] is True
    assert "== 'block'" in str(harden["with"]["disable-telemetry"])
    assert _fuzz_inputs()["egress-policy-secretless"]["default"] == "block"

    for step in job["steps"]:
        if "run" not in step:
            continue
        assert step.get("shell") == "bash", f"step {step.get('name')!r} must declare shell: bash"
        assert "${{" not in str(step["run"]), f"step {step.get('name')!r} interpolates template into run:"
    # Daybreak R2-1: finalize runs sequential per-target merges, so its timeout scales with inputs.timeout-minutes.
    assert (
        _step_by_name("Minimize and bound fuzz corpus for save")["timeout-minutes"] == "${{ inputs.timeout-minutes }}"
    )


def test_every_run_step_in_python_fuzz_passes_shellcheck():
    shellcheck = shutil.which("shellcheck")
    if shellcheck is None:
        if os.environ.get("CI"):
            pytest.fail("shellcheck is required in CI")
        pytest.skip("shellcheck not installed locally")
    for step in _fuzz_job()["steps"]:
        if "run" not in step:
            continue
        proc = subprocess.run(
            [shellcheck, "-s", "bash", "-"],
            input=str(step["run"]),
            text=True,
            capture_output=True,
            timeout=30,
            check=False,
        )
        assert proc.returncode == 0, f"shellcheck failed on {step.get('name')!r}:\n{proc.stdout}{proc.stderr}"


def test_python_fuzz_passes_zizmor_pedantic():
    # CI enforces pedantic zizmor over every workflow (including python-fuzz.yml) in its own unconditional `zizmor` job.
    ci_doc = yaml.safe_load((WORKFLOWS_DIR / "ci.yml").read_text(encoding="utf-8"))
    zizmor_job = ci_doc["jobs"]["zizmor"]
    assert "if" not in zizmor_job and zizmor_job.get("continue-on-error") is not True
    zizmor_step = next(s for s in zizmor_job["steps"] if str(s.get("uses", "")).startswith("zizmorcore/zizmor-action@"))
    assert "if" not in zizmor_step and zizmor_step.get("continue-on-error") is not True
    assert zizmor_step["with"]["persona"] == "pedantic"
    assert zizmor_step["with"].get("inputs") in (None, ".")
    gate = ci_doc["jobs"]["ci-green"]
    assert "zizmor" in gate["needs"]
    gate_with = next(s["with"] for s in gate["steps"] if "required-jobs" in (s.get("with") or {}))
    assert "zizmor" in str(gate_with["required-jobs"]).split()
    assert "zizmor" not in str(gate_with.get("skippable-jobs", "")).split()

    zizmor = shutil.which("zizmor")
    if zizmor is None:
        pytest.skip("zizmor binary not installed on PATH; CI/zizmor enforces pedantic zizmor")
    proc = subprocess.run(
        [zizmor, "--no-online-audits", "--persona", "pedantic", str(WORKFLOW)],
        text=True,
        capture_output=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, f"zizmor pedantic failed:\n{proc.stdout}{proc.stderr}"


# --- trust boundary evaluation (PR-unwritable proof & falsifiability) -------


@pytest.mark.parametrize(
    ("event_name", "ref_type", "ref", "default_branch", "expected_save"),
    [
        # Trusted default-branch events -> allowed to minimize and save.
        ("push", "branch", "refs/heads/main", "main", True),
        ("schedule", "branch", "refs/heads/main", "main", True),
        ("workflow_dispatch", "branch", "refs/heads/main", "main", True),
        ("push", "branch", "refs/heads/master", "master", True),
        # Pull requests -> NEVER allowed, even with spoofed/matching ref or branch names.
        ("pull_request", "branch", "refs/pull/42/merge", "main", False),
        ("pull_request", "branch", "refs/heads/main", "main", False),
        ("pull_request_target", "branch", "refs/heads/main", "main", False),
        # Other untrusted or non-allowlisted events -> NEVER allowed.
        ("workflow_run", "branch", "refs/heads/main", "main", False),
        ("issue_comment", "branch", "refs/heads/main", "main", False),
        ("release", "branch", "refs/heads/main", "main", False),
        ("merge_group", "branch", "refs/heads/main", "main", False),
        ("", "branch", "refs/heads/main", "main", False),
        # Non-default branches, prefix lookalikes, tags, and missing default_branch -> NEVER allowed.
        ("push", "branch", "refs/heads/feature", "main", False),
        ("push", "branch", "refs/heads/main-evil", "main", False),
        ("workflow_dispatch", "branch", "refs/heads/dev", "main", False),
        ("push", "tag", "refs/tags/v1.0.0", "main", False),
        ("push", "tag", "refs/heads/main", "main", False),
        ("push", "branch", "refs/heads/", "", False),
        ("push", "branch", "", "", False),
    ],
)
def test_save_and_finalize_trust_boundary_rejects_prs_and_non_default_refs(
    event_name: str,
    ref_type: str,
    ref: str,
    default_branch: str,
    expected_save: bool,
):
    restore_if = _step_by_name("Restore the fuzz corpus cache")["if"]
    prepare_if = _step_by_name("Prepare and sanitize fuzz corpus")["if"]
    run_corpus_enabled = _step_by_name("Run the fuzz targets")["env"]["CORPUS_ENABLED"]
    finalize_if = _step_by_name("Minimize and bound fuzz corpus for save")["if"]
    save_if = _step_by_name("Save the minimized fuzz corpus cache")["if"]

    for expr in (restore_if, prepare_if, run_corpus_enabled, finalize_if):
        assert (
            _eval_gh_expr(
                expr,
                event_name=event_name,
                ref_type=ref_type,
                ref=ref,
                default_branch=default_branch,
            )
            is expected_save
        )
    assert (
        _eval_gh_expr(
            save_if,
            event_name=event_name,
            ref_type=ref_type,
            ref=ref,
            default_branch=default_branch,
            finalize_save="true",
        )
        is expected_save
    )
    # Even on a trusted default-branch run, save is skipped if finalize staged nothing.
    assert (
        _eval_gh_expr(
            save_if,
            event_name=event_name,
            ref_type=ref_type,
            ref=ref,
            default_branch=default_branch,
            finalize_save="false",
        )
        is False
    )


def test_prs_never_restore_or_save_and_every_corpus_step_is_off_in_audit_or_when_disabled():
    restore_if = _step_by_name("Restore the fuzz corpus cache")["if"]
    prepare_if = _step_by_name("Prepare and sanitize fuzz corpus")["if"]
    run_corpus_enabled = _step_by_name("Run the fuzz targets")["env"]["CORPUS_ENABLED"]
    finalize_if = _step_by_name("Minimize and bound fuzz corpus for save")["if"]
    save_if = _step_by_name("Save the minimized fuzz corpus cache")["if"]

    # PR in block mode with corpus-cache=true: NEVER restores, prepares, enables, finalizes, or saves
    # (prevents both PR cache writes and PR-scope cache shadowing; Daybreak R1 finding #1).
    pr_kwargs = {
        "egress_policy_secretless": "block",
        "corpus_cache": True,
        "event_name": "pull_request",
        "ref_type": "branch",
        "ref": "refs/pull/99/merge",
        "default_branch": "main",
    }
    for expr in (restore_if, prepare_if, run_corpus_enabled, finalize_if, save_if):
        assert _eval_gh_expr(expr, **pr_kwargs) is False

    # Audit mode or corpus-cache=false: ALL corpus expressions are strictly off even on default-branch push.
    for overrides in (
        {"egress_policy_secretless": "audit", "corpus_cache": True},
        {"egress_policy_secretless": "block", "corpus_cache": False},
    ):
        for expr in (restore_if, prepare_if, run_corpus_enabled, finalize_if, save_if):
            assert _eval_gh_expr(expr, event_name="push", ref="refs/heads/main", **overrides) is False


def test_trust_boundary_guard_bites_if_pr_exclusion_is_weakened():
    """Falsifiability: loosening restore or save to allow pull_request is caught immediately."""
    for step_name in ("Restore the fuzz corpus cache", "Save the minimized fuzz corpus cache"):
        cond = _step_by_name(step_name)["if"]
        weakened = cond.replace("github.event_name != 'pull_request'", "github.event_name != 'noop'").replace(
            "github.event_name == 'push'",
            "github.event_name == 'pull_request'",
        )
        assert weakened != cond
        assert _eval_gh_expr(weakened, event_name="pull_request", ref="refs/heads/main", default_branch="main") is True
        assert _eval_gh_expr(cond, event_name="pull_request", ref="refs/heads/main", default_branch="main") is False


# --- execution tests: Prepare and sanitize fuzz corpus ----------------------


def _run_prepare(
    tmp_path: Path,
    *,
    cache_dir: Path,
    work_dir: Path,
    event_name: str = "push",
    ref_type: str = "branch",
    ref: str = "refs/heads/main",
    default_branch: str = "main",
    max_files: str = "1000",
    max_file_bytes: str = "65536",
    max_total_bytes: str = "20971520",
) -> subprocess.CompletedProcess[str]:
    step = _step_by_name("Prepare and sanitize fuzz corpus")
    env = {
        **os.environ,
        "EVENT_NAME": event_name,
        "REF_TYPE": ref_type,
        "GITHUB_REF_VALUE": ref,
        "DEFAULT_BRANCH": default_branch,
        "CORPUS_CACHE_DIR": str(cache_dir),
        "CORPUS_WORK_DIR": str(work_dir),
        "CORPUS_MAX_FILES": max_files,
        "CORPUS_MAX_FILE_BYTES": max_file_bytes,
        "CORPUS_MAX_TOTAL_BYTES": max_total_bytes,
    }
    return subprocess.run(
        ["bash", "-c", str(step["run"])],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def test_prepare_refuses_untrusted_event_or_ref_in_depth(tmp_path):
    cache_dir = tmp_path / "fuzz-corpus"
    work_dir = tmp_path / "fuzz-corpus-work"
    key = _target_key("fuzz/fuzz_a.py")
    (cache_dir / key).mkdir(parents=True)
    (cache_dir / key / "seed").write_bytes(b"trusted")

    res = _run_prepare(
        tmp_path,
        cache_dir=cache_dir,
        work_dir=work_dir,
        event_name="pull_request",
        ref="refs/pull/42/merge",
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert "::notice title=fuzz corpus::" in res.stdout
    assert not work_dir.exists(), "prepare must not stage restored corpus on an untrusted event"


def test_prepare_seeds_valid_target_past_over_500_invalid_root_entries(tmp_path):
    """Daybreak R1 #4 (Low/B1,P1): >500 invalid entries sorting before a valid SHA-256 target must not hide it."""
    cache_dir = tmp_path / "fuzz-corpus"
    work_dir = tmp_path / "fuzz-corpus-work"
    cache_dir.mkdir()
    for i in range(600):
        (cache_dir / f"000_invalid_{i:04d}").mkdir()
    valid_key = "f" * 64
    (cache_dir / valid_key).mkdir()
    (cache_dir / valid_key / "seed").write_bytes(b"valid-seed")

    res = _run_prepare(tmp_path, cache_dir=cache_dir, work_dir=work_dir)
    assert res.returncode == 0, res.stdout + res.stderr
    staged = list((work_dir / valid_key).iterdir())
    assert [p.read_bytes() for p in staged] == [b"valid-seed"]


def test_prepare_sanitizes_rejects_symlinks_fifos_bad_dirs_oversized_and_enforces_bounds(tmp_path):
    cache_dir = tmp_path / "fuzz-corpus"
    work_dir = tmp_path / "fuzz-corpus-work"
    outside = tmp_path / "outside-secret.txt"
    outside.write_bytes(b"SECRET_OUTSIDE_DATA")

    key_a = _target_key("fuzz/fuzz_a.py")
    key_b = _target_key("fuzz/fuzz_b.py")
    dir_a = cache_dir / key_a
    dir_b = cache_dir / key_b
    dir_a.mkdir(parents=True)
    dir_b.mkdir(parents=True)

    # Non-hex / traversal-named directory and symlinked target dir must be ignored.
    (cache_dir / "not-a-sha256").mkdir()
    (cache_dir / "not-a-sha256" / "seed").write_bytes(b"bad")
    bad_key = "0" * 64
    (cache_dir / bad_key).symlink_to(tmp_path)

    # Target A: valid seeds (including 0-byte and duplicate), symlink, subdir, FIFO, and oversized file.
    (dir_a / "empty").write_bytes(b"")
    (dir_a / "small1").write_bytes(b"aa")
    (dir_a / "small1-dup").write_bytes(b"aa")
    (dir_a / "medium").write_bytes(b"bbbbbb")  # 6 bytes
    (dir_a / "large_ok").write_bytes(b"cccccccc")  # 8 bytes
    (dir_a / "oversized").write_bytes(b"X" * 9)  # > 8 bytes
    (dir_a / "link_outside").symlink_to(outside)
    (dir_a / "nested_dir").mkdir()
    if hasattr(os, "mkfifo"):
        os.mkfifo(dir_a / "named_pipe")

    # Target B: valid seeds competing for total byte budget.
    (dir_b / "b1").write_bytes(b"11")  # 2 bytes
    (dir_b / "b2").write_bytes(b"222222")  # 6 bytes
    (dir_b / "b3").write_bytes(b"33333333")  # 8 bytes

    # Cap: max 3 files per target, max 8 bytes per file, max 12 bytes total across both targets.
    res = _run_prepare(
        tmp_path,
        cache_dir=cache_dir,
        work_dir=work_dir,
        max_files="3",
        max_file_bytes="8",
        max_total_bytes="12",
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert "SECRET_OUTSIDE_DATA" not in res.stdout + res.stderr

    # Verify permissions and that no symlinks or invalid target dirs made it into work_dir.
    assert stat.S_IMODE(work_dir.stat().st_mode) == 0o700
    assert sorted(p.name for p in work_dir.iterdir()) == sorted([key_a, key_b])

    files_a = list((work_dir / key_a).iterdir())
    files_b = list((work_dir / key_b).iterdir())
    assert len(files_a) <= 3 and len(files_b) <= 3
    all_contents = []
    for p in files_a + files_b:
        assert not p.is_symlink() and p.is_file()
        assert stat.S_IMODE(p.stat().st_mode) == 0o600
        data = p.read_bytes()
        assert len(data) <= 8
        assert p.name == hashlib.sha256(data).hexdigest()
        assert b"SECRET_OUTSIDE_DATA" not in data
        all_contents.append(data)

    # Fair-share round-robin under 12-byte total budget keeps smallest from both targets:
    # A: b"" (0), b"aa" (2), b"bbbbbb" (6) and B: b"11" (2) -> total 10 bytes (next B is 6 -> 16 > 12).
    assert sum(len(d) for d in all_contents) <= 12
    assert b"" in all_contents and b"aa" in all_contents and b"11" in all_contents
    assert b"X" * 9 not in all_contents


def test_prepare_handles_symlinked_cache_root_safely(tmp_path):
    real_outside = tmp_path / "outside"
    real_outside.mkdir()
    key = _target_key("fuzz/fuzz_a.py")
    (real_outside / key).mkdir()
    (real_outside / key / "seed").write_bytes(b"from_symlink")

    cache_link = tmp_path / "fuzz-corpus"
    cache_link.symlink_to(real_outside)
    work_dir = tmp_path / "fuzz-corpus-work"

    res = _run_prepare(tmp_path, cache_dir=cache_link, work_dir=work_dir)
    assert res.returncode == 0, res.stdout + res.stderr
    assert "::warning" in res.stdout
    assert list(work_dir.iterdir()) == [], "symlinked cache root must never be followed"


@pytest.mark.parametrize(
    ("field", "bad_val"),
    [
        ("max_files", "0"),
        ("max_files", "-1"),
        ("max_files", "10001"),
        ("max_files", "1.5"),
        ("max_files", "10; echo PWNED"),
        ("max_file_bytes", "0"),
        ("max_file_bytes", "1048577"),
        ("max_total_bytes", "0"),
        ("max_total_bytes", "104857601"),
        ("max_total_bytes", "abc"),
    ],
)
def test_prepare_fails_closed_on_invalid_bounds_without_echoing_hostile_input(tmp_path, field, bad_val):
    kwargs = {
        "cache_dir": tmp_path / "cache",
        "work_dir": tmp_path / "work",
        field: bad_val,
    }
    res = _run_prepare(tmp_path, **kwargs)
    assert res.returncode == 1
    assert "::error title=fuzz corpus::" in res.stdout
    assert "PWNED" not in res.stdout + res.stderr


# --- execution tests: Run the fuzz targets corpus wiring --------------------


def test_run_step_passes_per_target_corpus_dir_when_enabled_and_omits_when_disabled(tmp_path):
    fuzz_dir = tmp_path / "fuzz"
    fuzz_dir.mkdir()
    (fuzz_dir / "fuzz_alpha.py").write_text("# stub target\n", encoding="utf-8")

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log_file = tmp_path / "invocations.jsonl"
    fake_py = bin_dir / "python"
    fake_py.write_text(
        f"""#!{sys.executable}
import json, os, sys
from pathlib import Path
with open(os.environ["STUB_LOG"], "a", encoding="utf-8") as fh:
    fh.write(json.dumps(sys.argv[1:]) + "\\n")
print("stat::number_of_executed_units: 42")
""",
        encoding="utf-8",
    )
    fake_py.chmod(0o755)

    step = _step_by_name("Run the fuzz targets")
    work_dir = tmp_path / "fuzz-corpus-work"
    base_env = {
        **os.environ,
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "STUB_LOG": str(log_file),
        "FUZZ_DIR": "./fuzz",
        "TARGET_GLOB": "fuzz_*.py",
        "SECONDS_PER_TARGET": "1",
        "TIMEOUT_PER_INPUT": "5",
        "MAX_LEN": "64",
        "FINDINGS": str(tmp_path / "findings"),
        "GITHUB_STEP_SUMMARY": str(tmp_path / "summary.md"),
        "CORPUS_WORK_DIR": str(work_dir),
    }

    res_on = subprocess.run(
        ["bash", "-c", str(step["run"])],
        cwd=tmp_path,
        env={**base_env, "CORPUS_ENABLED": "true"},
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert res_on.returncode == 0, res_on.stdout + res_on.stderr
    expected_dir = str(work_dir / _target_key("fuzz/fuzz_alpha.py"))
    calls_on = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]
    assert len(calls_on) == 1 and calls_on[0][-1] == expected_dir
    assert Path(expected_dir).is_dir()

    log_file.unlink()
    res_off = subprocess.run(
        ["bash", "-c", str(step["run"])],
        cwd=tmp_path,
        env={**base_env, "CORPUS_ENABLED": "false"},
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert res_off.returncode == 0, res_off.stdout + res_off.stderr
    calls_off = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]
    assert len(calls_off) == 1 and expected_dir not in calls_off[0]


# --- execution tests: Minimize and bound fuzz corpus for save ---------------


def _run_finalize(
    tmp_path: Path,
    *,
    event_name: str = "push",
    ref_type: str = "branch",
    ref: str = "refs/heads/main",
    default_branch: str = "main",
    fuzz_dir: str = "fuzz",
    work_dir: Path,
    cache_dir: Path,
    merge_dir: Path,
    bin_dir: Path,
    max_files: str = "1000",
    max_file_bytes: str = "65536",
    max_total_bytes: str = "20971520",
    extra_env: dict[str, str] | None = None,
) -> tuple[subprocess.CompletedProcess[str], str, str]:
    step = _step_by_name("Minimize and bound fuzz corpus for save")
    gh_out = tmp_path / "github_output"
    gh_sum = tmp_path / "github_summary"
    gh_out.write_text("", encoding="utf-8")
    gh_sum.write_text("", encoding="utf-8")
    env = {
        **os.environ,
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "EVENT_NAME": event_name,
        "REF_TYPE": ref_type,
        "GITHUB_REF_VALUE": ref,
        "DEFAULT_BRANCH": default_branch,
        "FUZZ_DIR": fuzz_dir,
        "TARGET_GLOB": "fuzz_*.py",
        "TIMEOUT_PER_INPUT": "10",
        "MAX_LEN": "64",
        "CORPUS_CACHE_DIR": str(cache_dir),
        "CORPUS_WORK_DIR": str(work_dir),
        "CORPUS_MERGE_DIR": str(merge_dir),
        "CORPUS_MAX_FILES": max_files,
        "CORPUS_MAX_FILE_BYTES": max_file_bytes,
        "CORPUS_MAX_TOTAL_BYTES": max_total_bytes,
        "GITHUB_OUTPUT": str(gh_out),
        "GITHUB_STEP_SUMMARY": str(gh_sum),
        **(extra_env or {}),
    }
    res = subprocess.run(
        ["bash", "-c", str(step["run"])],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    return res, gh_out.read_text(encoding="utf-8"), gh_sum.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("event_name", "ref_type", "ref", "default_branch"),
    [
        ("pull_request", "branch", "refs/pull/7/merge", "main"),
        ("pull_request", "branch", "refs/heads/main", "main"),
        ("pull_request_target", "branch", "refs/heads/main", "main"),
        ("push", "branch", "refs/heads/feature", "main"),
        ("push", "tag", "refs/tags/v1.0.0", "main"),
        ("schedule", "branch", "refs/heads/main", ""),
    ],
)
def test_finalize_step_refuses_untrusted_event_or_ref_in_depth(tmp_path, event_name, ref_type, ref, default_branch):
    (tmp_path / "fuzz").mkdir()
    (tmp_path / "fuzz" / "fuzz_a.py").write_text("# stub\n", encoding="utf-8")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    work_dir = tmp_path / "work"
    cache_dir = tmp_path / "cache"
    merge_dir = tmp_path / "merge"

    res, gh_out, _ = _run_finalize(
        tmp_path,
        event_name=event_name,
        ref_type=ref_type,
        ref=ref,
        default_branch=default_branch,
        work_dir=work_dir,
        cache_dir=cache_dir,
        merge_dir=merge_dir,
        bin_dir=bin_dir,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert "save=false\n" in gh_out
    assert not cache_dir.exists(), "untrusted event/ref must never stage or write the corpus cache directory"


@pytest.mark.parametrize("event_name", ["push", "schedule", "workflow_dispatch"])
def test_finalize_minimizes_strips_symlinks_and_oversized_and_bounds_on_trusted_default_branch(tmp_path, event_name):
    fuzz_dir = tmp_path / "fuzz"
    fuzz_dir.mkdir()
    (fuzz_dir / "fuzz_parser.py").write_text("# stub target\n", encoding="utf-8")

    key = _target_key("fuzz/fuzz_parser.py")
    work_dir = tmp_path / "work"
    target_work = work_dir / key
    target_work.mkdir(parents=True)
    outside = tmp_path / "outside.secret"
    outside.write_bytes(b"SECRET_FILE")

    # Populate work dir with valid seeds, symlink, FIFO, and oversized file.
    (target_work / "s1").write_bytes(b"a")
    (target_work / "s2").write_bytes(b"bb")
    (target_work / "s3").write_bytes(b"ccc")
    (target_work / "s4").write_bytes(b"dddd")
    (target_work / "too_big").write_bytes(b"Z" * 100)
    (target_work / "evil_link").symlink_to(outside)
    if hasattr(os, "mkfifo"):
        os.mkfifo(target_work / "evil_fifo")

    # Plant an orphaned target directory in cache_dir to prove stale targets are cleaned.
    cache_dir = tmp_path / "cache"
    orphan = cache_dir / ("f" * 64)
    orphan.mkdir(parents=True)
    (orphan / "stale").write_bytes(b"old")

    # Stub python implementing -merge=1: verifies pre-merge input already enforced
    # symlink/FIFO/oversized filtering AND configured max_files + max_total_bytes bounds,
    # then minimizes AND plants a hostile symlink + oversized file in merge_out to prove
    # post-merge sanitization also blocks them!
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    merge_log = tmp_path / "merge_calls.jsonl"
    fake_py = bin_dir / "python"
    fake_py.write_text(
        f"""#!{sys.executable}
import json, os, shutil, sys
from pathlib import Path

args = sys.argv[1:]
with open(os.environ["MERGE_LOG"], "a", encoding="utf-8") as fh:
    fh.write(json.dumps(args) + "\\n")

assert "-merge=1" in args, args
merge_out = Path(args[-2])
merge_in = Path(args[-1])
entries = sorted(merge_in.iterdir(), key=lambda p: (p.stat().st_size, p.name))
assert entries, "pre-merge input must be non-empty"
assert len(entries) <= 2, f"pre-merge must cap file count at max_files=2, got {{len(entries)}}"
total_in = sum(e.stat().st_size for e in entries)
assert total_in <= 10, f"pre-merge must cap total bytes at max_total_bytes=10, got {{total_in}}"
for entry in entries:
    assert not entry.is_symlink() and entry.is_file()
    assert entry.stat().st_size <= 10, f"oversized leaked into merge_in: {{entry}}"

# Copy minimized files plus plant hostile symlink and oversized file in merge_out.
for entry in entries:
    shutil.copy2(entry, merge_out / entry.name)
(merge_out / "post_symlink").symlink_to(os.environ["OUTSIDE_SECRET"])
(merge_out / "post_oversized").write_bytes(b"Y" * 50)
""",
        encoding="utf-8",
    )
    fake_py.chmod(0o755)

    merge_dir = tmp_path / "merge"
    res, gh_out, gh_sum = _run_finalize(
        tmp_path,
        event_name=event_name,
        ref_type="branch",
        ref="refs/heads/main",
        default_branch="main",
        work_dir=work_dir,
        cache_dir=cache_dir,
        merge_dir=merge_dir,
        bin_dir=bin_dir,
        max_files="2",
        max_file_bytes="16",
        max_total_bytes="10",
        extra_env={"MERGE_LOG": str(merge_log), "OUTSIDE_SECRET": str(outside)},
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert "save=true\n" in gh_out
    assert "### Fuzz corpus" in gh_sum
    assert not merge_dir.exists(), "temporary merge directory must be cleaned up"
    assert not orphan.exists(), "orphaned target corpus must be pruned on save"

    calls = [json.loads(line) for line in merge_log.read_text(encoding="utf-8").splitlines()]
    assert len(calls) == 1 and "-merge=1" in calls[0]

    staged = list((cache_dir / key).iterdir())
    assert len(staged) == 2, f"max_files=2 must cap staged files, got {len(staged)}"
    staged_bytes = []
    for p in staged:
        assert not p.is_symlink() and p.is_file()
        assert stat.S_IMODE(p.stat().st_mode) == 0o600
        data = p.read_bytes()
        assert p.name == hashlib.sha256(data).hexdigest()
        assert len(data) <= 16
        assert b"SECRET_FILE" not in data
        staged_bytes.append(data)
    assert sorted(staged_bytes) == [b"a", b"bb"]


def test_finalize_pre_merge_enforces_file_count_and_total_byte_caps_before_merge(tmp_path):
    """Daybreak R1 #2 (Medium/B1,O1): pre-merge rejects files > max_total_bytes and caps count/bytes before merge."""
    fuzz_dir = tmp_path / "fuzz"
    fuzz_dir.mkdir()
    (fuzz_dir / "fuzz_parser.py").write_text("# stub\n", encoding="utf-8")
    key = _target_key("fuzz/fuzz_parser.py")

    work_dir = tmp_path / "work"
    (work_dir / key).mkdir(parents=True)
    # Plant 20 files of 512 bytes (<= max_file_bytes=1024, but > max_total_bytes=1) plus two 1-byte seeds.
    for i in range(20):
        (work_dir / key / f"big_{i}").write_bytes(bytes([i + 1]) * 512)
    (work_dir / key / "tiny_1").write_bytes(b"x")
    (work_dir / key / "tiny_2").write_bytes(b"y")

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    seen_log = tmp_path / "merge_in_stats.json"
    fake_py = bin_dir / "python"
    fake_py.write_text(
        f"""#!{sys.executable}
import json, os, shutil, sys
from pathlib import Path
merge_out, merge_in = Path(sys.argv[-2]), Path(sys.argv[-1])
files = list(merge_in.iterdir())
Path(os.environ["SEEN_LOG"]).write_text(json.dumps({{
    "count": len(files),
    "total_bytes": sum(p.stat().st_size for p in files),
}}))
for p in files:
    shutil.copy2(p, merge_out / p.name)
""",
        encoding="utf-8",
    )
    fake_py.chmod(0o755)

    cache_dir = tmp_path / "cache"
    res, gh_out, _ = _run_finalize(
        tmp_path,
        work_dir=work_dir,
        cache_dir=cache_dir,
        merge_dir=tmp_path / "merge",
        bin_dir=bin_dir,
        max_files="1",
        max_file_bytes="1024",
        max_total_bytes="1",
        extra_env={"SEEN_LOG": str(seen_log)},
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert "save=true\n" in gh_out
    stats = json.loads(seen_log.read_text(encoding="utf-8"))
    assert stats == {"count": 1, "total_bytes": 1}, stats


def test_finalize_fails_closed_when_merge_fails_and_skips_save_when_empty(tmp_path):
    """Daybreak R1 #3 (Medium/O1,D1): failed -merge=1 must never persist an unminimized corpus."""
    fuzz_dir = tmp_path / "fuzz"
    fuzz_dir.mkdir()
    (fuzz_dir / "fuzz_parser.py").write_text("# stub\n", encoding="utf-8")
    key = _target_key("fuzz/fuzz_parser.py")

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake_py = bin_dir / "python"
    fake_py.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    fake_py.chmod(0o755)

    # Case 1: merge exits 1 -> fail closed, skip unminimized corpus, emit save=false.
    work_dir = tmp_path / "work"
    (work_dir / key).mkdir(parents=True)
    (work_dir / key / "good").write_bytes(b"seed")
    cache_dir = tmp_path / "cache"
    merge_dir = tmp_path / "merge"

    res, gh_out, _ = _run_finalize(
        tmp_path,
        work_dir=work_dir,
        cache_dir=cache_dir,
        merge_dir=merge_dir,
        bin_dir=bin_dir,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert "::warning title=fuzz corpus::" in res.stdout
    assert "save=false\n" in gh_out
    assert list(cache_dir.iterdir()) == [], "unminimized corpus must never be staged when -merge=1 fails"

    # Case 2: work dir contains only an oversized file -> nothing valid -> save=false.
    work_empty = tmp_path / "work-empty"
    (work_empty / key).mkdir(parents=True)
    (work_empty / key / "huge").write_bytes(b"X" * 100)
    cache_empty = tmp_path / "cache-empty"
    res2, gh_out2, _ = _run_finalize(
        tmp_path,
        work_dir=work_empty,
        cache_dir=cache_empty,
        merge_dir=tmp_path / "merge-empty",
        bin_dir=bin_dir,
        max_file_bytes="10",
    )
    assert res2.returncode == 0, res2.stdout + res2.stderr
    assert "save=false\n" in gh_out2
    assert list(cache_empty.iterdir()) == []
