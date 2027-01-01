"""PR-unwritable fuzz corpus persistence in python-fuzz.yml (issue #120).

Verifies the dedicated GitHub prerelease asset design (zero Actions cache,
zero `--clobber`):
- `fuzz` holds `contents: read` only, selects the newest `uploaded` immutable
  generation (`<prefix>-<12-digit-gen>-<sha256>.tar.gz`), verifies its SHA-256
  and bounded USTAR members, and stages a digest-bound 1-day artifact only on
  trusted default-branch `push`, `schedule`, or `workflow_dispatch` runs (never
  `pull_request`).
- `persist-corpus` checks out nothing, runs no caller code, uses a fixed
  GitHub-only egress allow-list and tag-scoped non-cancelling concurrency, and
  holds `contents: write` strictly to update a dedicated non-SemVer prerelease:
  it unions concurrently published seeds across all targets under the lock,
  publishes one immutable monotonically numbered generation without `--clobber`,
  and prunes only generations outside the 3-generation / 15-minute retention
  window.
"""

from __future__ import annotations

import datetime
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import tarfile
from pathlib import Path

import pytest
import yaml
from workflow_files import collect_workflows

REPO = Path(__file__).resolve().parent.parent
WORKFLOWS_DIR = REPO / ".github" / "workflows"
MAX_WORKFLOW_BYTES = 262_144


def _workflow_path(name: str) -> Path:
    matches = [p for p in collect_workflows(WORKFLOWS_DIR) if p.name == name]
    assert len(matches) == 1, f"expected one {name} workflow, found {matches}"
    return matches[0]


def _load_workflow(name: str = "python-fuzz.yml") -> dict:
    return yaml.safe_load(_workflow_path(name).read_text(encoding="utf-8"))


def _step_by_name(job: dict, name: str) -> dict:
    found = [s for s in job["steps"] if s.get("name") == name]
    assert len(found) == 1, f"expected one step named {name!r}, found {len(found)}"
    return found[0]


# --- Linear-time GitHub Actions expression evaluator -------------------------


_TOKEN_RE = re.compile(
    r"\s*(?:"
    r"(?P<AND>&&)"
    r"|(?P<OR>\|\|)"
    r"|(?P<EQ>==)"
    r"|(?P<NE>!=)"
    r"|(?P<LPAREN>\()"
    r"|(?P<RPAREN>\))"
    r"|(?P<NOT>!)"
    r"|(?P<STR>'(?:''|[^'])*')"
    r"|(?P<IDENT>[A-Za-z_][A-Za-z0-9_.-]*(?:\(\))?)"
    r")"
)


def _eval_actions_if(expr: str, ctx: dict[str, object]) -> bool:
    """Evaluate the subset of GitHub Actions `if:` expressions used in python-fuzz.yml."""
    tokens: list[tuple[str, str]] = []
    pos = 0
    while pos < len(expr):
        m = _TOKEN_RE.match(expr, pos)
        if not m:
            raise ValueError(f"unexpected token in Actions expression at {pos}: {expr[pos:]!r}")
        kind = m.lastgroup
        assert kind is not None
        tokens.append((kind, m.group(kind)))
        pos = m.end()
    idx = 0

    def peek() -> tuple[str, str] | None:
        return tokens[idx] if idx < len(tokens) else None

    def consume(expected: str | None = None) -> tuple[str, str]:
        nonlocal idx
        tok = tokens[idx]
        if expected is not None and tok[0] != expected:
            raise ValueError(f"expected {expected}, got {tok}")
        idx += 1
        return tok

    def eq_val(a: object, b: object) -> bool:
        if isinstance(a, str) and isinstance(b, str):
            return a.lower() == b.lower()
        return a == b

    def parse_or() -> object:
        val = parse_and()
        while (t := peek()) is not None and t[0] == "OR":
            consume("OR")
            rhs = parse_and()
            val = bool(val) or bool(rhs)
        return val

    def parse_and() -> object:
        val = parse_eq()
        while (t := peek()) is not None and t[0] == "AND":
            consume("AND")
            rhs = parse_eq()
            val = bool(val) and bool(rhs)
        return val

    def parse_eq() -> object:
        val = parse_unary()
        while (t := peek()) is not None and t[0] in ("EQ", "NE"):
            op = consume()[0]
            rhs = parse_unary()
            val = eq_val(val, rhs) if op == "EQ" else not eq_val(val, rhs)
        return val

    def parse_unary() -> object:
        if (t := peek()) is not None and t[0] == "NOT":
            consume("NOT")
            return not bool(parse_unary())
        return parse_primary()

    def parse_primary() -> object:
        t = peek()
        assert t is not None, "unexpected end of expression"
        if t[0] == "LPAREN":
            consume("LPAREN")
            val = parse_or()
            consume("RPAREN")
            return val
        if t[0] == "STR":
            return consume("STR")[1][1:-1].replace("''", "'")
        if t[0] == "IDENT":
            ident = consume("IDENT")[1]
            if ident == "true":
                return True
            if ident == "false":
                return False
            if ident in ctx:
                return ctx[ident]
            raise KeyError(f"missing context key {ident!r}")
        raise ValueError(f"unexpected token {t}")

    res = bool(parse_or())
    assert idx == len(tokens), f"unconsumed tokens: {tokens[idx:]}"
    return res


def _build_corpus_tar_gz(
    entries: list[tuple[str, bytes]],
    *,
    extra_members: list[tarfile.TarInfo] | None = None,
    tar_format: int = tarfile.USTAR_FORMAT,
    pax_headers: dict[str, str] | None = None,
) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tar_format, pax_headers=pax_headers or {}) as tf:
            for name, data in entries:
                info = tarfile.TarInfo(name=name)
                info.size = len(data)
                info.mtime = 0
                info.mode = 0o600
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                tf.addfile(info, io.BytesIO(data))
            for member in extra_members or []:
                tf.addfile(member)
    return buf.getvalue()


def _write_stub_gh(bindir: Path, mode_script: str) -> Path:
    gh = bindir / "gh"
    gh.write_text("#!/usr/bin/env bash\nset -euo pipefail\n" + mode_script + "\n", encoding="utf-8")
    gh.chmod(0o755)
    return gh


# --- Structural & security contract tests -----------------------------------


def test_workflow_size_zero_actions_cache_and_zero_clobber():
    path = _workflow_path("python-fuzz.yml")
    raw = path.read_text(encoding="utf-8")
    assert len(raw.encode("utf-8")) < MAX_WORKFLOW_BYTES
    assert "\u2014" not in raw, "python-fuzz.yml must not contain em dashes"
    doc = yaml.safe_load(raw)
    for job_name, job in doc["jobs"].items():
        for step in job["steps"]:
            uses = str(step.get("uses", ""))
            assert not uses.startswith("actions/cache"), (
                f"python-fuzz.yml:{job_name} must never use actions/cache for corpus persistence"
            )
            assert "--clobber" not in str(step.get("run", "")), (
                f"python-fuzz.yml:{job_name} must publish immutable generations without --clobber"
            )


def test_least_privilege_separation_between_fuzz_and_persist_corpus():
    doc = _load_workflow()
    assert doc["permissions"] == {"contents": "read"}
    fuzz = doc["jobs"]["fuzz"]
    persist = doc["jobs"]["persist-corpus"]

    assert fuzz["permissions"] == {"contents": "read"}
    assert persist["permissions"] == {"contents": "write"}
    assert persist["needs"] == ["fuzz"]
    assert persist["runs-on"] == "ubuntu-latest"
    assert "concurrency" not in persist, (
        "persist-corpus must use compare-and-recheck union rather than concurrency (which cancels pending jobs)"
    )

    for step in persist["steps"]:
        assert not str(step.get("uses", "")).startswith("actions/checkout@")

    inputs = doc[True]["workflow_call"]["inputs"]
    assert inputs["egress-policy"]["default"] == "block"
    for job_name in ("fuzz", "persist-corpus"):
        job = doc["jobs"][job_name]
        hr = [s for s in job["steps"] if str(s.get("uses", "")).startswith("step-security/harden-runner@")]
        assert len(hr) == 1
        with_ = hr[0]["with"]
        assert with_["disable-sudo"] is True
        assert with_["egress-policy"] == "${{ inputs.egress-policy == 'audit' && 'audit' || 'block' }}"

    persist_hr = next(s for s in persist["steps"] if str(s.get("uses", "")).startswith("step-security/harden-runner@"))
    persist_eps = persist_hr["with"]["allowed-endpoints"]
    assert "${{" not in persist_eps
    assert sorted(persist_eps.split()) == [
        "api.github.com:443",
        "github.com:443",
        "objects.githubusercontent.com:443",
        "release-assets.githubusercontent.com:443",
        "results-receiver.actions.githubusercontent.com:443",
        "uploads.github.com:443",
    ]

    stage_upload = _step_by_name(fuzz, "Upload staged fuzz corpus artifact")
    assert stage_upload["with"]["retention-days"] == 1
    assert fuzz["outputs"]["persist"] == "${{ steps.corpus-pack.outputs.persist }}"
    assert fuzz["outputs"]["archive-sha256"] == "${{ steps.corpus-pack.outputs.archive_sha256 }}"
    assert fuzz["outputs"]["seed-sha256"] == "${{ steps.corpus-seed.outputs.seed_sha256 }}"


def test_documented_callers_include_fork_guard():
    fork_guard = (
        "github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository"
    )
    for doc_path in (REPO / "README.md", REPO / "docs" / "wiki" / "Workflow-python-fuzz.md"):
        text = doc_path.read_text(encoding="utf-8")
        blocks = re.findall(r"```yaml\s*\n(.*?)```", text, re.DOTALL)
        fuzz_blocks = [b for b in blocks if ".github/workflows/python-fuzz.yml@" in b]
        assert len(fuzz_blocks) == 1, f"{doc_path.name} must contain one python-fuzz.yml caller block"
        assert fork_guard in fuzz_blocks[0], f"{doc_path.name} caller block must guard fork pull requests"


@pytest.mark.parametrize(
    "event_name,ref_type,default_branch,corpus_persist,fuzz_ok,pack_persist,expected",
    [
        ("pull_request", "branch", "main", True, True, "true", False),
        ("pull_request_target", "branch", "main", True, True, "true", False),
        ("release", "tag", "main", True, True, "true", False),
        ("workflow_run", "branch", "main", True, True, "true", False),
        ("push", "tag", "main", True, True, "true", False),
        ("push", "branch", "", True, True, "true", False),
        ("push", "branch", "main", False, True, "true", False),
        ("push", "branch", "main", True, False, "true", False),
        ("push", "branch", "main", True, True, "false", False),
        ("push", "branch", "main", True, True, "true", True),
        ("schedule", "branch", "main", True, True, "true", True),
        ("workflow_dispatch", "branch", "main", True, True, "true", True),
    ],
)
def test_trust_boundary_if_conditions(
    event_name, ref_type, default_branch, corpus_persist, fuzz_ok, pack_persist, expected
):
    doc = _load_workflow()
    fuzz = doc["jobs"]["fuzz"]
    persist = doc["jobs"]["persist-corpus"]

    ctx = {
        "success()": fuzz_ok,
        "inputs.corpus-persist": corpus_persist,
        "github.event_name": event_name,
        "github.ref_type": ref_type,
        "github.event.repository.default_branch": default_branch,
        "steps.corpus-pack.outputs.persist": pack_persist,
        "needs.fuzz.outputs.persist": pack_persist,
    }
    pack_step = _step_by_name(fuzz, "Minimize, bound, and pack fuzz corpus")
    upload_step = _step_by_name(fuzz, "Upload staged fuzz corpus artifact")

    pack_expected = (
        fuzz_ok
        and corpus_persist
        and event_name in ("push", "schedule", "workflow_dispatch")
        and ref_type == "branch"
        and default_branch != ""
    )
    assert _eval_actions_if(pack_step["if"], ctx) is pack_expected
    assert _eval_actions_if(upload_step["if"], ctx) is expected
    persist_expected = (
        corpus_persist
        and pack_persist == "true"
        and event_name in ("push", "schedule", "workflow_dispatch")
        and ref_type == "branch"
        and default_branch != ""
    )
    assert _eval_actions_if(persist["if"], ctx) is persist_expected


# --- Download & sanitize execution tests -------------------------------------


def _run_download_step(tmp_path: Path, gh_script: str, extra_env: dict[str, str] | None = None):
    doc = _load_workflow()
    step = _step_by_name(doc["jobs"]["fuzz"], "Download and sanitize fuzz corpus")
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    _write_stub_gh(bindir, gh_script)

    gh_out = tmp_path / "dl_github_output.txt"
    gh_out.write_text("", encoding="utf-8")
    work = tmp_path / "work"
    seed = tmp_path / "seed"
    dl = tmp_path / "dl"
    env = {
        **os.environ,
        "PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}",
        "GITHUB_OUTPUT": str(gh_out),
        "GH_TOKEN": "test-token",
        "REPO": "owner/repo",
        "CORPUS_TAG": "fuzz-corpus",
        "ASSET_PREFIX": "fuzz-corpus",
        "CORPUS_WORK_DIR": str(work),
        "CORPUS_SEED_DIR": str(seed),
        "CORPUS_DL_DIR": str(dl),
        "MAX_FILES": "10",
        "MAX_FILE_BYTES": "1024",
        "MAX_TOTAL_BYTES": "4096",
        **(extra_env or {}),
    }
    res = subprocess.run(
        ["bash", "-c", step["run"]],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    outputs = dict(line.split("=", 1) for line in gh_out.read_text(encoding="utf-8").splitlines() if "=" in line)
    return res, work, seed, outputs


def test_download_404_seeds_empty_cleanly(tmp_path):
    # Match live `gh api --include` 404 behavior: JSON body on stdout (no trailing newline)
    # plus `gh: Not Found (HTTP 404)` on stderr.
    res, work, seed, outputs = _run_download_step(
        tmp_path,
        'printf "HTTP/2.0 404 Not Found\\r\\n\\r\\n{\\"message\\":\\"Not Found\\",\\"status\\":\\"404\\"}"\n'
        'printf "gh: Not Found (HTTP 404)\\n" >&2\nexit 1',
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert "starting from an empty corpus" in res.stdout
    assert outputs.get("seed_sha256") == ""
    assert list(work.iterdir()) == []
    assert list(seed.iterdir()) == []


@pytest.mark.parametrize(
    "gh_script",
    [
        'printf "HTTP/2.0 404 Not Found\\r\\n\\r\\n{\\"message\\":\\"Not Found\\"}\\n"\nexit 124',
        'printf "HTTP/2.0 404 Not Found\\r\\n\\r\\n{\\"mess"\nexit 1',
        'printf "HTTP/2.0 404 Not Found\\r\\n\\r\\n<html>404</html>\\n"\nexit 1',
    ],
)
def test_download_refuses_timeout_or_truncated_404(tmp_path, gh_script):
    res, work, _, _ = _run_download_step(tmp_path, gh_script)
    assert res.returncode != 0, res.stdout + res.stderr
    assert list(work.iterdir()) == []


def test_download_existing_release_without_matching_generation_seeds_empty(tmp_path):
    body = json.dumps({"tag_name": "fuzz-corpus", "draft": False, "prerelease": True, "assets": []})
    res, work, _, outputs = _run_download_step(
        tmp_path,
        f"printf 'HTTP/2.0 200 OK\\r\\n\\r\\n%s\\n' '{body}'",
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert "No uploaded corpus generation" in res.stdout
    assert outputs.get("seed_sha256") == ""
    assert list(work.iterdir()) == []


@pytest.mark.parametrize(
    "bad_env",
    [
        {"CORPUS_TAG": "v1.0.0"},
        {"CORPUS_TAG": "V2.3.4"},
        {"CORPUS_TAG": "1.2.3"},
        {"CORPUS_TAG": "0.1"},
        {"CORPUS_TAG": "../escape"},
        {"ASSET_PREFIX": "bad*glob"},
        {"ASSET_PREFIX": "../escape"},
        {"MAX_FILES": "0"},
        {"MAX_FILES": "10001"},
        {"MAX_FILE_BYTES": "0"},
        {"MAX_TOTAL_BYTES": "notanumber"},
    ],
)
def test_download_rejects_invalid_inputs_before_calling_gh(tmp_path, bad_env):
    marker = tmp_path / "gh-called"
    res, _, _, _ = _run_download_step(tmp_path, f"touch '{marker}'\nexit 0", extra_env=bad_env)
    assert res.returncode != 0
    assert not marker.exists(), "gh should never be invoked on invalid inputs"


def test_download_rejects_non_prerelease_and_500(tmp_path):
    stable = json.dumps({"tag_name": "fuzz-corpus", "draft": False, "prerelease": False, "assets": []})
    res1, _, _, _ = _run_download_step(tmp_path, f"printf 'HTTP/2.0 200 OK\\r\\n\\r\\n%s\\n' '{stable}'")
    assert res1.returncode != 0

    res2, _, _, _ = _run_download_step(tmp_path, 'printf "HTTP/2.0 500 Internal Server Error\\r\\n\\r\\n{}\\n"\nexit 1')
    assert res2.returncode != 0


def _make_download_gh_stub(fixture_dir: Path, meta: dict) -> str:
    meta_json = json.dumps(meta)
    return f"""
if [ "$1" = "api" ]; then
  printf 'HTTP/2.0 200 OK\\r\\n\\r\\n%s\\n' '{meta_json}'
  exit 0
fi
if [ "$1" = "release" ] && [ "$2" = "download" ]; then
  outdir=""
  pat=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --dir) outdir="$2"; shift 2 ;;
      --pattern) pat="$2"; shift 2 ;;
      *) shift ;;
    esac
  done
  cp "{fixture_dir}/$pat" "$outdir/"
  exit 0
fi
exit 99
"""


def test_download_picks_newest_uploaded_generation_and_fair_shares(tmp_path):
    t1 = hashlib.sha256(b"fuzz/fuzz_a.py").hexdigest()
    t2 = hashlib.sha256(b"fuzz/fuzz_b.py").hexdigest()
    entries = []
    for i in range(3):
        b1 = f"t1-seed-{i}-".encode() + b"A" * 30
        b2 = f"t2-seed-{i}-".encode() + b"B" * 30
        entries.append((f"{t1}/{hashlib.sha256(b1).hexdigest()}", b1))
        entries.append((f"{t2}/{hashlib.sha256(b2).hexdigest()}", b2))
    big = b"Z" * 80
    entries.append((f"{t1}/{hashlib.sha256(big).hexdigest()}", big))

    archive_bytes = _build_corpus_tar_gz(entries)
    digest = hashlib.sha256(archive_bytes).hexdigest()
    gen2_name = f"fuzz-corpus-000000000002-{digest}.tar.gz"
    fixture_dir = tmp_path / "remote"
    fixture_dir.mkdir()
    (fixture_dir / gen2_name).write_bytes(archive_bytes)

    # Gen 1 is older; Gen 3 is still in "starter" (in-flight upload) and MUST be ignored.
    meta = {
        "tag_name": "fuzz-corpus",
        "draft": False,
        "prerelease": True,
        "assets": [
            {"id": 1, "name": f"fuzz-corpus-000000000001-{'a' * 64}.tar.gz", "state": "uploaded", "size": 50},
            {"id": 2, "name": gen2_name, "state": "uploaded", "size": len(archive_bytes)},
            {"id": 3, "name": f"fuzz-corpus-000000000003-{'b' * 64}.tar.gz", "state": "starter", "size": 50},
        ],
    }
    res, work, seed, outputs = _run_download_step(
        tmp_path,
        _make_download_gh_stub(fixture_dir, meta),
        extra_env={"MAX_FILE_BYTES": "50", "MAX_TOTAL_BYTES": "160", "MAX_FILES": "10"},
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert outputs.get("seed_sha256") == digest
    t1_files = list((work / t1).iterdir())
    t2_files = list((work / t2).iterdir())
    assert len(t1_files) == 2
    assert len(t2_files) == 2
    assert len(list((seed / t1).iterdir())) == 2
    assert len(list((seed / t2).iterdir())) == 2
    for f in t1_files + t2_files:
        assert stat.S_IMODE(f.lstat().st_mode) == 0o600


def test_download_retries_once_on_transient_download_failure(tmp_path):
    t1 = hashlib.sha256(b"fuzz/fuzz_a.py").hexdigest()
    payload = b"retry-seed"
    archive_bytes = _build_corpus_tar_gz([(f"{t1}/{hashlib.sha256(payload).hexdigest()}", payload)])
    digest = hashlib.sha256(archive_bytes).hexdigest()
    gen2_name = f"fuzz-corpus-000000000002-{digest}.tar.gz"
    fixture_dir = tmp_path / "remote"
    fixture_dir.mkdir()
    (fixture_dir / gen2_name).write_bytes(archive_bytes)

    attempts_file = tmp_path / "attempts"
    meta = json.dumps(
        {
            "tag_name": "fuzz-corpus",
            "draft": False,
            "prerelease": True,
            "assets": [{"id": 2, "name": gen2_name, "state": "uploaded", "size": len(archive_bytes)}],
        }
    )
    gh_script = f"""
if [ "$1" = "api" ]; then
  printf 'HTTP/2.0 200 OK\\r\\n\\r\\n%s\\n' '{meta}'
  exit 0
fi
if [ "$1" = "release" ] && [ "$2" = "download" ]; then
  if [ ! -f '{attempts_file}' ]; then
    touch '{attempts_file}'
    exit 1
  fi
  outdir=""
  pat=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --dir) outdir="$2"; shift 2 ;;
      --pattern) pat="$2"; shift 2 ;;
      *) shift ;;
    esac
  done
  cp "{fixture_dir}/$pat" "$outdir/"
  exit 0
fi
exit 99
"""
    res, work, _, outputs = _run_download_step(tmp_path, gh_script)
    assert res.returncode == 0, res.stdout + res.stderr
    assert outputs.get("seed_sha256") == digest
    assert len(list((work / t1).iterdir())) == 1


@pytest.mark.parametrize(
    "kind",
    [
        "sha_mismatch",
        "symlink",
        "traversal",
        "content_hash_mismatch",
        "pax_headers",
        "gnu_longname",
        "single_eof_block",
        "zero_eof_blocks",
    ],
)
def test_download_rejects_tampered_or_hostile_archives(tmp_path, kind):
    t1 = hashlib.sha256(b"fuzz/fuzz_a.py").hexdigest()
    payload = b"hello"
    good_name = f"{t1}/{hashlib.sha256(payload).hexdigest()}"

    if kind == "symlink":
        sym = tarfile.TarInfo(name=f"{t1}/{'a' * 64}")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "/etc/passwd"
        archive_bytes = _build_corpus_tar_gz([(good_name, payload)], extra_members=[sym])
    elif kind == "traversal":
        archive_bytes = _build_corpus_tar_gz([("../escape.txt", payload)])
    elif kind == "content_hash_mismatch":
        archive_bytes = _build_corpus_tar_gz([(f"{t1}/{'0' * 64}", payload)])
    elif kind == "pax_headers":
        archive_bytes = _build_corpus_tar_gz(
            [(good_name, payload)],
            tar_format=tarfile.PAX_FORMAT,
            pax_headers={"comment": "X" * 4096},
        )
    elif kind == "gnu_longname":
        # 129-char `<64-hex>/<64-hex>` under GNU_FORMAT emits a GNU 'L' long-name header.
        archive_bytes = _build_corpus_tar_gz([(good_name, payload)], tar_format=tarfile.GNU_FORMAT)
    elif kind in ("single_eof_block", "zero_eof_blocks"):
        raw_tar = gzip.decompress(_build_corpus_tar_gz([(good_name, payload)]))
        eof_blocks = (b"\x00" * 512) if kind == "single_eof_block" else b""
        truncated = raw_tar[: 512 + 512] + eof_blocks
        buf = io.BytesIO()
        with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0) as gz:
            gz.write(truncated)
        archive_bytes = buf.getvalue()
    else:
        archive_bytes = _build_corpus_tar_gz([(good_name, payload)])

    real_digest = hashlib.sha256(archive_bytes).hexdigest()
    announced_digest = "f" * 64 if kind == "sha_mismatch" else real_digest
    arch_name = f"fuzz-corpus-000000000001-{announced_digest}.tar.gz"
    fixture_dir = tmp_path / "remote"
    fixture_dir.mkdir()
    (fixture_dir / arch_name).write_bytes(archive_bytes)

    meta = {
        "tag_name": "fuzz-corpus",
        "draft": False,
        "prerelease": True,
        "assets": [{"id": 1, "name": arch_name, "state": "uploaded", "size": len(archive_bytes)}],
    }
    res, work, seed, _ = _run_download_step(tmp_path, _make_download_gh_stub(fixture_dir, meta))
    assert res.returncode != 0, f"expected failure for {kind}, got 0: {res.stdout}"
    assert list(work.iterdir()) == [], f"no files should be extracted on {kind}"
    assert list(seed.iterdir()) == []


# --- Minimize, bound, and pack execution tests -------------------------------


def _run_pack_step(tmp_path: Path, extra_env: dict[str, str] | None = None, fail_target: str = ""):
    doc = _load_workflow()
    step = _step_by_name(doc["jobs"]["fuzz"], "Minimize, bound, and pack fuzz corpus")

    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    stub_py = bindir / "python"
    stub_py.write_text(
        f"""#!/usr/bin/env python3
import os, shutil, sys
target = sys.argv[1]
if {fail_target!r} and {fail_target!r} in target:
    sys.exit(1)
if "-merge=1" in sys.argv:
    dst, src = sys.argv[-2], sys.argv[-1]
    for name in sorted(os.listdir(src)):
        p = os.path.join(src, name)
        if os.path.isfile(p) and not os.path.islink(p):
            shutil.copyfile(p, os.path.join(dst, name))
""",
        encoding="utf-8",
    )
    stub_py.chmod(0o755)

    gh_out = tmp_path / "github_output.txt"
    gh_out.write_text("", encoding="utf-8")
    work = tmp_path / "work"
    seed = tmp_path / "seed"
    merged = tmp_path / "merged"
    artifact = tmp_path / "artifact"
    work.mkdir(exist_ok=True)
    seed.mkdir(exist_ok=True)

    env = {
        **os.environ,
        "PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}",
        "GITHUB_OUTPUT": str(gh_out),
        "EVENT_NAME": "push",
        "REF_TYPE": "branch",
        "GITHUB_REF_VALUE": "refs/heads/main",
        "DEFAULT_BRANCH": "main",
        "FUZZ_DIR": "fuzz",
        "TARGET_GLOB": "fuzz_*.py",
        "TIMEOUT_PER_INPUT": "25",
        "MAX_LEN": "4096",
        "ASSET_PREFIX": "fuzz-corpus",
        "CORPUS_WORK_DIR": str(work),
        "CORPUS_SEED_DIR": str(seed),
        "CORPUS_MERGED_DIR": str(merged),
        "CORPUS_ARTIFACT_DIR": str(artifact),
        "MAX_FILES": "10",
        "MAX_FILE_BYTES": "1024",
        "MAX_TOTAL_BYTES": "4096",
        **(extra_env or {}),
    }
    res = subprocess.run(
        ["bash", "-c", step["run"]],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    outputs = dict(line.split("=", 1) for line in gh_out.read_text(encoding="utf-8").splitlines() if "=" in line)
    return res, outputs, artifact


@pytest.mark.parametrize(
    "untrusted_env",
    [
        {"EVENT_NAME": "pull_request"},
        {"EVENT_NAME": "pull_request_target"},
        {"GITHUB_REF_VALUE": "refs/heads/Main", "DEFAULT_BRANCH": "main"},
        {"GITHUB_REF_VALUE": "refs/heads/feature", "DEFAULT_BRANCH": "main"},
        {"REF_TYPE": "tag", "GITHUB_REF_VALUE": "refs/tags/v1.0.0"},
    ],
)
def test_pack_rejects_untrusted_and_case_mismatched_refs(tmp_path, untrusted_env):
    (tmp_path / "fuzz").mkdir()
    (tmp_path / "fuzz" / "fuzz_a.py").write_text("# target\n", encoding="utf-8")
    res, outputs, artifact = _run_pack_step(tmp_path, extra_env=untrusted_env)
    assert res.returncode == 0, res.stdout + res.stderr
    assert outputs.get("persist") == "false"
    assert outputs.get("archive_sha256") == ""
    assert not artifact.exists() or list(artifact.iterdir()) == []


def test_pack_sanitizes_carries_forward_failed_merge_and_fair_shares(tmp_path):
    (tmp_path / "fuzz").mkdir()
    (tmp_path / "fuzz" / "fuzz_a.py").write_text("# a\n", encoding="utf-8")
    (tmp_path / "fuzz" / "fuzz_b.py").write_text("# b\n", encoding="utf-8")

    ka = hashlib.sha256(b"fuzz/fuzz_a.py").hexdigest()
    kb = hashlib.sha256(b"fuzz/fuzz_b.py").hexdigest()

    work_a = tmp_path / "work" / ka
    work_a.mkdir(parents=True)
    (work_a / "s1").write_bytes(b"A" * 20)
    (work_a / "s2").write_bytes(b"B" * 20)
    (work_a / "s3").write_bytes(b"C" * 20)
    (work_a / "oversized").write_bytes(b"X" * 200)
    (work_a / "evil_link").symlink_to("/etc/passwd")

    work_b = tmp_path / "work" / kb
    work_b.mkdir(parents=True)
    (work_b / "fresh").write_bytes(b"N" * 20)
    seed_b = tmp_path / "seed" / kb
    seed_b.mkdir(parents=True)
    prior_bytes = b"PRIOR_SEED_B_1234567"
    (seed_b / hashlib.sha256(prior_bytes).hexdigest()).write_bytes(prior_bytes)

    res, outputs, artifact = _run_pack_step(
        tmp_path,
        extra_env={"MAX_FILE_BYTES": "64", "MAX_TOTAL_BYTES": "60", "MAX_FILES": "10"},
        fail_target="fuzz_b.py",
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert outputs["persist"] == "true"
    sha = outputs["archive_sha256"]
    assert re.fullmatch(r"[0-9a-f]{64}", sha)

    archive_name = f"fuzz-corpus-{sha}.tar.gz"
    archive_path = artifact / archive_name
    sha_path = artifact / "fuzz-corpus.tar.gz.sha256"
    assert sha_path.read_text(encoding="utf-8") == f"{sha}  {archive_name}\n"
    assert hashlib.sha256(archive_path.read_bytes()).hexdigest() == sha

    with tarfile.open(archive_path, "r:gz") as tf:
        members = tf.getmembers()
        names = [m.name for m in members]
        assert all(m.isreg() and not m.pax_headers for m in members)
        assert len(members) == 3, names
        assert f"{kb}/{hashlib.sha256(prior_bytes).hexdigest()}" in names
        assert sum(1 for n in names if n.startswith(f"{ka}/")) == 2


# --- Verify and publish (`persist-corpus`) execution tests -------------------


def _run_publish_step(tmp_path: Path, gh_script: str, in_dir: Path, expected_sha: str, extra_env=None):
    doc = _load_workflow()
    step = _step_by_name(doc["jobs"]["persist-corpus"], "Verify and publish fuzz corpus release asset")
    bindir = tmp_path / "bin"
    bindir.mkdir(parents=True, exist_ok=True)
    _write_stub_gh(bindir, gh_script)
    runner_temp = tmp_path / "runner_temp"
    runner_temp.mkdir(parents=True, exist_ok=True)

    env = {
        **os.environ,
        "PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}",
        "RUNNER_TEMP": str(runner_temp),
        "GH_TOKEN": "test-token",
        "REPO": "owner/repo",
        "EVENT_NAME": "push",
        "REF_TYPE": "branch",
        "GITHUB_REF_VALUE": "refs/heads/main",
        "DEFAULT_BRANCH": "main",
        "CORPUS_TAG": "fuzz-corpus",
        "ASSET_PREFIX": "fuzz-corpus",
        "EXPECTED_SHA256": expected_sha,
        "SEED_SHA256": "",
        "IN_DIR": str(in_dir),
        "MAX_FILES": "10",
        "MAX_FILE_BYTES": "1024",
        "MAX_TOTAL_BYTES": "4096",
        **(extra_env or {}),
    }
    return subprocess.run(
        ["bash", "-c", step["run"]],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )


def _stage_valid_artifact(
    tmp_path: Path,
    prefix: str = "fuzz-corpus",
    *,
    entries: list[tuple[str, bytes]] | None = None,
    tar_format: int = tarfile.USTAR_FORMAT,
    pax_headers: dict[str, str] | None = None,
) -> tuple[Path, str]:
    in_dir = tmp_path / "in"
    in_dir.mkdir(parents=True, exist_ok=True)
    if entries is None:
        t1 = hashlib.sha256(b"fuzz/fuzz_a.py").hexdigest()
        payload = b"seed-data"
        entries = [(f"{t1}/{hashlib.sha256(payload).hexdigest()}", payload)]
    arch = _build_corpus_tar_gz(entries, tar_format=tar_format, pax_headers=pax_headers)
    sha = hashlib.sha256(arch).hexdigest()
    arch_name = f"{prefix}-{sha}.tar.gz"
    (in_dir / arch_name).write_bytes(arch)
    (in_dir / f"{prefix}.tar.gz.sha256").write_text(f"{sha}  {arch_name}\n", encoding="utf-8")
    return in_dir, sha


def test_publish_creates_prerelease_with_generation_1_on_404(tmp_path):
    in_dir, sha = _stage_valid_artifact(tmp_path)
    calls_log = tmp_path / "calls.log"
    created_flag = tmp_path / "created"
    now_ts = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    meta = json.dumps(
        {
            "tag_name": "fuzz-corpus",
            "draft": False,
            "prerelease": True,
            "assets": [
                {
                    "id": 1,
                    "name": f"fuzz-corpus-000000000001-{sha}.tar.gz",
                    "state": "uploaded",
                    "size": 100,
                    "created_at": now_ts,
                }
            ],
        }
    )
    gh_script = f"""
echo "$@" >> '{calls_log}'
if [ "$1" = "api" ]; then
  if [ ! -f '{created_flag}' ]; then
    printf 'HTTP/2.0 404 Not Found\\r\\n\\r\\n{{"message":"Not Found","status":"404"}}'
    printf 'gh: Not Found (HTTP 404)\\n' >&2
    exit 1
  fi
  printf 'HTTP/2.0 200 OK\\r\\n\\r\\n%s\\n' '{meta}'
  exit 0
fi
if [ "$1" = "release" ] && [ "$2" = "create" ]; then
  touch '{created_flag}'
  exit 0
fi
exit 0
"""
    res = _run_publish_step(tmp_path, gh_script, in_dir, sha)
    assert res.returncode == 0, res.stdout + res.stderr
    log = calls_log.read_text(encoding="utf-8")
    assert "release create fuzz-corpus --repo owner/repo --target main --prerelease" in log
    assert f"fuzz-corpus-000000000001-{sha}.tar.gz" in log
    assert "--clobber" not in log


def test_publish_create_path_rechecks_and_merges_two_consecutive_races(tmp_path):
    # R4-01 + R5-01: A runs `gh release create` with gen 1 (seed_a); post-create recheck
    # sees sibling gen 1 (seed_b), merges A+B into gen 2; post-upload recheck on gen 2 sees
    # sibling gen 2 (seed_c), merges A+B+C into gen 3 without wiping attempt 2's candidate.
    t1 = hashlib.sha256(b"fuzz/fuzz_a.py").hexdigest()
    t2 = hashlib.sha256(b"fuzz/fuzz_b.py").hexdigest()
    t3 = hashlib.sha256(b"fuzz/fuzz_c.py").hexdigest()
    seed_a = b"creator-A-seed"
    seed_b = b"concurrent-B-gen1-seed"
    seed_c = b"concurrent-C-gen2-seed"

    sib_b_bytes = _build_corpus_tar_gz([(f"{t2}/{hashlib.sha256(seed_b).hexdigest()}", seed_b)])
    sib_b_sha = hashlib.sha256(sib_b_bytes).hexdigest()
    sib_b_arch = f"fuzz-corpus-000000000001-{sib_b_sha}.tar.gz"

    sib_c_bytes = _build_corpus_tar_gz([(f"{t3}/{hashlib.sha256(seed_c).hexdigest()}", seed_c)])
    sib_c_sha = hashlib.sha256(sib_c_bytes).hexdigest()
    sib_c_arch = f"fuzz-corpus-000000000002-{sib_c_sha}.tar.gz"

    in_dir, sha_a = _stage_valid_artifact(tmp_path, entries=[(f"{t1}/{hashlib.sha256(seed_a).hexdigest()}", seed_a)])
    remote_dir = tmp_path / "remote"
    remote_dir.mkdir()
    (remote_dir / sib_b_arch).write_bytes(sib_b_bytes)
    (remote_dir / sib_c_arch).write_bytes(sib_c_bytes)
    uploaded_dir = tmp_path / "uploaded"
    uploaded_dir.mkdir()

    state_file = tmp_path / "create_race.json"
    now_ts = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    state_file.write_text(json.dumps({"exists": False, "assets": [], "injected_c": False}), encoding="utf-8")

    gh_script = f"""
python3 - "$@" <<'PY'
import json, os, shutil, sys

args = sys.argv[1:]
state_path = {str(state_file)!r}
remote_dir = {str(remote_dir)!r}
uploaded_dir = {str(uploaded_dir)!r}
sib_b_arch = {sib_b_arch!r}
sib_b_size = {len(sib_b_bytes)}
sib_c_arch = {sib_c_arch!r}
sib_c_size = {len(sib_c_bytes)}
now_ts = {now_ts!r}

st = json.load(open(state_path, encoding="utf-8"))
if args[0] == "api":
    if not st["exists"]:
        sys.stdout.write('HTTP/2.0 404 Not Found\\r\\n\\r\\n{{"message":"Not Found"}}\\n')
        sys.exit(1)
    body = json.dumps({{"tag_name": "fuzz-corpus", "draft": False, "prerelease": True, "assets": st["assets"]}})
    sys.stdout.write(f"HTTP/2.0 200 OK\\r\\n\\r\\n{{body}}\\n")
    sys.exit(0)
if args[0] == "release" and args[1] == "create":
    src = args[-1]
    name = os.path.basename(src)
    shutil.copyfile(src, os.path.join(remote_dir, name))
    st["exists"] = True
    st["assets"] = [
        {{"id": 1, "name": name, "state": "uploaded", "size": os.path.getsize(src), "created_at": now_ts}},
        {{"id": 2, "name": sib_b_arch, "state": "uploaded", "size": sib_b_size, "created_at": now_ts}},
    ]
    json.dump(st, open(state_path, "w", encoding="utf-8"))
    sys.exit(0)
if args[0] == "release" and args[1] == "download":
    outdir = args[args.index("--dir") + 1]
    pat = args[args.index("--pattern") + 1]
    shutil.copyfile(os.path.join(remote_dir, pat), os.path.join(outdir, pat))
    sys.exit(0)
if args[0] == "release" and args[1] == "upload":
    src = args[-1]
    name = os.path.basename(src)
    shutil.copyfile(src, os.path.join(uploaded_dir, name))
    st["assets"].append({{
        "id": len(st["assets"]) + 1,
        "name": name,
        "state": "uploaded",
        "size": os.path.getsize(src),
        "created_at": now_ts,
    }})
    if not st["injected_c"] and name.startswith("fuzz-corpus-000000000002-"):
        st["assets"].append({{
            "id": len(st["assets"]) + 1,
            "name": sib_c_arch,
            "state": "uploaded",
            "size": sib_c_size,
            "created_at": now_ts,
        }})
        st["injected_c"] = True
    json.dump(st, open(state_path, "w", encoding="utf-8"))
    sys.exit(0)
sys.exit(0)
PY
"""
    res = _run_publish_step(tmp_path, gh_script, in_dir, sha_a)
    assert res.returncode == 0, res.stdout + res.stderr
    assert "Detected concurrent generation at or above 000000000001" in res.stdout
    assert "Detected concurrent generation at or above 000000000002" in res.stdout
    gen3 = sorted(p for p in uploaded_dir.iterdir() if p.name.startswith("fuzz-corpus-000000000003-"))
    assert len(gen3) == 1
    with tarfile.open(gen3[0], "r:gz") as tf:
        names = {m.name for m in tf.getmembers()}
    assert f"{t1}/{hashlib.sha256(seed_a).hexdigest()}" in names
    assert f"{t2}/{hashlib.sha256(seed_b).hexdigest()}" in names
    assert f"{t3}/{hashlib.sha256(seed_c).hexdigest()}" in names


def test_publish_merges_five_siblings_and_fails_closed_above_cap(tmp_path):
    # R4-02: Five distinct siblings at max_gen MUST ALL be merged (never silently truncated at 4),
    # and >16 unseen siblings MUST fail closed rather than dropping any sibling silently.
    t1 = hashlib.sha256(b"fuzz/fuzz_a.py").hexdigest()
    in_dir, staged_sha = _stage_valid_artifact(
        tmp_path / "five", entries=[(f"{t1}/{hashlib.sha256(b'local').hexdigest()}", b"local")]
    )
    remote_dir = tmp_path / "remote_five"
    remote_dir.mkdir()
    uploaded_dir = tmp_path / "uploaded_five"
    uploaded_dir.mkdir()
    now_ts = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    assets = []
    expected_hashes = {hashlib.sha256(b"local").hexdigest()}
    for i in range(5):
        payload = f"sibling-seed-{i}".encode()
        expected_hashes.add(hashlib.sha256(payload).hexdigest())
        arch = _build_corpus_tar_gz([(f"{t1}/{hashlib.sha256(payload).hexdigest()}", payload)])
        h = hashlib.sha256(arch).hexdigest()
        name = f"fuzz-corpus-000000000002-{h}.tar.gz"
        (remote_dir / name).write_bytes(arch)
        assets.append({"id": i + 1, "name": name, "state": "uploaded", "size": len(arch), "created_at": now_ts})

    state_file = tmp_path / "five_state.json"
    state_file.write_text(json.dumps({"assets": assets}), encoding="utf-8")
    gh_script = f"""
python3 - "$@" <<'PY'
import json, os, shutil, sys

args = sys.argv[1:]
st = json.load(open({str(state_file)!r}, encoding="utf-8"))
if args[0] == "api":
    body = json.dumps({{"tag_name": "fuzz-corpus", "draft": False, "prerelease": True, "assets": st["assets"]}})
    sys.stdout.write(f"HTTP/2.0 200 OK\\r\\n\\r\\n{{body}}\\n")
    sys.exit(0)
if args[0] == "release" and args[1] == "download":
    outdir = args[args.index("--dir") + 1]
    pat = args[args.index("--pattern") + 1]
    shutil.copyfile(os.path.join({str(remote_dir)!r}, pat), os.path.join(outdir, pat))
    sys.exit(0)
if args[0] == "release" and args[1] == "upload":
    src = args[-1]
    name = os.path.basename(src)
    shutil.copyfile(src, os.path.join({str(uploaded_dir)!r}, name))
    st["assets"].append({{
        "id": len(st["assets"]) + 1,
        "name": name,
        "state": "uploaded",
        "size": os.path.getsize(src),
        "created_at": {now_ts!r},
    }})
    json.dump(st, open({str(state_file)!r}, "w", encoding="utf-8"))
    sys.exit(0)
sys.exit(0)
PY
"""
    res = _run_publish_step(tmp_path / "five", gh_script, in_dir, staged_sha)
    assert res.returncode == 0, res.stdout + res.stderr
    gen3 = sorted(p for p in uploaded_dir.iterdir() if p.name.startswith("fuzz-corpus-000000000003-"))
    assert len(gen3) == 1
    with tarfile.open(gen3[0], "r:gz") as tf:
        got = {m.name.split("/", 1)[1] for m in tf.getmembers()}
    assert expected_hashes <= got, f"missing sibling seeds: {expected_hashes - got}"

    # 17 unseen siblings (>16 cap) MUST fail closed before uploading.
    too_many_assets = [
        {
            "id": i + 1,
            "name": f"fuzz-corpus-000000000002-{i:064x}.tar.gz",
            "state": "uploaded",
            "size": 100,
            "created_at": now_ts,
        }
        for i in range(1, 18)
    ]
    calls_cap = tmp_path / "cap_calls.log"
    meta_cap = json.dumps({"tag_name": "fuzz-corpus", "draft": False, "prerelease": True, "assets": too_many_assets})
    gh_cap = f"""
echo "$@" >> '{calls_cap}'
if [ "$1" = "api" ]; then
  printf 'HTTP/2.0 200 OK\\r\\n\\r\\n%s\\n' '{meta_cap}'
  exit 0
fi
exit 0
"""
    res_cap = _run_publish_step(tmp_path / "cap", gh_cap, in_dir, staged_sha)
    assert res_cap.returncode != 0
    assert "too many unseen concurrent generations" in res_cap.stderr
    assert "release upload" not in calls_cap.read_text(encoding="utf-8")


def test_publish_unchanged_keeps_all_three_generations_even_when_expired(tmp_path):
    # R4-03 + R5-02: When staged digest equals the sole latest uploaded generation and
    # all 3 uploaded generations are older than 15 minutes (even with an orphaned higher
    # `starter` asset present), the unchanged path MUST retain all 3 uploaded generations.
    in_dir, sha = _stage_valid_artifact(tmp_path)
    old_ts = (datetime.datetime.now(datetime.UTC) - datetime.timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    meta = {
        "tag_name": "fuzz-corpus",
        "draft": False,
        "prerelease": True,
        "assets": [
            {
                "id": 1,
                "name": f"fuzz-corpus-000000000001-{'1' * 64}.tar.gz",
                "state": "uploaded",
                "size": 100,
                "created_at": old_ts,
            },
            {
                "id": 2,
                "name": f"fuzz-corpus-000000000002-{'2' * 64}.tar.gz",
                "state": "uploaded",
                "size": 100,
                "created_at": old_ts,
            },
            {
                "id": 3,
                "name": f"fuzz-corpus-000000000003-{sha}.tar.gz",
                "state": "uploaded",
                "size": 100,
                "created_at": old_ts,
            },
            {
                "id": 4,
                "name": f"fuzz-corpus-000000000004-{'4' * 64}.tar.gz",
                "state": "starter",
                "size": 100,
                "created_at": old_ts,
            },
        ],
    }
    calls_log = tmp_path / "unchanged_calls.log"
    gh_script = f"""
echo "$@" >> '{calls_log}'
if [ "$1" = "api" ]; then
  printf 'HTTP/2.0 200 OK\\r\\n\\r\\n%s\\n' '{json.dumps(meta)}'
  exit 0
fi
exit 0
"""
    res = _run_publish_step(tmp_path, gh_script, in_dir, sha, extra_env={"SEED_SHA256": sha})
    assert res.returncode == 0, res.stdout + res.stderr
    log = calls_log.read_text(encoding="utf-8")
    assert "release upload" not in log
    assert "release delete-asset" not in log


def test_publish_increments_generation_without_clobber_and_respects_retention_grace(tmp_path):
    in_dir, sha = _stage_valid_artifact(tmp_path)
    now = datetime.datetime.now(datetime.UTC)
    old_ts = (now - datetime.timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    recent_ts = (now - datetime.timedelta(minutes=3)).strftime("%Y-%m-%dT%H:%M:%SZ")

    g1 = f"fuzz-corpus-000000000001-{'1' * 64}.tar.gz"  # expired (> 15m, outside top 3) -> PRUNE
    g2 = f"fuzz-corpus-000000000002-{'2' * 64}.tar.gz"  # recent (< 15m, outside top 3) -> KEEP (grace)
    g3 = f"fuzz-corpus-000000000003-{'3' * 64}.tar.gz"  # within top 3 -> KEEP
    g4 = f"fuzz-corpus-000000000004-{'4' * 64}.tar.gz"  # newest prior -> KEEP
    other = f"other-prefix-000000000001-{'5' * 64}.tar.gz"  # different prefix -> KEEP

    calls_log = tmp_path / "calls.log"
    meta = {
        "tag_name": "fuzz-corpus",
        "draft": False,
        "prerelease": True,
        "assets": [
            {"id": 1, "name": g1, "state": "uploaded", "size": 100, "created_at": old_ts},
            {"id": 2, "name": g2, "state": "uploaded", "size": 100, "created_at": recent_ts},
            {"id": 3, "name": g3, "state": "uploaded", "size": 100, "created_at": old_ts},
            {"id": 4, "name": g4, "state": "uploaded", "size": 100, "created_at": old_ts},
            {"id": 5, "name": other, "state": "uploaded", "size": 100, "created_at": old_ts},
        ],
    }
    gh_script = f"""
echo "$@" >> '{calls_log}'
if [ "$1" = "api" ]; then
  printf 'HTTP/2.0 200 OK\\r\\n\\r\\n%s\\n' '{json.dumps(meta)}'
  exit 0
fi
exit 0
"""
    res = _run_publish_step(tmp_path, gh_script, in_dir, sha, extra_env={"SEED_SHA256": "4" * 64})
    assert res.returncode == 0, res.stdout + res.stderr
    lines = calls_log.read_text(encoding="utf-8").splitlines()
    uploads = [ln for ln in lines if ln.startswith("release upload ")]
    assert len(uploads) == 1, uploads
    assert f"fuzz-corpus-000000000005-{sha}.tar.gz" in uploads[0]
    assert "--clobber" not in uploads[0]

    deletes = [ln for ln in lines if ln.startswith("release delete-asset ")]
    assert len(deletes) == 1, deletes
    assert g1 in deletes[0]
    assert not any(keep in " ".join(deletes) for keep in (g2, g3, g4, other))


def test_publish_unions_concurrent_default_branch_seeds_across_disjoint_targets_including_zero_byte(tmp_path):
    # Run A concurrently published a zero-byte seed + non-empty seed for Target B (t2);
    # Run B staged seeds ONLY for Target A (t1). Union MUST preserve Target A, Target B,
    # and the zero-byte seed without failing `open_regular`.
    t1 = hashlib.sha256(b"fuzz/fuzz_a.py").hexdigest()
    t2 = hashlib.sha256(b"fuzz/fuzz_b.py").hexdigest()
    seed_b_from_run_a = b"concurrent-run-A-target-B-seed"
    zero_seed = b""
    seed_a_from_run_b = b"staged-run-B-target-A-seed"

    live_bytes = _build_corpus_tar_gz(
        [
            (f"{t2}/{hashlib.sha256(seed_b_from_run_a).hexdigest()}", seed_b_from_run_a),
            (f"{t2}/{hashlib.sha256(zero_seed).hexdigest()}", zero_seed),
        ]
    )
    live_sha = hashlib.sha256(live_bytes).hexdigest()
    live_arch = f"fuzz-corpus-000000000001-{live_sha}.tar.gz"

    in_dir, staged_sha = _stage_valid_artifact(
        tmp_path, entries=[(f"{t1}/{hashlib.sha256(seed_a_from_run_b).hexdigest()}", seed_a_from_run_b)]
    )

    remote_dir = tmp_path / "remote"
    remote_dir.mkdir()
    (remote_dir / live_arch).write_bytes(live_bytes)

    uploaded_dir = tmp_path / "uploaded"
    uploaded_dir.mkdir()
    now_ts = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    meta = {
        "tag_name": "fuzz-corpus",
        "draft": False,
        "prerelease": True,
        "assets": [{"id": 1, "name": live_arch, "state": "uploaded", "size": len(live_bytes), "created_at": now_ts}],
    }
    gh_script = f"""
if [ "$1" = "api" ]; then
  printf 'HTTP/2.0 200 OK\\r\\n\\r\\n%s\\n' '{json.dumps(meta)}'
  exit 0
fi
if [ "$1" = "release" ] && [ "$2" = "download" ]; then
  outdir=""
  pat=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --dir) outdir="$2"; shift 2 ;;
      --pattern) pat="$2"; shift 2 ;;
      *) shift ;;
    esac
  done
  cp "{remote_dir}/$pat" "$outdir/"
  exit 0
fi
if [ "$1" = "release" ] && [ "$2" = "upload" ]; then
  cp "${{@: -1}}" "{uploaded_dir}/"
  exit 0
fi
exit 0
"""
    res = _run_publish_step(tmp_path, gh_script, in_dir, staged_sha, extra_env={"SEED_SHA256": "0" * 64})
    assert res.returncode == 0, res.stdout + res.stderr
    assert "Merged concurrent live corpus" in res.stdout

    uploaded_files = list(uploaded_dir.iterdir())
    assert len(uploaded_files) == 1
    assert uploaded_files[0].name.startswith("fuzz-corpus-000000000002-")
    with tarfile.open(uploaded_files[0], "r:gz") as tf:
        names = {m.name for m in tf.getmembers()}
    assert f"{t1}/{hashlib.sha256(seed_a_from_run_b).hexdigest()}" in names, "staged target A seed missing"
    assert f"{t2}/{hashlib.sha256(seed_b_from_run_a).hexdigest()}" in names, "concurrent target B seed was lost"
    assert f"{t2}/{hashlib.sha256(zero_seed).hexdigest()}" in names, "zero-byte seed was lost"


def test_publish_converges_on_sibling_generation_race_via_cas_recheck(tmp_path):
    # Attempt 1 sees gen 1 (seed) and uploads gen 2 (run B). Post-upload re-read reveals
    # a concurrent sibling gen 2 (run A) that landed simultaneously. Attempt 2 MUST
    # union sibling gen 2 (run A) with run B and upload gen 3 containing both.
    t1 = hashlib.sha256(b"fuzz/fuzz_a.py").hexdigest()
    t2 = hashlib.sha256(b"fuzz/fuzz_b.py").hexdigest()
    seed_a = b"sibling-run-A-seed"
    seed_b = b"local-run-B-seed"

    sibling_bytes = _build_corpus_tar_gz([(f"{t2}/{hashlib.sha256(seed_a).hexdigest()}", seed_a)])
    sibling_sha = hashlib.sha256(sibling_bytes).hexdigest()
    sibling_arch = f"fuzz-corpus-000000000002-{sibling_sha}.tar.gz"

    in_dir, staged_sha = _stage_valid_artifact(
        tmp_path, entries=[(f"{t1}/{hashlib.sha256(seed_b).hexdigest()}", seed_b)]
    )
    remote_dir = tmp_path / "remote"
    remote_dir.mkdir()
    (remote_dir / sibling_arch).write_bytes(sibling_bytes)

    state_file = tmp_path / "state.json"
    now_ts = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    seed_sha = "9" * 64
    initial_assets = [
        {
            "id": 1,
            "name": f"fuzz-corpus-000000000001-{seed_sha}.tar.gz",
            "state": "uploaded",
            "size": 50,
            "created_at": now_ts,
        }
    ]
    state_file.write_text(json.dumps({"assets": initial_assets, "injected": False}), encoding="utf-8")

    uploaded_dir = tmp_path / "uploaded"
    uploaded_dir.mkdir()

    gh_script = f"""
python3 - "$@" <<'PY'
import json, os, shutil, sys

args = sys.argv[1:]
state_path = {str(state_file)!r}
remote_dir = {str(remote_dir)!r}
uploaded_dir = {str(uploaded_dir)!r}
sibling_arch = {sibling_arch!r}
sibling_size = {len(sibling_bytes)}
now_ts = {now_ts!r}

st = json.load(open(state_path, encoding="utf-8"))
if args[0] == "api":
    body = json.dumps({{"tag_name": "fuzz-corpus", "draft": False, "prerelease": True, "assets": st["assets"]}})
    sys.stdout.write(f"HTTP/2.0 200 OK\\r\\n\\r\\n{{body}}\\n")
    sys.exit(0)
if args[0] == "release" and args[1] == "download":
    outdir = args[args.index("--dir") + 1]
    pat = args[args.index("--pattern") + 1]
    shutil.copyfile(os.path.join(remote_dir, pat), os.path.join(outdir, pat))
    sys.exit(0)
if args[0] == "release" and args[1] == "upload":
    src = args[-1]
    name = os.path.basename(src)
    shutil.copyfile(src, os.path.join(uploaded_dir, name))
    shutil.copyfile(src, os.path.join(remote_dir, name))
    st["assets"].append({{
        "id": len(st["assets"]) + 1,
        "name": name,
        "state": "uploaded",
        "size": os.path.getsize(src),
        "created_at": now_ts,
    }})
    if not st["injected"]:
        # Inject concurrent sibling at gen 2 right as our gen 2 upload completes.
        st["assets"].append({{
            "id": len(st["assets"]) + 1,
            "name": sibling_arch,
            "state": "uploaded",
            "size": sibling_size,
            "created_at": now_ts,
        }})
        st["injected"] = True
    json.dump(st, open(state_path, "w", encoding="utf-8"))
    sys.exit(0)
sys.exit(0)
PY
"""
    res = _run_publish_step(tmp_path, gh_script, in_dir, staged_sha, extra_env={"SEED_SHA256": seed_sha})
    assert res.returncode == 0, res.stdout + res.stderr
    assert "Detected concurrent generation at or above 000000000002" in res.stdout

    gen3_files = sorted(p for p in uploaded_dir.iterdir() if p.name.startswith("fuzz-corpus-000000000003-"))
    assert len(gen3_files) == 1, [p.name for p in uploaded_dir.iterdir()]
    with tarfile.open(gen3_files[0], "r:gz") as tf:
        names = {m.name for m in tf.getmembers()}
    assert f"{t1}/{hashlib.sha256(seed_b).hexdigest()}" in names
    assert f"{t2}/{hashlib.sha256(seed_a).hexdigest()}" in names


@pytest.mark.parametrize(
    "bad_env",
    [
        {"EVENT_NAME": "pull_request"},
        {"GITHUB_REF_VALUE": "refs/heads/Main", "DEFAULT_BRANCH": "main"},
        {"CORPUS_TAG": "v1.0.0"},
        {"CORPUS_TAG": "1.2.3"},
        {"EXPECTED_SHA256": "0" * 64},
    ],
)
def test_publish_refuses_untrusted_context_semver_or_digest_mismatch(tmp_path, bad_env):
    in_dir, sha = _stage_valid_artifact(tmp_path)
    marker = tmp_path / "gh-called"
    res = _run_publish_step(tmp_path, f"touch '{marker}'\nexit 0", in_dir, sha, extra_env=bad_env)
    assert res.returncode != 0
    assert not marker.exists(), "gh must never be invoked when guard fails"


def test_publish_refuses_pax_gnu_headers_and_timeout_404(tmp_path):
    in_dir_pax, sha_pax = _stage_valid_artifact(
        tmp_path / "pax",
        tar_format=tarfile.PAX_FORMAT,
        pax_headers={"comment": "X" * (6 * 1024 * 1024)},
    )
    marker = tmp_path / "gh-called"
    res_pax = _run_publish_step(tmp_path, f"touch '{marker}'\nexit 0", in_dir_pax, sha_pax)
    assert res_pax.returncode != 0
    assert not marker.exists()

    in_dir_gnu, sha_gnu = _stage_valid_artifact(tmp_path / "gnu", tar_format=tarfile.GNU_FORMAT)
    res_gnu = _run_publish_step(tmp_path, f"touch '{marker}'\nexit 0", in_dir_gnu, sha_gnu)
    assert res_gnu.returncode != 0
    assert "non-USTAR" in res_gnu.stderr
    assert not marker.exists()

    in_dir_ok, sha_ok = _stage_valid_artifact(tmp_path / "ok")
    calls_log = tmp_path / "timeout_calls.log"
    gh_timeout = f"""
echo "$@" >> '{calls_log}'
printf 'HTTP/2.0 404 Not Found\\r\\n\\r\\n{{"message":"Not Found"}}\\n'
exit 124
"""
    res_to = _run_publish_step(tmp_path, gh_timeout, in_dir_ok, sha_ok)
    assert res_to.returncode != 0
    assert "release create" not in calls_log.read_text(encoding="utf-8")


def test_publish_refuses_stable_or_draft_release(tmp_path):
    in_dir, sha = _stage_valid_artifact(tmp_path)
    for meta in (
        {"tag_name": "fuzz-corpus", "draft": False, "prerelease": False, "assets": []},
        {"tag_name": "fuzz-corpus", "draft": True, "prerelease": True, "assets": []},
    ):
        calls_log = tmp_path / "calls.log"
        calls_log.unlink(missing_ok=True)
        gh_script = f"""
echo "$@" >> '{calls_log}'
if [ "$1" = "api" ]; then
  printf 'HTTP/2.0 200 OK\\r\\n\\r\\n%s\\n' '{json.dumps(meta)}'
  exit 0
fi
exit 0
"""
        res = _run_publish_step(tmp_path, gh_script, in_dir, sha)
        assert res.returncode != 0
        assert "release upload" not in calls_log.read_text(encoding="utf-8")


# --- Static hygiene: shell, env wiring, shellcheck, and zizmor ---------------


def test_all_run_steps_use_bash_no_template_interpolation_and_pass_shellcheck():
    doc = _load_workflow()
    for job_name, job in doc["jobs"].items():
        for idx, step in enumerate(job["steps"]):
            if "run" not in step:
                continue
            assert step.get("shell") == "bash", f"{job_name}[{idx}] {step.get('name')!r} must set shell: bash"
            assert "${{" not in step["run"], f"{job_name}[{idx}] {step.get('name')!r} interpolates in run:"
            if shutil.which("shellcheck") is not None:
                done = subprocess.run(
                    ["shellcheck", "-s", "bash", "-"],
                    input=step["run"],
                    text=True,
                    capture_output=True,
                    timeout=30,
                )
                assert done.returncode == 0, (
                    f"shellcheck failed on {job_name}[{idx}] {step.get('name')!r}:\n{done.stdout}{done.stderr}"
                )


def test_zizmor_pedantic_gate_in_ci_and_local_cli():
    ci = _load_workflow("ci.yml")
    zizmor_job = ci["jobs"]["zizmor"]
    assert "if" not in zizmor_job
    assert "continue-on-error" not in zizmor_job
    zstep = next(s for s in zizmor_job["steps"] if str(s.get("uses", "")).startswith("zizmorcore/zizmor-action@"))
    assert "if" not in zstep
    assert "continue-on-error" not in zstep
    assert (zstep.get("with") or {}).get("persona") == "pedantic"
    assert (zstep.get("with") or {}).get("inputs") in (None, ".")

    ci_green = ci["jobs"]["ci-green"]
    assert "zizmor" in ci_green["needs"]
    gate_step = next(s for s in ci_green["steps"] if str(s.get("uses", "")).startswith("./.github/actions/ci-gate"))
    assert "zizmor" in gate_step["with"]["required-jobs"].split()
    assert "zizmor" not in gate_step["with"]["skippable-jobs"].split()

    if shutil.which("zizmor") is None:
        pytest.skip("zizmor CLI not installed in this environment; ci.yml pedantic gate verified above")
    done = subprocess.run(
        ["zizmor", "--no-online-audits", "--persona", "pedantic", str(_workflow_path("python-fuzz.yml"))],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 0, done.stdout + done.stderr
