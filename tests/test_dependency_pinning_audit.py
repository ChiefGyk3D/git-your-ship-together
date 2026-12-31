"""Offline unit tests for the `dependencies-pinned` audit check (issue #411)."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import subprocess
import sys
import urllib.parse
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "audit_baseline.py"
TEST_AUDIT = REPO / "tests" / "test_audit_baseline.py"

_spec = importlib.util.spec_from_file_location("audit_baseline_dep_pin", SCRIPT)
assert _spec is not None and _spec.loader is not None
audit = importlib.util.module_from_spec(_spec)
sys.modules["audit_baseline_dep_pin"] = audit
_spec.loader.exec_module(audit)

_ta_spec = importlib.util.spec_from_file_location("test_audit_baseline_helpers", TEST_AUDIT)
assert _ta_spec is not None and _ta_spec.loader is not None
audit_helpers = importlib.util.module_from_spec(_ta_spec)
sys.modules["test_audit_baseline_helpers"] = audit_helpers
_ta_spec.loader.exec_module(audit_helpers)

REPO_NAME = "ChiefGyk3D/example"
DIGEST = "sha256:" + "a" * 64
COMMIT_SHA = "0123456789abcdef0123456789abcdef01234567"


def _test_blob_sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()[:40]


def file_payload(path: str, content: str | bytes, **overrides: object) -> dict[str, object]:
    raw = content.encode("utf-8") if isinstance(content, str) else content
    body: dict[str, object] = {
        "type": "file",
        "path": path,
        "sha": _test_blob_sha(raw),
        "encoding": "base64",
        "size": len(raw),
        "content": base64.b64encode(raw).decode("ascii"),
    }
    body.update(overrides)
    return body


def blob_entry(path: str, content: str | bytes = b"x", **overrides: object) -> dict[str, object]:
    raw = content.encode("utf-8") if isinstance(content, str) else content
    entry: dict[str, object] = {
        "path": path,
        "type": "blob",
        "mode": "100644",
        "size": len(raw),
        "sha": _test_blob_sha(raw),
    }
    entry.update(overrides)
    return entry


def make_fetcher(
    tree_items: list[dict[str, object]],
    files: dict[str, tuple[int, dict[str, object]]],
    *,
    repo: str = REPO_NAME,
    branch: str = "main",
    truncated: bool = False,
    tree_code: int = 200,
    tree_body: object | None = None,
) -> audit.Fetcher:
    ref_q = urllib.parse.quote(branch, safe="")
    answers: dict[str, tuple[int, dict | list]] = {
        f"/repos/{repo}/git/trees/{ref_q}?recursive=1": (
            tree_code,
            tree_body if tree_body is not None else {"tree": tree_items, "truncated": truncated},
        ),
        **{f"/repos/{repo}/contents/{urllib.parse.quote(path)}?ref={ref_q}": resp for path, resp in files.items()},
    }

    def fetch(path: str, payload: dict | None = None) -> tuple[int, dict | list]:
        if path not in answers:
            raise AssertionError(f"unexpected API call: {path}")
        return answers[path]

    return fetch


def run_check(
    files: dict[str, str | bytes],
    *,
    extra_tree: list[dict[str, object]] | None = None,
    raw_responses: dict[str, tuple[int, dict[str, object]]] | None = None,
    truncated: bool = False,
    branch: str = "main",
) -> audit.Result:
    tree_items: list[dict[str, object]] = [blob_entry(path, val) for path, val in files.items()]
    if extra_tree:
        tree_items.extend(extra_tree)
    responses: dict[str, tuple[int, dict[str, object]]] = {
        path: (200, file_payload(path, val)) for path, val in files.items()
    }
    if raw_responses:
        responses.update(raw_responses)
    return audit.check_dependencies_pinned(
        REPO_NAME,
        make_fetcher(tree_items, responses, branch=branch, truncated=truncated),
        branch,
    )


# --- manifest classification --------------------------------------------------


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("requirements.txt", "requirements"),
        ("requirements-dev.txt", "requirements"),
        ("requirements_prod.txt", "requirements"),
        ("requirements.lock.txt", "requirements"),
        ("requirementsfoo.txt", "requirements"),
        (".github/requirements/pip-audit.txt", "requirements"),
        ("requirements/base.txt", "requirements"),
        ("pyproject.toml", "pyproject"),
        ("sub/pyproject.toml", "pyproject"),
        ("package.json", "package-json"),
        ("web/package.json", "package-json"),
        ("Dockerfile", "dockerfile"),
        ("dockerfile", "dockerfile"),
        ("Dockerfile.prod", "dockerfile"),
        ("Dockerfile.txt", "dockerfile"),
        ("Dockerfile-alpine", "dockerfile"),
        ("app.dockerfile", "dockerfile"),
        ("Containerfile", "dockerfile"),
        ("Containerfile.dev", "dockerfile"),
        ("service.containerfile", "dockerfile"),
        ("requirements-dev.in", None),
        ("README.md", None),
        ("package-lock.json", None),
    ],
)
def test_manifest_kind_classification(path: str, expected: str | None):
    assert audit.manifest_kind(path) == expected


# --- no manifests -------------------------------------------------------------


def test_repo_with_no_dependency_manifests_passes():
    result = run_check({}, extra_tree=[blob_entry("README.md", "hello")])
    assert result.status == audit.PASS
    assert "no dependency manifests" in result.detail


# --- requirements*.txt --------------------------------------------------------


def test_pinned_requirements_variants_pass():
    req = (
        "# comment\n"
        "--require-hashes\n"
        "--index-url https://pypi.org/simple\n"
        f"requests[security]==2.32.3 \\\n    --hash={DIGEST}\n"
        f'colorama==0.4.6 ; sys_platform == "win32" \\\n    --hash={DIGEST}\n'
        "epoch-pkg==1!2.3.4.post1 # inline comment\n"
        "exact-eq===1.0.0\n"
        f"vcs-pkg @ git+https://github.com/org/repo.git@{COMMIT_SHA}#subdirectory=pkg\n"
        f"wheel-pkg @ https://example.com/wheel-1.0.0-py3-none-any.whl --hash={DIGEST}\n"
        "-e .\n"
        "./local-pkg\n"
    )
    req_dev = "-r requirements.txt\npytest==9.2.0\n"
    sub_req = "-e ..\npytest==9.2.0\n"
    result = run_check({"requirements.txt": req, "requirements-dev.txt": req_dev, "sub/requirements.txt": sub_req})
    assert result.status == audit.PASS, result.detail
    assert "3 dependency manifest(s)" in result.detail


@pytest.mark.parametrize(
    "line",
    [
        "requests",
        "requests>=2.32.0",
        "requests~=2.32.0",
        "requests<=3.0",
        "requests!=2.0",
        "requests==2.32.*",
        "requests==2.32.3, <3.0",
        "git+https://github.com/org/repo.git@main",
        "git+https://github.com/org/repo.git@v1.0.0",
        f"git+http://github.com/org/repo.git@{COMMIT_SHA}",
        "pkg @ https://example.com/pkg-1.0.0.whl",
        "pkg==1.0.0 --hash=sha256:tooshort",
        "-e git+https://github.com/org/repo.git@main#egg=pkg",
        "-e ../outside",
        "-e /etc/passwd",
        "-r https://example.com/reqs.txt",
        "-c https://example.com/constraints.txt",
        "-r unpinned.in",
        "-r ../outside.txt",
    ],
)
def test_unpinned_requirements_fail(line: str):
    result = run_check({"requirements.txt": line + "\n"})
    assert result.status == audit.FAIL, (line, result)
    assert "requirements.txt:1:" in result.detail


@pytest.mark.parametrize(
    "bad_text",
    [
        "requests==2.32.3 \\\n",
        "requests==2.32.3 \\\n\npytest==9.2.0\n",
        "--unknown-pip-flag value\n",
        "--require-hashes requests>=1.0\n",
        "--index-url https://pypi.org/simple requests>=1.0\n",
        "-r requirements.txt requests>=1.0\n",
        "-r\n",
        "-e\n",
        "requests==2.32.3\x00\n",
    ],
    ids=[
        "eof-continuation",
        "blank-continuation",
        "unknown-option",
        "no-val-option-smuggling",
        "val-option-smuggling",
        "include-option-smuggling",
        "bare-r",
        "bare-e",
        "nul-byte",
    ],
)
def test_malformed_requirements_are_unknown(bad_text: str):
    result = run_check({"requirements.txt": bad_text})
    assert result.status == audit.UNKNOWN, result


# --- Dockerfile / Containerfile -----------------------------------------------


def test_requirements_wildcard_names_like_requirementsfoo_txt_are_checked():
    res = run_check({"requirementsfoo.txt": "requests>=2.0\n"})
    assert res.status == audit.FAIL and "requirementsfoo.txt:1:" in res.detail


def test_pinned_dockerfiles_pass():
    df = (
        "# syntax=docker/dockerfile:1\n"
        f"FROM --platform=$BUILDPLATFORM mirror.gcr.io/library/alpine:3.25@{DIGEST} AS builder\n"
        "RUN echo --from=not-a-flag\n"
        f"FROM mirror.gcr.io/library/python:3.14-slim@{DIGEST}\n"
        "COPY --chown=1000:1000 --from=builder /out /out\n"
        "COPY --from=0 /a /b\n"
        "RUN --mount=type=bind,from=builder,source=/src,target=/mnt ls /mnt\n"
        f"ONBUILD COPY --from=mirror.gcr.io/library/alpine:3.25@{DIGEST} /etc/os-release /release\n"
        "FROM builder AS stage2\n"
        "FROM scratch\n"
        f"FROM alpine@{DIGEST}\n"
    )
    result = run_check({"Dockerfile": df, "Containerfile.prod": f"FROM alpine:3.25@{DIGEST}\n"})
    assert result.status == audit.PASS, result.detail


@pytest.mark.parametrize(
    ("filename", "dockerfile"),
    [
        ("Dockerfile", "FROM alpine:3.25\n"),
        ("Dockerfile", "FROM\talpine:3.25\n"),
        ("Dockerfile", "FROM alpine:latest\n"),
        ("Dockerfile", "FROM alpine\n"),
        ("Dockerfile", "FROM alpine:3.25@sha256:deadbeef\n"),
        ("Dockerfile", f"ARG BASE=alpine:3.25@{DIGEST}\nFROM ${{BASE}}\n"),
        ("Dockerfile", "ARG BASE=alpine:3.25\nFROM ${BASE}\n"),
        ("Dockerfile", "ARG BASE\nFROM ${BASE}\n"),
        ("Dockerfile", "FROM ${UNSET_IMAGE}\n"),
        ("Dockerfile", "FROM builder\n"),
        ("Dockerfile", f"FROM alpine:3.25@{DIGEST}\nCOPY --from=golang:1.22 /bin/go /bin/go\n"),
        ("Dockerfile", f"FROM alpine:3.25@{DIGEST}\nCOPY --from=1 /a /b\n"),
        ("Dockerfile", f"FROM alpine:3.25@{DIGEST}\nRUN --mount=type=bind,from=alpine:3.25,target=/m ls\n"),
        ("Dockerfile", "FROM scratch\nONBUILD COPY --from=alpine:latest /etc/os-release /release\n"),
        ("Dockerfile", f"FROM alpine:3.25@{DIGEST} AS builder\nONBUILD COPY --from=builder /a /b\n"),
        ("Dockerfile", f"FROM alpine:3.25@{DIGEST}\nONBUILD COPY --from=0 /a /b\n"),
        ("Dockerfile", "FROM scratch\nONBUILD RUN --mount=type=bind,from=alpine:latest,target=/m ls\n"),
        ("Dockerfile.txt", "FROM alpine:latest\n"),
    ],
    ids=[
        "tag-only",
        "tab-separated-from",
        "latest-tag",
        "bare-image",
        "short-digest",
        "overridable-arg-with-digest-default",
        "arg-unpinned-default",
        "arg-no-default",
        "unset-var",
        "forward-stage-ref",
        "copy-from-unpinned-image",
        "copy-from-invalid-stage-index",
        "run-mount-from-unpinned",
        "onbuild-copy-from-unpinned",
        "onbuild-copy-from-local-stage",
        "onbuild-copy-from-stage-index",
        "onbuild-run-mount-from-unpinned",
        "dockerfile-dot-txt",
    ],
)
def test_unpinned_dockerfile_fails(filename: str, dockerfile: str):
    result = run_check({filename: dockerfile})
    assert result.status == audit.FAIL, (filename, dockerfile, result)
    assert f"{filename}:" in result.detail


@pytest.mark.parametrize(
    "bad_df",
    [
        "# just comments\n",
        "FROM\n",
        "FROM alpine:3.25 extra\n",
        "# escape=`\nFROM scratch\n",
        "# syntax=docker/dockerfile:1\n# escape=`\nFROM scratch\n",
        f"FROM alpine:3.25@{DIGEST}\nCOPY --from= /a /b\n",
        "FROM scratch\nONBUILD FROM scratch\n",
        "FROM scratch\nONBUILD\n",
        "FROM scratch\nRUN echo hi \\\n",
    ],
    ids=[
        "no-from",
        "empty-from",
        "malformed-from",
        "backtick-escape",
        "second-line-backtick-escape",
        "empty-copy-from",
        "onbuild-from",
        "bare-onbuild",
        "trailing-continuation",
    ],
)
def test_malformed_dockerfile_is_unknown(bad_df: str):
    result = run_check({"Dockerfile": bad_df})
    assert result.status == audit.UNKNOWN, result


# --- package.json -------------------------------------------------------------


def test_pinned_package_json_passes():
    pkg = {
        "name": "app",
        "version": "1.0.0",
        "description": "{" * 50 + "}" * 50,
        "dependencies": {
            "wrangler": "4.171.0",
            "pre": "1.2.3-rc.1+build.5",
            "aliased": "npm:string-width@4.2.3",
            "from-git": f"github:owner/repo#{COMMIT_SHA}",
            "from-https-git": f"git+https://github.com/owner/repo.git#{COMMIT_SHA}",
            "local": "file:../shared",
        },
        "devDependencies": {"typescript": "5.9.3"},
        "optionalDependencies": {"fsevents": "2.3.3"},
        "peerDependencies": {"react": ">=18.0.0"},
    }
    result = run_check({"sub/package.json": json.dumps(pkg)})
    assert result.status == audit.PASS, result.detail


@pytest.mark.parametrize("section", ["dependencies", "devDependencies", "optionalDependencies"])
@pytest.mark.parametrize(
    "spec",
    [
        "^1.2.3",
        "~1.2.3",
        "*",
        "latest",
        ">=1.0.0",
        "1.2.x",
        "1.0.0 || 2.0.0",
        "",
        "npm:foo@^1.0.0",
        "github:owner/repo#main",
        "github:owner/repo",
        "https://example.com/pkg.tgz",
        "file:../outside",
        "file:../../outside",
        "file:/etc/passwd",
        123,
    ],
)
def test_unpinned_package_json_fails(section: str, spec: object):
    pkg = {"name": "app", section: {"demo": spec}}
    result = run_check({"package.json": json.dumps(pkg)})
    assert result.status == audit.FAIL, (section, spec, result)
    assert f"package.json: {section}.demo" in result.detail


@pytest.mark.parametrize(
    "raw_json",
    [
        "{not json",
        '{"dependencies": {"a": "^1.0.0"}, "dependencies": {"a": "1.0.0"}}',
        '{"dependencies": {"a": "^1.0.0", "a": "1.0.0"}}',
        '{"dependencies": {"a": NaN}}',
        "[]",
        '{"dependencies": ["a@1.0.0"]}',
        '{"a": ' * 1500 + "1" + "}" * 1500,
    ],
    ids=["syntax", "dup-section", "dup-pkg", "nan-constant", "root-list", "deps-list", "deep-nesting"],
)
def test_malformed_or_hostile_package_json_is_unknown(raw_json: str):
    result = run_check({"package.json": raw_json})
    assert result.status == audit.UNKNOWN, result


# --- pyproject.toml & lockfile combinations -----------------------------------


def test_pyproject_pinned_or_empty_without_lockfile_passes():
    pinned = (
        '[build-system]\nrequires = ["setuptools>=77"]\n\n'
        "[project]\n"
        'name = "demo"\n'
        'requires-python = ">=3.12"\n'
        'dependencies = ["requests==2.32.3", \'colorama==0.4.6 ; sys_platform == "win32"\']\n\n'
        "[project.optional-dependencies]\n"
        'dev = ["pytest==9.2.0"]\n\n'
        "[dependency-groups]\n"
        'lint = ["ruff==0.17.8", {include-group = "dev"}]\n'
        'dev = ["mypy==2.4.1"]\n\n'
        "[tool.poetry.dependencies]\n"
        'python = ">=3.12,<4.0"\n'
        'httpx = "0.28.1"\n'
        f'internal = {{git = "https://github.com/org/repo.git", rev = "{COMMIT_SHA}"}}\n'
        'local = {path = "../local"}\n'
    )
    result = run_check({"sub/pyproject.toml": pinned})
    assert result.status == audit.PASS, result.detail


@pytest.mark.parametrize(
    "toml_text",
    [
        '[project]\nname = "a"\ndependencies = ["requests>=2.31"]\n',
        '[project]\nname = "a"\n[project.optional-dependencies]\ndev = ["pytest>=8"]\n',
        '[dependency-groups]\ndev = ["ruff>=0.10"]\n',
        '[tool.poetry.dependencies]\npython = "^3.12"\nrequests = "^2.31"\n',
        '[tool.poetry.group.dev.dependencies]\npytest = "~8.0"\n',
        '[tool.poetry.dependencies]\ninternal = {git = "https://github.com/org/repo.git", branch = "main"}\n',
        '[tool.poetry.dependencies]\nesc = {path = "../../outside"}\n',
        '[tool.poetry.dependencies]\nabs = {path = "/etc/passwd"}\n',
    ],
    ids=[
        "project-deps",
        "optional-deps",
        "dep-groups",
        "poetry-caret",
        "poetry-group",
        "poetry-unpinned-git",
        "poetry-escaping-path",
        "poetry-abs-path",
    ],
)
def test_unpinned_pyproject_without_lockfile_fails(toml_text: str):
    result = run_check({"pyproject.toml": toml_text})
    assert result.status == audit.FAIL, (toml_text, result)
    assert "pyproject.toml" in result.detail


UV_LOCK_VALID = 'version = 1\n\n[[package]]\nname = "requests"\nversion = "2.32.3"\n'
POETRY_LOCK_VALID = '[metadata]\nlock-version = "2.0"\n\n[[package]]\nname = "requests"\nversion = "2.32.3"\n'
PDM_LOCK_VALID = '[metadata]\nlock_version = "4.5"\n\n[[package]]\nname = "requests"\nversion = "2.32.3"\n'
PIPFILE_LOCK_VALID = json.dumps(
    {"_meta": {"hash": {"sha256": "a" * 64}}, "default": {"requests": {"version": "==2.32.3"}}}
)


@pytest.mark.parametrize(
    ("lock_name", "lock_content"),
    [
        ("uv.lock", UV_LOCK_VALID),
        ("poetry.lock", POETRY_LOCK_VALID),
        ("pdm.lock", PDM_LOCK_VALID),
        ("Pipfile.lock", PIPFILE_LOCK_VALID),
    ],
)
def test_unpinned_pyproject_with_verified_sibling_lockfile_passes(lock_name: str, lock_content: str):
    toml_text = '[project]\nname = "a"\ndependencies = ["Requests[security]>=2.31"]\n'
    result = run_check({"pyproject.toml": toml_text, lock_name: lock_content})
    assert result.status == audit.PASS, result.detail


def test_unpinned_pyproject_with_pinned_sibling_requirements_txt_passes_only_when_covered():
    toml_one = '[project]\nname = "a"\ndependencies = ["requests>=2.31"]\n'
    assert run_check({"pyproject.toml": toml_one, "requirements.txt": "requests==2.32.3\n"}).status == audit.PASS
    toml_two = '[project]\nname = "a"\ndependencies = ["requests>=2.31", "httpx>=0.27"]\n'
    res_missing = run_check({"pyproject.toml": toml_two, "requirements.txt": "requests==2.32.3\n"})
    assert res_missing.status == audit.FAIL and "httpx" in res_missing.detail


def test_lockfile_bypasses_are_rejected():
    toml_text = '[project]\nname = "a"\ndependencies = ["requests>=2.31"]\n'
    # 1-byte garbage uv.lock fails closed as UNKNOWN, never PASS
    res_garbage = run_check({"pyproject.toml": toml_text, "uv.lock": "x"})
    assert res_garbage.status == audit.UNKNOWN, res_garbage
    # Valid TOML uv.lock with no packages fails closed as UNKNOWN
    res_no_pkg = run_check({"pyproject.toml": toml_text, "uv.lock": "version = 1\n"})
    assert res_no_pkg.status == audit.UNKNOWN, res_no_pkg
    # Valid uv.lock pinning only a different package FAILS
    other_lock = 'version = 1\n\n[[package]]\nname = "other"\nversion = "1.0.0"\n'
    res_missing = run_check({"pyproject.toml": toml_text, "uv.lock": other_lock})
    assert res_missing.status == audit.FAIL and "requests" in res_missing.detail
    # Empty 0-byte uv.lock fails closed (even beside a pinned requirements.txt, never PASS)
    res_empty = run_check({"pyproject.toml": toml_text}, extra_tree=[blob_entry("uv.lock", b"")])
    assert res_empty.status == audit.FAIL and "empty lockfile" in res_empty.detail
    res_empty_with_req = run_check(
        {"pyproject.toml": toml_text, "requirements.txt": "requests==2.32.3\n"},
        extra_tree=[blob_entry("uv.lock", b"")],
    )
    assert res_empty_with_req.status == audit.UNKNOWN and "empty lockfile" in res_empty_with_req.detail
    res_empty_req_lock = run_check(
        {"pyproject.toml": '[project]\nname = "a"\ndependencies = ["requests==2.32.3"]\n'},
        extra_tree=[blob_entry("requirements-lock.txt", b"")],
    )
    assert res_empty_req_lock.status == audit.UNKNOWN and "empty lockfile" in res_empty_req_lock.detail
    # Lying tree size=1 for an empty 0-byte requirements-lock.txt also fails closed as UNKNOWN
    res_lying_empty_req_lock = run_check(
        {"pyproject.toml": '[project]\nname = "a"\ndependencies = ["requests==2.32.3"]\n'},
        extra_tree=[blob_entry("requirements-lock.txt", b"", size=1)],
        raw_responses={"requirements-lock.txt": (200, file_payload("requirements-lock.txt", b""))},
    )
    assert res_lying_empty_req_lock.status == audit.UNKNOWN
    # Malformed or oversized uv.lock beside an exact-pinned pyproject.toml STILL returns UNKNOWN
    pinned_pyproject = '[project]\nname = "a"\ndependencies = ["requests==2.32.3"]\n'
    res_bad_lock_exact = run_check({"pyproject.toml": pinned_pyproject, "uv.lock": "not valid toml ["})
    assert res_bad_lock_exact.status == audit.UNKNOWN and "malformed lockfile" in res_bad_lock_exact.detail
    res_huge_lock_exact = run_check(
        {"pyproject.toml": pinned_pyproject},
        extra_tree=[blob_entry("uv.lock", "x", size=audit.MAX_LOCKFILE_BYTES + 1)],
    )
    assert res_huge_lock_exact.status == audit.UNKNOWN and "exceeds" in res_huge_lock_exact.detail
    # Mutable direct URL or unpinned VCS ref in pyproject.toml FAILS even beside a valid lockfile
    url_toml = '[project]\nname = "a"\ndependencies = ["requests @ https://example.com/mutable.whl"]\n'
    res_url = run_check({"pyproject.toml": url_toml, "uv.lock": UV_LOCK_VALID})
    assert res_url.status == audit.FAIL
    vcs_toml = '[project]\nname = "a"\ndependencies = ["requests @ git+https://github.com/org/repo.git@main"]\n'
    res_vcs = run_check({"pyproject.toml": vcs_toml, "uv.lock": UV_LOCK_VALID})
    assert res_vcs.status == audit.FAIL
    poetry_url = '[tool.poetry.dependencies]\nrequests = {url = "https://example.com/mutable.whl"}\n'
    res_p_url = run_check({"pyproject.toml": poetry_url, "poetry.lock": POETRY_LOCK_VALID})
    assert res_p_url.status == audit.FAIL
    poetry_git = '[tool.poetry.dependencies]\nrequests = {git = "https://github.com/org/repo.git", branch = "main"}\n'
    res_p_git = run_check({"pyproject.toml": poetry_git, "poetry.lock": POETRY_LOCK_VALID})
    assert res_p_git.status == audit.FAIL
    # Symlink uv.lock reports UNKNOWN/FAIL (never PASS)
    res_symlink = run_check({"pyproject.toml": toml_text}, extra_tree=[blob_entry("uv.lock", "x", mode="120000")])
    assert res_symlink.status == audit.FAIL and "uv.lock" in res_symlink.detail
    # Lockfile in root does not excuse sub/pyproject.toml
    res_other_dir = run_check({"sub/pyproject.toml": toml_text, "uv.lock": UV_LOCK_VALID})
    assert res_other_dir.status == audit.FAIL
    # Escaping Poetry path fails even beside a valid lockfile
    esc_poetry = '[tool.poetry.dependencies]\nesc = {path = "../../outside"}\n'
    res_esc = run_check({"pyproject.toml": esc_poetry, "uv.lock": UV_LOCK_VALID})
    assert res_esc.status == audit.FAIL and "escapes" in res_esc.detail


def test_malformed_pyproject_is_unknown_even_with_sibling_lockfile():
    for bad_toml in (
        "[project\n",
        '[project]\ndependencies = "requests==2.32.3"\n',
        '[project]\ndependencies = ["a==1"]\ndependencies = ["b==2"]\n',
        "[dependency-groups]\ndev = [{other = 1}]\n",
    ):
        result = run_check({"pyproject.toml": bad_toml, "uv.lock": UV_LOCK_VALID})
        assert result.status == audit.UNKNOWN, (bad_toml, result)


# --- credential redaction, snapshot binding, bounds & hostile trees -----------


@pytest.mark.parametrize(
    "files",
    [
        {"requirements.txt": "pkg @ https://alice:SUPERSECRET_TOKEN@example.com/pkg.whl?token=ANOTHER_SECRET\n"},
        {"requirements.txt": "-r https://alice:SUPERSECRET_TOKEN@example.com/reqs.txt?token=ANOTHER_SECRET\n"},
        {"requirements.txt": "-r local?token=ANOTHER_SECRET\n"},
        {"requirements.txt": "-c https://alice:SUPERSECRET_TOKEN@example.com/c.txt?token=ANOTHER_SECRET\n"},
        {"requirements.txt": "-e git+https://alice:SUPERSECRET_TOKEN@example.com/repo.git@main\n"},
        {
            "pyproject.toml": (
                '[project]\nname = "a"\n'
                'dependencies = ["pkg @ https://alice:SUPERSECRET_TOKEN@example.com/pkg.whl?token=ANOTHER_SECRET"]\n'
            )
        },
        {
            "package.json": json.dumps(
                {"dependencies": {"pkg": "https://alice:SUPERSECRET_TOKEN@example.com/pkg.tgz?token=ANOTHER_SECRET"}}
            )
        },
        {
            "package.json": json.dumps(
                {"dependencies": {"https://alice:SUPERSECRET_TOKEN@example.com/pkg?token=ANOTHER_SECRET": "^1.0.0"}}
            )
        },
        {
            "pyproject.toml": (
                "[tool.poetry.dependencies]\n"
                '"https://alice:SUPERSECRET_TOKEN@example.com/pkg?token=ANOTHER_SECRET" = "^1.0.0"\n'
            )
        },
        {"Dockerfile": "FROM https://alice:SUPERSECRET_TOKEN@example.com/img:latest\n"},
    ],
    ids=[
        "req-url",
        "req-r",
        "req-r-local-query",
        "req-c",
        "req-e",
        "pyproject-url",
        "package-json-url",
        "package-json-key-url",
        "poetry-key-url",
        "dockerfile-url",
    ],
)
def test_url_credentials_are_redacted_from_failure_reports(files: dict[str, str]):
    result = run_check(files)
    assert result.status == audit.FAIL, result
    for leaked in ("SUPERSECRET_TOKEN", "ANOTHER_SECRET", "alice"):
        assert leaked not in result.detail, result.detail


def test_api_error_messages_never_leak_untrusted_urls_or_credentials():
    secret_msg = "denied at https://alice:SUPERSECRET_TOKEN@example.com/api?token=ANOTHER_SECRET"
    res_tree = audit.check_dependencies_pinned(
        REPO_NAME,
        make_fetcher([], {}, tree_code=403, tree_body={"message": secret_msg}),
        "main",
    )
    assert res_tree.status == audit.UNKNOWN and "HTTP 403" in res_tree.detail
    for leaked in ("SUPERSECRET_TOKEN", "ANOTHER_SECRET", "alice"):
        assert leaked not in res_tree.detail

    res_file = run_check(
        {},
        extra_tree=[blob_entry("requirements.txt", "a==1\n")],
        raw_responses={"requirements.txt": (403, {"message": secret_msg})},
    )
    assert res_file.status == audit.UNKNOWN and "HTTP 403" in res_file.detail
    for leaked in ("SUPERSECRET_TOKEN", "ANOTHER_SECRET", "alice"):
        assert leaked not in res_file.detail


@pytest.mark.parametrize(
    "dir_path",
    ["package.json", "requirements.txt", "pyproject.toml", "Dockerfile", "uv.lock"],
)
def test_directory_at_manifest_or_lockfile_path_is_unknown(dir_path: str):
    res = run_check({}, extra_tree=[{"path": dir_path, "type": "tree", "mode": "040000"}])
    assert res.status == audit.UNKNOWN and dir_path in res.detail


def test_normal_requirements_directory_still_passes():
    res = run_check(
        {"requirements/base.txt": "requests==2.32.3\n"},
        extra_tree=[{"path": "requirements", "type": "tree", "mode": "040000"}],
    )
    assert res.status == audit.PASS, res.detail


def test_directory_with_missing_or_symlink_mode_fails_closed():
    res_missing_mode = run_check({}, extra_tree=[{"path": "vendor", "type": "tree"}])
    assert res_missing_mode.status == audit.UNKNOWN and "directory mode" in res_missing_mode.detail
    res_symlink_mode = run_check(
        {"package.json": json.dumps({"dependencies": {"x": "file:vendor"}})},
        extra_tree=[{"path": "vendor", "type": "tree", "mode": "120000"}],
    )
    assert res_symlink_mode.status == audit.FAIL and "directory mode" in res_symlink_mode.detail


def test_tree_snapshot_blob_sha_and_size_mismatch_is_unknown():
    # Tree advertises unpinned file sha/size, but Contents API returns a pinned replacement (moving branch race).
    unpinned = b"requests>=2.0\n"
    pinned = b"requests==2.32.3\n"
    tree = [blob_entry("requirements.txt", unpinned)]
    # Case 1: Contents API returns matching path but new blob sha and pinned content
    res_new_sha = audit.check_dependencies_pinned(
        REPO_NAME,
        make_fetcher(tree, {"requirements.txt": (200, file_payload("requirements.txt", pinned))}),
        "main",
    )
    assert res_new_sha.status == audit.UNKNOWN and "changed since repository tree snapshot" in res_new_sha.detail
    # Case 2: Contents API spoofs the old sha header while returning different length bytes
    spoofed = file_payload("requirements.txt", pinned, sha=_test_blob_sha(unpinned))
    res_spoof = audit.check_dependencies_pinned(
        REPO_NAME,
        make_fetcher(tree, {"requirements.txt": (200, spoofed)}),
        "main",
    )
    assert res_spoof.status == audit.UNKNOWN and "changed since repository tree snapshot" in res_spoof.detail


def test_bounded_issue_accumulation_stops_early_on_large_unpinned_manifest():
    # A malformed continuation AFTER the 21st failing line is never even reached because parsing streams lazily.
    early_stop_text = "x\n" * (audit.MAX_PIN_PROBLEMS + 5) + "trailing \\\n"
    issues = audit._BoundedIssues(limit=audit.MAX_PIN_PROBLEMS)
    found, pinned = audit.requirements_pin_problems("requirements.txt", early_stop_text, issues=issues)
    assert len(found) == audit.MAX_PIN_PROBLEMS
    assert len(issues.items) == audit.MAX_PIN_PROBLEMS
    assert issues.has_more is True
    assert pinned == set()


def test_local_paths_pointing_at_or_through_repository_symlinks_fail():
    symlink_vendor = [blob_entry("vendor", b"/outside", mode="120000")]
    res_pkg = run_check(
        {"package.json": json.dumps({"dependencies": {"x": "file:vendor"}})},
        extra_tree=symlink_vendor,
    )
    assert res_pkg.status == audit.FAIL
    res_pkg_nested = run_check(
        {"package.json": json.dumps({"dependencies": {"x": "file:vendor/sub"}})},
        extra_tree=symlink_vendor,
    )
    assert res_pkg_nested.status == audit.FAIL
    res_pkg_dotdot = run_check(
        {"package.json": json.dumps({"dependencies": {"x": "file:vendor/../safe"}})},
        extra_tree=symlink_vendor,
    )
    assert res_pkg_dotdot.status == audit.FAIL
    res_req = run_check({"requirements.txt": "-e ./vendor\n"}, extra_tree=symlink_vendor)
    assert res_req.status == audit.FAIL
    res_req_local = run_check({"requirements.txt": "./vendor/pkg\n"}, extra_tree=symlink_vendor)
    assert res_req_local.status == audit.FAIL
    res_poetry = run_check(
        {"pyproject.toml": '[tool.poetry.dependencies]\nx = {path = "vendor"}\n', "poetry.lock": POETRY_LOCK_VALID},
        extra_tree=symlink_vendor,
    )
    assert res_poetry.status == audit.FAIL


def test_duplicate_tree_paths_fail_closed_as_unknown():
    unpinned = b"requests>=2.0\n"
    pinned = b"requests==2.32.3\n"
    tree = [blob_entry("requirements.txt", unpinned), blob_entry("requirements.txt", pinned)]
    res = audit.check_dependencies_pinned(
        REPO_NAME,
        make_fetcher(tree, {"requirements.txt": (200, file_payload("requirements.txt", pinned))}),
        "main",
    )
    assert res.status == audit.UNKNOWN and "duplicate path" in res.detail


@pytest.mark.parametrize(
    ("tree_code", "tree_body"),
    [
        (403, {"message": "Forbidden"}),
        (200, {"tree": [], "truncated": True}),
        (200, {"tree": "not-a-list", "truncated": False}),
        (200, {"tree": [blob_entry("../escape/requirements.txt")], "truncated": False}),
        (200, {"tree": [blob_entry("sub\\requirements.txt")], "truncated": False}),
        (200, {"tree": [blob_entry("requirements.txt", mode="120000")], "truncated": False}),
        (200, {"tree": [blob_entry("requirements.txt", mode="040000")], "truncated": False}),
        (200, {"tree": [{"path": "requirements.txt", "type": "commit", "mode": "160000"}], "truncated": False}),
        (200, {"tree": [blob_entry("requirements.txt", size=-1)], "truncated": False}),
        (200, {"tree": [{"path": "uv.lock", "size": 100}], "truncated": False}),
        (200, {"tree": [{"path": "uv.lock", "type": "blob", "size": 100}], "truncated": False}),
        (200, {"tree": [{"path": "uv.lock", "type": "blob", "mode": "100644", "size": 100}], "truncated": False}),
        (200, {"tree": [blob_entry("requirements.txt", size=audit.MAX_MANIFEST_BYTES + 1)], "truncated": False}),
    ],
    ids=[
        "http-403",
        "truncated-tree",
        "malformed-tree",
        "traversal-path",
        "backslash-path",
        "symlink-mode",
        "non-regular-mode",
        "submodule-commit",
        "negative-size",
        "missing-type-and-mode",
        "missing-mode",
        "missing-sha",
        "oversized-tree-entry",
    ],
)
def test_hostile_tree_answers_are_unknown(tree_code: int, tree_body: dict[str, object]):
    fetch = make_fetcher([], {}, tree_code=tree_code, tree_body=tree_body)
    result = audit.check_dependencies_pinned(REPO_NAME, fetch, "main")
    assert result.status == audit.UNKNOWN, result


def test_hostile_contents_answers_are_unknown():
    # Symlink in Contents API
    res_sym = run_check(
        {},
        extra_tree=[blob_entry("requirements.txt", "a==1\n")],
        raw_responses={"requirements.txt": (200, file_payload("requirements.txt", "a==1\n", type="symlink"))},
    )
    assert res_sym.status == audit.UNKNOWN
    # HTTP 403 reading manifest
    res_403 = run_check(
        {},
        extra_tree=[blob_entry("requirements.txt", "a==1\n")],
        raw_responses={"requirements.txt": (403, {"message": "denied"})},
    )
    assert res_403.status == audit.UNKNOWN
    # Oversized decoded bytes when tree lies about size
    big = b"a==1\n" * ((audit.MAX_MANIFEST_BYTES // 5) + 10)
    res_big = run_check(
        {},
        extra_tree=[blob_entry("requirements.txt", big, size=100)],
        raw_responses={"requirements.txt": (200, file_payload("requirements.txt", big))},
    )
    assert res_big.status == audit.UNKNOWN
    # Non-UTF-8 bytes
    res_bin = run_check(
        {},
        extra_tree=[blob_entry("requirements.txt", b"\xff\xfe")],
        raw_responses={"requirements.txt": (200, file_payload("requirements.txt", b"\xff\xfe"))},
    )
    assert res_bin.status == audit.UNKNOWN


def test_manifest_file_count_cap_reports_unknown_and_still_fails_on_unpinned():
    tree_items = [blob_entry(f"dir{i:03d}/package.json", "{}") for i in range(audit.MAX_MANIFEST_FILES + 5)]
    files = {str(item["path"]): (200, file_payload(str(item["path"]), "{}")) for item in tree_items}
    res_unknown = audit.check_dependencies_pinned(REPO_NAME, make_fetcher(tree_items, files), "main")
    assert res_unknown.status == audit.UNKNOWN
    assert "exceeding limit" in res_unknown.detail

    bad_pkg = '{"dependencies":{"x":"^1.0.0"}}'
    tree_items[0] = blob_entry("dir000/package.json", bad_pkg)
    files["dir000/package.json"] = (200, file_payload("dir000/package.json", bad_pkg))
    res_fail = audit.check_dependencies_pinned(REPO_NAME, make_fetcher(tree_items, files), "main")
    assert res_fail.status == audit.FAIL
    assert "dir000/package.json" in res_fail.detail and "exceeding limit" in res_fail.detail


def test_untrusted_strings_are_sanitized_in_report():
    pkg = json.dumps({"dependencies": {"::error::evil\nname": "^1.0.0"}})
    result = run_check({"package.json": pkg})
    assert result.status == audit.FAIL
    assert "::" not in result.detail
    assert "\n" not in result.detail


def test_problem_list_is_bounded_and_fail_takes_precedence_over_unread():
    many_unpinned = "\n".join(f"pkg{i}>=1.0.0" for i in range(audit.MAX_PIN_PROBLEMS + 5)) + "\n"
    result = run_check(
        {"requirements.txt": many_unpinned},
        extra_tree=[blob_entry("broken/package.json", "{}")],
        raw_responses={"broken/package.json": (403, {"message": "denied"})},
    )
    assert result.status == audit.FAIL
    assert "more unpinned dependency issue(s)" in result.detail
    assert "broken/package.json" in result.detail


def test_manifest_path_with_spaces_is_url_quoted_and_checked():
    result = run_check({"sub dir/requirements.txt": "requests>=2.0\n"})
    assert result.status == audit.FAIL
    assert "sub dir/requirements.txt:1:" in result.detail


def test_audit_repo_shares_tree_fetch_between_trivyignore_and_dependencies_pinned():
    answers = audit_helpers.good_answers()
    base_fetch = audit_helpers.fetcher(answers)
    tree_calls = 0

    def counting_fetch(path: str, payload: dict | None = None):
        nonlocal tree_calls
        if "/git/trees/" in path:
            tree_calls += 1
        return base_fetch(path, payload)

    results = audit_helpers.by_check(audit.audit_repo(REPO_NAME, counting_fetch))
    assert results["trivyignore"][0] == audit.PASS
    assert results["dependencies-pinned"][0] == audit.PASS
    assert tree_calls == 1


# --- GYST's own live repository manifests ------------------------------------


def test_gyst_own_repository_manifests_pass_dependencies_pinned():
    tracked = subprocess.run(
        ["git", "-C", str(REPO), "ls-files"],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    ).stdout.splitlines()
    tree_items: list[dict[str, object]] = []
    responses: dict[str, tuple[int, dict[str, object]]] = {}
    manifest_count = 0
    for rel in tracked:
        full = REPO / rel
        if not full.is_file() or full.is_symlink():
            continue
        raw = full.read_bytes()
        tree_items.append(blob_entry(rel, raw))
        if audit.manifest_kind(rel) is not None or rel.rpartition("/")[2] in audit.PYTHON_LOCKFILE_NAMES:
            if audit.manifest_kind(rel) is not None:
                manifest_count += 1
            responses[rel] = (200, file_payload(rel, raw))
    assert manifest_count >= 14, f"expected GYST's manifests to be collected, got {manifest_count}"
    gyst = "ChiefGyk3D/git-your-ship-together"
    result = audit.check_dependencies_pinned(gyst, make_fetcher(tree_items, responses, repo=gyst), "main")
    assert result.status == audit.PASS, result.detail
    assert f"all {manifest_count} dependency manifest(s) are pinned" in result.detail
