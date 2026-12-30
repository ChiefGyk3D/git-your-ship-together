#!/usr/bin/env python3
"""Verify release tag preconditions and extract CHANGELOG.md release notes.

Stdlib only (Python 3.12+). Run by `.github/workflows/release.yml` before creating a
GitHub Release for a `vMAJOR.MINOR.PATCH` tag pushed to this repository.

Every check fails closed:
  1. Event must be `push` and ref must match `refs/tags/v<major>.<minor>.<patch>`
     (strict SemVer core with no leading zeros, no prerelease, and no build metadata).
  2. The tag ref on GitHub must be an annotated tag object (`type == "tag"`) pointing
     directly to a commit (`type == "commit"`) that matches `--expected-sha`, with a
     GitHub-verified cryptographic signature (`verification.verified is True` and
     `verification.reason == "valid"`).
  3. The tagged commit must be reachable from `--branch` (pinned to `main` by
     `release.yml`; falls back to the repository's default branch when omitted)
     with `compare` status `identical` or `behind`, `ahead_by == 0`, and
     `merge_base_commit.sha == commit_sha`.
  4. The required check run (`CI green` by default, from GitHub Actions app id 15368)
     must have completed with `conclusion == "success"` on that exact commit SHA.
  5. No published GitHub release may already exist for the tag.
  6. `CHANGELOG.md` (opened safely with `O_NOFOLLOW`, regular-file `fstat`, and a
     size cap) must contain exactly one unfenced `## <tag> (YYYY-MM-DD)` section with
     a valid calendar date and non-empty body within GitHub's release-notes size limit.

Exit codes:
    0   All checks passed (notes written to `--notes-out` if given; `tag`, `sha`, and
        `notes_sha256` written to `GITHUB_OUTPUT` if set).
    1   Precondition, verification, or GitHub API check failed.
    2   CLI usage or configuration error.
"""

from __future__ import annotations

import argparse
import contextlib
import errno
import hashlib
import json
import os
import re
import secrets
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import date
from pathlib import Path
from typing import Any

API = "https://api.github.com"
API_VERSION = "2022-11-28"
ACTIONS_APP_ID = 15368
TIMEOUT = 20
MAX_RESPONSE_BYTES = 4 << 20
MAX_PAGES = 10
MAX_CHANGELOG_BYTES = 10 * 1024 * 1024
MAX_RELEASE_NOTES_BYTES = 120_000
MAX_PATH_LEN = 512

REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$", re.ASCII)
TAG_RE = re.compile(r"^v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$", re.ASCII)
SHA_RE = re.compile(r"^[0-9a-f]{40}$", re.ASCII)
FENCE_OPEN_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
FENCE_CLOSE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})[ \t]*$")
LEVEL2_HEADING_RE = re.compile(r"^##[ \t]+", re.ASCII)
ANY_HEADING_RE = re.compile(r"^#{1,6}[ \t]+", re.ASCII)
NEXT_LINK_RE = re.compile(r'<([^>]+)>;\s*rel="next"')

BIDI_CONTROL_CHARS: frozenset[str] = frozenset(
    {
        "\u200e",
        "\u200f",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
    }
)


class ApiError(Exception):
    """GitHub REST API call failure."""

    def __init__(self, message: str, status: int = 0):
        super().__init__(message)
        self.status = status


class CheckFailure(Exception):
    """A release precondition check failed; fail closed."""


def q(value: object) -> str:
    """Return a JSON-escaped, single-line, length-bounded string safe for logs and annotations."""
    text = value if isinstance(value, str) else repr(value)
    return json.dumps(text[:200], ensure_ascii=True)


def _has_forbidden_control_chars(text: str, *, allow_newlines: bool) -> bool:
    for ch in text:
        code = ord(ch)
        if ch in BIDI_CONTROL_CHARS:
            return True
        if code == 0x7F or (0x80 <= code <= 0x9F):
            return True
        if code < 0x20:
            if allow_newlines and ch in ("\n", "\t"):
                continue
            return True
    return False


def validate_repo(raw: str) -> str:
    if not REPO_RE.fullmatch(raw):
        raise ValueError(f"repository {q(raw)} must be owner/name")
    owner, name = raw.split("/", 1)
    if owner in (".", "..") or name in (".", ".."):
        raise ValueError(f"repository {q(raw)} must not use '.' or '..' segments")
    return raw


def validate_event(raw: str) -> str:
    if raw != "push":
        raise CheckFailure(f"release workflow only accepts event 'push', got {q(raw)}")
    return raw


def validate_tag_ref(raw: str) -> str:
    prefix = "refs/tags/"
    if not raw.startswith(prefix):
        raise CheckFailure(f"ref {q(raw)} is not a tag ref (expected refs/tags/vMAJOR.MINOR.PATCH)")
    tag = raw[len(prefix) :]
    if not TAG_RE.fullmatch(tag):
        raise CheckFailure(
            f"tag {q(tag)} must strictly match vMAJOR.MINOR.PATCH "
            "(no leading zeros, prerelease suffix, or build metadata)"
        )
    return tag


def validate_sha(raw: str, label: str) -> str:
    if not SHA_RE.fullmatch(raw):
        raise ValueError(f"{label} {q(raw)} must be a 40-character lowercase hex SHA")
    return raw


def validate_check_name(raw: str) -> str:
    if not raw or len(raw) > 200 or _has_forbidden_control_chars(raw, allow_newlines=False):
        raise ValueError(f"--required-check {q(raw)} must be a non-empty single-line check name")
    return raw


def validate_relpath(raw: str, label: str) -> str:
    if not raw or len(raw) > MAX_PATH_LEN:
        raise ValueError(f"{label} must be a non-empty relative path (at most {MAX_PATH_LEN} characters)")
    if "\x00" in raw or "\\" in raw or raw.startswith("/"):
        raise ValueError(f"{label} {q(raw)} must be a relative POSIX path")
    if _has_forbidden_control_chars(raw, allow_newlines=False):
        raise ValueError(f"{label} {q(raw)} contains forbidden control characters")
    parts = raw.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"{label} {q(raw)} contains an empty, '.', or '..' segment")
    return "/".join(parts)


# ---------------------------------------------------------------------------
# Hardened REST client (HTTPS or loopback only, no redirects, bounded reads)
# ---------------------------------------------------------------------------


class Api:
    """Minimal GitHub REST client. Tests inject a stub with the same `get_with_status` method."""

    def __init__(self, base: str, token: str):
        parts = urllib.parse.urlsplit(base)
        loopback = parts.scheme == "http" and parts.hostname in ("127.0.0.1", "localhost")
        if not (parts.scheme == "https" or loopback) or not parts.hostname:
            raise ValueError("the API base must be https (or http on loopback)")
        self.base = base.rstrip("/")
        self._origin = (parts.scheme.lower(), parts.hostname.lower(), parts.port)
        self._token = token

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                raise urllib.error.HTTPError(req.full_url, code, "redirects are refused", headers, fp)

        handlers: list[urllib.request.BaseHandler] = [NoRedirect()]
        if loopback:
            handlers.append(urllib.request.ProxyHandler({}))
        self._opener = urllib.request.build_opener(*handlers)

    def _resolve_url(self, path_or_url: str) -> tuple[str, str]:
        if path_or_url.startswith("/"):
            full = self.base + path_or_url
            shown = path_or_url.split("?")[0]
            return full, shown
        parts = urllib.parse.urlsplit(path_or_url)
        origin = (parts.scheme.lower(), (parts.hostname or "").lower(), parts.port)
        if origin != self._origin:
            raise ApiError("refused cross-origin pagination URL")
        shown = parts.path or "/"
        return path_or_url, shown

    def get_with_status(self, path_or_url: str) -> tuple[int, Any, dict[str, str]]:
        url, shown = self._resolve_url(path_or_url)
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": API_VERSION,
            "User-Agent": "gyst-release-check",
        }
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        # url is scheme-validated in __init__ and origin-pinned in _resolve_url.
        request = urllib.request.Request(url, headers=headers, method="GET")  # noqa: S310
        try:
            with self._opener.open(request, timeout=TIMEOUT) as reply:
                status = int(getattr(reply, "status", 200))
                raw = reply.read(MAX_RESPONSE_BYTES + 1)
                resp_headers = {k.lower(): v for k, v in reply.headers.items()}
        except urllib.error.HTTPError as exc:
            resp_headers = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else ())}
            if exc.code == 404:
                return 404, None, resp_headers
            raise ApiError(f"GET {shown} answered HTTP {exc.code}", exc.code) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ApiError(f"GET {shown} failed ({type(exc).__name__})") from exc
        if len(raw) > MAX_RESPONSE_BYTES:
            raise ApiError(f"GET {shown} returned more than {MAX_RESPONSE_BYTES} bytes")
        if not raw:
            return status, {}, resp_headers
        try:
            return status, json.loads(raw), resp_headers
        except ValueError as exc:
            raise ApiError(f"GET {shown} did not answer valid JSON") from exc

    def get(self, path: str) -> Any:
        status, payload, _ = self.get_with_status(path)
        if status != 200:
            raise ApiError(f"GET {path.split('?')[0]} answered HTTP {status}", status)
        return payload


# ---------------------------------------------------------------------------
# Descriptor-safe file operations (O_NOFOLLOW, fstat, size cap, atomic write)
# ---------------------------------------------------------------------------


def _dir_flags() -> int:
    return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def _file_read_flags() -> int:
    return os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)


def _is_symlink_enotdir(exc: OSError, path: str, *, dir_fd: int | None = None) -> bool:
    if exc.errno == errno.ELOOP:
        return True
    if exc.errno == errno.ENOTDIR:
        with contextlib.suppress(OSError):
            return stat.S_ISLNK(os.lstat(path, dir_fd=dir_fd).st_mode)
    return False


def read_confined_text(root: Path, relpath: str, max_bytes: int) -> str:
    """Read a regular UTF-8 file under `root` without following any symlink component."""
    clean_rel = validate_relpath(relpath, "--changelog")
    raw_root = str(root)
    if not raw_root or "\x00" in raw_root:
        raise ValueError(f"--root {q(raw_root)} is not a valid directory path")
    try:
        cur_fd = os.open(raw_root, _dir_flags())
    except OSError as exc:
        if _is_symlink_enotdir(exc, raw_root):
            raise CheckFailure(f"root directory {q(raw_root)} must not be a symlink") from exc
        raise CheckFailure(f"cannot open root directory {q(raw_root)}: {exc.strerror}") from exc

    parts = clean_rel.split("/")
    try:
        for part in parts[:-1]:
            try:
                next_fd = os.open(part, _dir_flags(), dir_fd=cur_fd)
            except OSError as exc:
                if _is_symlink_enotdir(exc, part, dir_fd=cur_fd):
                    raise CheckFailure(f"path {q(clean_rel)} contains a symlink at {q(part)}") from exc
                raise CheckFailure(f"cannot open directory component {q(part)} of {q(clean_rel)}") from exc
            os.close(cur_fd)
            cur_fd = next_fd

        leaf = parts[-1]
        try:
            file_fd = os.open(leaf, _file_read_flags(), dir_fd=cur_fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise CheckFailure(f"{q(clean_rel)} must not be a symlink") from exc
            if exc.errno == errno.ENOENT:
                raise CheckFailure(f"{q(clean_rel)} does not exist") from exc
            if exc.errno == errno.EISDIR:
                raise CheckFailure(f"{q(clean_rel)} is a directory, not a regular file") from exc
            raise CheckFailure(f"cannot open {q(clean_rel)}: {exc.strerror}") from exc

        try:
            st = os.fstat(file_fd)
            if not stat.S_ISREG(st.st_mode):
                raise CheckFailure(f"{q(clean_rel)} must be a regular file (not a FIFO, device, or directory)")
            if st.st_size > max_bytes:
                raise CheckFailure(f"{q(clean_rel)} size {st.st_size} bytes exceeds limit of {max_bytes} bytes")
            chunks: list[bytes] = []
            total = 0
            while total <= max_bytes:
                chunk = os.read(file_fd, min(65536, max_bytes - total + 1))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            if total > max_bytes:
                raise CheckFailure(f"{q(clean_rel)} exceeds limit of {max_bytes} bytes")
            raw = b"".join(chunks)
        finally:
            os.close(file_fd)
    finally:
        os.close(cur_fd)

    if b"\x00" in raw:
        raise CheckFailure(f"{q(clean_rel)} contains NUL bytes")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CheckFailure(f"{q(clean_rel)} is not valid UTF-8 ({exc.reason})") from exc


def atomic_write_notes(dest: Path, content: bytes) -> None:
    """Atomically write `content` to `dest` without following symlinks at parent or leaf."""
    raw = str(dest)
    if not raw or "\x00" in raw:
        raise ValueError(f"--notes-out {q(raw)} is not a valid file path")
    parent = dest.parent
    basename = dest.name
    if not basename or basename in (".", ".."):
        raise ValueError(f"--notes-out {q(raw)} must name a file")
    try:
        parent_fd = os.open(str(parent), _dir_flags())
    except OSError as exc:
        if _is_symlink_enotdir(exc, str(parent)):
            raise CheckFailure(f"--notes-out parent {q(str(parent))} must not be a symlink") from exc
        raise CheckFailure(f"cannot open --notes-out parent {q(str(parent))}: {exc.strerror}") from exc

    tmp_name = ""
    tmp_fd = -1
    replaced = False
    try:
        try:
            st = os.lstat(basename, dir_fd=parent_fd)
        except FileNotFoundError:
            st = None
        if st is not None and (stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode)):
            raise CheckFailure(f"--notes-out {q(raw)} must not target a symlink, directory, or special file")

        for _ in range(16):
            candidate = f".{basename}.tmp.{secrets.token_hex(8)}"
            try:
                tmp_fd = os.open(
                    candidate,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                    0o600,
                    dir_fd=parent_fd,
                )
                tmp_name = candidate
                break
            except FileExistsError:
                continue
        if tmp_fd < 0:
            raise CheckFailure(f"could not create a temporary file for {q(raw)}")

        view = memoryview(content)
        written = 0
        while written < len(view):
            n = os.write(tmp_fd, view[written:])
            if n <= 0:
                raise CheckFailure(f"short write while writing {q(raw)}")
            written += n
        os.fsync(tmp_fd)
        os.close(tmp_fd)
        tmp_fd = -1
        os.replace(tmp_name, basename, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        replaced = True
    except OSError as exc:
        raise CheckFailure(f"failed writing {q(raw)}: {exc.strerror}") from exc
    finally:
        if tmp_fd >= 0:
            os.close(tmp_fd)
        if tmp_name and not replaced:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name, dir_fd=parent_fd)
        os.close(parent_fd)


def write_github_output(output_path: str, values: dict[str, str]) -> None:
    """Append validated single-line key=value outputs to GITHUB_OUTPUT safely."""
    flags = os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW
    try:
        fd = os.open(output_path, flags)
    except OSError as exc:
        raise CheckFailure(f"cannot open GITHUB_OUTPUT safely: {exc.strerror}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise CheckFailure("GITHUB_OUTPUT must be a regular file")
        lines = []
        for k, v in values.items():
            if "\n" in k or "\r" in k or "=" in k or "\n" in v or "\r" in v:
                raise CheckFailure(f"refusing multiline output value for {q(k)}")
            lines.append(f"{k}={v}\n")
        payload = "".join(lines).encode("utf-8")
        view = memoryview(payload)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise CheckFailure("short write to GITHUB_OUTPUT")
            written += n
    finally:
        os.close(fd)


# ---------------------------------------------------------------------------
# Release precondition checks
# ---------------------------------------------------------------------------


def verify_tag_and_signature(api: Any, repo: str, tag: str, expected_sha: str | None = None) -> str:
    """Verify `tag` is a signed annotated tag pointing to a commit matching `expected_sha`."""
    encoded_tag = urllib.parse.quote(tag, safe="")
    ref_doc = api.get(f"/repos/{repo}/git/ref/tags/{encoded_tag}")
    if not isinstance(ref_doc, dict):
        raise CheckFailure(f"unexpected tag ref response for {q(tag)}")
    if ref_doc.get("ref") != f"refs/tags/{tag}":
        raise CheckFailure(f"tag ref mismatch: expected refs/tags/{tag}, got {q(ref_doc.get('ref'))}")
    ref_obj = ref_doc.get("object")
    if not isinstance(ref_obj, dict):
        raise CheckFailure(f"tag ref for {q(tag)} has no object")
    obj_type = ref_obj.get("type")
    tag_sha = ref_obj.get("sha")
    if obj_type != "tag":
        raise CheckFailure(
            f"tag {q(tag)} is not an annotated tag (object type is {q(obj_type)}); "
            "release tags must be signed annotated tags (git tag -s)"
        )
    if not isinstance(tag_sha, str) or not SHA_RE.fullmatch(tag_sha):
        raise CheckFailure(f"tag ref for {q(tag)} returned an invalid tag object SHA")

    tag_doc = api.get(f"/repos/{repo}/git/tags/{tag_sha}")
    if not isinstance(tag_doc, dict):
        raise CheckFailure(f"unexpected tag object response for {q(tag)}")
    if tag_doc.get("sha") != tag_sha:
        raise CheckFailure(f"tag object SHA mismatch for {q(tag)}")
    if tag_doc.get("tag") != tag:
        raise CheckFailure(f"tag object name {q(tag_doc.get('tag'))} does not match ref tag {q(tag)}")

    target = tag_doc.get("object")
    if not isinstance(target, dict) or target.get("type") != "commit":
        got_type = target.get("type") if isinstance(target, dict) else None
        raise CheckFailure(f"tag {q(tag)} must point directly to a commit (got {q(got_type)})")
    commit_sha = target.get("sha")
    if not isinstance(commit_sha, str) or not SHA_RE.fullmatch(commit_sha):
        raise CheckFailure(f"tag {q(tag)} points to an invalid commit SHA")

    if expected_sha is not None and commit_sha != expected_sha:
        raise CheckFailure(
            f"tag {q(tag)} points to commit {commit_sha[:12]}, which does not match expected SHA {expected_sha[:12]}"
        )

    verification = tag_doc.get("verification")
    if not isinstance(verification, dict):
        raise CheckFailure(f"tag {q(tag)} has no signature verification metadata")
    verified = verification.get("verified")
    reason = verification.get("reason")
    signature = verification.get("signature")
    if verified is not True or reason != "valid" or not isinstance(signature, str) or not signature.strip():
        raise CheckFailure(
            f"tag {q(tag)} signature is not verified (verified={q(verified)}, reason={q(reason)}); "
            "sign release tags with a GitHub-verified SSH or GPG key"
        )
    return commit_sha


def verify_commit_on_default_branch(
    api: Any,
    repo: str,
    commit_sha: str,
    *,
    required_branch: str | None = None,
) -> str:
    """Verify `commit_sha` is identical to or an ancestor of `required_branch` (or the repository's default branch)."""
    if required_branch is not None:
        branch: Any = required_branch
    else:
        repo_doc = api.get(f"/repos/{repo}")
        if not isinstance(repo_doc, dict):
            raise CheckFailure("unexpected repository metadata response")
        branch = repo_doc.get("default_branch")
    if (
        not isinstance(branch, str)
        or not branch
        or len(branch) > 200
        or ".." in branch
        or any(ch.isspace() for ch in branch)
        or _has_forbidden_control_chars(branch, allow_newlines=False)
    ):
        raise CheckFailure(f"invalid branch name for reachability check: {q(branch)}")

    encoded_branch = urllib.parse.quote(branch, safe="")
    cmp_doc = api.get(f"/repos/{repo}/compare/{encoded_branch}...{commit_sha}")
    if not isinstance(cmp_doc, dict):
        raise CheckFailure("unexpected compare response when checking branch reachability")
    status = cmp_doc.get("status")
    ahead_by = cmp_doc.get("ahead_by")
    merge_base = cmp_doc.get("merge_base_commit")
    merge_base_sha = merge_base.get("sha") if isinstance(merge_base, dict) else None
    if (
        status not in ("identical", "behind")
        or type(ahead_by) is not int
        or ahead_by != 0
        or merge_base_sha != commit_sha
    ):
        raise CheckFailure(
            f"tagged commit {commit_sha[:12]} is not reachable from branch {q(branch)} "
            f"(status={q(status)}, ahead_by={q(ahead_by)})"
        )
    return branch


def verify_ci_green(api: Any, repo: str, commit_sha: str, check_name: str) -> int:
    """Verify that `check_name` (from GitHub Actions) completed with `success` on `commit_sha`."""
    query = urllib.parse.urlencode({"check_name": check_name, "filter": "latest", "per_page": 100})
    next_url: str | None = f"/repos/{repo}/commits/{commit_sha}/check-runs?{query}"
    all_runs: list[dict[str, Any]] = []
    expected_total: int | None = None

    for page in range(1, MAX_PAGES + 1):
        if next_url is None:
            break
        status, doc, headers = api.get_with_status(next_url)
        if status != 200 or not isinstance(doc, dict):
            raise CheckFailure(f"could not read check runs for {commit_sha[:12]} (HTTP {status})")
        total_count = doc.get("total_count")
        if type(total_count) is not int or total_count < 0:
            raise CheckFailure(f"malformed check-runs total_count for {commit_sha[:12]}")
        if expected_total is None:
            expected_total = total_count
        runs = doc.get("check_runs")
        if not isinstance(runs, list):
            raise CheckFailure(f"malformed check_runs list for {commit_sha[:12]}")
        for item in runs:
            if not isinstance(item, dict):
                raise CheckFailure(f"malformed check_run entry for {commit_sha[:12]}")
            all_runs.append(item)

        link = headers.get("link", "")
        match = NEXT_LINK_RE.search(link)
        if match is None:
            next_url = None
            break
        if page == MAX_PAGES:
            raise CheckFailure(f"check-runs pagination for {commit_sha[:12]} exceeded {MAX_PAGES} pages")
        next_url = match.group(1)

    if expected_total is not None and len(all_runs) < expected_total:
        raise CheckFailure(
            f"check-runs listing for {commit_sha[:12]} was truncated ({len(all_runs)} of {expected_total})"
        )

    matching = [
        r
        for r in all_runs
        if r.get("name") == check_name
        and r.get("head_sha") == commit_sha
        and isinstance(r.get("app"), dict)
        and r["app"].get("id") == ACTIONS_APP_ID
    ]
    if not matching:
        raise CheckFailure(f"required check {q(check_name)} has not reported on tagged commit {commit_sha[:12]}")
    incomplete = [r for r in matching if r.get("status") != "completed"]
    if incomplete:
        raise CheckFailure(
            f"required check {q(check_name)} on commit {commit_sha[:12]} is still in progress "
            f"(status={q(incomplete[0].get('status'))})"
        )
    not_green = [r for r in matching if r.get("conclusion") != "success"]
    if not_green:
        raise CheckFailure(
            f"required check {q(check_name)} on commit {commit_sha[:12]} is not green "
            f"(conclusion={q(not_green[0].get('conclusion'))})"
        )
    return len(matching)


def verify_release_absent(api: Any, repo: str, tag: str) -> None:
    """Fail closed if a published GitHub Release already exists for `tag`."""
    encoded_tag = urllib.parse.quote(tag, safe="")
    status, _doc, _headers = api.get_with_status(f"/repos/{repo}/releases/tags/{encoded_tag}")
    if status == 404:
        return
    if status == 200:
        raise CheckFailure(f"GitHub release for {q(tag)} already exists; refusing to overwrite an existing release")
    raise CheckFailure(f"could not verify release absence for {q(tag)} (HTTP {status})")


# ---------------------------------------------------------------------------
# CHANGELOG.md section parsing and extraction
# ---------------------------------------------------------------------------


def extract_changelog_section(text: str, tag: str) -> tuple[str, str]:
    """Validate and extract the unique non-empty `## <tag> (YYYY-MM-DD)` section from CHANGELOG.md."""
    if "\x00" in text:
        raise CheckFailure("CHANGELOG.md contains NUL bytes")
    if "\r" in text.replace("\r\n", "\n"):
        raise CheckFailure("CHANGELOG.md contains bare carriage returns")
    normalized = text.replace("\r\n", "\n")
    if _has_forbidden_control_chars(normalized, allow_newlines=True):
        raise CheckFailure("CHANGELOG.md contains forbidden control or bidirectional characters")

    exact_heading_re = re.compile(
        rf"^##[ \t]+{re.escape(tag)}[ \t]+\(([0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}})\)[ \t]*$",
        re.ASCII,
    )
    any_tag_heading_re = re.compile(
        rf"^##[ \t]+(?:{re.escape(tag)}|\[{re.escape(tag)}\])(?:[ \t]|\(|$)",
        re.ASCII,
    )

    lines = normalized.split("\n")
    in_fence = False
    fence_char = ""
    fence_len = 0

    matched_indices: list[tuple[int, str]] = []
    other_tag_headings: list[int] = []
    next_h2_after_match: int | None = None

    for idx, line in enumerate(lines):
        if in_fence:
            close = FENCE_CLOSE_RE.match(line)
            if close and close.group(1)[0] == fence_char and len(close.group(1)) >= fence_len:
                in_fence = False
                fence_char = ""
                fence_len = 0
            continue
        opened = FENCE_OPEN_RE.match(line)
        if opened:
            marker, rest = opened.group(1), opened.group(2)
            if not (marker[0] == "`" and "`" in rest):
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
                continue

        if LEVEL2_HEADING_RE.match(line):
            exact = exact_heading_re.match(line)
            if exact:
                release_date = exact.group(1)
                try:
                    date.fromisoformat(release_date)
                except ValueError as exc:
                    raise CheckFailure(
                        f"CHANGELOG.md heading for {q(tag)} has invalid calendar date {q(release_date)}"
                    ) from exc
                matched_indices.append((idx, release_date))
                continue
            if any_tag_heading_re.match(line):
                other_tag_headings.append(idx + 1)
            if len(matched_indices) == 1 and next_h2_after_match is None:
                next_h2_after_match = idx

    if len(matched_indices) > 1:
        raise CheckFailure(f"CHANGELOG.md contains duplicate sections for {q(tag)}")
    if not matched_indices:
        if other_tag_headings:
            raise CheckFailure(
                f"CHANGELOG.md heading for {q(tag)} on line {other_tag_headings[0]} must use the exact format "
                f"'## {tag} (YYYY-MM-DD)'"
            )
        raise CheckFailure(f"CHANGELOG.md is missing a '## {tag} (YYYY-MM-DD)' section")
    if other_tag_headings:
        raise CheckFailure(f"CHANGELOG.md contains a duplicate or malformed heading for {q(tag)}")

    start_idx, release_date = matched_indices[0]
    end_idx = next_h2_after_match if next_h2_after_match is not None else len(lines)
    body_lines = lines[start_idx + 1 : end_idx]

    while body_lines and not body_lines[0].strip():
        body_lines.pop(0)
    while body_lines and not body_lines[-1].strip():
        body_lines.pop()

    if not body_lines:
        raise CheckFailure(f"CHANGELOG.md section for {q(tag)} is empty")
    substantive = [line for line in body_lines if line.strip() and not ANY_HEADING_RE.match(line.strip())]
    if not substantive:
        raise CheckFailure(f"CHANGELOG.md section for {q(tag)} has no release-note content beneath its headings")

    notes = "\n".join(body_lines) + "\n"
    if len(notes.encode("utf-8")) > MAX_RELEASE_NOTES_BYTES:
        raise CheckFailure(
            f"CHANGELOG.md section for {q(tag)} exceeds {MAX_RELEASE_NOTES_BYTES} bytes (GitHub release body limit)"
        )
    return release_date, notes


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def run_checks(
    api: Any,
    *,
    repo: str,
    event: str,
    ref: str,
    expected_sha: str,
    root: Path,
    changelog_rel: str,
    required_check: str,
    notes_out: Path | None,
    github_output: str | None,
    required_branch: str | None = None,
) -> dict[str, str]:
    validate_event(event)
    tag = validate_tag_ref(ref)
    commit_sha = verify_tag_and_signature(api, repo, tag, expected_sha=expected_sha)
    target_branch = verify_commit_on_default_branch(api, repo, commit_sha, required_branch=required_branch)
    green_count = verify_ci_green(api, repo, commit_sha, required_check)
    verify_release_absent(api, repo, tag)

    changelog_text = read_confined_text(root, changelog_rel, MAX_CHANGELOG_BYTES)
    release_date, notes = extract_changelog_section(changelog_text, tag)
    notes_bytes = notes.encode("utf-8")
    notes_sha256 = hashlib.sha256(notes_bytes).hexdigest()

    if notes_out is not None:
        atomic_write_notes(notes_out, notes_bytes)

    outputs = {
        "tag": tag,
        "sha": commit_sha,
        "notes_sha256": notes_sha256,
    }
    if github_output:
        write_github_output(github_output, outputs)

    print(
        f"ok   {tag} ({release_date}) -> {commit_sha[:12]} on {q(target_branch)}; "
        f"signed annotated tag verified; {green_count} {q(required_check)} check(s) green; "
        f"release notes {len(notes_bytes)} bytes (sha256:{notes_sha256[:12]})"
    )
    return outputs


def main(argv: list[str], api: Any = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""))
    parser.add_argument("--event", default=os.environ.get("GITHUB_EVENT_NAME", ""))
    parser.add_argument("--ref", default=os.environ.get("GITHUB_REF", ""))
    parser.add_argument("--expected-sha", default=os.environ.get("GITHUB_SHA", ""))
    parser.add_argument("--root", type=Path, default=Path("."))
    parser.add_argument("--changelog", default="CHANGELOG.md")
    parser.add_argument("--branch", default=None)
    parser.add_argument("--required-check", default="CI green")
    parser.add_argument("--notes-out", type=Path, default=None)
    parser.add_argument("--api-base", default=API)
    args = parser.parse_args(argv)

    try:
        repo = validate_repo(args.repo)
        expected_sha = validate_sha(args.expected_sha, "--expected-sha")
        required_check = validate_check_name(args.required_check)
        changelog_rel = validate_relpath(args.changelog, "--changelog")
        client = api if api is not None else Api(args.api_base, os.environ.get("GITHUB_TOKEN", ""))
    except ValueError as exc:
        print(f"::error title=release-check::{exc}", file=sys.stderr)
        return 2

    try:
        run_checks(
            client,
            repo=repo,
            event=args.event,
            ref=args.ref,
            expected_sha=expected_sha,
            root=args.root,
            changelog_rel=changelog_rel,
            required_check=required_check,
            notes_out=args.notes_out,
            github_output=os.environ.get("GITHUB_OUTPUT"),
            required_branch=args.branch,
        )
    except (CheckFailure, ApiError) as exc:
        print(f"::error title=release-check::{exc}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
