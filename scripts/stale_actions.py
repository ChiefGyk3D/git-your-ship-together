#!/usr/bin/env python3
"""Report SHA-pinned third-party actions whose version comment is behind the latest release.

Stdlib only, REST API only (never GraphQL). The workflow `stale-actions.yml` carries a
byte-identical copy of this file (tests/test_stale_actions.py holds the two together);
a caller can also run it locally.

Usage:
    python3 -I stale_actions.py [--root DIR] [--fail-on-stale] [--summary PATH] [--api-base URL]

Scans `.github/workflows/*.yml|yaml` and `.github/actions/**/action.yml|yaml` under `--root`
(rejecting symlinks, non-regular files, and escapes outside `--root`) for third-party
`uses: owner/repo[/path]@<40 hex> # vX.Y.Z` lines. Deduplicates unique `owner/repo` pairs,
queries `/repos/{owner}/{repo}/releases/latest` (bounded: 10 s timeout, up to 2 retries on
transient 5xx/network errors, 1 MiB response cap, 200 lookups and 120 s total deadline),
and prints a Markdown table of actions whose pinned version comment is behind the latest
release (counts and names only, never secrets or tokens).

Security properties:
- `GITHUB_TOKEN` is sent ONLY to `https://api.github.com` (default port 443, root path, no userinfo).
- All HTTP redirects are refused so credentials are never carried across redirects.
- Directory traversal uses descriptor-relative `openat` with `O_NOFOLLOW` and `fstat` (`S_ISREG`).
- Values from files or API responses are escaped before writing to stdout or `--summary`.

Exit codes (following docs/wiki/Exit-codes.md):
- 0: scan and lookups succeeded, and either no action is behind or `--fail-on-stale` is off.
- 1: scan and all lookups succeeded, at least one SHA-pinned action is behind its latest release,
     and `--fail-on-stale` is set.
- 2: CLI usage error, scan error (no files, symlink/escape, unreadable/oversize file),
     summary write error, or any unverified API lookup (network/timeout/401/403/429/5xx/
     redirect/malformed response/budget or deadline exhausted). Takes precedence over 1 so an
     incomplete or errored run is never reported as a complete stale-only check.
"""

from __future__ import annotations

import argparse
import errno
import json
import os
import re
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

USES = re.compile(
    r"^\s*(?:-\s+)?(?:uses|\"uses\"|'uses')\s*:\s*(?P<quote>['\"]?)"
    r"(?P<owner>[A-Za-z0-9][A-Za-z0-9_.-]{0,99})/(?P<repo>[A-Za-z0-9_.-]{1,100})"
    r"(?P<subpath>/[^\s@'\"#]*)?"
    r"@(?P<sha>[0-9a-fA-F]{40})(?P=quote)(?=\s|#|$)(?P<rest>.*)$"
)
VERSION_COMMENT = re.compile(r"^\s*#\s*(v?\d+(?:\.\d+){0,3}(?:[-+][0-9A-Za-z.-]+)?)(?:\s|$)")
BLOCK_SCALAR_START = re.compile(
    r"^(?P<indent> *)(?:(?:-\s+)?(?:[A-Za-z0-9_.-]+|\"(?:[^\"\\]|\\.)*\"|'(?:[^']|'')*')\s*:|-)\s+"
    r"(?:(?:&[^\s,\[\]{}]+|![^\s,\[\]{}]+)\s+)*"
    r"[|>](?:[+-][1-9]?|[1-9][+-]?)?(?:\s+#.*)?\s*$"
)
SEMVER_TAG = re.compile(r"^[vV]?(\d+(?:\.\d+){0,3})(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?$")

DEFAULT_API = "https://api.github.com"
API_VERSION = "2022-11-28"
REQUEST_TIMEOUT = 10.0
MAX_RETRIES = 2
RETRY_BACKOFF = (0.5, 1.5)
MAX_BODY_BYTES = 1 << 20
MAX_FILE_BYTES = 4 << 20
MAX_FILES = 500
MAX_DIR_ENTRIES = 2000
MAX_ACTION_DEPTH = 16
MAX_LOOKUPS = 200
TOTAL_SECONDS = 120.0
TRANSIENT_STATUSES = frozenset({500, 502, 503, 504})
ACTION_FILENAMES = frozenset({"action.yml", "action.yaml"})
WORKFLOW_SUFFIXES = frozenset({".yml", ".yaml"})


class ScanError(Exception):
    """A filesystem, symlink, confinement, or file-format error."""


class LookupError_(Exception):
    """An API or network error that leaves a repository unverified."""


@dataclass(frozen=True)
class ParsedVersion:
    nums: tuple[int, ...]
    prerelease: tuple[tuple[int, int | str], ...] | None = None


@dataclass(frozen=True)
class ReleaseResult:
    """Outcome of querying /repos/{owner}/{repo}/releases/latest.

    status:
      - "ok": tag_name is the latest release tag string
      - "no-release": HTTP 404 (repository has no published GitHub Release)
    """

    status: str
    tag_name: str | None = None


@dataclass(frozen=True)
class StaleEntry:
    repo: str
    pinned: str
    latest: str
    uses: int


@dataclass
class Report:
    files_scanned: int
    checked_actions: int
    checked_pins: int
    current_count: int
    stale: list[StaleEntry]
    skipped: list[tuple[str, str]]
    unverified: list[tuple[str, str]]
    errors: list[str]


def q(value: object) -> str:
    """Format a value safely for a single log line: JSON-escaped ASCII, bounded."""
    text = value if isinstance(value, str) else repr(value)
    return json.dumps(text[:200], ensure_ascii=True)


def md_cell(value: str) -> str:
    """Sanitize a string for a Markdown table cell or inline code span."""
    cleaned = "".join(" " if ord(ch) < 32 or ord(ch) == 127 else ch for ch in value)[:120]
    cleaned = cleaned.replace("`", "'")
    for ch in ("\\", "|", "<", ">", "[", "]"):
        cleaned = cleaned.replace(ch, f"\\{ch}")
    return cleaned


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key {key!r}")
        out[key] = value
    return out


def parse_version(raw: str) -> ParsedVersion | None:
    """Parse a release tag or pin comment like v1.2.3, v4, or 1.2.3-rc.1; None if not version-shaped."""
    if not isinstance(raw, str) or not raw or len(raw) > 100:
        return None
    match = SEMVER_TAG.fullmatch(raw.strip())
    if not match:
        return None
    nums = tuple(int(part) for part in match.group(1).split("."))
    pre_raw = match.group(2)
    if pre_raw is None:
        return ParsedVersion(nums=nums, prerelease=None)
    parts = pre_raw.split(".")
    if any(not part for part in parts):
        return None
    parsed_pre: list[tuple[int, int | str]] = []
    for part in parts:
        if part.isdigit():
            parsed_pre.append((0, int(part)))
        else:
            parsed_pre.append((1, part))
    return ParsedVersion(nums=nums, prerelease=tuple(parsed_pre))


def is_behind(pinned: ParsedVersion, latest: ParsedVersion) -> bool:
    """True when `pinned` is strictly older than `latest` on their shared numeric precision."""
    shared = min(len(pinned.nums), len(latest.nums))
    if pinned.nums[:shared] != latest.nums[:shared]:
        return pinned.nums[:shared] < latest.nums[:shared]
    if len(pinned.nums) == len(latest.nums):
        if pinned.prerelease is not None and latest.prerelease is None:
            return True
        if pinned.prerelease is None:
            return False
        assert latest.prerelease is not None
        return pinned.prerelease < latest.prerelease
    return pinned.prerelease is not None and latest.prerelease is None


def should_send_token(api_base: str) -> bool:
    """Return True ONLY for https://api.github.com (port 443, root path, no userinfo)."""
    parsed = urlsplit(api_base)
    if parsed.scheme != "https":
        return False
    if (parsed.hostname or "").lower() != "api.github.com":
        return False
    if parsed.port not in (None, 443):
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    if parsed.path not in ("", "/"):
        return False
    return True


def validate_api_base(api_base: str) -> str:
    """Validate --api-base URL and strip any trailing slash."""
    if not api_base or any(ord(ch) <= 32 or ord(ch) == 127 for ch in api_base):
        raise ValueError("--api-base must not contain whitespace or control characters")
    parsed = urlsplit(api_base)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("--api-base must be an http(s) URL with a host")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("--api-base must not contain userinfo")
    if parsed.query or parsed.fragment:
        raise ValueError("--api-base must not contain a query string or fragment")
    return api_base.rstrip("/")


def _open_dir_nofollow(parent_fd: int, name: str, rel_display: str) -> int | None:
    """Open a child directory with O_NOFOLLOW; return None on ENOENT, raise ScanError on symlink/other."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        return os.open(name, flags, dir_fd=parent_fd)
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            return None
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise ScanError(f"{q(rel_display)}: symlink or non-directory refused") from exc
        raise ScanError(f"{q(rel_display)}: cannot open directory ({type(exc).__name__})") from exc


def _safe_close(fd: int) -> None:
    try:
        os.close(fd)
    except OSError:
        pass


def _read_regular_file_nofollow(parent_fd: int, name: str, rel_display: str) -> str:
    """Open a regular file with O_NOFOLLOW | O_NONBLOCK, verify fstat S_ISREG, and read bounded UTF-8."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        fd = os.open(name, flags, dir_fd=parent_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ScanError(f"{q(rel_display)}: symlink refused") from exc
        raise ScanError(f"{q(rel_display)}: cannot open file ({type(exc).__name__})") from exc
    close_attempted = False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ScanError(f"{q(rel_display)}: non-regular file refused")
        chunks: list[bytes] = []
        total = 0
        while total <= MAX_FILE_BYTES:
            chunk = os.read(fd, min(65536, MAX_FILE_BYTES + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > MAX_FILE_BYTES:
            raise ScanError(f"{q(rel_display)}: larger than {MAX_FILE_BYTES} bytes")
        raw = b"".join(chunks)
        close_attempted = True
        os.close(fd)
    except OSError as exc:
        if not close_attempted:
            _safe_close(fd)
        raise ScanError(f"{q(rel_display)}: cannot read file ({type(exc).__name__})") from exc
    except BaseException:
        if not close_attempted:
            _safe_close(fd)
        raise
    if b"\x00" in raw:
        raise ScanError(f"{q(rel_display)}: NUL byte refused")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ScanError(f"{q(rel_display)}: invalid UTF-8") from exc


def collect_files(
    root: Path,
    max_files: int = MAX_FILES,
    max_entries: int = MAX_DIR_ENTRIES,
) -> tuple[list[tuple[str, str]], list[str]]:
    """Read workflow and composite action files under `root` safely without following symlinks.

    Returns `(files, errors)` where `files` is a sorted list of `(relative_posix_path, text)`.
    """
    files: list[tuple[str, str]] = []
    errors: list[str] = []
    entries_seen = 0
    entry_cap_hit = False
    try:
        root_fd = os.open(str(root), os.O_RDONLY | os.O_DIRECTORY)
    except OSError as exc:
        return [], [f"cannot open root directory ({type(exc).__name__})"]

    def check_file_cap(rel_display: str) -> bool:
        if len(files) >= max_files:
            errors.append(f"{q(rel_display)}: exceeds maximum scanned file cap ({max_files})")
            return False
        return True

    def list_bounded(dir_fd: int, rel_prefix: str) -> list[str]:
        nonlocal entries_seen, entry_cap_hit
        if entry_cap_hit:
            return []
        names: list[str] = []
        try:
            with os.scandir(dir_fd) as it:
                for entry in it:
                    entries_seen += 1
                    if entries_seen > max_entries:
                        entry_cap_hit = True
                        errors.append(f"{q(rel_prefix)}: exceeds maximum directory entry cap ({max_entries})")
                        return []
                    names.append(entry.name)
        except OSError as exc:
            errors.append(f"{q(rel_prefix)}: cannot list directory ({type(exc).__name__})")
            return []
        names.sort()
        return names

    def walk_actions(dir_fd: int, rel_prefix: str, depth: int) -> None:
        names = list_bounded(dir_fd, rel_prefix)
        for entry in names:
            if entry_cap_hit:
                return
            rel_entry = f"{rel_prefix}/{entry}"
            try:
                st = os.lstat(entry, dir_fd=dir_fd)
            except OSError as exc:
                errors.append(f"{q(rel_entry)}: cannot stat entry ({type(exc).__name__})")
                continue
            if stat.S_ISLNK(st.st_mode):
                errors.append(f"{q(rel_entry)}: symlink refused")
                continue
            if stat.S_ISDIR(st.st_mode):
                if depth >= MAX_ACTION_DEPTH:
                    errors.append(f"{q(rel_entry)}: directory depth limit ({MAX_ACTION_DEPTH}) exceeded")
                    continue
                try:
                    sub_fd = _open_dir_nofollow(dir_fd, entry, rel_entry)
                except ScanError as exc:
                    errors.append(str(exc))
                    continue
                if sub_fd is not None:
                    try:
                        walk_actions(sub_fd, rel_entry, depth + 1)
                    finally:
                        _safe_close(sub_fd)
            elif entry in ACTION_FILENAMES:
                if not check_file_cap(rel_entry):
                    return
                try:
                    text = _read_regular_file_nofollow(dir_fd, entry, rel_entry)
                except ScanError as exc:
                    errors.append(str(exc))
                    continue
                files.append((rel_entry, text))

    try:
        try:
            gh_fd = _open_dir_nofollow(root_fd, ".github", ".github")
        except ScanError as exc:
            return [], [str(exc)]
        if gh_fd is None:
            return [], []
        try:
            try:
                wf_fd = _open_dir_nofollow(gh_fd, "workflows", ".github/workflows")
            except ScanError as exc:
                errors.append(str(exc))
                wf_fd = None
            if wf_fd is not None:
                try:
                    for entry in list_bounded(wf_fd, ".github/workflows"):
                        suffix = Path(entry).suffix.lower()
                        if suffix not in WORKFLOW_SUFFIXES:
                            continue
                        rel_entry = f".github/workflows/{entry}"
                        if not check_file_cap(rel_entry):
                            break
                        try:
                            text = _read_regular_file_nofollow(wf_fd, entry, rel_entry)
                        except ScanError as exc:
                            errors.append(str(exc))
                            continue
                        files.append((rel_entry, text))
                finally:
                    _safe_close(wf_fd)

            try:
                act_fd = _open_dir_nofollow(gh_fd, "actions", ".github/actions")
            except ScanError as exc:
                errors.append(str(exc))
                act_fd = None
            if act_fd is not None:
                try:
                    walk_actions(act_fd, ".github/actions", 1)
                finally:
                    _safe_close(act_fd)
        finally:
            _safe_close(gh_fd)
    finally:
        _safe_close(root_fd)

    files.sort(key=lambda item: item[0])
    return files, errors


def scan_text(text: str) -> list[tuple[str, str]]:
    """Return `(owner/repo, version_comment)` for every SHA-pinned third-party `uses:` line with a version comment.

    Skips comment lines and YAML block scalar bodies (such as `run: |` scripts) so example or script text
    cannot be misread as an action invocation.
    """
    found: list[tuple[str, str]] = []
    in_block_indent: int | None = None
    for line in text.splitlines():
        if in_block_indent is not None:
            if not line.strip():
                continue
            if line.startswith("\t") or (len(line) - len(line.lstrip(" "))) > in_block_indent:
                continue
            in_block_indent = None
        if line.lstrip().startswith("#"):
            continue
        block_match = BLOCK_SCALAR_START.match(line)
        if block_match:
            in_block_indent = len(block_match.group("indent"))
            continue
        match = USES.match(line)
        if not match:
            continue
        owner = match.group("owner")
        repo = match.group("repo")
        if owner in (".", "..") or repo in (".", ".."):
            continue
        version_match = VERSION_COMMENT.match(match.group("rest"))
        if version_match is None:
            continue
        found.append((f"{owner}/{repo}", version_match.group(1)))
    return found


def _set_response_timeout(response: object, seconds: float) -> None:
    """Tighten the underlying socket timeout on an urllib HTTPResponse before each chunk read."""
    fp = getattr(response, "fp", None)
    raw = getattr(fp, "raw", None)
    sock = getattr(raw, "_sock", None)
    if sock is not None and hasattr(sock, "settimeout"):
        sock.settimeout(seconds)


def _read_bounded_body(
    response: Any,
    *,
    limit: int,
    timeout: float,
    deadline_at: float,
    monotonic: Callable[[], float],
) -> bytes:
    """Read at most `limit` bytes from `response` while strictly enforcing `deadline_at` across trickle reads."""
    read_fn = getattr(response, "read1", None) or response.read
    chunks: list[bytes] = []
    total = 0
    while total <= limit:
        left = deadline_at - monotonic()
        if left <= 0:
            raise LookupError_("deadline reached")
        _set_response_timeout(response, min(timeout, left))
        try:
            chunk = read_fn(min(16384, limit + 1 - total))
        except TimeoutError:
            if monotonic() >= deadline_at:
                raise LookupError_("deadline reached") from None
            raise
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if total > limit:
            raise LookupError_(f"response larger than {limit} bytes")
        if monotonic() >= deadline_at:
            raise LookupError_("deadline reached")
    return b"".join(chunks)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "redirects are refused", headers, fp)


def make_fetcher(
    api_base: str,
    token: str | None,
    *,
    timeout: float = REQUEST_TIMEOUT,
    max_retries: int = MAX_RETRIES,
    backoff: tuple[float, ...] = RETRY_BACKOFF,
    sleep: Callable[[float], None] = time.sleep,
    monotonic: Callable[[], float] = time.monotonic,
) -> Callable[[str, float], ReleaseResult]:
    """Build a bounded REST fetcher for `/repos/{owner}/{repo}/releases/latest`.

    Sends `Authorization: Bearer <token>` ONLY to `https://api.github.com` and refuses all redirects.
    """
    base = validate_api_base(api_base)
    send_auth = bool(token) and should_send_token(base)
    if send_auth and token is not None and any(ch in token for ch in ("\r", "\n", "\x00")):
        raise ValueError("GITHUB_TOKEN contains invalid control characters")
    opener = urllib.request.build_opener(_NoRedirect)

    def fetch(repo: str, remaining_deadline: float) -> ReleaseResult:
        owner, sep, name = repo.partition("/")
        if not sep or owner in (".", "..") or name in (".", ".."):
            raise LookupError_("invalid repository identifier")
        encoded_owner = urllib.parse.quote(owner, safe="")
        encoded_name = urllib.parse.quote(name, safe="")
        url = f"{base}/repos/{encoded_owner}/{encoded_name}/releases/latest"

        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": API_VERSION,
            "User-Agent": "gyst-stale-actions",
        }
        if send_auth and token:
            headers["Authorization"] = f"Bearer {token}"

        deadline_at = monotonic() + max(0.0, remaining_deadline)
        last_err = "lookup failed"
        for attempt in range(max_retries + 1):
            left = deadline_at - monotonic()
            if left <= 0:
                raise LookupError_("deadline reached")
            req_timeout = min(timeout, left)
            request = urllib.request.Request(url, headers=headers, method="GET")
            try:
                with opener.open(request, timeout=req_timeout) as response:
                    body = _read_bounded_body(
                        response,
                        limit=MAX_BODY_BYTES,
                        timeout=timeout,
                        deadline_at=deadline_at,
                        monotonic=monotonic,
                    )
            except LookupError_:
                raise
            except urllib.error.HTTPError as exc:
                code = exc.code
                try:
                    exc.close()
                except Exception:  # noqa: BLE001
                    pass
                if code == 404:
                    return ReleaseResult(status="no-release")
                if 300 <= code < 400:
                    raise LookupError_(f"HTTP {code} redirect refused") from None
                if code in TRANSIENT_STATUSES and attempt < max_retries:
                    last_err = f"HTTP {code}"
                    delay = backoff[min(attempt, len(backoff) - 1)]
                    if monotonic() + delay < deadline_at:
                        sleep(delay)
                        continue
                    raise LookupError_(f"HTTP {code} (deadline reached)") from None
                if code in (403, 429):
                    raise LookupError_(f"HTTP {code} rate limit or forbidden") from None
                raise LookupError_(f"HTTP {code}") from None
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last_err = type(exc).__name__
                if attempt < max_retries:
                    delay = backoff[min(attempt, len(backoff) - 1)]
                    if monotonic() + delay < deadline_at:
                        sleep(delay)
                        continue
                raise LookupError_(f"network error ({last_err})") from None

            try:
                payload = json.loads(body.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
            except (UnicodeDecodeError, ValueError, RecursionError):
                raise LookupError_("malformed JSON response") from None
            if not isinstance(payload, dict):
                raise LookupError_("response is not a JSON object")
            tag = payload.get("tag_name")
            if not isinstance(tag, str) or not tag.strip() or len(tag) > 200 or "\x00" in tag:
                raise LookupError_("response missing valid tag_name")
            return ReleaseResult(status="ok", tag_name=tag.strip())

        raise LookupError_(last_err)

    return fetch


def run(
    root: Path,
    fetch: Callable[[str, float], ReleaseResult],
    *,
    max_lookups: int = MAX_LOOKUPS,
    deadline: float = TOTAL_SECONDS,
    max_files: int = MAX_FILES,
    max_entries: int = MAX_DIR_ENTRIES,
    monotonic: Callable[[], float] = time.monotonic,
) -> Report:
    """Scan `root`, query latest releases for unique repos, and build a `Report`."""
    files, errors = collect_files(root, max_files=max_files, max_entries=max_entries)
    if not files and not errors:
        return Report(
            files_scanned=0,
            checked_actions=0,
            checked_pins=0,
            current_count=0,
            stale=[],
            skipped=[],
            unverified=[],
            errors=["no workflow or action file found; nothing to check"],
        )

    # Deduplicate by case-insensitive owner/repo; preserve first-seen display name.
    display_name: dict[str, str] = {}
    pinned_counts: dict[str, dict[str, int]] = {}
    for _, text in files:
        for repo, version in scan_text(text):
            key = repo.lower()
            display_name.setdefault(key, repo)
            versions = pinned_counts.setdefault(key, {})
            versions[version] = versions.get(version, 0) + 1

    total_pins = sum(len(versions) for versions in pinned_counts.values())
    stale: list[StaleEntry] = []
    skipped: list[tuple[str, str]] = []
    unverified: list[tuple[str, str]] = []
    current_count = 0

    start = monotonic()
    lookups = 0
    for key in sorted(pinned_counts):
        repo = display_name[key]
        versions = pinned_counts[key]
        elapsed = monotonic() - start
        remaining = deadline - elapsed
        if lookups >= max_lookups or remaining <= 0:
            unverified.append((repo, "lookup budget or deadline exhausted"))
            continue
        lookups += 1
        try:
            result = fetch(repo, remaining)
        except Exception as exc:  # noqa: BLE001 - any lookup failure is unverified, never a silent pass
            unverified.append((repo, str(exc) or type(exc).__name__))
            continue

        if result.status == "no-release":
            skipped.append((repo, "no GitHub release"))
            continue
        if result.status != "ok" or not result.tag_name:
            unverified.append((repo, "unexpected release result"))
            continue

        latest_parsed = parse_version(result.tag_name)
        if latest_parsed is None:
            skipped.append((repo, "non-semver release tag"))
            continue

        for pinned_str, count in sorted(versions.items()):
            pinned_parsed = parse_version(pinned_str)
            if pinned_parsed is None:
                skipped.append((repo, "non-semver pin comment"))
                continue
            if is_behind(pinned_parsed, latest_parsed):
                stale.append(StaleEntry(repo=repo, pinned=pinned_str, latest=result.tag_name, uses=count))
            else:
                current_count += 1

    return Report(
        files_scanned=len(files),
        checked_actions=len(pinned_counts),
        checked_pins=total_pins,
        current_count=current_count,
        stale=stale,
        skipped=skipped,
        unverified=unverified,
        errors=errors,
    )


def render_markdown(report: Report) -> str:
    """Render the report as Markdown (counts and names only, safely escaped)."""
    lines: list[str] = [
        "## Stale SHA-pinned actions",
        "",
        (
            f"Checked {report.checked_pins} pinned action version(s) across {report.checked_actions} "
            f"repository/repositories in {report.files_scanned} file(s): "
            f"{len(report.stale)} behind, {report.current_count} current, "
            f"{len(report.skipped)} skipped, {len(report.unverified)} unverified."
        ),
        "",
    ]
    if report.stale:
        lines.extend(
            [
                "| Action | Pinned | Latest | Uses |",
                "| --- | --- | --- | --- |",
            ]
        )
        for entry in report.stale:
            lines.append(
                f"| `{md_cell(entry.repo)}` | `{md_cell(entry.pinned)}` | `{md_cell(entry.latest)}` | {entry.uses} |"
            )
        lines.append("")
    elif not report.errors and not report.unverified:
        lines.append("All checked SHA-pinned actions are up to date.")
        lines.append("")

    if report.skipped:
        lines.append("Skipped (no comparable release):")
        for repo, reason in report.skipped:
            lines.append(f"- `{md_cell(repo)}`: {md_cell(reason)}")
        lines.append("")

    if report.unverified:
        lines.append("Unverified lookups:")
        for repo, reason in report.unverified:
            lines.append(f"- `{md_cell(repo)}`: {md_cell(reason)}")
        lines.append("")

    if report.errors:
        lines.append("Scan errors:")
        for err in report.errors:
            lines.append(f"- {md_cell(err)}")
        lines.append("")

    return "\n".join(lines)


def write_summary(path: Path, markdown: str) -> None:
    """Append `markdown` to `path`, refusing symlinks and non-regular files."""
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        fd = os.open(str(path), flags, 0o600)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ScanError(f"summary path {q(str(path))}: symlink refused") from exc
        raise ScanError(f"summary path {q(str(path))}: cannot open ({type(exc).__name__})") from exc
    close_attempted = False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ScanError(f"summary path {q(str(path))}: non-regular file refused")
        data = markdown.encode("utf-8")
        view = memoryview(data)
        written = 0
        while written < len(data):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise ScanError(f"summary path {q(str(path))}: short write")
            written += n
        close_attempted = True
        os.close(fd)
    except OSError as exc:
        if not close_attempted:
            _safe_close(fd)
        raise ScanError(f"summary path {q(str(path))}: write failed ({type(exc).__name__})") from exc
    except BaseException:
        if not close_attempted:
            _safe_close(fd)
        raise


def exit_code(report: Report, *, fail_on_stale: bool) -> int:
    """Compute exit code: 2 errors/unverified, 1 confirmed stale (--fail-on-stale), 0 otherwise."""
    if report.errors or report.unverified:
        return 2
    if fail_on_stale and report.stale:
        return 1
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--fail-on-stale", action="store_true")
    parser.add_argument("--summary", type=str, default=None)
    parser.add_argument("--api-base", default=DEFAULT_API)
    args = parser.parse_args(argv)

    root = args.root.resolve()
    if not root.is_dir():
        parser.error(f"--root {str(args.root)!r} is not a directory")
    summary_path: Path | None = None
    if args.summary is not None:
        if not args.summary.strip():
            parser.error("--summary cannot be empty")
        summary_path = Path(args.summary)
    try:
        fetch = make_fetcher(args.api_base, os.environ.get("GITHUB_TOKEN"))
    except ValueError as exc:
        parser.error(str(exc))

    report = run(root, fetch)
    markdown = render_markdown(report)
    sys.stdout.write(markdown)

    summary_error = False
    if summary_path is not None:
        try:
            write_summary(summary_path, markdown)
        except ScanError as exc:
            sys.stderr.write(f"ERROR {exc}\n")
            summary_error = True

    code = exit_code(report, fail_on_stale=args.fail_on_stale)
    if summary_error:
        return 2
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
