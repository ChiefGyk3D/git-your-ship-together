#!/usr/bin/env python3
"""fleet_status.py: one page on the state of every repository an owner has, counts only.

For each non-archived, non-fork repository of the owner (user or organization; more than one owner with --owner,
repeated) it reports:

  - the GYST pins found in .github/workflows, each file read through the contents API, against the latest
    release tag of the shared repository: current, behind, unknown (a pin with no `# vX.Y.Z` comment), none,
    or n/a (unreadable);
  - local action pin lag against GYST's canonical action SHA pins in the local .github/workflows checkout
    (including step-security/harden-runner and other pinned actions): current, behind (with lagging action
    names and count), none, or n/a;
  - the number of open Dependabot alerts by severity (counts only; a read the token is refused is `n/a`);
  - whether the default branch is protected (classic protection, or a ruleset) and the exact names of its
    required checks (`unknown` whenever protection or ruleset state cannot be read);
  - the conclusion of the newest default-branch push: success, failure, none, other, or n/a;
  - the count of stuck in-progress workflow runs older than --stuck-minutes (default 20), or n/a if unreadable.

It also reads GYST's local baseline/risk-register.yaml and docs/security/exceptions/ to report days left until
review_by / expiry (and expired or closed entries), and checks upstream GitHub latest release tags for GYST's
pinned actions (reporting n/a gracefully on error or rate limit).

It writes a markdown table and a JSON file. No advisory text, package name or secret is ever read into either:
the only strings that come from the API into the output are repository and branch names (shape-checked), pin
versions (`vX.Y.Z`), upstream release tags (shape-checked), required check names (control characters stripped,
length capped) and fixed words.

REST only, standard library only. Every request has a timeout, a transient failure is retried a small number
of times, the rate-limit headers are respected, and a rate limit stops the run with a message and NO report: a
partial table would read as a clean fleet. Paginated listings that hit the page cap or end with a next-page Link
header are marked truncated instead of claiming complete totals. Totals report unreadable counts separately and
use null (never a false-good zero) when any repository in that category could not be read. The token goes to
api.github.com only and a redirect is refused.

The default job token of a workflow can read public repositories and nothing of the others' settings; whatever
it cannot read is `n/a` (or `unknown` for branch protection), never a guess. Run it with a token that can read
more and the table fills in.

  GITHUB_TOKEN=... python3 scripts/fleet_status.py --owner ChiefGyk3D --markdown fleet.md --json fleet.json

Exit status: 0 a report was written; 1 bad arguments or a failure before any report; 2 stopped by a rate limit
or the request cap.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import json
import os
import re
import stat
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path

API = "https://api.github.com"
SHARED_REPO = "ChiefGyk3D/git-your-ship-together"
REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"
DEFAULT_RISK_REGISTER = REPO_ROOT / "baseline" / "risk-register.yaml"
DEFAULT_EXCEPTIONS_DIR = REPO_ROOT / "docs" / "security" / "exceptions"
PRIMARY_ACTION = "step-security/harden-runner"
TIMEOUT = 20.0  # seconds, per request
RETRIES = 2  # extra attempts after a transient failure (network error or 5xx)
BACKOFF = (1.0, 3.0)  # seconds before each retry
MAX_PAGES = 10  # pages of 100 for any list: 1000 repositories, 1000 alerts
MAX_REQUESTS = 3000  # the whole run, under the 5000 an hour a token has
MAX_FILE_BYTES = 512 * 1024  # a workflow or local metadata file larger than this is not read
MAX_RESPONSE_BYTES = 10 * 1024 * 1024  # cap any single API response read
MAX_ERROR_BYTES = 64 * 1024  # error body read cap (rate-limit message only)
MAX_CHECK_LEN = 100
DEFAULT_STUCK_MINUTES = 20
MAX_STUCK_MINUTES = 525600  # one year; prevents timedelta overflow
MAX_LOCAL_WORKFLOWS = 200
MAX_REMOTE_WORKFLOWS = 200
MAX_REGISTER_ENTRIES = 500
MAX_EXCEPTION_FILES = 200
MAX_UPSTREAM_ACTIONS = 50
MAX_LAGGING_DISPLAY = 10
SEVERITIES = ("critical", "high", "medium", "low")

NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
BRANCH = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$")
VERSION = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")
TAG_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SHA40 = re.compile(r"^[0-9a-fA-F]{40}$")
ISO_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
ADVISORY_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
EXCEPTION_FILE = re.compile(r"^(EX-\d{4})(?:-[A-Za-z0-9._-]+)?\.md$")
# A `uses:` of the shared repository's workflows or actions, with the comment after the pin (if any). A line that
# is itself a comment does not match: the pattern is anchored at the start of the line.
GYST_USES = re.compile(
    r"^\s*(?:-\s*)?uses:\s*" + re.escape(SHARED_REPO) + r"/\.github/(?:workflows|actions)/[^@\s]+@\S+(?P<rest>.*)$"
)
USES_KEY_LINE = re.compile(r"""^\s*(?:-\s+)*(?:uses|'uses'|"uses")\s*:(?P<after>.*)$""")
USES_VALUE = re.compile(r"""^(?:\s*(?P<q>['"])(?P<quoted>[^'"\s]+)(?P=q)|\s+(?P<bare>[^\s#]+))(?P<rest>.*)$""")
_YAML_KEY_PREFIX = r"""(?:-\s+)*(?:(?:[A-Za-z0-9_.-]+|'[A-Za-z0-9_.-]+'|"[A-Za-z0-9_.-]+")\s*:\s*)?"""
FLOW_MAP_START = re.compile(r"^\s*" + _YAML_KEY_PREFIX + r"\{(?P<rest>.*)$")
FLOW_SEQ_START = re.compile(r"^\s*" + _YAML_KEY_PREFIX + r"\[(?P<rest>.*)$")
EXPLICIT_YAML_KEY = re.compile(r"^\s*(?:-\s+)*\?(?:\s|$)")
YAML_COMPLEX_CONSTRUCT = re.compile(r"^\s*" + _YAML_KEY_PREFIX + r"(?:&|\*|!|<<\s*:)")
ESCAPED_QUOTED_KEY = re.compile(r"""^\s*(?:-\s+)*"[^"]*\\[^"]*"\s*:""")
FLOW_USES_ENTRY = re.compile(
    r"""(?:^|[\s,{\[])(?:uses|'uses'|"uses")\s*:(?:\s*(?P<q>['"])(?P<quoted>[^'"\s,}\]]+)(?P=q)|\s+(?P<bare>[^\s#,}\]]+))"""
)
ACTION_REF = re.compile(
    r"^(?P<owner>[A-Za-z0-9][A-Za-z0-9._-]{0,99})/(?P<repo>[A-Za-z0-9][A-Za-z0-9._-]{0,99})"
    r"(?:/[A-Za-z0-9._/-]{1,200})?$"
)
BLOCK_SCALAR_LINE = re.compile(
    r"""^(?P<prefix>\s*(?:-\s+)?)(?:[A-Za-z0-9_.-]+|'[A-Za-z0-9_.-]+'|"[A-Za-z0-9_.-]+")"""
    r"\s*:\s*[|>](?:[+-]?\d?|\d[+-]?)\s*(?:#.*)?$"
)
BLOCK_SCALAR_VALUE = re.compile(r"^[|>](?:[+-]?\d?|\d[+-]?)$")
COMMENT_VERSION = re.compile(r"^\s*#\s*(v\d+\.\d+\.\d+)\s*$")
LINK_SEGMENT = re.compile(r"<[^>]+>([^<]*)")
LINK_REL = re.compile(r';\s*rel\s*=\s*(?:"([^"]*)"|([^\s;,]+))', re.IGNORECASE)

# A transport answers (status, lower-cased headers, body bytes) for a URL, or raises OSError.
Transport = Callable[[str, dict, float], tuple[int, dict, bytes]]


class Stop(Exception):
    """The run cannot go on: a rate limit or the request cap. Carries the exit status and the message."""

    def __init__(self, message: str, code: int = 2):
        super().__init__(message)
        self.code = code


class RateLimitStop(Stop):
    """A GitHub API rate limit or exhausted rate-limit budget."""


class LocalReadError(Exception):
    """A local configuration, workflow, or exception file could not be read or parsed safely."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # a redirect would carry the Authorization header somewhere else


def build_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(_NoRedirect)


def _normalize_headers(headers) -> dict[str, str]:
    result: dict[str, str] = {}
    for k, v in headers.items():
        key = str(k).lower()
        val = str(v)
        result[key] = f"{result[key]}, {val}" if key in result else val
    return result


def urllib_transport(url: str, headers: dict, timeout: float) -> tuple[int, dict, bytes]:
    request = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with build_opener().open(request, timeout=timeout) as response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                raise OSError("response exceeded size limit")
            return response.status, _normalize_headers(response.headers), raw
    except urllib.error.HTTPError as err:
        try:
            return err.code, _normalize_headers(err.headers), err.read(MAX_ERROR_BYTES)
        finally:
            err.close()
    except urllib.error.URLError as err:
        raise OSError(str(err.reason)) from None


def quote_segment(segment: str) -> str:
    return urllib.parse.quote(segment, safe="")


def quote_repo(full: str) -> str:
    owner, name = full.split("/", 1)
    return f"{quote_segment(owner)}/{quote_segment(name)}"


def has_link_rel(headers: dict, rels: set[str]) -> bool:
    link = headers.get("link", "")
    if not isinstance(link, str) or not link:
        return False
    for seg in LINK_SEGMENT.finditer(link):
        params = seg.group(1)
        for match in LINK_REL.finditer(params):
            raw_rel = match.group(1) if match.group(1) is not None else match.group(2)
            tokens = {token.lower() for token in raw_rel.split()}
            if tokens & rels:
                return True
    return False


def has_next_page(headers: dict) -> bool:
    return has_link_rel(headers, {"next"})


def _pagination_step(headers: dict, item_count: int, page: int) -> tuple[bool, bool]:
    """Return (fetch_next_page, truncated) for a 100-per-page paginated list response."""
    if has_next_page(headers):
        if page >= MAX_PAGES:
            return False, True
        return True, False
    if has_link_rel(headers, {"prev", "first", "last"}):
        return False, False
    if item_count < 100:
        return False, False
    if page >= MAX_PAGES:
        return False, True
    return True, False


class Client:
    """GET JSON from api.github.com: bounded, polite, and the only place the token is used."""

    def __init__(self, transport: Transport, token: str, sleep: Callable[[float], None], max_requests: int):
        self.transport = transport
        self.token = token
        self.sleep = sleep
        self.max_requests = max_requests
        self.requests = 0
        self.exhausted = ""  # set when a response says the budget is spent

    def get_with_headers(self, path: str) -> tuple[int, dict[str, str], object]:
        """(status, lower-cased headers, decoded body); status 0 and {} when the network failed after retries."""
        if not path.startswith("/") or path.startswith("//"):
            raise ValueError(f"invalid API path: {path!r}")
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "gyst-fleet-status",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        for attempt in range(RETRIES + 1):
            if self.exhausted:
                raise RateLimitStop(self.exhausted)
            if self.requests >= self.max_requests:
                raise Stop(f"stopped after {self.requests} requests (--max-requests); no report was written")
            self.requests += 1
            try:
                status, raw_headers, raw = self.transport(API + path, headers, TIMEOUT)
            except OSError:
                status, raw_headers, raw = 0, {}, b""
            reply_headers = _normalize_headers(raw_headers) if isinstance(raw_headers, dict) else {}
            body = self.decode(raw)
            self.check_rate_limit(status, reply_headers, body)
            if status == 0 or status >= 500:
                if attempt < RETRIES:
                    self.sleep(BACKOFF[min(attempt, len(BACKOFF) - 1)])
                    continue
                return 0, {}, {}
            return status, reply_headers, body
        return 0, {}, {}  # not reached

    def get(self, path: str):
        """(status, decoded body); status 0 and {} when the network failed after the retries."""
        status, _, body = self.get_with_headers(path)
        return status, body

    @staticmethod
    def decode(raw: bytes):
        try:
            return json.loads(raw) if raw else {}
        except ValueError:
            return {}

    def check_rate_limit(self, status: int, headers: dict, body) -> None:
        message = str(body.get("message", "")).lower() if isinstance(body, dict) else ""
        remaining = headers.get("x-ratelimit-remaining")
        limited = status == 429 or (
            status == 403 and ("rate limit" in message or remaining == "0" or "retry-after" in headers)
        )
        reset = ""
        if headers.get("x-ratelimit-reset", "").isdigit():
            reset = (
                " (resets at "
                + dt.datetime.fromtimestamp(int(headers["x-ratelimit-reset"]), dt.UTC).strftime("%H:%M:%SZ")
                + ")"
            )
        if limited:
            raise RateLimitStop(
                f"GitHub rate limit reached{reset}; stopped, no report was written. Run it again after the reset."
            )
        if remaining == "0":
            self.exhausted = (
                f"GitHub rate limit budget is spent{reset}; stopped before the next request, no report was written."
            )


# --- confined local file reads (canonical pins, risk register, security exceptions) -------------------------


def _open_dir_nofollow(path: Path, *, confine_to: Path | None = None) -> int:
    """Open a directory without following symlinks; walk components when confine_to is given."""
    raw = str(path)
    if "\x00" in raw:
        raise LocalReadError("path contains NUL byte")
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    if confine_to is not None:
        if "\x00" in str(confine_to):
            raise LocalReadError("root path contains NUL byte")
        try:
            rel = path.relative_to(confine_to)
        except ValueError as err:
            raise LocalReadError(f"path escapes confinement root: {path}") from err
        if ".." in rel.parts:
            raise LocalReadError(f"path contains parent traversal: {path}")
        try:
            dfd = os.open(str(confine_to), dir_flags)
        except OSError as err:
            raise LocalReadError(f"cannot open root directory: {err}") from err
        try:
            st = os.fstat(dfd)
            if not stat.S_ISDIR(st.st_mode):
                raise LocalReadError("confinement root is not a directory")
            for part in rel.parts:
                next_fd = os.open(part, dir_flags, dir_fd=dfd)
                os.close(dfd)
                dfd = next_fd
                st = os.fstat(dfd)
                if not stat.S_ISDIR(st.st_mode):
                    raise LocalReadError(f"non-directory component: {part}")
            return dfd
        except OSError as err:
            os.close(dfd)
            raise LocalReadError(f"cannot open confined directory: {err}") from err
        except Exception:
            os.close(dfd)
            raise
    try:
        dfd = os.open(raw, dir_flags)
    except OSError as err:
        raise LocalReadError(f"cannot open directory: {err}") from err
    try:
        st = os.fstat(dfd)
        if not stat.S_ISDIR(st.st_mode):
            raise LocalReadError(f"not a directory: {path}")
    except Exception:
        os.close(dfd)
        raise
    return dfd


def _read_file_in_dirfd(dfd: int, name: str) -> str:
    """Read a regular UTF-8 file inside an open dirfd with O_NOFOLLOW, O_NONBLOCK, and MAX_FILE_BYTES cap."""
    if not name or name in (".", "..") or "/" in name or "\\" in name or "\x00" in name:
        raise LocalReadError(f"unsafe filename: {name!r}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(name, flags, dir_fd=dfd)
    except OSError as err:
        raise LocalReadError(f"cannot open file {name!r}: {err}") from err
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise LocalReadError(f"refusing non-regular file: {name!r}")
        if st.st_size > MAX_FILE_BYTES:
            raise LocalReadError(f"file exceeds size limit ({MAX_FILE_BYTES} bytes): {name!r}")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            raw = handle.read(MAX_FILE_BYTES + 1)
        if len(raw) > MAX_FILE_BYTES:
            raise LocalReadError(f"file exceeded size limit while reading: {name!r}")
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as err:
            raise LocalReadError(f"file is not valid UTF-8: {name!r}") from err
    finally:
        if fd >= 0:
            os.close(fd)


def _read_regular_file(path: Path, *, confine_to: Path | None = None) -> str:
    if "\x00" in str(path):
        raise LocalReadError("path contains NUL byte")
    if not path.name or path.name in (".", ".."):
        raise LocalReadError(f"invalid file path: {path}")
    dfd = _open_dir_nofollow(path.parent, confine_to=confine_to)
    try:
        return _read_file_in_dirfd(dfd, path.name)
    finally:
        os.close(dfd)


def _parse_uses_target(target: str, rest: str, *, strict: bool) -> tuple[str, str, str | None] | None:
    if target.startswith("./"):
        return None
    if "@" not in target:
        if strict:
            raise LocalReadError(f"unpinned or malformed uses: target {target!r}")
        return None
    action_path, ref = target.split("@", 1)
    if ".." in action_path or not ref:
        if strict:
            raise LocalReadError(f"invalid uses: target {target!r}")
        return None
    ref_match = ACTION_REF.match(action_path)
    if not ref_match:
        if strict:
            raise LocalReadError(f"invalid action reference in uses: {target!r}")
        return None
    action_repo = f"{ref_match.group('owner')}/{ref_match.group('repo')}"
    if action_repo.lower() == SHARED_REPO.lower():
        return None
    comment = COMMENT_VERSION.match(rest)
    version = comment.group(1) if comment else None
    return action_repo, ref, version


def _flow_seq_unsafe(rest: str) -> bool:
    """Return True if a flow sequence contains mapping/complex syntax (`{`, `:`, `?`, `&`, `*`, `!`) or is unclosed."""
    in_single = False
    in_double = False
    depth = 1
    i = 0
    n = len(rest)
    while i < n:
        ch = rest[i]
        if in_single:
            if ch == "'":
                if i + 1 < n and rest[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
        elif in_double:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_double = False
        else:
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch == "#" and (i == 0 or rest[i - 1].isspace()):
                break
            elif ch in "{:?&*!":
                return True
            elif ch == "[":
                depth += 1
            elif ch == "]":
                depth -= 1
                if depth == 0:
                    tail = rest[i + 1 :].lstrip(" \t")
                    return bool(tail) and not tail.startswith("#")
        i += 1
    return depth != 0 or in_single or in_double


def workflow_action_uses(
    text: str, *, strict: bool = False, fail_on_unparseable_uses: bool = False
) -> list[tuple[str, str, str | None]]:
    """Return (action_repo, ref, version_comment) for direct external `uses:` lines, skipping block scalars."""
    found: list[tuple[str, str, str | None]] = []
    block_indent: int | None = None
    for line in text.splitlines():
        if block_indent is not None:
            if not line.strip():
                continue
            indent = len(line) - len(line.lstrip(" "))
            if indent > block_indent:
                continue
            block_indent = None
        stripped = line.lstrip(" ")
        if not stripped or stripped.startswith("#"):
            continue
        if strict and "\t" in line[: len(line) - len(line.lstrip(" \t"))]:
            raise LocalReadError("tab indentation is not allowed in canonical workflow")
        if strict and (
            EXPLICIT_YAML_KEY.match(line) or YAML_COMPLEX_CONSTRUCT.match(line) or ESCAPED_QUOTED_KEY.match(line)
        ):
            raise LocalReadError("unsupported YAML construct in canonical workflow")
        uses_match = USES_KEY_LINE.match(line)
        if uses_match:
            val_match = USES_VALUE.match(uses_match.group("after"))
            if not val_match:
                if strict or fail_on_unparseable_uses:
                    raise LocalReadError("unparseable or multiline uses: value in workflow")
                continue
            target = val_match.group("quoted") if val_match.group("quoted") is not None else val_match.group("bare")
            if BLOCK_SCALAR_VALUE.fullmatch(target):
                if strict or fail_on_unparseable_uses:
                    raise LocalReadError("block-scalar uses: value is not allowed in workflow")
                continue
            parsed = _parse_uses_target(target, val_match.group("rest"), strict=strict)
            if parsed is not None:
                found.append(parsed)
            continue
        flow_map = FLOW_MAP_START.match(line)
        if flow_map:
            rest = flow_map.group("rest")
            if strict:
                if not re.fullmatch(r"\s*\}\s*(?:#.*)?", rest):
                    raise LocalReadError("non-empty YAML flow mapping is not allowed in canonical workflow")
                continue
            for entry in FLOW_USES_ENTRY.finditer(rest):
                target = entry.group("quoted") if entry.group("quoted") is not None else entry.group("bare")
                parsed = _parse_uses_target(target, "", strict=False)
                if parsed is not None:
                    found.append(parsed)
            continue
        flow_seq = FLOW_SEQ_START.match(line)
        if flow_seq:
            rest = flow_seq.group("rest")
            if strict:
                if _flow_seq_unsafe(rest):
                    raise LocalReadError(
                        "multiline or mapping-containing flow sequence is not allowed in canonical workflow"
                    )
                continue
            for entry in FLOW_USES_ENTRY.finditer(rest):
                target = entry.group("quoted") if entry.group("quoted") is not None else entry.group("bare")
                parsed = _parse_uses_target(target, "", strict=False)
                if parsed is not None:
                    found.append(parsed)
            continue
        block_match = BLOCK_SCALAR_LINE.match(line)
        if block_match:
            block_indent = len(block_match.group("prefix"))
            continue
    return found


def load_canonical_action_pins(workflows_dir: Path, *, confine_to: Path | None = None) -> dict[str, dict]:
    """Read local GYST workflow files and extract canonical 40-hex SHA pins per action repository."""
    dfd = _open_dir_nofollow(workflows_dir, confine_to=confine_to)
    try:
        names = sorted(n for n in os.listdir(dfd) if re.fullmatch(r"[A-Za-z0-9._-]+\.ya?ml", n))
        if len(names) > MAX_LOCAL_WORKFLOWS:
            raise LocalReadError(f"too many workflow files ({len(names)} > {MAX_LOCAL_WORKFLOWS})")
        pins: dict[str, dict] = {}
        for name in names:
            text = _read_file_in_dirfd(dfd, name)
            for action_repo, ref, version in workflow_action_uses(text, strict=True):
                if not SHA40.fullmatch(ref):
                    raise LocalReadError(f"unpinned canonical action in {name}: {action_repo}@{ref}")
                sha = ref.lower()
                key = action_repo.lower()
                existing = pins.get(key)
                if existing is None:
                    pins[key] = {"action": action_repo, "sha": sha, "version": version}
                elif existing["sha"] != sha:
                    raise LocalReadError(f"conflicting canonical SHAs for {action_repo}")
                elif version is not None:
                    if existing["version"] is None:
                        existing["version"] = version
                    elif existing["version"] != version:
                        raise LocalReadError(
                            f"conflicting canonical versions for {action_repo}: {existing['version']} != {version}"
                        )
        return pins
    except OSError as err:
        raise LocalReadError(f"cannot list workflows directory: {err}") from err
    finally:
        os.close(dfd)


def _strip_yaml_comment(raw: str) -> str:
    """Strip an unquoted YAML `# comment` and verify quotes are balanced."""
    in_single = False
    in_double = False
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if in_single:
            if ch == "'":
                if i + 1 < n and raw[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
        elif in_double:
            if ch == "\\":
                if i + 1 >= n:
                    raise LocalReadError("unterminated escape in double-quoted YAML scalar")
                i += 2
                continue
            if ch == '"':
                in_double = False
        else:
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch == "#" and (i == 0 or raw[i - 1].isspace()):
                return raw[:i].rstrip()
        i += 1
    if in_single or in_double:
        raise LocalReadError("unterminated quote in YAML scalar")
    return raw.rstrip()


def _check_no_yaml_danger(val: str) -> None:
    """Reject unquoted YAML anchors (&), aliases (*), and tags (!) in scalar or flow values."""
    in_single = False
    in_double = False
    i = 0
    n = len(val)
    while i < n:
        ch = val[i]
        if in_single:
            if ch == "'":
                if i + 1 < n and val[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
        elif in_double:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_double = False
        else:
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch in ("&", "*", "!") and (i == 0 or val[i - 1] in " \t[,{:"):
                raise LocalReadError("YAML anchors, aliases, and tags are not allowed")
        i += 1


def _unquote_yaml_scalar(val: str) -> str:
    val = val.strip()
    if not val:
        return ""
    if val[0] == "'":
        if len(val) < 2 or val[-1] != "'":
            raise LocalReadError("malformed single-quoted YAML scalar")
        inner = val[1:-1]
        # Reject unescaped single quote inside single-quoted scalar (e.g., `'a' 'b'`).
        i = 0
        out: list[str] = []
        while i < len(inner):
            if inner[i] == "'":
                if i + 1 < len(inner) and inner[i + 1] == "'":
                    out.append("'")
                    i += 2
                    continue
                raise LocalReadError("unexpected quote in single-quoted YAML scalar")
            out.append(inner[i])
            i += 1
        return "".join(out)
    if val[0] == '"':
        if len(val) < 2 or val[-1] != '"':
            raise LocalReadError("malformed double-quoted YAML scalar")
        try:
            decoded = json.loads(val)
        except ValueError as err:
            raise LocalReadError("malformed double-quoted YAML scalar") from err
        if not isinstance(decoded, str):
            raise LocalReadError("expected string scalar")
        return decoded
    return val


def _parse_yaml_kv(fragment: str) -> tuple[str, str]:
    match = re.match(r"^([A-Za-z0-9_<>.-]+)\s*:(?:\s+(.*)|\s*)$", fragment)
    if not match:
        raise LocalReadError(f"malformed YAML mapping line: {fragment[:40]!r}")
    key = match.group(1)
    if key == "<<":
        raise LocalReadError("YAML merge keys are not allowed")
    raw_val = match.group(2) if match.group(2) is not None else ""
    val = _strip_yaml_comment(raw_val).strip()
    _check_no_yaml_danger(val)
    return key, val


def parse_risk_register(text: str, today: dt.date) -> dict:
    """Stdlib-only fail-closed parser for baseline/risk-register.yaml."""
    if "\x00" in text:
        raise LocalReadError("risk register contains NUL byte")
    seen_entries_key = False
    in_entries = False
    raw_entries: list[dict[str, str]] = []
    current: dict[str, str] | None = None
    current_keys: set[str] = set()
    item_indent: int | None = None
    field_indent: int | None = None
    block_indent: int | None = None
    sublist_indent: int | None = None

    def flush_current() -> None:
        nonlocal current, current_keys
        if current is not None:
            if len(raw_entries) >= MAX_REGISTER_ENTRIES:
                raise LocalReadError(f"risk register exceeds {MAX_REGISTER_ENTRIES} entries")
            raw_entries.append(current)
            current = None
            current_keys = set()

    def apply_field(key: str, val: str, key_indent: int) -> None:
        nonlocal block_indent, sublist_indent
        if current is None:
            raise LocalReadError("internal parser state: field outside entry")
        if key in current_keys:
            raise LocalReadError(f"duplicate key {key!r} in risk register entry")
        current_keys.add(key)
        if key in ("id", "review_by", "accepted"):
            if BLOCK_SCALAR_VALUE.fullmatch(val) or val == "":
                raise LocalReadError(f"scalar value required for {key!r} in risk register entry")
            current[key] = _unquote_yaml_scalar(val)
            return
        if BLOCK_SCALAR_VALUE.fullmatch(val):
            block_indent = key_indent
            return
        if val == "":
            sublist_indent = key_indent
            return
        if key == "owner":
            current[key] = _unquote_yaml_scalar(val)

    for line in text.splitlines():
        if block_indent is not None:
            if not line.strip():
                continue
            if line.lstrip(" ").startswith("\t"):
                raise LocalReadError("tab indentation is not allowed in risk register")
            indent = len(line) - len(line.lstrip(" "))
            if indent > block_indent:
                continue
            block_indent = None

        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "\t" in line[: len(line) - len(line.lstrip(" \t"))]:
            raise LocalReadError("tab indentation is not allowed in risk register")
        indent = len(line) - len(line.lstrip(" "))

        if sublist_indent is not None:
            if indent > sublist_indent:
                if not stripped.startswith("- "):
                    raise LocalReadError("expected list item inside multiline list")
                sub_val = _strip_yaml_comment(stripped[2:]).strip()
                _check_no_yaml_danger(sub_val)
                continue
            sublist_indent = None

        if indent == 0:
            flush_current()
            key, val = _parse_yaml_kv(stripped)
            if key != "entries":
                raise LocalReadError(f"unexpected top-level key {key!r} in risk register")
            if seen_entries_key:
                raise LocalReadError("duplicate top-level key 'entries' in risk register")
            seen_entries_key = True
            if re.fullmatch(r"\[\s*\]", val):
                in_entries = False
            elif val == "":
                in_entries = True
            else:
                raise LocalReadError("unsupported 'entries' value in risk register")
            continue

        if not in_entries:
            raise LocalReadError("unexpected content outside 'entries' list")

        if stripped == "-" or stripped.startswith("- "):
            if item_indent is None:
                item_indent = indent
            if indent != item_indent:
                raise LocalReadError("inconsistent list item indentation in risk register")
            flush_current()
            current = {}
            current_keys = set()
            rest = stripped[1:]
            if rest.strip():
                lead_spaces = len(rest) - len(rest.lstrip(" "))
                field_indent = indent + 1 + lead_spaces
                key, val = _parse_yaml_kv(rest.lstrip(" "))
                apply_field(key, val, field_indent)
            else:
                field_indent = None
            continue

        if current is None:
            raise LocalReadError("mapping line before first list item in risk register")
        if field_indent is None:
            if indent <= (item_indent if item_indent is not None else 0):
                raise LocalReadError("entry fields must be indented past list marker")
            field_indent = indent
        if indent != field_indent:
            raise LocalReadError("inconsistent field indentation in risk register entry")
        key, val = _parse_yaml_kv(stripped)
        apply_field(key, val, field_indent)

    flush_current()
    if not seen_entries_key:
        raise LocalReadError("missing required 'entries' key in risk register")

    parsed: list[dict] = []
    seen_ids: set[str] = set()
    for item in raw_entries:
        adv_id = item.get("id", "")
        review_raw = item.get("review_by", "")
        if not ADVISORY_ID.fullmatch(adv_id):
            raise LocalReadError(f"invalid or missing advisory id: {adv_id!r}")
        if adv_id.lower() in seen_ids:
            raise LocalReadError(f"duplicate advisory id in risk register: {adv_id!r}")
        seen_ids.add(adv_id.lower())
        if not ISO_DATE.fullmatch(review_raw):
            raise LocalReadError(f"invalid or missing review_by date for {adv_id}: {review_raw!r}")
        try:
            review_date = dt.date.fromisoformat(review_raw)
        except ValueError as err:
            raise LocalReadError(f"invalid calendar date for {adv_id}: {review_raw!r}") from err
        accepted_raw = item.get("accepted")
        if accepted_raw is not None:
            if not ISO_DATE.fullmatch(accepted_raw):
                raise LocalReadError(f"invalid accepted date for {adv_id}: {accepted_raw!r}")
            try:
                dt.date.fromisoformat(accepted_raw)
            except ValueError as err:
                raise LocalReadError(f"invalid accepted calendar date for {adv_id}: {accepted_raw!r}") from err
        days_left = (review_date - today).days
        owner = clean(item.get("owner", "")) if item.get("owner") else ""
        parsed.append(
            {
                "id": adv_id,
                "owner": owner,
                "review_by": review_raw,
                "days_left": days_left,
                "status": "expired" if days_left < 0 else "active",
            }
        )
    parsed.sort(key=lambda e: (e["days_left"], e["id"]))
    return {
        "status": "ok",
        "active": sum(e["status"] == "active" for e in parsed),
        "expired": sum(e["status"] == "expired" for e in parsed),
        "entries": parsed,
    }


def read_risk_register(path: Path, today: dt.date, *, confine_to: Path | None = None) -> dict:
    try:
        text = _read_regular_file(path, confine_to=confine_to)
        return parse_risk_register(text, today)
    except LocalReadError:
        return {"status": "n/a", "active": None, "expired": None, "entries": []}


def parse_security_exception(filename: str, text: str, today: dt.date) -> dict:
    """Parse the metadata table of a docs/security/exceptions/EX-NNNN-*.md file."""
    file_match = EXCEPTION_FILE.fullmatch(filename)
    if not file_match:
        raise LocalReadError(f"unexpected exception filename: {filename!r}")
    expected_id = file_match.group(1)
    if "\x00" in text:
        raise LocalReadError("exception file contains NUL byte")

    fields: dict[str, str] = {}
    in_table = False
    saw_separator = False
    for line in text.splitlines():
        stripped = line.strip()
        if not in_table:
            if re.match(r"^\|\s*Field\s*\|\s*Value\s*\|$", stripped, re.IGNORECASE):
                in_table = True
            continue
        if not stripped.startswith("|") or not stripped.endswith("|"):
            break
        parts = [p.strip() for p in stripped.strip("|").split("|")]
        if len(parts) < 2:
            raise LocalReadError(f"malformed metadata table row in {filename}")
        if not saw_separator:
            if all(re.fullmatch(r":?-{3,}:?", p) for p in parts[:2]):
                saw_separator = True
                continue
            raise LocalReadError(f"missing metadata table separator in {filename}")
        key = parts[0].strip("*_` ").lower()
        val = " | ".join(parts[1:]).strip()
        if key in fields:
            raise LocalReadError(f"duplicate metadata key {key!r} in {filename}")
        fields[key] = val

    if not in_table or not saw_separator:
        raise LocalReadError(f"missing metadata table in {filename}")
    raw_id = fields.get("id", "").strip("*_` ")
    if raw_id != expected_id:
        raise LocalReadError(f"exception ID mismatch in {filename}: {raw_id!r} != {expected_id!r}")
    raw_status = fields.get("status", "").strip("*_` ").lower()
    if raw_status not in ("active", "expired", "closed", "reverted"):
        raise LocalReadError(f"unknown exception status {raw_status!r} in {filename}")

    expires_clean = fields.get("expires", "").strip("*_` ")
    if raw_status in ("closed", "reverted"):
        date_match = re.match(r"^(?:was\s+)?(\d{4}-\d{2}-\d{2})(?:$|[\s,;(:])", expires_clean, re.IGNORECASE)
    else:
        date_match = re.match(r"^(\d{4}-\d{2}-\d{2})(?:$|[\s,;(:])", expires_clean)
    expires_str: str | None = None
    expires_date: dt.date | None = None
    if date_match:
        expires_str = date_match.group(1)
        try:
            expires_date = dt.date.fromisoformat(expires_str)
        except ValueError as err:
            raise LocalReadError(f"invalid expires date {expires_str!r} in {filename}") from err

    if raw_status in ("closed", "reverted"):
        return {"id": expected_id, "status": raw_status, "expires": expires_str, "days_left": None}
    if expires_date is None:
        raise LocalReadError(f"active exception {expected_id} has no valid leading YYYY-MM-DD expires date")
    days_left = (expires_date - today).days
    return {
        "id": expected_id,
        "status": "expired" if (raw_status == "expired" or days_left < 0) else "active",
        "expires": expires_str,
        "days_left": days_left,
    }


def read_security_exceptions(exceptions_dir: Path, today: dt.date, *, confine_to: Path | None = None) -> dict:
    try:
        dfd = _open_dir_nofollow(exceptions_dir, confine_to=confine_to)
    except LocalReadError:
        return {"status": "n/a", "active": None, "expired": None, "closed": None, "entries": []}
    try:
        names = sorted(n for n in os.listdir(dfd) if EXCEPTION_FILE.fullmatch(n))
        if len(names) > MAX_EXCEPTION_FILES:
            raise LocalReadError(f"too many exception files ({len(names)} > {MAX_EXCEPTION_FILES})")
        entries: list[dict] = []
        seen_ids: set[str] = set()
        for name in names:
            entry = parse_security_exception(name, _read_file_in_dirfd(dfd, name), today)
            if entry["id"] in seen_ids:
                raise LocalReadError(f"duplicate security exception id: {entry['id']}")
            seen_ids.add(entry["id"])
            entries.append(entry)
        entries.sort(
            key=lambda e: (e["days_left"] is None, e["days_left"] if e["days_left"] is not None else 0, e["id"])
        )
        return {
            "status": "ok",
            "active": sum(e["status"] == "active" for e in entries),
            "expired": sum(e["status"] == "expired" for e in entries),
            "closed": sum(e["status"] in ("closed", "reverted") for e in entries),
            "entries": entries,
        }
    except (OSError, LocalReadError):
        return {"status": "n/a", "active": None, "expired": None, "closed": None, "entries": []}
    finally:
        os.close(dfd)


# --- reading one repository ---------------------------------------------------------------------------------


def clean(text: object, limit: int = MAX_CHECK_LEN) -> str:
    """A name from the API made safe to print: control characters out, length capped."""
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(text)).strip()[:limit]


def version_key(tag: str):
    match = VERSION.match(tag)
    return tuple(int(g) for g in match.groups()) if match else None


def workflow_pins(text: str) -> list[str]:
    """The version comment of each GYST `uses:` line, in order; `unknown` where the comment is missing."""
    pins = []
    for line in text.splitlines():
        match = GYST_USES.match(line)
        if match:
            comment = COMMENT_VERSION.match(match["rest"])
            pins.append(comment[1] if comment else "unknown")
    return pins


def pin_status(versions: list[str], latest: str) -> str:
    if not versions:
        return "none"
    keys = [version_key(v) for v in versions]
    if any(k is None for k in keys):
        return "unknown"
    return "behind" if any(k < version_key(latest) for k in keys) else "current"


def read_workflows_content(client: Client, full: str) -> tuple[str, list[str]]:
    """Fetch `.github/workflows/*.y[a]ml` texts once per repo; returns ('ok', texts), ('none', []), or ('n/a', [])."""
    repo = quote_repo(full)
    status, listing = client.get(f"/repos/{repo}/contents/.github/workflows")
    if status == 404:
        return "none", []
    if status != 200 or not isinstance(listing, list):
        return "n/a", []
    names: list[str] = []
    for entry in listing:
        if not isinstance(entry, dict):
            return "n/a", []
        name = entry.get("name")
        if not isinstance(name, str):
            continue
        if entry.get("type") != "file" or not re.fullmatch(r"[A-Za-z0-9._-]+\.ya?ml", name):
            continue
        size = entry.get("size")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0 or size > MAX_FILE_BYTES:
            return "n/a", []
        names.append(name)
        if len(names) > MAX_REMOTE_WORKFLOWS:
            return "n/a", []
    texts: list[str] = []
    for name in names:
        status, doc = client.get(f"/repos/{repo}/contents/.github/workflows/{quote_segment(name)}")
        if status != 200 or not isinstance(doc, dict) or doc.get("encoding") != "base64":
            return "n/a", []
        raw_content = doc.get("content", "")
        if not isinstance(raw_content, str) or len(raw_content) > MAX_FILE_BYTES * 2:
            return "n/a", []
        try:
            cleaned_b64 = re.sub(r"[\r\n]", "", raw_content)
            decoded = base64.b64decode(cleaned_b64, validate=True)
        except ValueError:
            return "n/a", []
        if len(decoded) > MAX_FILE_BYTES:
            return "n/a", []
        texts.append(decoded.decode("utf-8", "replace"))
    return "ok", texts


def evaluate_gyst_pins(wf_status: str, texts: list[str], latest: str) -> dict:
    if wf_status == "none":
        return {"status": "none", "versions": [], "count": 0}
    if wf_status != "ok":
        return {"status": "n/a", "versions": [], "count": 0}
    pins: list[str] = []
    for text in texts:
        pins += workflow_pins(text)
    versions = sorted({p for p in pins if p != "unknown"}, key=version_key) + (["unknown"] if "unknown" in pins else [])
    return {"status": pin_status(pins, latest), "versions": versions, "count": len(pins)}


def evaluate_action_pins(wf_status: str, texts: list[str], canonical_pins: dict[str, dict] | None) -> dict:
    if canonical_pins is None or wf_status == "n/a":
        return {"status": "n/a", "lagging": [], "lagging_count": 0, "checked": 0}
    if wf_status == "none":
        return {"status": "none", "lagging": [], "lagging_count": 0, "checked": 0}
    checked = 0
    lagging: set[str] = set()
    for text in texts:
        try:
            uses_entries = workflow_action_uses(text, fail_on_unparseable_uses=True)
        except LocalReadError:
            return {"status": "n/a", "lagging": [], "lagging_count": 0, "checked": 0}
        for action_repo, ref, _ in uses_entries:
            info = canonical_pins.get(action_repo.lower())
            if info is None:
                continue
            checked += 1
            if ref.lower() != info["sha"]:
                lagging.add(info["action"])
    if checked == 0:
        return {"status": "none", "lagging": [], "lagging_count": 0, "checked": 0}
    if lagging:
        lagging_list = sorted(lagging)
        return {"status": "behind", "lagging": lagging_list, "lagging_count": len(lagging_list), "checked": checked}
    return {"status": "current", "lagging": [], "lagging_count": 0, "checked": checked}


def read_pins(client: Client, full: str, latest: str) -> dict:
    wf_status, texts = read_workflows_content(client, full)
    return evaluate_gyst_pins(wf_status, texts, latest)


def read_alerts(client: Client, full: str):
    """({severity: count}, truncated) or ("n/a", False). Only the severity word of each alert is looked at."""
    repo = quote_repo(full)
    counts = dict.fromkeys(SEVERITIES, 0)
    other = 0
    truncated = False
    for page in range(1, MAX_PAGES + 1):
        status, headers, body = client.get_with_headers(
            f"/repos/{repo}/dependabot/alerts?state=open&per_page=100&page={page}"
        )
        if status != 200 or not isinstance(body, list):
            return "n/a", False
        for item in body:
            advisory = item.get("security_advisory") if isinstance(item, dict) else None
            severity = advisory.get("severity") if isinstance(advisory, dict) else None
            if severity in counts:
                counts[severity] += 1
            else:
                other += 1
        fetch_next, truncated = _pagination_step(headers, len(body), page)
        if not fetch_next:
            break
    return counts | ({"other": other} if other else {}), truncated


def check_names(contexts, checks) -> list[str]:
    names = set()
    ctx_list = contexts if isinstance(contexts, list) else []
    chk_list = checks if isinstance(checks, list) else []
    for value in ctx_list + [c.get("context") for c in chk_list if isinstance(c, dict)]:
        if isinstance(value, str) and value:
            names.add(clean(value))
    return sorted(names)


def read_protection(client: Client, full: str, branch: str) -> tuple[dict, bool]:
    repo = quote_repo(full)
    encoded_branch = quote_segment(branch)
    status, body = client.get(f"/repos/{repo}/branches/{encoded_branch}/protection")
    if status == 200 and isinstance(body, dict):
        required = body.get("required_status_checks")
        if required is None:
            required = {}
        elif not isinstance(required, dict):
            return {"status": "unknown", "required_checks": []}, False
        contexts = required.get("contexts")
        checks = required.get("checks")
        if (
            contexts is not None and (not isinstance(contexts, list) or any(not isinstance(v, str) for v in contexts))
        ) or (
            checks is not None
            and (
                not isinstance(checks, list)
                or any(not isinstance(c, dict) or not isinstance(c.get("context"), str) for c in checks)
            )
        ):
            return {"status": "unknown", "required_checks": []}, False
        return {"status": "protected", "required_checks": check_names(contexts, checks)}, False
    if not (status == 404 and isinstance(body, dict) and body.get("message") == "Branch not protected"):
        return {"status": "unknown", "required_checks": []}, False
    # No classic protection; a ruleset that applies to the branch is protection too.
    rules: list[dict] = []
    truncated = False
    for page in range(1, MAX_PAGES + 1):
        status, headers, page_rules = client.get_with_headers(
            f"/repos/{repo}/rules/branches/{encoded_branch}?per_page=100&page={page}"
        )
        if status != 200 or not isinstance(page_rules, list) or any(not isinstance(r, dict) for r in page_rules):
            return {"status": "unknown", "required_checks": []}, False
        rules.extend(page_rules)
        fetch_next, truncated = _pagination_step(headers, len(page_rules), page)
        if not fetch_next:
            break
    if not rules:
        return {"status": "unknown" if truncated else "unprotected", "required_checks": []}, truncated
    names: list[str] = []
    for rule in rules:
        if rule.get("type") == "required_status_checks":
            parameters = rule.get("parameters")
            if not isinstance(parameters, dict):
                return {"status": "unknown", "required_checks": []}, False
            req_checks = parameters.get("required_status_checks")
            if not isinstance(req_checks, list) or any(
                not isinstance(c, dict) or not isinstance(c.get("context"), str) for c in req_checks
            ):
                return {"status": "unknown", "required_checks": []}, False
            names += [c["context"] for c in req_checks]
    return {"status": "ruleset", "required_checks": check_names(names, None)}, truncated


def read_ci(client: Client, full: str, branch: str) -> str:
    """The newest default-branch push: `failure` if any workflow failed, `success` if all completed green."""
    repo = quote_repo(full)
    first_query = urllib.parse.urlencode({"branch": branch, "event": "push", "per_page": 100, "page": 1})
    status, headers, body = client.get_with_headers(f"/repos/{repo}/actions/runs?{first_query}")
    if status != 200 or not isinstance(body, dict):
        return "n/a"
    raw_runs = body.get("workflow_runs")
    if not isinstance(raw_runs, list) or any(not isinstance(r, dict) for r in raw_runs):
        return "n/a"
    if not raw_runs:
        return "none"
    head_sha = raw_runs[0].get("head_sha")
    if not isinstance(head_sha, str) or not head_sha:
        return "n/a"
    fetch_next, truncated = _pagination_step(headers, len(raw_runs), 1)
    newest = [r for r in raw_runs if r.get("head_sha") == head_sha]
    if fetch_next or truncated:
        filtered_runs: list[dict] = []
        for page in range(1, MAX_PAGES + 1):
            query = urllib.parse.urlencode(
                {"branch": branch, "event": "push", "head_sha": head_sha, "per_page": 100, "page": page}
            )
            status, headers, body = client.get_with_headers(f"/repos/{repo}/actions/runs?{query}")
            if status != 200 or not isinstance(body, dict):
                return "n/a"
            page_runs = body.get("workflow_runs")
            if not isinstance(page_runs, list) or any(not isinstance(r, dict) for r in page_runs):
                return "n/a"
            filtered_runs.extend(r for r in page_runs if r.get("head_sha") == head_sha)
            fetch_next, truncated = _pagination_step(headers, len(page_runs), page)
            if not fetch_next:
                break
        newest.extend(filtered_runs)
        if not filtered_runs:
            truncated = True
    conclusions: set[str | None] = set()
    incomplete = False
    for r in newest:
        run_status = r.get("status")
        conclusion = r.get("conclusion")
        if not isinstance(run_status, str) or (conclusion is not None and not isinstance(conclusion, str)):
            return "n/a"
        conclusions.add(conclusion)
        if run_status != "completed":
            incomplete = True
    if conclusions & {"failure", "timed_out", "startup_failure", "cancelled", "action_required"}:
        return "failure"
    if truncated or not conclusions:
        return "n/a"
    if incomplete:
        return "other"
    return "success" if conclusions <= {"success", "skipped", "neutral"} else "other"


def _parse_iso_utc(raw: object) -> dt.datetime | None:
    if not isinstance(raw, str) or not raw or len(raw) > 64:
        return None
    try:
        parsed = dt.datetime.fromisoformat(raw)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(dt.UTC)


def read_stuck_runs(client: Client, full: str, now: dt.datetime, stuck_minutes: int) -> tuple[int | str, bool]:
    """Count in-progress workflow runs older than stuck_minutes; return ('n/a', False) on API or timestamp error."""
    repo = quote_repo(full)
    now_utc = now.replace(tzinfo=dt.UTC) if now.tzinfo is None else now.astimezone(dt.UTC)
    threshold = dt.timedelta(minutes=stuck_minutes)
    stuck = 0
    truncated = False
    for page in range(1, MAX_PAGES + 1):
        query = urllib.parse.urlencode({"status": "in_progress", "per_page": 100, "page": page})
        status, headers, body = client.get_with_headers(f"/repos/{repo}/actions/runs?{query}")
        if status != 200 or not isinstance(body, dict):
            return "n/a", False
        raw_runs = body.get("workflow_runs")
        if not isinstance(raw_runs, list) or any(not isinstance(r, dict) for r in raw_runs):
            return "n/a", False
        for item in raw_runs:
            run_status = item.get("status")
            if not isinstance(run_status, str):
                return "n/a", False
            if run_status != "in_progress":
                continue
            started_raw = item.get("run_started_at")
            if started_raw is None:
                started_raw = item.get("created_at")
            started_at = _parse_iso_utc(started_raw)
            if started_at is None:
                return "n/a", False
            if (now_utc - started_at) > threshold:
                stuck += 1
        fetch_next, truncated = _pagination_step(headers, len(raw_runs), page)
        if not fetch_next:
            break
    return stuck, truncated


def read_repo(
    client: Client,
    full: str,
    branch: str,
    latest: str,
    *,
    now: dt.datetime,
    stuck_minutes: int = DEFAULT_STUCK_MINUTES,
    canonical_pins: dict[str, dict] | None = None,
) -> dict:
    alerts, alerts_truncated = read_alerts(client, full)
    protection, protection_truncated = read_protection(client, full, branch)
    wf_status, wf_texts = read_workflows_content(client, full)
    stuck_runs, stuck_runs_truncated = read_stuck_runs(client, full, now, stuck_minutes)
    entry = {
        "repo": full,
        "default_branch": branch,
        "pins": evaluate_gyst_pins(wf_status, wf_texts, latest),
        "action_pins": evaluate_action_pins(wf_status, wf_texts, canonical_pins),
        "alerts": alerts,
        "protection": protection,
        "ci": read_ci(client, full, branch),
        "stuck_runs": stuck_runs,
    }
    if alerts_truncated:
        entry["alerts_truncated"] = True
    if protection_truncated:
        entry["protection_truncated"] = True
    if stuck_runs_truncated:
        entry["stuck_runs_truncated"] = True
    return entry


# --- the fleet -----------------------------------------------------------------------------------------------


def latest_tag(client: Client) -> str:
    repo = quote_repo(SHARED_REPO)
    status, body = client.get(f"/repos/{repo}/releases/latest")
    if (
        status == 200
        and isinstance(body, dict)
        and isinstance(body.get("tag_name"), str)
        and version_key(body["tag_name"])
    ):
        return body["tag_name"]
    status, body = client.get(f"/repos/{repo}/tags?per_page=100")
    tags = (
        [t["name"] for t in body if isinstance(t, dict) and isinstance(t.get("name"), str) and version_key(t["name"])]
        if status == 200 and isinstance(body, list)
        else []
    )
    if not tags:
        raise Stop(f"cannot find the latest tag of {SHARED_REPO}; no report was written", 1)
    return max(tags, key=version_key)


def owner_type(client: Client, owner: str) -> str:
    """Return 'User' or 'Organization' for a GitHub login, or stop if it cannot be determined."""
    status, body = client.get(f"/users/{quote_segment(owner)}")
    if status != 200 or not isinstance(body, dict):
        raise Stop(f"cannot determine owner type for {clean(owner)} (HTTP {status}); no report was written", 1)
    kind = body.get("type")
    if kind in ("User", "Organization"):
        return kind
    raise Stop(f"unsupported owner type {clean(kind)!r} for {clean(owner)}; no report was written", 1)


def list_repos(client: Client, owner: str) -> tuple[list[tuple[str, str]], bool, int]:
    kind = owner_type(client, owner)
    encoded_owner = quote_segment(owner)
    if kind == "Organization":
        base_path = f"/orgs/{encoded_owner}/repos?type=all&per_page=100"
    else:
        base_path = f"/users/{encoded_owner}/repos?type=owner&per_page=100"
    found: list[tuple[str, str]] = []
    truncated = False
    skipped = 0
    for page in range(1, MAX_PAGES + 1):
        status, headers, body = client.get_with_headers(f"{base_path}&page={page}")
        if status != 200 or not isinstance(body, list):
            raise Stop(f"cannot list the repositories of {clean(owner)} (HTTP {status}); no report was written", 1)
        for item in body:
            if not isinstance(item, dict):
                skipped += 1
                continue
            archived = item.get("archived")
            fork = item.get("fork")
            if not isinstance(archived, bool) or not isinstance(fork, bool):
                skipped += 1
                continue
            if archived or fork:
                continue
            name = item.get("name")
            branch = item.get("default_branch")
            if (
                isinstance(name, str)
                and isinstance(branch, str)
                and NAME.match(name)
                and BRANCH.match(branch)
                and ".." not in branch
                and "//" not in branch
                and not branch.endswith("/")
            ):
                found.append((f"{owner}/{name}", branch))
            else:
                skipped += 1
        fetch_next, truncated = _pagination_step(headers, len(body), page)
        if not fetch_next:
            break
    return sorted(found), truncated, skipped


def _sum_readable_alerts(repos: list[dict]) -> dict[str, int]:
    counts = dict.fromkeys(SEVERITIES, 0)
    other = 0
    for r in repos:
        if isinstance(r["alerts"], dict):
            for severity in SEVERITIES:
                counts[severity] += r["alerts"][severity]
            other += r["alerts"].get("other", 0)
    if other:
        counts["other"] = other
    return counts


def read_action_releases(client: Client, canonical_pins: dict[str, dict] | None) -> dict:
    """Check upstream GitHub latest release tags for GYST's canonical pinned actions, degrading to n/a on error."""
    if canonical_pins is None:
        return {
            "status": "n/a",
            "behind": None,
            "unreadable": None,
            "truncated": False,
            "rate_limited": False,
            "request_capped": False,
            "actions": [],
        }
    primary_lower = PRIMARY_ACTION.lower()
    ordered_keys = sorted(canonical_pins, key=lambda k: (0 if k == primary_lower else 1, k))
    truncated = len(ordered_keys) > MAX_UPSTREAM_ACTIONS
    ordered_keys = ordered_keys[:MAX_UPSTREAM_ACTIONS]

    actions: list[dict] = []
    rate_limited = False
    request_capped = False
    for key in ordered_keys:
        info = canonical_pins[key]
        action = info["action"]
        pinned = info["version"] if isinstance(info.get("version"), str) and info["version"] else "unknown"
        if rate_limited or request_capped:
            actions.append({"action": action, "pinned": pinned, "latest": "n/a", "status": "n/a"})
            continue
        try:
            status, body = client.get(f"/repos/{quote_repo(action)}/releases/latest")
        except RateLimitStop:
            rate_limited = True
            actions.append({"action": action, "pinned": pinned, "latest": "n/a", "status": "n/a"})
            continue
        except Stop:
            request_capped = True
            actions.append({"action": action, "pinned": pinned, "latest": "n/a", "status": "n/a"})
            continue
        if (
            status == 200
            and isinstance(body, dict)
            and isinstance(body.get("tag_name"), str)
            and TAG_NAME.fullmatch(body["tag_name"])
        ):
            latest = body["tag_name"]
            p_key = version_key(pinned)
            l_key = version_key(latest)
            if p_key is not None and l_key is not None:
                rel_status = "behind" if p_key < l_key else "current"
            else:
                rel_status = "unknown"
            actions.append({"action": action, "pinned": pinned, "latest": latest, "status": rel_status})
        else:
            actions.append({"action": action, "pinned": pinned, "latest": "n/a", "status": "n/a"})

    unreadable = sum(a["status"] == "n/a" for a in actions)
    unknown = sum(a["status"] == "unknown" for a in actions)
    behind = (
        None
        if (unreadable or unknown or truncated or request_capped)
        else sum(a["status"] == "behind" for a in actions)
    )
    if actions and unreadable == len(actions):
        overall = "n/a"
    elif unreadable:
        overall = "partial"
    else:
        overall = "ok"
    return {
        "status": overall,
        "behind": behind,
        "unreadable": unreadable,
        "truncated": truncated,
        "rate_limited": rate_limited,
        "request_capped": request_capped,
        "actions": actions,
    }


def totals(repos: list[dict], *, repos_truncated: bool = False, skipped_repos: int = 0) -> dict:
    pins_unreadable = sum(r["pins"]["status"] == "n/a" for r in repos)
    action_pins_unreadable = sum(r["action_pins"]["status"] == "n/a" for r in repos)
    alerts_unreadable = sum(not isinstance(r["alerts"], dict) for r in repos)
    protection_unreadable = sum(r["protection"]["status"] in ("unknown", "n/a") for r in repos)
    ci_unreadable = sum(r["ci"] == "n/a" for r in repos)
    stuck_unreadable = sum(not isinstance(r["stuck_runs"], int) or isinstance(r["stuck_runs"], bool) for r in repos)
    alerts_truncated = sum(bool(r.get("alerts_truncated")) for r in repos)
    protection_truncated = sum(bool(r.get("protection_truncated")) for r in repos)
    stuck_truncated = sum(bool(r.get("stuck_runs_truncated")) for r in repos)
    incomplete = skipped_repos > 0

    return {
        "repos": len(repos),
        "repos_truncated": repos_truncated,
        "skipped_repos": skipped_repos,
        "pins_behind": None if (pins_unreadable or incomplete) else sum(r["pins"]["status"] == "behind" for r in repos),
        "action_pins_behind": None
        if (action_pins_unreadable or incomplete)
        else sum(r["action_pins"]["status"] == "behind" for r in repos),
        "unprotected": None
        if (protection_unreadable or incomplete)
        else sum(r["protection"]["status"] == "unprotected" for r in repos),
        "ci_red": None if (ci_unreadable or incomplete) else sum(r["ci"] == "failure" for r in repos),
        "stuck_runs": None if (stuck_unreadable or incomplete) else sum(r["stuck_runs"] for r in repos),
        "alerts": None if (alerts_unreadable or incomplete) else _sum_readable_alerts(repos),
        "alerts_truncated": alerts_truncated,
        "protection_truncated": protection_truncated,
        "stuck_runs_truncated": stuck_truncated,
        "unreadable": {
            "pins": pins_unreadable,
            "action_pins": action_pins_unreadable,
            "alerts": alerts_unreadable,
            "protection": protection_unreadable,
            "ci": ci_unreadable,
            "stuck_runs": stuck_unreadable,
        },
    }


def cell(text: object) -> str:
    return clean(text).replace("\\", "\\\\").replace("|", "\\|").replace("`", "'")


def _format_action_pin_cell(action_pins: dict) -> str:
    status = action_pins["status"]
    if status != "behind":
        return status
    lagging = action_pins.get("lagging") or []
    shown = lagging[:MAX_LAGGING_DISPLAY]
    extra = len(lagging) - len(shown)
    names = ", ".join(shown) + (f", +{extra} more" if extra > 0 else "")
    count = action_pins.get("lagging_count", len(lagging))
    return f"behind ({count}: {names})" if names else f"behind ({count})"


def render(report: dict) -> str:
    t = report["totals"]
    repos = report["repos"]
    n = t["repos"]
    unreadable = t["unreadable"]
    u_pins = unreadable["pins"]
    u_action_pins = unreadable["action_pins"]
    u_prot = unreadable["protection"]
    u_ci = unreadable["ci"]
    u_alerts = unreadable["alerts"]
    u_stuck = unreadable["stuck_runs"]
    t_alerts = t["alerts_truncated"]
    t_prot = t["protection_truncated"]
    t_stuck = t["stuck_runs_truncated"]
    skipped = t["skipped_repos"]
    stuck_minutes = report.get("stuck_minutes", DEFAULT_STUCK_MINUTES)

    if n == 0 and skipped:
        pins_summary = f"pins unavailable (0 readable, {skipped} skipped)"
    elif n > 0 and u_pins == n:
        skip_note = f"; {skipped} skipped" if skipped else ""
        pins_summary = f"pins unreadable for all {n}{skip_note}"
    elif u_pins > 0 or skipped:
        known_behind = sum(r["pins"]["status"] == "behind" for r in repos)
        pin_notes = []
        if u_pins:
            pin_notes.append(f"pins unreadable for {u_pins} of {n}")
        if skipped:
            pin_notes.append(f"{skipped} skipped")
        pins_summary = f"{known_behind} of {n - u_pins} readable behind on pins ({'; '.join(pin_notes)})"
    else:
        known_behind = sum(r["pins"]["status"] == "behind" for r in repos)
        pins_summary = f"{known_behind} behind on pins"

    if n == 0 and skipped:
        action_pins_summary = f"local action pins unavailable (0 readable, {skipped} skipped)"
    elif n > 0 and u_action_pins == n:
        skip_note = f"; {skipped} skipped" if skipped else ""
        action_pins_summary = f"local action pins unreadable for all {n}{skip_note}"
    elif u_action_pins > 0 or skipped:
        known_ap_behind = sum(r["action_pins"]["status"] == "behind" for r in repos)
        ap_notes = []
        if u_action_pins:
            ap_notes.append(f"action pins unreadable for {u_action_pins} of {n}")
        if skipped:
            ap_notes.append(f"{skipped} skipped")
        action_pins_summary = (
            f"{known_ap_behind} of {n - u_action_pins} readable behind on local action pins ({'; '.join(ap_notes)})"
        )
    else:
        known_ap_behind = sum(r["action_pins"]["status"] == "behind" for r in repos)
        action_pins_summary = f"{known_ap_behind} behind on local action pins"

    if n == 0 and skipped:
        prot_summary = f"default branch protection unavailable (0 readable, {skipped} skipped)"
    elif n > 0 and u_prot == n:
        skip_note = f"; {skipped} skipped" if skipped else ""
        prot_summary = f"default branch protection unreadable for all {n}{skip_note}"
    elif u_prot > 0 or skipped:
        known_unprot = sum(r["protection"]["status"] == "unprotected" for r in repos)
        prot_notes = []
        if u_prot:
            prot_notes.append(f"protection unreadable for {u_prot} of {n}")
        if t_prot:
            prot_notes.append(f"rulesets truncated for {t_prot} of {n}")
        if skipped:
            prot_notes.append(f"{skipped} skipped")
        prot_summary = (
            f"{known_unprot} of {n - u_prot} readable with an unprotected default branch ({'; '.join(prot_notes)})"
        )
    else:
        known_unprot = sum(r["protection"]["status"] == "unprotected" for r in repos)
        prot_note = f" (rulesets truncated for {t_prot} of {n})" if t_prot else ""
        prot_summary = f"{known_unprot} with an unprotected default branch{prot_note}"

    if n == 0 and skipped:
        ci_summary = f"newest push unavailable (0 readable, {skipped} skipped)"
    elif n > 0 and u_ci == n:
        skip_note = f"; {skipped} skipped" if skipped else ""
        ci_summary = f"newest push unreadable for all {n}{skip_note}"
    elif u_ci > 0 or skipped:
        known_red = sum(r["ci"] == "failure" for r in repos)
        ci_notes = []
        if u_ci:
            ci_notes.append(f"newest push unreadable for {u_ci} of {n}")
        if skipped:
            ci_notes.append(f"{skipped} skipped")
        ci_summary = f"{known_red} of {n - u_ci} readable with a red default branch ({'; '.join(ci_notes)})"
    else:
        known_red = sum(r["ci"] == "failure" for r in repos)
        ci_summary = f"{known_red} with a red default branch"

    if n == 0 and skipped:
        stuck_summary = f"stuck runs (>{stuck_minutes}m) unavailable (0 readable, {skipped} skipped)"
    elif n > 0 and u_stuck == n:
        skip_note = f"; {skipped} skipped" if skipped else ""
        stuck_summary = f"stuck runs (>{stuck_minutes}m) unreadable for all {n}{skip_note}"
    else:
        known_stuck = sum(
            r["stuck_runs"] for r in repos if isinstance(r["stuck_runs"], int) and not isinstance(r["stuck_runs"], bool)
        )
        stuck_notes = []
        if u_stuck:
            stuck_notes.append(f"stuck runs unreadable for {u_stuck} of {n}")
        if t_stuck:
            stuck_notes.append(f"truncated for {t_stuck} of {n}")
        if skipped:
            stuck_notes.append(f"{skipped} skipped")
        stuck_note = f" ({'; '.join(stuck_notes)})" if stuck_notes else ""
        if u_stuck or skipped:
            stuck_summary = f"{known_stuck} stuck runs (>{stuck_minutes}m) across {n - u_stuck} readable{stuck_note}"
        elif t_stuck:
            stuck_summary = f"at least {known_stuck} stuck runs (>{stuck_minutes}m){stuck_note}"
        else:
            stuck_summary = f"{known_stuck} stuck runs (>{stuck_minutes}m)"

    if n == 0 and skipped:
        alerts_summary = f"open alerts unavailable (0 readable, {skipped} skipped)"
    elif n > 0 and u_alerts == n:
        skip_note = f"; {skipped} skipped" if skipped else ""
        alerts_summary = f"open alerts unreadable for all {n}{skip_note}"
    else:
        alert_counts = t["alerts"] if t["alerts"] is not None else _sum_readable_alerts(repos)
        parts = [f"{alert_counts[s]} {s}" for s in SEVERITIES]
        if alert_counts.get("other"):
            parts.append(f"{alert_counts['other']} other")
        counts_str = ", ".join(parts)
        notes = []
        if u_alerts:
            notes.append(f"alerts not readable for {u_alerts} of {n}")
        if t_alerts:
            notes.append(f"truncated for {t_alerts} of {n}")
        if skipped:
            notes.append(f"{skipped} skipped")
        note_str = f" ({'; '.join(notes)})" if notes else ""
        if u_alerts or skipped:
            alerts_summary = f"open alerts across {n - u_alerts} readable: {counts_str}{note_str}"
        elif t_alerts:
            alerts_summary = f"open alerts at least {counts_str}{note_str}"
        else:
            alerts_summary = f"open alerts {counts_str}"

    lines = [
        "### Fleet status",
        "",
        f"Owners: {', '.join(cell(o) for o in report['owners'])}. Latest GYST release: {cell(report['latest'])}. "
        f"Generated {report['generated_at']}. "
        "`n/a` (and `unknown` for branch protection) means the token could not read it.",
        "",
    ]
    if t["repos_truncated"]:
        truncated_owners = report.get("truncated_owners") or []
        who = f" for {', '.join(cell(o) for o in truncated_owners)}" if truncated_owners else ""
        lines += [
            f"WARNING: Repository listing was truncated{who}; totals cover only the {n} listed repositories.",
            "",
        ]
    if skipped:
        lines += [
            f"WARNING: {skipped} repository entries were skipped due to invalid or missing metadata; "
            f"totals cover only the {n} listed repositories.",
            "",
        ]
    listing_notes = []
    if t["repos_truncated"]:
        listing_notes.append("truncated listing")
    if skipped:
        listing_notes.append(f"{skipped} skipped")
    listing_note = f" ({'; '.join(listing_notes)})" if listing_notes else ""
    header = (
        "| Repo | GYST pins | Action pins | Alerts (C/H/M/L) | Default branch | "
        f"Required checks | Newest push | Stuck (>{stuck_minutes}m) |"
    )
    lines += [
        f"{n} repositories{listing_note}: {pins_summary}, {prot_summary}, {ci_summary}; {alerts_summary}.",
        f"Fleet hygiene: {action_pins_summary}; {stuck_summary}.",
        "",
        header,
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in repos:
        pins = r["pins"]
        pin_cell = pins["status"] + (f" ({', '.join(pins['versions'])})" if pins["versions"] else "")
        action_pin_cell = _format_action_pin_cell(r["action_pins"])
        alerts = r["alerts"]
        if alerts == "n/a":
            alert_cell = "n/a"
        else:
            other_note = f" (+{alerts['other']} other)" if alerts.get("other") else ""
            trunc_note = " (truncated)" if r.get("alerts_truncated") else ""
            alert_cell = "/".join(str(alerts[s]) for s in SEVERITIES) + other_note + trunc_note
        prot_status = r["protection"]["status"] + (" (truncated)" if r.get("protection_truncated") else "")
        checks = r["protection"]["required_checks"]
        stuck = r["stuck_runs"]
        stuck_cell = "n/a" if stuck == "n/a" else f"{stuck}" + (" (truncated)" if r.get("stuck_runs_truncated") else "")
        lines.append(
            f"| {cell(r['repo'])} | {cell(pin_cell)} | {cell(action_pin_cell)} | {alert_cell} | "
            f"{cell(prot_status)} | {cell(', '.join(checks)) if checks else '-'} | {cell(r['ci'])} | {stuck_cell} |"
        )

    # Time-boxed exceptions and risk register
    exceptions = report.get("exceptions") or {}
    rr = exceptions.get("risk_register") or {"status": "n/a", "entries": []}
    se = exceptions.get("security_exceptions") or {"status": "n/a", "entries": []}
    lines += ["", "#### Time-boxed exceptions and risk register", ""]
    if rr.get("status") != "ok":
        lines.append("- Risk register (`baseline/risk-register.yaml`): n/a (unreadable or invalid).")
    else:
        lines.append(
            f"- Risk register (`baseline/risk-register.yaml`): {rr['active']} active, {rr['expired']} expired."
        )
        for item in rr.get("entries") or []:
            days = item["days_left"]
            if days < 0:
                countdown = f"expired by {abs(days)}d"
            elif days == 0:
                countdown = "due today"
            else:
                countdown = f"{days}d left"
            owner_part = f", owner `{cell(item['owner'])}`" if item.get("owner") else ""
            lines.append(
                f"  - `{cell(item['id'])}`: {cell(item['status'])}, review by {cell(item['review_by'])} "
                f"({countdown}{owner_part})"
            )
    if se.get("status") != "ok":
        lines.append("- Security exceptions (`docs/security/exceptions/`): n/a (unreadable or invalid).")
    else:
        lines.append(
            f"- Security exceptions (`docs/security/exceptions/`): {se['active']} active, "
            f"{se['expired']} expired, {se['closed']} closed."
        )
        for item in se.get("entries") or []:
            if item["status"] in ("closed", "reverted"):
                exp_note = f" (original expiry {cell(item['expires'])})" if item.get("expires") else ""
                lines.append(f"  - `{cell(item['id'])}`: {cell(item['status'])}{exp_note}")
            else:
                days = item["days_left"]
                if days < 0:
                    countdown = f"expired by {abs(days)}d"
                elif item["status"] == "expired":
                    countdown = f"marked expired ({days}d before listed date)"
                elif days == 0:
                    countdown = "due today"
                else:
                    countdown = f"{days}d left"
                lines.append(
                    f"  - `{cell(item['id'])}`: {cell(item['status'])}, expires {cell(item['expires'])} ({countdown})"
                )

    # Pinned action releases
    ar = report.get("action_releases") or {"status": "n/a", "actions": []}
    lines += ["", "#### Pinned action releases", ""]
    if ar.get("status") == "skipped":
        lines.append("Skipped by `--skip-action-releases`.")
    elif ar.get("status") == "n/a" and not ar.get("actions"):
        lines.append("Pinned action releases: n/a (canonical action pins unavailable).")
    else:
        items = ar.get("actions") or []
        behind_items = [a for a in items if a["status"] == "behind"]
        current_count = sum(a["status"] == "current" for a in items)
        unknown_count = sum(a["status"] == "unknown" for a in items)
        na_count = sum(a["status"] == "n/a" for a in items)
        rel_notes = []
        if ar.get("rate_limited"):
            rel_notes.append("rate-limited; remaining actions marked n/a")
        if ar.get("request_capped"):
            rel_notes.append("request cap reached; remaining actions marked n/a")
        if ar.get("truncated"):
            rel_notes.append(f"truncated to {len(items)} actions")
        rel_note = f" ({'; '.join(rel_notes)})" if rel_notes else ""
        lines.append(
            f"Tracked {len(items)} pinned actions: {len(behind_items)} behind, {current_count} current, "
            f"{unknown_count} unknown, {na_count} n/a{rel_note}."
        )
        shown_actions: list[dict] = []
        for item in items:
            if item["action"].lower() == PRIMARY_ACTION.lower() or item["status"] == "behind":
                shown_actions.append(item)
        for item in shown_actions:
            lines.append(
                f"- `{cell(item['action'])}`: pinned `{cell(item['pinned'])}`, "
                f"latest `{cell(item['latest'])}` ({cell(item['status'])})"
            )

    return "\n".join(lines) + "\n"


def run(
    client: Client,
    owners: list[str],
    now: dt.datetime,
    *,
    stuck_minutes: int = DEFAULT_STUCK_MINUTES,
    workflows_dir: Path | None = None,
    risk_register_path: Path | None = None,
    exceptions_dir: Path | None = None,
    check_action_releases: bool = True,
) -> dict:
    now_utc = now.replace(tzinfo=dt.UTC) if now.tzinfo is None else now.astimezone(dt.UTC)
    deduped: list[str] = []
    seen_owners: set[str] = set()
    for owner in owners:
        key = owner.lower()
        if key not in seen_owners:
            seen_owners.add(key)
            deduped.append(owner)
    latest = latest_tag(client)

    wf_dir = DEFAULT_WORKFLOWS_DIR if workflows_dir is None else workflows_dir
    wf_confine = REPO_ROOT if workflows_dir is None else None
    try:
        canonical_pins: dict[str, dict] | None = load_canonical_action_pins(wf_dir, confine_to=wf_confine)
    except LocalReadError:
        canonical_pins = None

    rr_path = DEFAULT_RISK_REGISTER if risk_register_path is None else risk_register_path
    rr_confine = REPO_ROOT if risk_register_path is None else None
    risk_register = read_risk_register(rr_path, now_utc.date(), confine_to=rr_confine)

    exc_dir = DEFAULT_EXCEPTIONS_DIR if exceptions_dir is None else exceptions_dir
    exc_confine = REPO_ROOT if exceptions_dir is None else None
    security_exceptions = read_security_exceptions(exc_dir, now_utc.date(), confine_to=exc_confine)

    repos: list[dict] = []
    truncated_owners: list[str] = []
    skipped_repos = 0
    for owner in deduped:
        owner_repos, owner_truncated, owner_skipped = list_repos(client, owner)
        if owner_truncated:
            truncated_owners.append(owner)
        skipped_repos += owner_skipped
        repos.extend(
            read_repo(
                client,
                full,
                branch,
                latest,
                now=now_utc,
                stuck_minutes=stuck_minutes,
                canonical_pins=canonical_pins,
            )
            for full, branch in owner_repos
        )
    if check_action_releases:
        action_releases = read_action_releases(client, canonical_pins)
    else:
        action_releases = {
            "status": "skipped",
            "behind": None,
            "unreadable": None,
            "truncated": False,
            "rate_limited": False,
            "request_capped": False,
            "actions": [],
        }

    repos_truncated = bool(truncated_owners)
    summary_totals = totals(repos, repos_truncated=repos_truncated, skipped_repos=skipped_repos)
    report: dict = {
        "generated_at": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "latest": latest,
        "owners": deduped,
        "stuck_minutes": stuck_minutes,
        "truncated": bool(
            repos_truncated
            or summary_totals["alerts_truncated"]
            or summary_totals["protection_truncated"]
            or summary_totals["stuck_runs_truncated"]
            or action_releases["truncated"]
            or action_releases["request_capped"]
            or skipped_repos
        ),
        "totals": summary_totals,
        "repos": repos,
        "exceptions": {
            "risk_register": risk_register,
            "security_exceptions": security_exceptions,
        },
        "action_releases": action_releases,
    }
    if truncated_owners:
        report["truncated_owners"] = truncated_owners
    return report


def _stage_atomic(path: str, data: str, mode: int | None = None) -> str:
    if os.path.islink(path):
        raise OSError(f"refusing to write to symlink: {path}")
    if os.path.lexists(path):
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"refusing to write to non-regular file: {path}")
    parent = os.path.dirname(os.path.abspath(path))
    tmp_path = ""
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=parent, prefix=".fleet_status.", delete=False
        ) as handle:
            tmp_path = handle.name
            if mode is not None:
                os.fchmod(handle.fileno(), mode)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        return tmp_path
    except Exception:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        raise


def _backup_existing(path: str) -> tuple[str | None, int | None]:
    if not os.path.lexists(path):
        return None, None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"refusing to back up non-regular file: {path}")
        if st.st_size > MAX_RESPONSE_BYTES:
            raise OSError(f"existing file exceeds backup size limit: {path}")
        orig_mode = stat.S_IMODE(st.st_mode)
        parent = os.path.dirname(os.path.abspath(path))
        backup_path = ""
        try:
            with (
                os.fdopen(fd, "rb") as src,
                tempfile.NamedTemporaryFile(dir=parent, prefix=".fleet_status.bak.", delete=False) as dst,
            ):
                fd = -1
                backup_path = dst.name
                os.fchmod(dst.fileno(), orig_mode)
                copied = 0
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    copied += len(chunk)
                    if copied > MAX_RESPONSE_BYTES:
                        raise OSError(f"existing file exceeded backup size limit while reading: {path}")
                    dst.write(chunk)
                dst.flush()
                os.fsync(dst.fileno())
            return backup_path, orig_mode
        except Exception:
            if backup_path:
                try:
                    os.unlink(backup_path)
                except OSError:
                    pass
            raise
    finally:
        if fd >= 0:
            os.close(fd)


def write_outputs_atomic(outputs: list[tuple[str, str]]) -> None:
    """Stage and fsync all target files, back up existing targets, then commit via os.replace with rollback."""
    staged: list[tuple[str, str, str | None]] = []
    committed: list[tuple[str, str | None]] = []
    try:
        for path, data in outputs:
            backup_path, orig_mode = _backup_existing(path)
            try:
                tmp_path = _stage_atomic(path, data, mode=orig_mode)
            except Exception:
                if backup_path:
                    try:
                        os.unlink(backup_path)
                    except OSError:
                        pass
                raise
            staged.append((tmp_path, path, backup_path))
        while staged:
            tmp_path, path, backup_path = staged.pop(0)
            try:
                os.replace(tmp_path, path)
            except Exception:
                staged.insert(0, (tmp_path, path, backup_path))
                for committed_path, committed_backup in reversed(committed):
                    try:
                        if committed_backup is not None:
                            os.replace(committed_backup, committed_path)
                        else:
                            os.unlink(committed_path)
                    except OSError:
                        pass
                committed.clear()
                raise
            committed.append((path, backup_path))
    finally:
        for tmp_path, _, backup_path in staged:
            for p in (tmp_path, backup_path):
                if p:
                    try:
                        os.unlink(p)
                    except OSError:
                        pass
        for _, backup_path in committed:
            if backup_path:
                try:
                    os.unlink(backup_path)
                except OSError:
                    pass


def main(
    argv: list[str] | None = None,
    transport: Transport = urllib_transport,
    sleep: Callable[[float], None] = time.sleep,
    environ: dict | None = None,
    now: dt.datetime | None = None,
) -> int:
    parser = argparse.ArgumentParser(
        description="Fleet status: pins, action pin lag, alert counts, protection, CI, stuck runs, and exceptions."
    )
    parser.add_argument(
        "--owner", action="append", help="user or organization to report on (repeatable; default ChiefGyk3D)"
    )
    parser.add_argument("--json", dest="json_path", help="write the JSON report here")
    parser.add_argument("--markdown", help="write the markdown table here (default: standard output)")
    parser.add_argument("--max-requests", type=int, default=MAX_REQUESTS)
    parser.add_argument(
        "--stuck-minutes",
        type=int,
        default=DEFAULT_STUCK_MINUTES,
        help=f"flag in-progress runs older than this many minutes (default {DEFAULT_STUCK_MINUTES})",
    )
    parser.add_argument("--workflows-dir", type=Path, help="local GYST .github/workflows directory for canonical pins")
    parser.add_argument("--risk-register", type=Path, help="local baseline/risk-register.yaml path")
    parser.add_argument("--exceptions-dir", type=Path, help="local docs/security/exceptions directory")
    parser.add_argument(
        "--skip-action-releases",
        action="store_true",
        help="skip checking upstream GitHub latest release tags for GYST's pinned actions",
    )
    args = parser.parse_args(argv)
    owners = args.owner or ["ChiefGyk3D"]
    if not all(NAME.match(o) for o in owners) or args.max_requests < 1:
        print("fleet_status: an owner must be a GitHub login; --max-requests must be positive", file=sys.stderr)
        return 1
    if args.stuck_minutes < 1 or args.stuck_minutes > MAX_STUCK_MINUTES:
        print(
            f"fleet_status: --stuck-minutes must be between 1 and {MAX_STUCK_MINUTES}",
            file=sys.stderr,
        )
        return 1
    env = os.environ if environ is None else environ
    token = env.get("GITHUB_TOKEN") or env.get("GH_TOKEN") or ""
    if not token:
        print(
            "fleet_status: no GITHUB_TOKEN or GH_TOKEN; unauthenticated reads allow 60 requests an hour",
            file=sys.stderr,
        )
    client = Client(transport, token, sleep, args.max_requests)
    try:
        report = run(
            client,
            owners,
            now or dt.datetime.now(dt.UTC),
            stuck_minutes=args.stuck_minutes,
            workflows_dir=args.workflows_dir,
            risk_register_path=args.risk_register,
            exceptions_dir=args.exceptions_dir,
            check_action_releases=not args.skip_action_releases,
        )
    except Stop as stop:
        print(f"fleet_status: {stop}", file=sys.stderr)
        return stop.code
    table = render(report)
    file_outputs: list[tuple[str, str]] = []
    if args.markdown:
        file_outputs.append((args.markdown, table))
    if args.json_path:
        file_outputs.append((args.json_path, json.dumps(report, indent=2, sort_keys=True) + "\n"))
    try:
        if file_outputs:
            write_outputs_atomic(file_outputs)
    except OSError as err:
        print(f"fleet_status: cannot write report: {err}", file=sys.stderr)
        return 1
    if not args.markdown:
        sys.stdout.write(table)
    return 0


if __name__ == "__main__":
    sys.exit(main())
