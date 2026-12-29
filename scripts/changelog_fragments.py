#!/usr/bin/env python3
"""Validate, check on pull requests, assemble, and release changelog fragments.

Standard library only (Python 3.12+ recommended). Designed for repositories that
keep one changelog fragment per change under `changelog.d/` and wire
`fragment-check-command` in `python-ci.yml` or `bash-ci.yml`.

Subcommands:
    validate (alias: verify)   Validate every fragment file in `--dir`.
    check-pr                   Check git diff between `--base` and `--head`
                               (or `BASE` / `HEAD` environment variables),
                               validate fragments, and require a fragment when
                               non-exempt files changed.
    assemble                   Validate all fragments and print the assembled
                               release notes to stdout without modifying files.
    release                    Validate all fragments, atomically prepend the
                               assembled release section into `CHANGELOG.md`,
                               and remove consumed fragments (supports `--dry-run`).

Exit codes:
    0   Success (all checks passed, assembled notes printed, or release applied).
    1   Validation or policy check failure (invalid fragment, missing fragment
        on a non-exempt pull request, empty fragment directory on assemble or
        release, or duplicate version heading in `CHANGELOG.md`).
    2   Usage, configuration, git, or runtime I/O error.
"""

from __future__ import annotations

import argparse
import errno
import fcntl
import hashlib
import json
import os
import re
import secrets
import selectors
import shutil
import stat
import subprocess
import sys
import time
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_ERROR = 2

CATEGORIES: tuple[str, ...] = (
    "Breaking",
    "Security",
    "Added",
    "Changed",
    "Deprecated",
    "Removed",
    "Fixed",
)
CATEGORY_SET: frozenset[str] = frozenset(CATEGORIES)
IGNORED_FILES: frozenset[str] = frozenset({"README.md", "TEMPLATE.md", ".gitkeep"})

DEFAULT_DIR = "changelog.d"
DEFAULT_CHANGELOG = "CHANGELOG.md"
DEFAULT_SKIP_PATHS: tuple[str, ...] = ("*.md", "docs/**/*.md")

MAX_FRAGMENT_BYTES = 64 * 1024
MAX_CHANGELOG_BYTES = 10 * 1024 * 1024
MAX_FRAGMENTS = 500
MAX_LINES_PER_FRAGMENT = 500
MAX_BULLETS_PER_FRAGMENT = 100
MAX_PATH_LEN = 512
MAX_GIT_OUTPUT_BYTES = 4 * 1024 * 1024
MAX_CHANGED_FILES = 10_000
MAX_SKIP_PATTERNS = 100
MAX_PATTERN_LEN = 256
MAX_LABELS = 100
MAX_LABEL_LEN = 100
GIT_TIMEOUT_SECONDS = 30

SAFE_PATH_ENV = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
GIT_SAFE_OPTIONS: tuple[str, ...] = (
    "core.hooksPath=/dev/null",
    "core.fsmonitor=false",
    "protocol.ext.allow=never",
    "diff.renames=false",
)

FRAGMENT_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.md$", re.ASCII)
HEADING_RE = re.compile(r"^### ([A-Za-z]+)$", re.ASCII)
GIT_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,255}$", re.ASCII)
SHA_RE = re.compile(r"^[0-9a-f]{40}$", re.ASCII)
ISO_DATE_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$", re.ASCII)
SEMVER_RE = re.compile(
    r"^v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:-(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$",
    re.ASCII,
)
UNRELEASED_HEADING_RE = re.compile(r"^##[ \t]+\[?Unreleased\]?[ \t]*$", re.IGNORECASE | re.ASCII)
LEVEL2_HEADING_RE = re.compile(r"^##[ \t]+", re.ASCII)

# Unicode bidirectional override and isolate controls that can disguise text in reviews.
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


class UsageOrRuntimeError(Exception):
    """Configuration, CLI argument, git, or runtime I/O error (exit 2)."""


class CheckFailure(Exception):
    """Validation or policy failure (exit 1)."""


@dataclass(frozen=True)
class Fragment:
    """One validated changelog fragment and its verified file identity."""

    filename: str
    sections: dict[str, tuple[str, ...]]
    dev: int
    ino: int
    size: int
    mtime_ns: int
    sha256: str


@dataclass(frozen=True)
class PathGlob:
    """Root-anchored path glob evaluated in guaranteed O(len(tokens) * len(path)) time."""

    pattern: str
    tokens: tuple[tuple[str, str], ...]

    def fullmatch(self, path: str) -> bool:
        n = len(path)
        reach = [False] * (n + 1)
        reach[0] = True
        for kind, val in self.tokens:
            nxt = [False] * (n + 1)
            if kind == "lit":
                for j in range(n):
                    if reach[j] and path[j] == val:
                        nxt[j + 1] = True
            elif kind == "?":
                for j in range(n):
                    if reach[j] and path[j] != "/":
                        nxt[j + 1] = True
            elif kind == "*":
                active = False
                for j in range(n + 1):
                    if reach[j]:
                        active = True
                    if active:
                        nxt[j] = True
                    if j < n and path[j] == "/":
                        active = False
            elif kind == "**":
                active = False
                for j in range(n + 1):
                    if reach[j]:
                        active = True
                    if active:
                        nxt[j] = True
            elif kind == "**/":
                active = False
                for j in range(n + 1):
                    if reach[j]:
                        nxt[j] = True
                        if j == 0 or path[j - 1] == "/":
                            active = True
                    elif active and j > 0 and path[j - 1] == "/":
                        nxt[j] = True
            reach = nxt
            if not any(reach):
                return False
        return reach[n]


def q(value: object) -> str:
    """Return a JSON-escaped, single-line, length-bounded representation safe for logs."""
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


def validate_relpath(raw: str, label: str, *, allow_trailing_slash: bool = False) -> str:
    """Validate a clean relative POSIX path with no traversal, backslashes, or control characters."""
    if not raw or len(raw) > MAX_PATH_LEN:
        raise UsageOrRuntimeError(f"{label} must be a non-empty relative path (at most {MAX_PATH_LEN} characters)")
    if "\x00" in raw or "\\" in raw or raw.startswith("/"):
        raise UsageOrRuntimeError(f"{label} {q(raw)} must be a relative POSIX path")
    if _has_forbidden_control_chars(raw, allow_newlines=False):
        raise UsageOrRuntimeError(f"{label} {q(raw)} contains forbidden control characters")
    candidate = raw[:-1] if (allow_trailing_slash and raw.endswith("/") and not raw.endswith("//")) else raw
    if not candidate:
        raise UsageOrRuntimeError(f"{label} {q(raw)} must be a non-empty relative POSIX path")
    parts = candidate.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise UsageOrRuntimeError(f"{label} {q(raw)} contains an empty, '.', or '..' path component")
    return "/".join(parts)


def validate_semver(value: str) -> str:
    """Validate a SemVer 2.0.0 tag string with a leading 'v'."""
    if not value or len(value) > 128 or not SEMVER_RE.fullmatch(value):
        raise UsageOrRuntimeError(f"--version {q(value)} must be a valid SemVer 2.0.0 version starting with 'v'")
    return value


def validate_iso_date(value: str) -> str:
    """Validate a calendar YYYY-MM-DD date string."""
    if not ISO_DATE_RE.fullmatch(value):
        raise UsageOrRuntimeError(f"--date {q(value)} must be in YYYY-MM-DD format")
    try:
        date.fromisoformat(value)
    except ValueError as exc:
        raise UsageOrRuntimeError(f"--date {q(value)} is not a valid calendar date") from exc
    return value


def validate_git_ref(value: str, label: str) -> str:
    """Validate a git ref name strictly so flag-like or range-like values never reach git."""
    if not value or not GIT_REF_RE.fullmatch(value):
        raise UsageOrRuntimeError(f"{label} {q(value)} is not a valid git ref")
    if ".." in value or "//" in value or value.endswith(("/", ".", ".lock")):
        raise UsageOrRuntimeError(f"{label} {q(value)} is not a valid git ref")
    return value


def compile_glob(pattern: str) -> PathGlob:
    """Tokenize a root-anchored path glob (`*`, `?`, `**`, `**/`) without backtracking regexes."""
    tokens: list[tuple[str, str]] = []
    i = 0
    while i < len(pattern):
        if pattern.startswith("**/", i) and (i == 0 or pattern[i - 1] == "/"):
            tok = ("**/", "")
            i += 3
        elif pattern.startswith("**", i):
            tok = ("**", "")
            i += 2
        elif pattern[i] == "*":
            tok = ("*", "")
            i += 1
        elif pattern[i] == "?":
            tok = ("?", "")
            i += 1
        else:
            tok = ("lit", pattern[i])
            i += 1
        # Collapse consecutive identical wildcard tokens to keep token count minimal.
        if tokens and tok[0] in ("*", "**", "**/") and tokens[-1] == tok:
            continue
        tokens.append(tok)
    return PathGlob(pattern=pattern, tokens=tuple(tokens))


def compile_skip_patterns(patterns: Sequence[str]) -> list[PathGlob]:
    """Validate and compile skip-path globs, refusing traversal and catch-all patterns."""
    if len(patterns) > MAX_SKIP_PATTERNS:
        raise UsageOrRuntimeError(f"at most {MAX_SKIP_PATTERNS} --skip-paths patterns are allowed")
    compiled: list[PathGlob] = []
    for raw in patterns:
        pattern = raw.strip()
        if not pattern:
            raise UsageOrRuntimeError("--skip-paths pattern must not be empty")
        if len(pattern) > MAX_PATTERN_LEN:
            raise UsageOrRuntimeError(f"--skip-paths pattern exceeds {MAX_PATTERN_LEN} characters")
        if "\x00" in pattern or "\\" in pattern or _has_forbidden_control_chars(pattern, allow_newlines=False):
            raise UsageOrRuntimeError(f"--skip-paths pattern {q(pattern)} contains invalid characters")
        if pattern.startswith(("/", "!", "#")) or ".." in pattern.split("/"):
            raise UsageOrRuntimeError(
                f"--skip-paths pattern {q(pattern)} must be a root-relative glob (no leading / ! #, no '..')"
            )
        glob = compile_glob(pattern)
        if glob.fullmatch("x") or glob.fullmatch("a/b/c.py"):
            raise UsageOrRuntimeError(
                f"--skip-paths pattern {q(pattern)} matches every path; name specific directories or extensions"
            )
        compiled.append(glob)
    return compiled


def parse_label_list(raw_values: Sequence[str], label_name: str) -> set[str]:
    """Parse and validate a list of PR label names into normalized casefolded tokens."""
    labels: set[str] = set()
    for raw in raw_values:
        for chunk in re.split(r"[,\n]", raw):
            item = chunk.strip()
            if not item:
                continue
            if len(item) > MAX_LABEL_LEN or _has_forbidden_control_chars(item, allow_newlines=False):
                raise UsageOrRuntimeError(f"{label_name} {q(item)} is not a valid label name")
            labels.add(item.casefold())
            if len(labels) > MAX_LABELS:
                raise UsageOrRuntimeError(f"at most {MAX_LABELS} {label_name} entries are allowed")
    return labels


# ---------------------------------------------------------------------------
# Descriptor-safe file operations (O_NOFOLLOW, fstat, bounded reads, atomic writes)
# ---------------------------------------------------------------------------


def _dir_open_flags() -> int:
    return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def _file_read_flags() -> int:
    return os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)


def open_root_dir(root: Path) -> int:
    """Open the repository root directory without following a symlink at the root leaf."""
    raw = str(root)
    if not raw or "\x00" in raw:
        raise UsageOrRuntimeError(f"--root {q(raw)} is not a valid directory path")
    try:
        return os.open(raw, _dir_open_flags())
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise UsageOrRuntimeError(f"--root {q(raw)} must not be a symlink") from exc
        if exc.errno == errno.ENOTDIR:
            try:
                if stat.S_ISLNK(os.lstat(raw).st_mode):
                    raise UsageOrRuntimeError(f"--root {q(raw)} must not be a symlink") from exc
            except OSError:
                pass
        raise UsageOrRuntimeError(f"--root {q(raw)} cannot be opened as a directory: {exc.strerror}") from exc


def open_rel_dir(root_fd: int, relpath: str, *, missing_is_check_failure: bool = False) -> int:
    """Traverse a validated relative POSIX directory path component by component with O_NOFOLLOW."""
    parts = relpath.split("/")
    cur_fd = os.dup(root_fd)
    try:
        for part in parts:
            try:
                next_fd = os.open(part, _dir_open_flags(), dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise CheckFailure(f"directory path {q(relpath)} contains a symlink at {q(part)}") from exc
                if exc.errno == errno.ENOTDIR:
                    try:
                        if stat.S_ISLNK(os.lstat(part, dir_fd=cur_fd).st_mode):
                            raise CheckFailure(f"directory path {q(relpath)} contains a symlink at {q(part)}") from exc
                    except OSError:
                        pass
                    raise CheckFailure(f"directory path {q(relpath)} has a non-directory component {q(part)}") from exc
                if exc.errno == errno.ENOENT:
                    if missing_is_check_failure:
                        raise CheckFailure(f"directory {q(relpath)} does not exist") from exc
                    raise FileNotFoundError(relpath) from exc
                raise UsageOrRuntimeError(f"cannot open directory {q(relpath)}: {exc.strerror}") from exc
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def read_regular_file_fd(dir_fd: int, name: str, max_bytes: int, display_name: str) -> tuple[bytes, os.stat_result]:
    """Open a single entry under `dir_fd` with O_NOFOLLOW, verify regular file and size cap, and read bounded."""
    if not name or "/" in name or "\\" in name or "\x00" in name or name in (".", ".."):
        raise CheckFailure(f"{display_name}: invalid file name")
    try:
        fd = os.open(name, _file_read_flags(), dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise CheckFailure(f"{display_name}: symlinks are refused") from exc
        if exc.errno == errno.ENOENT:
            raise FileNotFoundError(display_name) from exc
        if exc.errno == errno.EISDIR:
            raise CheckFailure(f"{display_name}: directories are refused") from exc
        raise UsageOrRuntimeError(f"{display_name}: cannot open file ({exc.strerror})") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise CheckFailure(f"{display_name}: must be a regular file (not a directory, FIFO, or device)")
        if st.st_size > max_bytes:
            raise CheckFailure(f"{display_name}: size {st.st_size} bytes exceeds limit of {max_bytes} bytes")
        chunks: list[bytes] = []
        total = 0
        while total <= max_bytes:
            chunk = os.read(fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > max_bytes:
            raise CheckFailure(f"{display_name}: exceeds limit of {max_bytes} bytes")
        return b"".join(chunks), st
    finally:
        os.close(fd)


def atomic_write_file_fd(parent_fd: int, basename: str, content: bytes, mode: int) -> None:
    """Write `content` atomically to `basename` inside `parent_fd` using O_CREAT|O_EXCL temp + fsync + replace."""
    tmp_name = ""
    tmp_fd = -1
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
        except OSError as exc:
            raise UsageOrRuntimeError(f"cannot create temporary file for {q(basename)}: {exc.strerror}") from exc
    if tmp_fd < 0:
        raise UsageOrRuntimeError(f"could not allocate a unique temporary file for {q(basename)}")

    replaced = False
    try:
        view = memoryview(content)
        written = 0
        while written < len(view):
            n = os.write(tmp_fd, view[written:])
            if n <= 0:
                raise UsageOrRuntimeError(f"short write while updating {q(basename)}")
            written += n
        os.fsync(tmp_fd)
        os.fchmod(tmp_fd, mode & 0o666)
        os.close(tmp_fd)
        tmp_fd = -1
        os.replace(tmp_name, basename, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        replaced = True
        try:
            os.fsync(parent_fd)
        except OSError as exc:
            if exc.errno not in (errno.EINVAL, errno.EBADF, errno.EROFS):
                raise
    except UsageOrRuntimeError:
        raise
    except OSError as exc:
        raise UsageOrRuntimeError(f"atomic write failed for {q(basename)}: {exc.strerror}") from exc
    finally:
        if tmp_fd >= 0:
            os.close(tmp_fd)
        if tmp_name and not replaced:
            try:
                os.unlink(tmp_name, dir_fd=parent_fd)
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Single fragment parser and directory loader
# ---------------------------------------------------------------------------


def parse_fragment_bytes(filename: str, raw: bytes) -> dict[str, tuple[str, ...]]:
    """Parse and strictly validate one fragment file's bytes into category -> bullets."""
    display = q(filename)
    if b"\x00" in raw:
        raise CheckFailure(f"{display}: NUL bytes are forbidden")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CheckFailure(f"{display}: invalid UTF-8 ({exc.reason})") from exc
    if "\r" in text.replace("\r\n", "\n"):
        raise CheckFailure(f"{display}: bare carriage return characters are forbidden")
    normalized = text.replace("\r\n", "\n")
    if _has_forbidden_control_chars(normalized, allow_newlines=True):
        raise CheckFailure(f"{display}: forbidden control or bidirectional characters found")

    lines = normalized.split("\n")
    if len(lines) > MAX_LINES_PER_FRAGMENT:
        raise CheckFailure(f"{display}: exceeds maximum of {MAX_LINES_PER_FRAGMENT} lines")

    sections: dict[str, list[list[str]]] = {}
    current_category: str | None = None
    total_bullets = 0

    for lineno, line in enumerate(lines, 1):
        if line == "":
            continue
        if line.startswith("#"):
            match = HEADING_RE.fullmatch(line)
            if not match:
                raise CheckFailure(
                    f"{display}:{lineno}: invalid heading {q(line)}; expected '### <Category>' "
                    f"with one of {', '.join(CATEGORIES)}"
                )
            category = match.group(1)
            if category not in CATEGORY_SET:
                raise CheckFailure(
                    f"{display}:{lineno}: unknown category {q(category)}; expected one of {', '.join(CATEGORIES)}"
                )
            if category in sections:
                raise CheckFailure(f"{display}:{lineno}: duplicate section heading {q(category)}")
            sections[category] = []
            current_category = category
            continue

        if current_category is None:
            raise CheckFailure(f"{display}:{lineno}: content must appear under a '### <Category>' heading")

        if line.startswith("- "):
            if not line[2:].strip():
                raise CheckFailure(f"{display}:{lineno}: bullet item must not be empty")
            total_bullets += 1
            if total_bullets > MAX_BULLETS_PER_FRAGMENT:
                raise CheckFailure(f"{display}: exceeds maximum of {MAX_BULLETS_PER_FRAGMENT} bullet items")
            sections[current_category].append([line.rstrip()])
            continue

        if line.startswith("  "):
            if not line.strip():
                raise CheckFailure(f"{display}:{lineno}: whitespace-only continuation line is not allowed")
            if not sections[current_category]:
                raise CheckFailure(f"{display}:{lineno}: continuation line must follow a '- ' bullet item")
            sections[current_category][-1].append(line.rstrip())
            continue

        raise CheckFailure(
            f"{display}:{lineno}: expected a '- ' bullet item or 2-space indented continuation line, got {q(line)}"
        )

    if not sections:
        raise CheckFailure(f"{display}: fragment is empty (expected at least one '### <Category>' section)")

    result: dict[str, tuple[str, ...]] = {}
    for category, bullet_groups in sections.items():
        if not bullet_groups:
            raise CheckFailure(f"{display}: section {q(category)} has no bullet items")
        result[category] = tuple("\n".join(group) for group in bullet_groups)
    return result


def validate_fragment_filename(name: str) -> None:
    """Validate a single fragment filename (ASCII, bounded, `.md`, no `..`)."""
    if not FRAGMENT_FILENAME_RE.fullmatch(name) or ".." in name:
        raise CheckFailure(
            f"{q(name)}: invalid fragment filename; expected ASCII '[A-Za-z0-9][A-Za-z0-9._-]*.md' without '..'"
        )


def load_fragments_fd(dir_fd: int, dir_rel: str) -> tuple[list[Fragment], list[str]]:
    """Validate every entry inside an already-opened directory descriptor `dir_fd`.

    Returns `(fragments, errors)` where `fragments` is sorted by filename.
    Raises `CheckFailure` if the entry count exceeds bounds.
    """
    try:
        entries = sorted(os.listdir(dir_fd))
    except OSError as exc:
        raise UsageOrRuntimeError(f"cannot list directory {q(dir_rel)}: {exc.strerror}") from exc

    if len(entries) > MAX_FRAGMENTS:
        raise CheckFailure(f"directory {q(dir_rel)} contains {len(entries)} entries (limit {MAX_FRAGMENTS})")

    errors: list[str] = []
    fragments: list[Fragment] = []
    seen_casefold: dict[str, str] = {}

    for name in entries:
        folded = name.casefold()
        if folded in seen_casefold:
            errors.append(
                f"{q(f'{dir_rel}/{name}')}: filename collides case-insensitively with {q(seen_casefold[folded])}"
            )
            continue
        seen_casefold[folded] = name

        display = q(f"{dir_rel}/{name}")
        if name in IGNORED_FILES:
            try:
                st = os.lstat(name, dir_fd=dir_fd)
            except OSError as exc:
                errors.append(f"{display}: cannot inspect ignored file ({exc.strerror})")
                continue
            if not stat.S_ISREG(st.st_mode):
                errors.append(f"{display}: ignored entry must be a regular file, not a symlink or directory")
            continue

        try:
            validate_fragment_filename(name)
            raw, st = read_regular_file_fd(dir_fd, name, MAX_FRAGMENT_BYTES, display)
            sections = parse_fragment_bytes(f"{dir_rel}/{name}", raw)
            fragments.append(
                Fragment(
                    filename=name,
                    sections=sections,
                    dev=st.st_dev,
                    ino=st.st_ino,
                    size=st.st_size,
                    mtime_ns=st.st_mtime_ns,
                    sha256=hashlib.sha256(raw).hexdigest(),
                )
            )
        except CheckFailure as exc:
            errors.append(str(exc))

    return fragments, errors


def load_fragments(root_fd: int, dir_rel: str) -> tuple[list[Fragment], list[str]]:
    """Open `dir_rel` safely and validate every entry inside it."""
    dir_fd = open_rel_dir(root_fd, dir_rel, missing_is_check_failure=True)
    try:
        return load_fragments_fd(dir_fd, dir_rel)
    finally:
        os.close(dir_fd)


# ---------------------------------------------------------------------------
# Rendering and CHANGELOG.md insertion
# ---------------------------------------------------------------------------


def render_fragments(
    fragments: Sequence[Fragment],
    *,
    version: str | None = None,
    release_date: str | None = None,
) -> str:
    """Render validated fragments deterministically grouped by canonical category."""
    grouped: dict[str, list[str]] = {cat: [] for cat in CATEGORIES}
    for fragment in sorted(fragments, key=lambda f: f.filename):
        for category, bullets in fragment.sections.items():
            grouped[category].extend(bullets)

    blocks: list[str] = []
    if version is not None:
        if release_date is None:
            raise UsageOrRuntimeError("release_date is required when version is specified")
        blocks.append(f"## {version} ({release_date})")

    for category in CATEGORIES:
        cat_bullets = grouped[category]
        if not cat_bullets:
            continue
        blocks.append(f"### {category}\n\n" + "\n".join(cat_bullets))

    return "\n\n".join(blocks) + "\n"


def insert_release_section(existing_text: str | None, version: str, section: str) -> str:
    """Insert `section` into `CHANGELOG.md` text before the first versioned `## ` heading."""
    if existing_text is None:
        return f"# Changelog\n\n{section}"

    if "\x00" in existing_text:
        raise CheckFailure("existing changelog contains NUL bytes")
    if "\r" in existing_text.replace("\r\n", "\n"):
        raise CheckFailure("existing changelog contains bare carriage returns")
    normalized = existing_text.replace("\r\n", "\n")

    duplicate_re = re.compile(rf"^##[ \t]+(?:{re.escape(version)}|\[{re.escape(version)}\])(?:[ \t]|\(|$)", re.ASCII)

    lines = normalized.splitlines(keepends=True)
    insert_idx: int | None = None
    in_fence = False
    fence_char = ""
    fence_len = 0
    for idx, line in enumerate(lines):
        stripped = line.rstrip("\n")
        if in_fence:
            close_match = re.match(r"^ {0,3}(`{3,}|~{3,})[ \t]*$", stripped)
            if close_match:
                close_marker = close_match.group(1)
                if close_marker[0] == fence_char and len(close_marker) >= fence_len:
                    in_fence = False
                    fence_char = ""
                    fence_len = 0
            continue
        open_match = re.match(r"^ {0,3}(`{3,}|~{3,})", stripped)
        if open_match:
            marker = open_match.group(1)
            if marker[0] == "`" and "`" in stripped[open_match.end() :]:
                pass
            else:
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
                continue
        if duplicate_re.match(stripped):
            raise CheckFailure(f"changelog already contains a section for {q(version)}")
        if insert_idx is None and LEVEL2_HEADING_RE.match(stripped) and not UNRELEASED_HEADING_RE.match(stripped):
            insert_idx = idx

    section_clean = section.rstrip("\n") + "\n"
    if insert_idx is not None:
        prefix = "".join(lines[:insert_idx]).rstrip("\n")
        suffix = "".join(lines[insert_idx:]).lstrip("\n")
        if prefix:
            return f"{prefix}\n\n{section_clean}\n{suffix}"
        return f"{section_clean}\n{suffix}"

    stripped_all = normalized.rstrip("\n")
    if not stripped_all:
        return f"# Changelog\n\n{section_clean}"
    return f"{stripped_all}\n\n{section_clean}"


# ---------------------------------------------------------------------------
# Safe git runner for check-pr
# ---------------------------------------------------------------------------


def _git_env() -> dict[str, str]:
    """Minimal allow-listed environment for git so user config and hooks cannot interfere."""
    env: dict[str, str] = {
        "PATH": SAFE_PATH_ENV,
        "HOME": "/nonexistent",
        "XDG_CONFIG_HOME": "/nonexistent",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_SYSTEM": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": "",
    }
    for key in ("LANG", "LC_ALL", "LC_CTYPE", "TZ"):
        value = os.environ.get(key)
        if value:
            env[key] = value
    return env


def run_git(root: Path, args: Sequence[str], *, check: bool = True) -> subprocess.CompletedProcess[bytes]:
    """Invoke `git` from fixed system PATH with hardened options, streaming byte cap, and deadline timeout."""
    git_bin = shutil.which("git", path=SAFE_PATH_ENV)
    if git_bin is None:
        raise UsageOrRuntimeError("git executable not found in standard system PATH")
    cmd = [git_bin, *[item for opt in GIT_SAFE_OPTIONS for item in ("-c", opt)], *args]
    try:
        proc = subprocess.Popen(
            cmd,
            cwd=root,
            env=_git_env(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
    except OSError as exc:
        raise UsageOrRuntimeError(f"failed to execute git: {exc.strerror}") from exc

    assert proc.stdout is not None
    chunks: list[bytes] = []
    total = 0
    deadline = time.monotonic() + GIT_TIMEOUT_SECONDS
    sel = selectors.DefaultSelector()
    try:
        sel.register(proc.stdout, selectors.EVENT_READ)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                proc.kill()
                proc.wait()
                raise UsageOrRuntimeError(f"git {q(args[0])} timed out after {GIT_TIMEOUT_SECONDS}s")
            events = sel.select(timeout=remaining)
            if not events:
                proc.kill()
                proc.wait()
                raise UsageOrRuntimeError(f"git {q(args[0])} timed out after {GIT_TIMEOUT_SECONDS}s")
            chunk = os.read(proc.stdout.fileno(), min(65536, MAX_GIT_OUTPUT_BYTES - total + 1))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > MAX_GIT_OUTPUT_BYTES:
                proc.kill()
                proc.wait()
                raise UsageOrRuntimeError(f"git {q(args[0])} output exceeded {MAX_GIT_OUTPUT_BYTES} bytes")
        remaining = max(0.0, deadline - time.monotonic())
        try:
            returncode = proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired as exc:
            proc.kill()
            proc.wait()
            raise UsageOrRuntimeError(f"git {q(args[0])} timed out after {GIT_TIMEOUT_SECONDS}s") from exc
    except BaseException:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        raise
    finally:
        sel.close()
        proc.stdout.close()

    stdout = b"".join(chunks)
    if check and returncode != 0:
        raise UsageOrRuntimeError(f"git {q(args[0])} failed with exit code {returncode}")
    return subprocess.CompletedProcess(cmd, returncode, stdout=stdout, stderr=b"")


def resolve_commit_sha(root: Path, ref: str) -> str | None:
    """Resolve `ref` to a 40-char lowercase commit SHA, or None if it does not resolve."""
    done = run_git(root, ["rev-parse", "--verify", "--quiet", "--end-of-options", f"{ref}^{{commit}}"], check=False)
    if done.returncode != 0:
        return None
    sha = done.stdout.decode("ascii", errors="replace").strip()
    if not SHA_RE.fullmatch(sha):
        return None
    return sha


def resolve_base_ref(root: Path, cli_base: str | None) -> tuple[str, str]:
    """Resolve `--base` (or `BASE` env var) to `(display_ref, 40-char-sha)`."""
    if cli_base is not None:
        ref = validate_git_ref(cli_base, "--base")
        sha = resolve_commit_sha(root, ref)
        if sha is None:
            raise UsageOrRuntimeError(f"--base ref {q(ref)} does not resolve to a commit")
        return ref, sha

    env_base = os.environ.get("BASE", "")
    if not env_base:
        raise UsageOrRuntimeError("--base is required (or set the BASE environment variable)")
    ref = validate_git_ref(env_base, "BASE")
    candidates: list[str] = [ref]
    if not ref.startswith(("origin/", "refs/")) and not SHA_RE.fullmatch(ref):
        candidates = [f"origin/{ref}", ref]
    for candidate in candidates:
        sha = resolve_commit_sha(root, candidate)
        if sha is not None:
            return candidate, sha
    raise UsageOrRuntimeError(f"BASE ref {q(ref)} does not resolve to a commit")


def resolve_head_ref(root: Path, cli_head: str | None) -> tuple[str, str]:
    """Resolve `--head` (or `HEAD` env var, default `HEAD`) to `(display_ref, 40-char-sha)`."""
    if cli_head is not None:
        raw_head = cli_head
        label = "--head"
    else:
        env_head = os.environ.get("HEAD", "")
        raw_head = env_head if env_head else "HEAD"
        label = "HEAD"
    ref = validate_git_ref(raw_head, label)
    sha = resolve_commit_sha(root, ref)
    if sha is None:
        raise UsageOrRuntimeError(f"{label} ref {q(ref)} does not resolve to a commit")
    return ref, sha


def parse_git_name_status_z(raw: bytes) -> list[tuple[str, str]]:
    """Parse NUL-delimited `git diff --name-status -z --no-renames` output strictly."""
    if not raw:
        return []
    if not raw.endswith(b"\x00"):
        raise UsageOrRuntimeError("unexpected truncated output from git diff")
    tokens = raw[:-1].split(b"\x00")
    if len(tokens) % 2 != 0:
        raise UsageOrRuntimeError("malformed token count in git diff --name-status -z output")
    changes: list[tuple[str, str]] = []
    for idx in range(0, len(tokens), 2):
        try:
            status = tokens[idx].decode("ascii")
            path = tokens[idx + 1].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise UsageOrRuntimeError("git diff output contains non-UTF-8 path bytes") from exc
        if status.startswith(("R", "C")) or len(status) != 1 or status not in {"A", "M", "D", "T", "U", "X", "B"}:
            raise UsageOrRuntimeError(f"unexpected git diff status code {q(status)}")
        validate_relpath(path, "changed path")
        changes.append((status, path))
        if len(changes) > MAX_CHANGED_FILES:
            raise UsageOrRuntimeError(f"diff exceeds limit of {MAX_CHANGED_FILES} changed files")
    return changes


# ---------------------------------------------------------------------------
# Subcommand handlers
# ---------------------------------------------------------------------------


def cmd_validate(args: argparse.Namespace) -> int:
    dir_rel = validate_relpath(args.dir, "--dir", allow_trailing_slash=True)
    root_fd = open_root_dir(args.root)
    try:
        fragments, errors = load_fragments(root_fd, dir_rel)
    finally:
        os.close(root_fd)

    if errors:
        for err in errors:
            print(f"FAIL {err}", file=sys.stderr)
        return EXIT_FAIL

    print(f"ok   validated {len(fragments)} changelog fragment(s) in {q(dir_rel)}")
    return EXIT_OK


def cmd_assemble(args: argparse.Namespace) -> int:
    dir_rel = validate_relpath(args.dir, "--dir", allow_trailing_slash=True)
    version: str | None = None
    release_date: str | None = None
    if args.version is not None:
        version = validate_semver(args.version)
        release_date = validate_iso_date(args.date) if args.date is not None else datetime.now(UTC).date().isoformat()
    elif args.date is not None:
        raise UsageOrRuntimeError("--date requires --version in assemble")

    root_fd = open_root_dir(args.root)
    try:
        fragments, errors = load_fragments(root_fd, dir_rel)
    finally:
        os.close(root_fd)

    if errors:
        for err in errors:
            print(f"FAIL {err}", file=sys.stderr)
        return EXIT_FAIL
    if not fragments:
        print(f"FAIL no changelog fragments found in {q(dir_rel)}", file=sys.stderr)
        return EXIT_FAIL

    sys.stdout.write(render_fragments(fragments, version=version, release_date=release_date))
    return EXIT_OK


def _lock_dirs_ordered(fds: Sequence[tuple[str, int]]) -> list[int]:
    """Acquire non-blocking exclusive flock on unique directories in canonical (dev, ino) order."""
    by_id: dict[tuple[int, int], tuple[str, int]] = {}
    for label, fd in fds:
        st = os.fstat(fd)
        key = (st.st_dev, st.st_ino)
        if key not in by_id:
            by_id[key] = (label, fd)

    locked: list[int] = []
    try:
        for _key, (label, fd) in sorted(by_id.items()):
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise UsageOrRuntimeError(f"another release is currently locking {q(label)}") from exc
            except OSError as exc:
                raise UsageOrRuntimeError(f"cannot lock {q(label)}: {exc.strerror}") from exc
            locked.append(fd)
        return locked
    except BaseException:
        for fd in reversed(locked):
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        raise


def _create_stage_dir(dir_fd: int) -> tuple[str, int]:
    """Create a private 0700 staging subdirectory inside `dir_fd` and open it with O_NOFOLLOW."""
    for _ in range(16):
        candidate = f".release-stage.{secrets.token_hex(8)}"
        try:
            os.mkdir(candidate, 0o700, dir_fd=dir_fd)
        except FileExistsError:
            continue
        except OSError as exc:
            raise UsageOrRuntimeError(f"cannot create release staging directory: {exc.strerror}") from exc
        stage_fd = -1
        try:
            stage_fd = os.open(candidate, _dir_open_flags(), dir_fd=dir_fd)
            st = os.fstat(stage_fd)
            if not stat.S_ISDIR(st.st_mode):
                raise UsageOrRuntimeError("release staging directory is not a directory")
            return candidate, stage_fd
        except OSError as exc:
            if stage_fd >= 0:
                os.close(stage_fd)
            try:
                os.rmdir(candidate, dir_fd=dir_fd)
            except OSError:
                pass
            raise UsageOrRuntimeError(f"cannot open release staging directory: {exc.strerror}") from exc
        except BaseException:
            if stage_fd >= 0:
                os.close(stage_fd)
            try:
                os.rmdir(candidate, dir_fd=dir_fd)
            except OSError:
                pass
            raise
    raise UsageOrRuntimeError("could not allocate a unique release staging directory")


def _rollback_staged_files(dir_fd: int, stage_fd: int, stage_name: str, staged_names: Sequence[str]) -> None:
    """Restore staged fragment files back to `dir_fd` without overwriting any newly created files."""
    left_behind = False
    for name in staged_names:
        try:
            os.link(name, name, src_dir_fd=stage_fd, dst_dir_fd=dir_fd, follow_symlinks=False)
            os.unlink(name, dir_fd=stage_fd)
        except FileExistsError:
            # A concurrent writer created a new file at `name`; keep the staged copy instead of clobbering it.
            left_behind = True
        except OSError:
            left_behind = True
    if not left_behind:
        try:
            os.rmdir(stage_name, dir_fd=dir_fd)
        except OSError:
            pass


def cmd_release(args: argparse.Namespace) -> int:
    dir_rel = validate_relpath(args.dir, "--dir", allow_trailing_slash=True)
    changelog_rel = validate_relpath(args.changelog, "--changelog")
    if changelog_rel == dir_rel or changelog_rel.startswith(f"{dir_rel}/"):
        raise UsageOrRuntimeError("--changelog must not point inside --dir")

    version = validate_semver(args.version)
    release_date = validate_iso_date(args.date) if args.date is not None else datetime.now(UTC).date().isoformat()

    changelog_parts = changelog_rel.split("/")
    changelog_basename = changelog_parts[-1]
    changelog_parent_rel = "/".join(changelog_parts[:-1])

    root_fd = open_root_dir(args.root)
    try:
        dir_fd = open_rel_dir(root_fd, dir_rel, missing_is_check_failure=True)
        try:
            try:
                parent_fd = open_rel_dir(root_fd, changelog_parent_rel) if changelog_parent_rel else os.dup(root_fd)
            except FileNotFoundError as exc:
                raise UsageOrRuntimeError(
                    f"parent directory for --changelog {q(changelog_rel)} does not exist"
                ) from exc
            try:
                locked_fds: list[int] = []
                if not args.dry_run:
                    parent_label = changelog_parent_rel or "."
                    locked_fds = _lock_dirs_ordered([(dir_rel, dir_fd), (parent_label, parent_fd)])

                try:
                    pre_fragments, pre_errors = load_fragments_fd(dir_fd, dir_rel)
                    if pre_errors:
                        for err in pre_errors:
                            print(f"FAIL {err}", file=sys.stderr)
                        return EXIT_FAIL
                    if not pre_fragments:
                        print(f"FAIL no changelog fragments found in {q(dir_rel)}", file=sys.stderr)
                        return EXIT_FAIL

                    if args.dry_run:
                        section = render_fragments(pre_fragments, version=version, release_date=release_date)
                        existing_text: str | None = None
                        try:
                            raw_changelog, _st = read_regular_file_fd(
                                parent_fd, changelog_basename, MAX_CHANGELOG_BYTES, q(changelog_rel)
                            )
                            try:
                                existing_text = raw_changelog.decode("utf-8")
                            except UnicodeDecodeError as exc:
                                raise CheckFailure(f"{q(changelog_rel)}: invalid UTF-8 ({exc.reason})") from exc
                        except FileNotFoundError:
                            existing_text = None
                        updated_bytes = insert_release_section(existing_text, version, section).encode("utf-8")
                        if len(updated_bytes) > MAX_CHANGELOG_BYTES:
                            raise CheckFailure(
                                f"{q(changelog_rel)}: updated file would exceed limit of {MAX_CHANGELOG_BYTES} bytes"
                            )
                        print(f"dry-run: would prepend {version} ({release_date}) to {q(changelog_rel)}")
                        print(f"dry-run: would remove {len(pre_fragments)} fragment(s):")
                        for frag in pre_fragments:
                            print(f"  - {dir_rel}/{frag.filename}")
                        print("")
                        sys.stdout.write(section)
                        return EXIT_OK

                    # Move fragments into a private 0700 staging directory BEFORE reading their final
                    # bytes for CHANGELOG.md, and verify each staged file's full identity against
                    # `pre_fragments` so any swap between initial validation and staging fails closed
                    # and rolls back without modifying CHANGELOG.md.
                    pre_identities = {
                        frag.filename: (frag.dev, frag.ino, frag.size, frag.mtime_ns, frag.sha256)
                        for frag in pre_fragments
                    }
                    stage_name, stage_fd = _create_stage_dir(dir_fd)
                    staged_names: list[str] = []
                    changelog_written = False
                    try:
                        for frag in pre_fragments:
                            try:
                                os.rename(frag.filename, frag.filename, src_dir_fd=dir_fd, dst_dir_fd=stage_fd)
                                staged_names.append(frag.filename)
                            except OSError as exc:
                                raise UsageOrRuntimeError(
                                    f"failed to stage fragment {q(frag.filename)}: {exc.strerror}"
                                ) from exc

                        fragments, errors = load_fragments_fd(stage_fd, dir_rel)
                        if errors:
                            for err in errors:
                                print(f"FAIL {err}", file=sys.stderr)
                            _rollback_staged_files(dir_fd, stage_fd, stage_name, staged_names)
                            return EXIT_FAIL
                        if not fragments:
                            print(f"FAIL no changelog fragments found in {q(dir_rel)}", file=sys.stderr)
                            _rollback_staged_files(dir_fd, stage_fd, stage_name, staged_names)
                            return EXIT_FAIL

                        staged_identities = {
                            frag.filename: (frag.dev, frag.ino, frag.size, frag.mtime_ns, frag.sha256)
                            for frag in fragments
                        }
                        if staged_identities != pre_identities:
                            changed = sorted(
                                name
                                for name in set(pre_identities) | set(staged_identities)
                                if pre_identities.get(name) != staged_identities.get(name)
                            )
                            raise UsageOrRuntimeError(
                                f"fragment {q(changed[0])} changed between validation and staging"
                            )

                        section = render_fragments(fragments, version=version, release_date=release_date)

                        existing_text = None
                        target_mode = 0o644
                        try:
                            raw_changelog, st = read_regular_file_fd(
                                parent_fd, changelog_basename, MAX_CHANGELOG_BYTES, q(changelog_rel)
                            )
                            try:
                                existing_text = raw_changelog.decode("utf-8")
                            except UnicodeDecodeError as exc:
                                raise CheckFailure(f"{q(changelog_rel)}: invalid UTF-8 ({exc.reason})") from exc
                            target_mode = stat.S_IMODE(st.st_mode) & 0o666
                        except FileNotFoundError:
                            existing_text = None

                        updated_text = insert_release_section(existing_text, version, section)
                        updated_bytes = updated_text.encode("utf-8")
                        if len(updated_bytes) > MAX_CHANGELOG_BYTES:
                            raise CheckFailure(
                                f"{q(changelog_rel)}: updated file would exceed limit of {MAX_CHANGELOG_BYTES} bytes"
                            )

                        atomic_write_file_fd(parent_fd, changelog_basename, updated_bytes, target_mode)
                        changelog_written = True

                        # Remove staged fragments ONLY after CHANGELOG.md was atomically replaced,
                        # operating exclusively inside the private 0700 staging directory.
                        for frag in fragments:
                            try:
                                cur_raw, cur_st = read_regular_file_fd(
                                    stage_fd, frag.filename, MAX_FRAGMENT_BYTES, q(f"{dir_rel}/{frag.filename}")
                                )
                            except (FileNotFoundError, CheckFailure, UsageOrRuntimeError, OSError) as exc:
                                raise UsageOrRuntimeError(
                                    f"updated {q(changelog_rel)} but could not verify staged fragment "
                                    f"{q(frag.filename)}: {exc}"
                                ) from exc
                            cur_sha = hashlib.sha256(cur_raw).hexdigest()
                            if (
                                (cur_st.st_dev, cur_st.st_ino) != (frag.dev, frag.ino)
                                or cur_st.st_size != frag.size
                                or cur_st.st_mtime_ns != frag.mtime_ns
                                or cur_sha != frag.sha256
                            ):
                                raise UsageOrRuntimeError(
                                    f"updated {q(changelog_rel)} but staged fragment {q(frag.filename)} "
                                    "changed before removal"
                                )
                            try:
                                os.unlink(frag.filename, dir_fd=stage_fd)
                            except OSError as exc:
                                raise UsageOrRuntimeError(
                                    f"updated {q(changelog_rel)} but failed to remove staged fragment "
                                    f"{q(frag.filename)}: {exc.strerror}"
                                ) from exc
                        try:
                            os.rmdir(stage_name, dir_fd=dir_fd)
                        except OSError as exc:
                            raise UsageOrRuntimeError(
                                f"updated {q(changelog_rel)} but failed to remove staging directory: {exc.strerror}"
                            ) from exc
                    except BaseException:
                        if not changelog_written:
                            _rollback_staged_files(dir_fd, stage_fd, stage_name, staged_names)
                        raise
                    finally:
                        os.close(stage_fd)
                finally:
                    for fd in reversed(locked_fds):
                        try:
                            fcntl.flock(fd, fcntl.LOCK_UN)
                        except OSError:
                            pass
            finally:
                os.close(parent_fd)
        finally:
            os.close(dir_fd)
    finally:
        os.close(root_fd)

    print(f"ok   released {version} ({release_date}) into {q(changelog_rel)} from {len(fragments)} fragment(s)")
    return EXIT_OK


def cmd_check_pr(args: argparse.Namespace) -> int:
    dir_rel = validate_relpath(args.dir, "--dir", allow_trailing_slash=True)
    if args.no_skip_paths and args.skip_paths:
        raise UsageOrRuntimeError("--no-skip-paths cannot be combined with --skip-paths")
    raw_skip_patterns: Sequence[str] = () if args.no_skip_paths else (args.skip_paths or DEFAULT_SKIP_PATHS)
    skip_regexes = compile_skip_patterns(raw_skip_patterns)

    exempt_labels = parse_label_list(args.exempt_label or (), "--exempt-label")
    raw_pr_labels = [args.labels] if args.labels is not None else [os.environ.get("PR_LABELS", "")]
    pr_labels = parse_label_list(raw_pr_labels, "--labels")

    root_fd = open_root_dir(args.root)
    try:
        toplevel_res = run_git(args.root, ["rev-parse", "--show-toplevel"])
        toplevel = Path(toplevel_res.stdout.decode("utf-8", errors="strict").strip()).resolve()
        if toplevel != args.root.resolve():
            raise UsageOrRuntimeError(f"--root {q(str(args.root))} must be the git repository toplevel")

        base_display, base_sha = resolve_base_ref(args.root, args.base)
        head_display, head_sha = resolve_head_ref(args.root, args.head)
        diff = run_git(
            args.root,
            [
                "diff",
                "--name-status",
                "-z",
                "--no-renames",
                "--no-ext-diff",
                "--end-of-options",
                f"{base_sha}...{head_sha}",
                "--",
            ],
        )
        changes = parse_git_name_status_z(diff.stdout)
        if not changes:
            print(
                f"FAIL no changed files found between {q(base_display)} and {q(head_display)}",
                file=sys.stderr,
            )
            return EXIT_FAIL

        prefix = f"{dir_rel}/"
        added_or_modified_fragments: set[str] = set()
        non_exempt_files: list[str] = []
        diff_errors: list[str] = []

        for status, path in changes:
            if path.startswith(prefix):
                rel_in_dir = path[len(prefix) :]
                if "/" in rel_in_dir:
                    if status != "D":
                        diff_errors.append(f"{q(path)}: nested paths inside {q(dir_rel)} are not allowed")
                    continue
                if rel_in_dir in IGNORED_FILES:
                    continue
                if status in ("A", "M"):
                    added_or_modified_fragments.add(rel_in_dir)
                elif status != "D":
                    diff_errors.append(f"{q(path)}: unsupported git change status {q(status)} inside {q(dir_rel)}")
                continue

            if not any(rx.fullmatch(path) for rx in skip_regexes):
                non_exempt_files.append(path)

        validated_names: set[str] = set()
        validation_errors: list[str] = list(diff_errors)

        # Fail closed if the configured fragments directory is missing on disk.
        dir_fd = open_rel_dir(root_fd, dir_rel, missing_is_check_failure=True)
        try:
            fragments, load_errors = load_fragments_fd(dir_fd, dir_rel)
            validation_errors.extend(load_errors)
            validated_names = {frag.filename for frag in fragments}
        finally:
            os.close(dir_fd)

        for expected in sorted(added_or_modified_fragments):
            if expected not in validated_names:
                validation_errors.append(
                    f"{q(f'{dir_rel}/{expected}')}: fragment changed in diff is missing or invalid on disk"
                )

        if validation_errors:
            for err in validation_errors:
                print(f"FAIL {err}", file=sys.stderr)
            return EXIT_FAIL

        if non_exempt_files and not added_or_modified_fragments:
            matched_labels = sorted(exempt_labels & pr_labels)
            if matched_labels:
                print(
                    f"ok   changelog fragment exempted by label {q(matched_labels[0])} "
                    f"({len(non_exempt_files)} non-exempt file(s))"
                )
                return EXIT_OK
            shown = ", ".join(q(p) for p in non_exempt_files[:10])
            extra = f" (+{len(non_exempt_files) - 10} more)" if len(non_exempt_files) > 10 else ""
            print(
                f"FAIL missing changelog fragment under {q(dir_rel)} for non-exempt change(s): {shown}{extra}",
                file=sys.stderr,
            )
            return EXIT_FAIL

        if added_or_modified_fragments:
            print(
                f"ok   validated {len(added_or_modified_fragments)} pull-request fragment(s) "
                f"against {q(base_display)}...{q(head_display)}"
            )
        else:
            print(f"ok   all {len(changes)} changed file(s) are exempt from requiring a changelog fragment")
        return EXIT_OK
    finally:
        os.close(root_fd)


# ---------------------------------------------------------------------------
# CLI entrypoint
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="changelog_fragments.py",
        description="Validate, check on pull requests, assemble, and release changelog fragments.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def add_common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--root", type=Path, default=Path.cwd(), help="Repository root directory (default: cwd).")
        p.add_argument(
            "--dir",
            default=DEFAULT_DIR,
            help=f"Relative path to the fragments directory (default: {DEFAULT_DIR}).",
        )

    p_validate = sub.add_parser(
        "validate",
        aliases=["verify"],
        help="Validate every fragment file in the fragments directory.",
    )
    add_common(p_validate)
    p_validate.set_defaults(func=cmd_validate)

    p_check = sub.add_parser(
        "check-pr",
        help="Validate fragments and require one when non-exempt files changed between base and head.",
    )
    add_common(p_check)
    p_check.add_argument("--base", default=None, help="Base git ref (defaults to BASE environment variable).")
    p_check.add_argument("--head", default=None, help="Head git ref (defaults to HEAD environment variable or HEAD).")
    p_check.add_argument(
        "--skip-paths",
        action="append",
        default=None,
        metavar="GLOB",
        help="Root-relative path glob exempt from requiring a fragment (repeatable; replaces defaults).",
    )
    p_check.add_argument(
        "--no-skip-paths",
        action="store_true",
        help="Disable default path exemptions so every file outside --dir requires a fragment.",
    )
    p_check.add_argument(
        "--exempt-label",
        action="append",
        default=None,
        metavar="LABEL",
        help="PR label that exempts non-exempt changes from requiring a new fragment (repeatable).",
    )
    p_check.add_argument(
        "--labels",
        default=None,
        help="Comma- or newline-separated PR labels (defaults to PR_LABELS environment variable).",
    )
    p_check.set_defaults(func=cmd_check_pr)

    p_assemble = sub.add_parser(
        "assemble",
        help="Preview assembled release notes from all current fragments without modifying files.",
    )
    add_common(p_assemble)
    p_assemble.add_argument("--version", default=None, help="Optional SemVer 2.0.0 heading version (e.g. v1.2.3).")
    p_assemble.add_argument("--date", default=None, help="Optional release date YYYY-MM-DD (requires --version).")
    p_assemble.set_defaults(func=cmd_assemble)

    p_release = sub.add_parser(
        "release",
        help="Validate fragments, atomically prepend release notes to CHANGELOG.md, and remove consumed fragments.",
    )
    add_common(p_release)
    p_release.add_argument(
        "--changelog",
        default=DEFAULT_CHANGELOG,
        help=f"Relative path to the changelog file (default: {DEFAULT_CHANGELOG}).",
    )
    p_release.add_argument("--version", required=True, help="SemVer 2.0.0 version tag with leading 'v' (e.g. v1.2.3).")
    p_release.add_argument(
        "--date",
        default=None,
        help="Release date in YYYY-MM-DD format (defaults to today in UTC).",
    )
    p_release.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate and preview changes without modifying CHANGELOG.md or removing fragments.",
    )
    p_release.set_defaults(func=cmd_release)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        rc: int = args.func(args)
        return rc
    except CheckFailure as exc:
        print(f"FAIL {exc}", file=sys.stderr)
        return EXIT_FAIL
    except UsageOrRuntimeError as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return EXIT_ERROR
    except OSError as exc:
        print(f"ERROR unexpected OS error: {exc.strerror or type(exc).__name__}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
