#!/usr/bin/env python3
"""Registry-driven documentation mover, merger, and link rewriter.

Stdlib only (Python 3.12+). Designed to run standalone (including under ``python3 -I``).

Reads a CSV registry describing documentation moves, merges, archives, keeps, splits,
and redirect stubs, validates every path, prefix, and collision before touching disk,
performs all working-tree reads, atomic writes, and unlinks strictly through
descriptor-relative ``O_NOFOLLOW`` operations while updating the git index via
``git hash-object`` and ``git update-index`` plumbing (so git records renames without
ever traversing working-tree paths), rewrites relative Markdown links (plus two-line
reference definitions and wiki-style links) while leaving fenced, inline, and indented
code untouched, rewrites literal repo-relative doc paths in tracked non-Markdown text
files (never touching ``.gitleaksignore``), writes a deterministic report table when
``--report`` is given, and verifies that no non-blank source line was lost.

Usage:
    python3 -I scripts/docmove.py --repo DIR --map registry.csv \\
        [--dry-run] [--subfolder wiki] [--report where-did-it-go.md] [--strict]

Exit codes:
    0  Validation, moves/merges/rewrites (or dry-run plan), and lossless check succeeded.
    2  Validation, path confinement, symlink/non-regular file, ambiguity, collision,
       missing file, size cap, git, or lossless-check error (fail closed).
"""

from __future__ import annotations

import argparse
import contextlib
import csv
import errno
import io
import json
import os
import posixpath
import re
import secrets
import selectors
import shutil
import stat
import subprocess
import sys
import time
import unicodedata
import urllib.parse
from dataclasses import dataclass
from pathlib import Path

MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_MAP_BYTES = 4 * 1024 * 1024
MAX_MAP_ROWS = 5000
MAX_TRACKED_FILES = 50_000
MAX_TOTAL_READ_BYTES = 128 * 1024 * 1024
MAX_PATH_LEN = 512
MAX_PATH_DEPTH = 32
MAX_LINK_DEST_LEN = 2048
MAX_LINK_TITLE_LEN = 1024
MAX_REF_LABEL_LEN = 999
MAX_WIKILINK_LEN = 512
MAX_PAREN_DEPTH = 32
GIT_TIMEOUT_SECONDS = 30.0
MAX_GIT_OUTPUT_BYTES = 32 * 1024 * 1024
MAX_GIT_STDERR_BYTES = 64 * 1024

ALLOWED_MAP_COLUMNS: frozenset[str] = frozenset(
    {"repo_path", "section", "page", "new_path", "action", "order", "notes"}
)
ALLOWED_ACTIONS: frozenset[str] = frozenset({"move", "merge-into", "archive-into", "split-into", "keep", "stub"})
SKIP_LITERAL_BASENAMES: frozenset[str] = frozenset({".gitleaksignore", ".gitmodules", ".gitattributes"})
ORDER_RE = re.compile(r"^[1-9][0-9]{0,5}$", re.ASCII)
EXTERNAL_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:", re.ASCII)
LIST_MARKER_RE = re.compile(r"^([ \t]*)(?:[-+*]|[0-9]{1,9}[.)])[ \t]+")
HEADING_RE = re.compile(r"^ {0,3}#{1,6}(?:[ \t]|$)")
THEMATIC_BREAK_RE = re.compile(r"^ {0,3}(?:(?:\*[ \t]*){3,}|(?:-[ \t]*){3,}|(?:_[ \t]*){3,})$")
WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
BACKTICK_RUN_RE = re.compile(r"\\.|`+", re.DOTALL)
WIKILINK_ATOM = rf"\[\[(?:[^\[\]\r\n]|\](?!\])){{1,{MAX_WIKILINK_LEN}}}\]\]"
INLINE_TOKEN_RE = re.compile(rf"\\.|`+|{WIKILINK_ATOM}|\]\(", re.DOTALL)
PROSE_TOKEN_RE = re.compile(
    rf"(?m)^ {{0,3}}\[(?:\\.|[^\[\]\\]){{1,{MAX_REF_LABEL_LEN}}}\]:|\\.|`+|{WIKILINK_ATOM}|\]\("
)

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


class DocMoveError(Exception):
    """Any validation, path confinement, ambiguity, git, or lossless-check error (exit 2)."""


@dataclass(frozen=True)
class RegistryRow:
    """One validated row from the migration CSV registry."""

    repo_path: str
    destination: str
    action: str
    order: int | None
    section: str
    row_num: int


@dataclass(frozen=True)
class MergeGroup:
    """One destination formed by moving, merging, or archiving one or more sources."""

    destination: str
    action: str
    sources: tuple[RegistryRow, ...]


@dataclass(frozen=True)
class MovePlan:
    """Validated, complete migration plan ready for in-memory rewrite or execution."""

    rows: tuple[RegistryRow, ...]
    groups: tuple[MergeGroup, ...]
    move_map: dict[str, str]
    stub_targets: dict[str, str]
    kept_paths: frozenset[str]
    split_paths: frozenset[str]
    post_move_files: frozenset[str]


def q(value: object) -> str:
    """Return a JSON-escaped, single-line, length-bounded string safe for logs."""
    text = value if isinstance(value, str) else repr(value)
    return json.dumps(text[:200], ensure_ascii=True)


def _is_control_or_bidi(ch: str) -> bool:
    code = ord(ch)
    if ch in BIDI_CONTROL_CHARS:
        return True
    return code < 0x20 or code == 0x7F or (0x80 <= code <= 0x9F)


def _has_forbidden_path_chars(raw: str) -> bool:
    return any(_is_control_or_bidi(ch) for ch in raw)


def sanitize_log_text(text: str, *, limit: int = 200) -> str:
    """Remove control/bidi characters and cap length for stderr/stdout messages."""
    cleaned = "".join(
        " " if ch in ("\r", "\n", "\t") else ch
        for ch in text
        if not _is_control_or_bidi(ch) or ch in ("\r", "\n", "\t")
    )
    if len(cleaned) > limit:
        return cleaned[: limit - 3] + "..."
    return cleaned


def escape_md_cell(text: str) -> str:
    """Escape a value for a single-line Markdown table cell."""
    cleaned = sanitize_log_text(text, limit=MAX_PATH_LEN)
    return cleaned.replace("\\", "\\\\").replace("|", "\\|").replace("`", "\\`")


def escape_md_link_label(text: str) -> str:
    """Escape characters that break a CommonMark inline link label ([...])."""
    cleaned = sanitize_log_text(text, limit=MAX_PATH_LEN)
    return cleaned.replace("\\", "\\\\").replace("[", "\\[").replace("]", "\\]")


def validate_relpath(raw: str, label: str = "path") -> str:
    """Validate a strict repository-relative POSIX path."""
    if not raw or len(raw) > MAX_PATH_LEN:
        raise DocMoveError(f"{label} {q(raw)} must be 1..{MAX_PATH_LEN} characters")
    if _has_forbidden_path_chars(raw):
        raise DocMoveError(f"{label} {q(raw)} contains forbidden control or bidi characters")
    if "\\" in raw:
        raise DocMoveError(f"{label} {q(raw)} must use '/' separators, not backslashes")
    if WINDOWS_DRIVE_RE.match(raw):
        raise DocMoveError(f"{label} {q(raw)} must not use a drive prefix")
    if raw.startswith(("/", "-", ":")):
        raise DocMoveError(f"{label} {q(raw)} must be relative and must not start with '/', '-', or ':'")
    if raw.endswith("/"):
        raise DocMoveError(f"{label} {q(raw)} must not end with '/'")
    parts = raw.split("/")
    if len(parts) > MAX_PATH_DEPTH:
        raise DocMoveError(f"{label} {q(raw)} exceeds maximum directory depth ({MAX_PATH_DEPTH})")
    for seg in parts:
        if seg in ("", ".", ".."):
            raise DocMoveError(f"{label} {q(raw)} must not contain empty, '.', or '..' segments")
        if seg.casefold() == ".git":
            raise DocMoveError(f"{label} {q(raw)} must not reference .git")
    return raw


def validate_subfolder(raw: str) -> str:
    """Validate optional --subfolder (empty string means repo root)."""
    if raw == "":
        return ""
    return validate_relpath(raw, label="subfolder")


def validate_page_name(raw: str) -> str:
    """Validate a flat wiki page name."""
    if not raw or len(raw) > 200:
        raise DocMoveError(f"page name {q(raw)} must be 1..200 characters")
    if _has_forbidden_path_chars(raw):
        raise DocMoveError(f"page name {q(raw)} contains forbidden control or bidi characters")
    if any(ch in raw for ch in ("/", "\\", ":", "\x00")) or any(ch.isspace() for ch in raw):
        raise DocMoveError(f"page name {q(raw)} must be a single path segment without spaces or separators")
    if raw in (".", "..") or raw.startswith((".", "-")) or raw.endswith("."):
        raise DocMoveError(f"page name {q(raw)} must not start with '.'/'-' or end with '.'")
    if raw.casefold() in (".git", ".git.md"):
        raise DocMoveError(f"page name {q(raw)} must not reference .git")
    return raw


def fold_path_key(path: str) -> str:
    """Canonical NFC + casefold key for cross-platform case-collision detection."""
    return unicodedata.normalize("NFC", path).casefold()


# ---------------------------------------------------------------------------
# Descriptor-relative O_NOFOLLOW file IO and atomic dir_fd writes
# ---------------------------------------------------------------------------


def open_root_fd(root: Path) -> int:
    """Open the repository root without following a symlink at the final component."""
    raw = str(root)
    if not raw or _has_forbidden_path_chars(raw):
        raise DocMoveError(f"repo path {q(raw)} contains forbidden characters")
    flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(root, flags)
    except OSError as exc:
        raise DocMoveError(f"cannot open repository root {q(raw)}: {exc.strerror or exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise DocMoveError(f"repository path {q(raw)} is not a directory")
    except Exception:
        os.close(fd)
        raise
    return fd


def _read_bounded_fd(fd: int, *, max_bytes: int, label: str) -> tuple[bytes, int]:
    """Verify regular file via fstat, read bounded bytes, and return (data, safe_mode)."""
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        raise DocMoveError(f"{label} is not a regular file")
    if st.st_size > max_bytes:
        raise DocMoveError(f"{label} exceeds size limit ({max_bytes} bytes)")
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise DocMoveError(f"{label} exceeds size limit ({max_bytes} bytes)")
        chunks.append(chunk)
    safe_mode = stat.S_IMODE(st.st_mode) & 0o777
    if safe_mode == 0:
        safe_mode = 0o644
    return (b"".join(chunks), safe_mode)


def read_confined_file(root_fd: int, rel_path: str, *, max_bytes: int, label: str) -> tuple[bytes, int]:
    """Traverse from root_fd with O_NOFOLLOW, verify S_ISREG, and return (bytes, mode)."""
    validate_relpath(rel_path, label=label)
    parts = rel_path.split("/")
    cur_fd = root_fd
    opened_dirs: list[int] = []
    file_fd: int | None = None
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        for seg in parts[:-1]:
            try:
                next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                raise DocMoveError(
                    f"{label} {q(rel_path)}: directory component {q(seg)} is missing, a symlink, or not a directory"
                ) from exc
            opened_dirs.append(next_fd)
            cur_fd = next_fd
        try:
            file_fd = os.open(parts[-1], file_flags, dir_fd=cur_fd)
        except OSError as exc:
            reason = "is a symlink" if exc.errno == errno.ELOOP else (exc.strerror or str(exc))
            raise DocMoveError(f"{label} {q(rel_path)}: cannot open regular file ({reason})") from exc
        return _read_bounded_fd(file_fd, max_bytes=max_bytes, label=f"{label} {q(rel_path)}")
    finally:
        if file_fd is not None:
            os.close(file_fd)
        for dfd in reversed(opened_dirs):
            os.close(dfd)


def path_exists_confined(root_fd: int, rel_path: str) -> bool:
    """Return True if rel_path exists under root_fd, failing closed on any symlink ancestor."""
    validate_relpath(rel_path, label="path")
    parts = rel_path.split("/")
    cur_fd = root_fd
    opened_dirs: list[int] = []
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    try:
        for seg in parts[:-1]:
            try:
                next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno == errno.ENOENT:
                    return False
                raise DocMoveError(
                    f"path {q(rel_path)}: directory component {q(seg)} is a symlink or not a directory"
                ) from exc
            opened_dirs.append(next_fd)
            cur_fd = next_fd
        try:
            os.lstat(parts[-1], dir_fd=cur_fd)
            return True
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                return False
            raise DocMoveError(f"cannot stat {q(rel_path)}: {exc.strerror or exc}") from exc
    finally:
        for dfd in reversed(opened_dirs):
            os.close(dfd)


def ensure_parent_dirs_confined(root_fd: int, rel_path: str, *, created_dirs: list[str] | None = None) -> None:
    """Create parent directories for rel_path component-by-component under root_fd with O_NOFOLLOW."""
    validate_relpath(rel_path, label="destination")
    parts = rel_path.split("/")[:-1]
    if not parts:
        return
    cur_fd = root_fd
    opened_dirs: list[int] = []
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    try:
        for idx, seg in enumerate(parts):
            created_here = False
            try:
                os.mkdir(seg, 0o755, dir_fd=cur_fd)
                created_here = True
            except FileExistsError:
                pass
            except OSError as exc:
                raise DocMoveError(
                    f"cannot create directory {q(seg)} for {q(rel_path)}: {exc.strerror or exc}"
                ) from exc
            if created_here and created_dirs is not None:
                created_dirs.append("/".join(parts[: idx + 1]))
            try:
                next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                raise DocMoveError(
                    f"directory component {q(seg)} for {q(rel_path)} is a symlink or not a directory"
                ) from exc
            opened_dirs.append(next_fd)
            cur_fd = next_fd
    finally:
        for dfd in reversed(opened_dirs):
            os.close(dfd)


def atomic_write_confined(
    root_fd: int,
    rel_path: str,
    data: bytes,
    *,
    mode: int = 0o644,
    exclusive: bool = False,
    created_dirs: list[str] | None = None,
    mutated_paths: list[str] | None = None,
) -> None:
    """Atomically write data to rel_path under root_fd using dir_fd, O_NOFOLLOW, fsync, and replace/link.

    When ``exclusive`` is True, publishes the temp file via ``os.link`` so a concurrently created
    target fails closed with ``DocMoveError`` instead of overwriting it.
    """
    validate_relpath(rel_path, label="write target")
    if len(data) > MAX_FILE_BYTES:
        raise DocMoveError(f"output {q(rel_path)} exceeds size limit ({MAX_FILE_BYTES} bytes)")
    safe_mode = mode & 0o777
    ensure_parent_dirs_confined(root_fd, rel_path, created_dirs=created_dirs)
    parts = rel_path.split("/")
    cur_fd = root_fd
    opened_dirs: list[int] = []
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    tmp_name: str | None = None
    tmp_fd: int | None = None
    try:
        for seg in parts[:-1]:
            try:
                next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                raise DocMoveError(
                    f"write target {q(rel_path)}: directory component {q(seg)} is a symlink or not a directory"
                ) from exc
            opened_dirs.append(next_fd)
            cur_fd = next_fd
        final_name = parts[-1]
        # Refuse to replace an existing symlink, directory, FIFO, or device (or any file if exclusive).
        try:
            existing = os.lstat(final_name, dir_fd=cur_fd)
        except FileNotFoundError:
            existing = None
        except OSError as exc:
            raise DocMoveError(f"cannot inspect target {q(rel_path)}: {exc.strerror or exc}") from exc
        if existing is not None:
            if exclusive:
                raise DocMoveError(f"refusing to overwrite existing path {q(rel_path)}")
            if not stat.S_ISREG(existing.st_mode):
                raise DocMoveError(f"refusing to overwrite non-regular file or symlink at {q(rel_path)}")

        tmp_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        for _ in range(8):
            candidate = f".docmove-{secrets.token_hex(10)}.tmp"
            try:
                tmp_fd = os.open(candidate, tmp_flags, safe_mode, dir_fd=cur_fd)
                tmp_name = candidate
                break
            except FileExistsError:
                continue
        if tmp_fd is None or tmp_name is None:
            raise DocMoveError(f"failed to allocate temporary file for {q(rel_path)}")

        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(tmp_fd, view[written:])
            if n <= 0:
                raise DocMoveError(f"short write while writing {q(rel_path)}")
            written += n
        os.fchmod(tmp_fd, safe_mode)
        os.fsync(tmp_fd)
        os.close(tmp_fd)
        tmp_fd = None

        if exclusive:
            try:
                os.link(tmp_name, final_name, src_dir_fd=cur_fd, dst_dir_fd=cur_fd)
            except FileExistsError as exc:
                raise DocMoveError(f"refusing to overwrite existing path {q(rel_path)}") from exc
            if mutated_paths is not None:
                mutated_paths.append(rel_path)
            os.unlink(tmp_name, dir_fd=cur_fd)
            tmp_name = None
        else:
            os.replace(tmp_name, final_name, src_dir_fd=cur_fd, dst_dir_fd=cur_fd)
            tmp_name = None
            if mutated_paths is not None:
                mutated_paths.append(rel_path)

        try:
            os.fsync(cur_fd)
        except OSError as exc:
            if exc.errno not in (errno.EINVAL, errno.EBADF, errno.EROFS):
                raise
    except DocMoveError:
        raise
    except OSError as exc:
        raise DocMoveError(f"atomic write failed for {q(rel_path)}: {exc.strerror or exc}") from exc
    finally:
        if tmp_fd is not None:
            os.close(tmp_fd)
        if tmp_name is not None:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name, dir_fd=cur_fd)
        for dfd in reversed(opened_dirs):
            os.close(dfd)


def unlink_confined(root_fd: int, rel_path: str) -> None:
    """Unlink a regular file under root_fd using dir_fd and O_NOFOLLOW, refusing symlinks/dirs."""
    validate_relpath(rel_path, label="unlink target")
    parts = rel_path.split("/")
    cur_fd = root_fd
    opened_dirs: list[int] = []
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    try:
        for seg in parts[:-1]:
            try:
                next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                raise DocMoveError(
                    f"unlink target {q(rel_path)}: directory component {q(seg)} "
                    "is missing, a symlink, or not a directory"
                ) from exc
            opened_dirs.append(next_fd)
            cur_fd = next_fd
        final_name = parts[-1]
        try:
            st = os.lstat(final_name, dir_fd=cur_fd)
        except OSError as exc:
            raise DocMoveError(f"cannot stat unlink target {q(rel_path)}: {exc.strerror or exc}") from exc
        if not stat.S_ISREG(st.st_mode):
            raise DocMoveError(f"refusing to unlink non-regular file or symlink at {q(rel_path)}")
        try:
            os.unlink(final_name, dir_fd=cur_fd)
        except OSError as exc:
            raise DocMoveError(f"cannot unlink {q(rel_path)}: {exc.strerror or exc}") from exc
    finally:
        for dfd in reversed(opened_dirs):
            os.close(dfd)


def read_map_file(raw_path: str) -> bytes:
    """Safely read the --map CSV file (O_NOFOLLOW, O_NONBLOCK, S_ISREG, size cap)."""
    if not raw_path or len(raw_path) > MAX_PATH_LEN:
        raise DocMoveError(f"registry path {q(raw_path)} must be 1..{MAX_PATH_LEN} characters")
    if _has_forbidden_path_chars(raw_path):
        raise DocMoveError(f"registry path {q(raw_path)} contains forbidden control or bidi characters")
    if "\\" in raw_path or raw_path.startswith("-") or raw_path.endswith("/"):
        raise DocMoveError(f"registry path {q(raw_path)} is not a valid file path")
    path = Path(raw_path)
    if not path.is_absolute():
        cwd_fd = open_root_fd(Path.cwd())
        try:
            data, _ = read_confined_file(cwd_fd, raw_path, max_bytes=MAX_MAP_BYTES, label="registry")
            return data
        finally:
            os.close(cwd_fd)
    parts = [p for p in raw_path.split("/") if p]
    if any(seg in (".", "..") or seg.casefold() == ".git" for seg in parts):
        raise DocMoveError(f"registry path {q(raw_path)} must not contain '.', '..', or '.git' segments")
    parent_fd = -1
    file_fd = -1
    try:
        try:
            parent_fd = os.open(str(path.parent), os.O_RDONLY | os.O_DIRECTORY)
        except OSError as exc:
            raise DocMoveError(f"registry {q(raw_path)}: cannot open parent directory ({exc.strerror or exc})") from exc
        file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            file_fd = os.open(path.name, file_flags, dir_fd=parent_fd)
        except OSError as exc:
            reason = "is a symlink" if exc.errno == errno.ELOOP else (exc.strerror or str(exc))
            raise DocMoveError(f"registry {q(raw_path)}: cannot open regular file ({reason})") from exc
        data, _ = _read_bounded_fd(file_fd, max_bytes=MAX_MAP_BYTES, label=f"registry {q(raw_path)}")
        return data
    finally:
        if file_fd >= 0:
            os.close(file_fd)
        if parent_fd >= 0:
            os.close(parent_fd)


def decode_utf8(raw: bytes, label: str) -> str:
    """Decode strict UTF-8 bytes without NUL bytes."""
    if b"\x00" in raw:
        raise DocMoveError(f"{label} contains NUL bytes (binary file)")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DocMoveError(f"{label} is not valid UTF-8: {exc}") from exc


# ---------------------------------------------------------------------------
# Subprocess git helpers (resolved binary, scrubbed env, bounded timeout/output)
# ---------------------------------------------------------------------------


def resolve_git_binary() -> str:
    """Resolve the git executable once."""
    git_bin = shutil.which("git")
    if not git_bin:
        raise DocMoveError("git executable not found on PATH")
    return git_bin


def _git_env() -> dict[str, str]:
    """Minimal allow-listed environment that neutralizes host git configuration."""
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "LC_ALL": "C",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_ATTR_NOSYSTEM": "1",
    }


def run_git(
    git_bin: str,
    repo: Path,
    args: list[str],
    *,
    max_bytes: int = MAX_GIT_OUTPUT_BYTES,
    stdin_data: bytes | None = None,
) -> bytes:
    """Execute git with scrubbed env, bounded wall-clock timeout, optional stdin, and bounded streaming output."""
    cmd = [git_bin, *args]
    try:
        proc = subprocess.Popen(  # noqa: S603
            cmd,
            cwd=repo,
            env=_git_env(),
            stdin=subprocess.PIPE if stdin_data is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except OSError as exc:
        raise DocMoveError(f"failed to execute git: {exc}") from exc

    if proc.stdout is None or proc.stderr is None:
        proc.kill()
        proc.wait()
        raise DocMoveError("failed to capture git pipes")

    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    stdout_total = 0
    stderr_total = 0
    deadline = time.monotonic() + GIT_TIMEOUT_SECONDS
    stdin_view = memoryview(stdin_data) if stdin_data is not None else None
    stdin_offset = 0

    sel = selectors.DefaultSelector()
    try:
        os.set_blocking(proc.stdout.fileno(), False)
        os.set_blocking(proc.stderr.fileno(), False)
        sel.register(proc.stdout, selectors.EVENT_READ, data="stdout")
        sel.register(proc.stderr, selectors.EVENT_READ, data="stderr")
        if proc.stdin is not None and stdin_view is not None:
            if len(stdin_view) == 0:
                proc.stdin.close()
            else:
                os.set_blocking(proc.stdin.fileno(), False)
                sel.register(proc.stdin, selectors.EVENT_WRITE, data="stdin")

        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                proc.kill()
                proc.wait()
                raise DocMoveError(f"git {' '.join(args[:2])} timed out after {GIT_TIMEOUT_SECONDS}s")
            events = sel.select(timeout=min(remaining, 0.25))
            for key, _ in events:
                fd = key.fd
                kind = key.data
                if kind == "stdin":
                    if stdin_view is None:
                        sel.unregister(key.fileobj)
                        continue
                    try:
                        written = os.write(fd, stdin_view[stdin_offset : stdin_offset + 65536])
                    except BlockingIOError:
                        continue
                    except BrokenPipeError:
                        sel.unregister(key.fileobj)
                        if proc.stdin is not None:
                            proc.stdin.close()
                        continue
                    stdin_offset += written
                    if stdin_offset >= len(stdin_view):
                        sel.unregister(key.fileobj)
                        if proc.stdin is not None:
                            proc.stdin.close()
                    continue
                try:
                    chunk = os.read(fd, 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    sel.unregister(key.fileobj)
                    continue
                if kind == "stdout":
                    stdout_total += len(chunk)
                    if stdout_total > max_bytes:
                        proc.kill()
                        proc.wait()
                        raise DocMoveError(f"git output exceeded limit ({max_bytes} bytes)")
                    stdout_chunks.append(chunk)
                else:
                    if stderr_total < MAX_GIT_STDERR_BYTES:
                        take = chunk[: MAX_GIT_STDERR_BYTES - stderr_total]
                        stderr_chunks.append(take)
                        stderr_total += len(take)

        remaining = max(0.0, deadline - time.monotonic())
        try:
            proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired as exc:
            proc.kill()
            proc.wait()
            raise DocMoveError(f"git {' '.join(args[:2])} timed out after {GIT_TIMEOUT_SECONDS}s") from exc
    finally:
        sel.close()
        if proc.stdin is not None:
            with contextlib.suppress(OSError):
                proc.stdin.close()
        proc.stdout.close()
        proc.stderr.close()

    out = b"".join(stdout_chunks)
    err = b"".join(stderr_chunks)
    if proc.returncode != 0:
        err_text = sanitize_log_text(err.decode("utf-8", errors="replace").strip())
        raise DocMoveError(f"git {' '.join(args[:2])} failed (exit {proc.returncode}): {err_text}")
    return out


def hash_object_bytes(git_bin: str, repo: Path, data: bytes) -> str:
    """Write raw bytes to the git object database via stdin without reading the working tree."""
    out = run_git(git_bin, repo, ["hash-object", "-w", "--no-filters", "--stdin"], max_bytes=128, stdin_data=data)
    sha = out.decode("ascii", errors="strict").strip()
    if len(sha) not in (40, 64) or any(ch not in "0123456789abcdef" for ch in sha):
        raise DocMoveError(f"unexpected git hash-object output: {q(sha)}")
    return sha


def update_git_index(
    git_bin: str,
    repo: Path,
    *,
    removals: list[str],
    additions: list[tuple[str, str, str]],
) -> None:
    """Atomically update git index entries via NUL-delimited --index-info (no working-tree path writes)."""
    if not removals and not additions:
        return
    zero_sha = "0" * (len(additions[0][1]) if additions else 40)
    records: list[bytes] = []
    for path in sorted(removals):
        records.append(f"0 {zero_sha}\t{path}\0".encode())
    for git_mode, sha, path in sorted(additions, key=lambda item: item[2]):
        records.append(f"{git_mode} {sha}\t{path}\0".encode())
    run_git(git_bin, repo, ["update-index", "-z", "--index-info"], max_bytes=65536, stdin_data=b"".join(records))


def verify_git_repo_root(git_bin: str, repo: Path, root_fd: int) -> None:
    """Ensure --repo is the exact top-level directory of a git worktree."""
    out = run_git(git_bin, repo, ["rev-parse", "--show-toplevel"], max_bytes=4096)
    toplevel_str = out.decode("utf-8", errors="strict").rstrip("\r\n")
    try:
        top_st = os.stat(toplevel_str)
        root_st = os.fstat(root_fd)
    except OSError as exc:
        raise DocMoveError(f"cannot verify git worktree root: {exc}") from exc
    if (top_st.st_dev, top_st.st_ino) != (root_st.st_dev, root_st.st_ino):
        raise DocMoveError(f"--repo {q(str(repo))} must be the git repository top-level directory")


def list_tracked_index_entries(git_bin: str, repo: Path) -> dict[str, tuple[str, str]]:
    """Return mapping of tracked repo-relative path -> (git index mode, blob sha)."""
    out = run_git(git_bin, repo, ["ls-files", "-s", "-z"])
    tracked: dict[str, tuple[str, str]] = {}
    for entry in out.split(b"\x00"):
        if not entry:
            continue
        meta, sep, path_bytes = entry.partition(b"\t")
        if not sep:
            raise DocMoveError("malformed git ls-files -s -z entry")
        meta_parts = meta.decode("ascii", errors="replace").split(" ")
        if len(meta_parts) < 3:
            raise DocMoveError("malformed git ls-files metadata")
        mode, blob_sha = meta_parts[0], meta_parts[1]
        try:
            rel_path = path_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise DocMoveError(f"tracked path is not valid UTF-8: {exc}") from exc
        if len(tracked) >= MAX_TRACKED_FILES:
            raise DocMoveError(f"tracked file count exceeds limit ({MAX_TRACKED_FILES})")
        tracked[rel_path] = (mode, blob_sha)
    return tracked


def list_tracked_files(git_bin: str, repo: Path) -> dict[str, str]:
    """Return mapping of tracked repo-relative path -> git index mode (e.g. '100644')."""
    return {path: mode for path, (mode, _sha) in list_tracked_index_entries(git_bin, repo).items()}


# ---------------------------------------------------------------------------
# Registry loading and validation
# ---------------------------------------------------------------------------


def _resolve_destination(page: str, new_path: str, subfolder: str, action: str, repo_path: str) -> str:
    if action == "keep":
        if new_path:
            dest = validate_relpath(new_path, label="new_path")
            if dest != repo_path:
                raise DocMoveError(f"keep row for {q(repo_path)} cannot specify different new_path {q(dest)}")
        if page:
            pname = validate_page_name(page)
            fname = pname if pname.endswith(".md") else f"{pname}.md"
            dest = f"{subfolder}/{fname}" if subfolder else fname
            if dest != repo_path:
                raise DocMoveError(f"keep row for {q(repo_path)} cannot specify different page {q(page)}")
        return repo_path

    dest_from_new: str | None = None
    dest_from_page: str | None = None
    if new_path:
        dest_from_new = validate_relpath(new_path, label="new_path")
    if page:
        pname = validate_page_name(page)
        fname = pname if pname.endswith(".md") else f"{pname}.md"
        dest_from_page = validate_relpath(f"{subfolder}/{fname}" if subfolder else fname, label="page destination")
    if dest_from_new and dest_from_page and dest_from_new != dest_from_page:
        raise DocMoveError(
            f"row for {q(repo_path)} specifies conflicting new_path {q(dest_from_new)} and page {q(dest_from_page)}"
        )
    resolved = dest_from_new or dest_from_page
    if not resolved:
        raise DocMoveError(f"row for {q(repo_path)} (action={q(action)}) requires a destination")
    return resolved


def load_registry_csv(map_path: str, *, subfolder: str) -> list[RegistryRow]:
    """Read and strictly validate the registry CSV file."""
    raw = read_map_file(map_path)
    text = decode_utf8(raw, label=f"registry {q(map_path)}")
    if text.startswith("\ufeff"):
        text = text[1:]
    reader = csv.reader(io.StringIO(text, newline=""))
    try:
        headers = next(reader)
    except StopIteration as exc:
        raise DocMoveError(f"registry {q(map_path)} is empty") from exc

    cleaned_headers = [h.strip() for h in headers]
    if any(not h for h in cleaned_headers):
        raise DocMoveError("registry header contains an empty column name")
    if len(set(cleaned_headers)) != len(cleaned_headers):
        raise DocMoveError("registry header contains duplicate column names")
    unknown = sorted(set(cleaned_headers) - ALLOWED_MAP_COLUMNS)
    if unknown:
        raise DocMoveError(f"registry header contains unknown column(s): {', '.join(q(u) for u in unknown)}")
    if "repo_path" not in cleaned_headers or "action" not in cleaned_headers:
        raise DocMoveError("registry header must include 'repo_path' and 'action'")
    if "page" not in cleaned_headers and "new_path" not in cleaned_headers:
        raise DocMoveError("registry header must include 'page' or 'new_path'")

    idx = {name: i for i, name in enumerate(cleaned_headers)}
    rows: list[RegistryRow] = []
    for row_num, raw_row in enumerate(reader, start=2):
        if not raw_row or all(not cell.strip() for cell in raw_row):
            continue
        if len(raw_row) != len(cleaned_headers):
            raise DocMoveError(f"registry row {row_num}: expected {len(cleaned_headers)} columns, got {len(raw_row)}")
        if len(rows) >= MAX_MAP_ROWS:
            raise DocMoveError(f"registry exceeds maximum row limit ({MAX_MAP_ROWS})")

        def _cell(col: str, row_data: list[str] = raw_row) -> str:
            return row_data[idx[col]].strip() if col in idx else ""

        repo_path = validate_relpath(_cell("repo_path"), label=f"row {row_num} repo_path")
        action = _cell("action")
        if action not in ALLOWED_ACTIONS:
            raise DocMoveError(f"registry row {row_num}: invalid action {q(action)}")
        order_raw = _cell("order")
        order_val: int | None = None
        if order_raw:
            if not ORDER_RE.fullmatch(order_raw):
                raise DocMoveError(f"registry row {row_num}: order {q(order_raw)} must be a positive integer")
            order_val = int(order_raw)
        dest = _resolve_destination(_cell("page"), _cell("new_path"), subfolder, action, repo_path)
        section = _cell("section")
        rows.append(
            RegistryRow(
                repo_path=repo_path,
                destination=dest,
                action=action,
                order=order_val,
                section=section,
                row_num=row_num,
            )
        )

    if not rows:
        raise DocMoveError(f"registry {q(map_path)} contains no data rows")
    return rows


def build_plan(
    rows: list[RegistryRow],
    tracked: dict[str, str],
    root_fd: int,
    *,
    report_path: str | None,
    strict: bool,
) -> MovePlan:
    """Validate cross-row semantics, git tracking, collisions, and topological ordering."""
    if report_path is not None:
        validate_relpath(report_path, label="--report")

    by_source: dict[str, list[RegistryRow]] = {}
    for row in rows:
        by_source.setdefault(row.repo_path, []).append(row)

    # Validate per-source action consistency.
    kept_paths: set[str] = set()
    split_paths: set[str] = set()
    stub_targets: dict[str, str] = {}
    moving_rows: list[RegistryRow] = []

    for src, src_rows in sorted(by_source.items()):
        non_stub = [r for r in src_rows if r.action != "stub"]
        stubs = [r for r in src_rows if r.action == "stub"]
        if len(stubs) > 1:
            raise DocMoveError(f"duplicate stub rows for {q(src)}")
        if stubs:
            stub_row = stubs[0]
            if stub_row.destination == src:
                raise DocMoveError(f"stub for {q(src)} cannot point to itself")
            stub_targets[src] = stub_row.destination

        if not non_stub:
            # Pure stub row: must not clobber an existing tracked or on-disk file!
            if src in tracked or path_exists_confined(root_fd, src):
                raise DocMoveError(f"stub path {q(src)} already exists and is not being moved")
            continue

        actions = {r.action for r in non_stub}
        if actions == {"split-into"}:
            if stubs:
                raise DocMoveError(f"split-into source {q(src)} cannot also declare a stub row")
            seen_dests: set[str] = set()
            for r in non_stub:
                if r.destination in seen_dests:
                    raise DocMoveError(f"split-into source {q(src)} lists duplicate destination {q(r.destination)}")
                seen_dests.add(r.destination)
            split_paths.add(src)
        else:
            if len(non_stub) > 1:
                raise DocMoveError(f"ambiguous multiple non-split rows for source {q(src)}")
            only = non_stub[0]
            if only.action == "keep":
                if stubs:
                    raise DocMoveError(f"keep source {q(src)} cannot also declare a stub row")
                kept_paths.add(src)
            else:
                if stubs and only.destination == src:
                    raise DocMoveError(f"cannot create stub at {q(src)} when file stays in place")
                moving_rows.append(only)

        # Every non-stub source must be a tracked regular file in git.
        if src not in tracked:
            raise DocMoveError(f"source {q(src)} is not a git-tracked file")
        if tracked[src] not in ("100644", "100755"):
            raise DocMoveError(f"source {q(src)} is not a regular tracked file (git mode {q(tracked[src])})")

    # Group moving rows by destination and enforce deterministic ordering.
    dst_rows: dict[str, list[RegistryRow]] = {}
    for row in moving_rows:
        dst_rows.setdefault(row.destination, []).append(row)

    groups_by_dst: dict[str, MergeGroup] = {}
    move_map: dict[str, str] = {}
    for dst, grp in sorted(dst_rows.items()):
        grp_actions = {r.action for r in grp}
        if len(grp_actions) > 1:
            raise DocMoveError(
                f"destination {q(dst)} mixes incompatible actions: {', '.join(sorted(q(a) for a in grp_actions))}"
            )
        action = next(iter(grp_actions))
        if action == "move" and len(grp) > 1:
            srcs = ", ".join(q(r.repo_path) for r in grp)
            raise DocMoveError(f"multiple sources cannot 'move' to the same destination {q(dst)}: {srcs}")
        if action in ("merge-into", "archive-into") and len(grp) > 1:
            seen_orders: set[int] = set()
            for r in grp:
                if r.order is None:
                    raise DocMoveError(
                        f"{action} destination {q(dst)} has multiple sources; row {r.row_num} ({q(r.repo_path)}) "
                        "requires an explicit positive integer 'order'"
                    )
                if r.order in seen_orders:
                    raise DocMoveError(f"{action} destination {q(dst)} has duplicate order {r.order}")
                seen_orders.add(r.order)
            ordered = tuple(sorted(grp, key=lambda r: (r.order if r.order is not None else 0, r.repo_path)))
        else:
            ordered = tuple(sorted(grp, key=lambda r: (r.order if r.order is not None else 1, r.repo_path)))
        groups_by_dst[dst] = MergeGroup(destination=dst, action=action, sources=ordered)
        for r in ordered:
            move_map[r.repo_path] = dst

    # Validate destination collisions with unmoved tracked files, untracked on-disk files, and report.
    moving_sources = set(move_map)
    for dst, group in sorted(groups_by_dst.items()):
        group_srcs = {r.repo_path for r in group.sources}
        if dst in tracked and dst not in moving_sources:
            raise DocMoveError(f"destination {q(dst)} already exists as an unmoved tracked file")
        if dst not in tracked and path_exists_confined(root_fd, dst):
            raise DocMoveError(f"destination {q(dst)} already exists on disk as an untracked path")
        if dst in stub_targets and dst not in group_srcs:
            raise DocMoveError(f"destination {q(dst)} collides with stub path")

    if report_path is not None:
        if report_path in moving_sources or report_path in groups_by_dst or report_path in stub_targets:
            raise DocMoveError(f"--report path {q(report_path)} collides with a registry source, destination, or stub")
        if report_path in kept_paths or report_path in split_paths:
            raise DocMoveError(f"--report path {q(report_path)} collides with a registry entry")
        if report_path in tracked or path_exists_confined(root_fd, report_path):
            raise DocMoveError(f"--report path {q(report_path)} already exists on disk")

    # Topologically order groups so chained moves (A->B, B->C) vacate destinations first and cycles fail closed.
    ordered_groups = _toposort_groups(groups_by_dst)

    # Compute exact post-move file set and verify no case-insensitive collisions anywhere.
    remaining_tracked = set(tracked) - moving_sources
    post_move_files = remaining_tracked | set(groups_by_dst) | set(stub_targets)
    if report_path is not None:
        post_move_files.add(report_path)

    folded_seen: dict[str, str] = {}
    ancestor_dirs: dict[str, str] = {}
    for path in sorted(post_move_files):
        key = fold_path_key(path)
        if key in folded_seen and folded_seen[key] != path:
            raise DocMoveError(f"case-colliding paths in resulting tree: {q(folded_seen[key])} and {q(path)}")
        folded_seen[key] = path
        parts = path.split("/")
        for depth in range(1, len(parts)):
            prefix = "/".join(parts[:depth])
            prefix_key = fold_path_key(prefix)
            ancestor_dirs.setdefault(prefix_key, path)

    for path in sorted(post_move_files):
        key = fold_path_key(path)
        if key in ancestor_dirs:
            raise DocMoveError(
                f"file/directory prefix collision in resulting tree: {q(path)} and {q(ancestor_dirs[key])}"
            )

    # Verify stub targets resolve to post-move files (or known split destinations).
    split_dests = {r.destination for r in rows if r.action == "split-into"}
    for stub_src, stub_dst in sorted(stub_targets.items()):
        if stub_dst not in post_move_files and stub_dst not in split_dests:
            raise DocMoveError(f"stub {q(stub_src)} points to nonexistent target {q(stub_dst)}")

    # --strict: require every tracked *.md file (except --report) to appear in the registry.
    if strict:
        mapped_sources = set(by_source)
        unmapped_md = sorted(
            p
            for p, mode in tracked.items()
            if p.endswith(".md") and mode in ("100644", "100755") and p != report_path and p not in mapped_sources
        )
        if unmapped_md:
            sample = ", ".join(q(p) for p in unmapped_md[:10])
            extra = f" (+{len(unmapped_md) - 10} more)" if len(unmapped_md) > 10 else ""
            raise DocMoveError(f"--strict: tracked Markdown file(s) missing from registry: {sample}{extra}")

    return MovePlan(
        rows=tuple(rows),
        groups=tuple(ordered_groups),
        move_map=move_map,
        stub_targets=stub_targets,
        kept_paths=frozenset(kept_paths),
        split_paths=frozenset(split_paths),
        post_move_files=frozenset(post_move_files),
    )


def _toposort_groups(groups_by_dst: dict[str, MergeGroup]) -> list[MergeGroup]:
    """Topologically sort move/merge groups so a vacating source moves before another moves into it."""
    # If group G1 has destination D, and another group G2 uses D as a source, G2 MUST run before G1.
    src_to_dst: dict[str, str] = {}
    for dst, grp in groups_by_dst.items():
        for row in grp.sources:
            src_to_dst[row.repo_path] = dst

    deps: dict[str, set[str]] = {}
    for dst in groups_by_dst:
        dep_dst = src_to_dst.get(dst)
        if dep_dst is not None and dep_dst != dst:
            deps[dst] = {dep_dst}
        else:
            deps[dst] = set()

    # Kahn's algorithm with deterministic sorted tie-breaking.
    result: list[MergeGroup] = []
    ready = sorted(dst for dst, dset in deps.items() if not dset)
    visited: set[str] = set()
    while ready:
        cur = ready.pop(0)
        visited.add(cur)
        result.append(groups_by_dst[cur])
        for candidate, dset in deps.items():
            if cur in dset:
                dset.remove(cur)
                if not dset and candidate not in visited:
                    ready.append(candidate)
                    ready.sort()

    if len(result) != len(groups_by_dst):
        cyclic = sorted(set(groups_by_dst) - visited)
        raise DocMoveError(
            f"cyclic move/merge destinations cannot be ordered safely: {', '.join(q(c) for c in cyclic)}"
        )
    return result


# ---------------------------------------------------------------------------
# Linear-time O(N) Markdown parser and link rewriter
# ---------------------------------------------------------------------------


def _leading_indent(line: str) -> int:
    col = 0
    for ch in line:
        if ch == " ":
            col += 1
        elif ch == "\t":
            col += 4 - (col % 4)
        else:
            break
    return col


def _strip_blockquote_prefix(line: str) -> str:
    i = 0
    n = len(line)
    while i < n:
        spaces = 0
        while i < n and line[i] == " " and spaces < 3:
            i += 1
            spaces += 1
        if i < n and line[i] == ">":
            i += 1
            if i < n and line[i] == " ":
                i += 1
            continue
        return line[i - spaces :]
    return ""


def _parse_fence_open(line: str) -> tuple[str, int] | None:
    inner = _strip_blockquote_prefix(line)
    i = 0
    while i < len(inner) and inner[i] == " " and i < 3:
        i += 1
    if i >= len(inner) or inner[i] not in ("`", "~"):
        return None
    ch = inner[i]
    j = i
    while j < len(inner) and inner[j] == ch:
        j += 1
    run_len = j - i
    if run_len < 3:
        return None
    info = inner[j:]
    if ch == "`" and "`" in info:
        return None
    return (ch, run_len)


def _is_fence_close(line: str, fence_char: str, fence_len: int) -> bool:
    inner = _strip_blockquote_prefix(line)
    i = 0
    while i < len(inner) and inner[i] == " " and i < 3:
        i += 1
    j = i
    while j < len(inner) and inner[j] == fence_char:
        j += 1
    if j - i < fence_len:
        return False
    return inner[j:].strip(" \t") == ""


def _split_markdown_blocks(text: str) -> list[tuple[str, str]]:
    """Split Markdown into ('code', chunk) and ('prose', chunk) segments in strict O(N) time.

    Fenced code blocks (backtick or tilde, matching char and >= length) and CommonMark
    indented code blocks (4+ spaces or tab outside paragraphs and list continuations)
    are emitted verbatim as ('code', ...) chunks.
    """
    raw_lines = text.splitlines(keepends=True)
    blocks: list[tuple[str, str]] = []
    buf_kind: str | None = None
    buf_parts: list[str] = []

    def _emit(kind: str, line: str) -> None:
        nonlocal buf_kind
        if buf_kind == kind:
            buf_parts.append(line)
        else:
            if buf_kind is not None:
                blocks.append((buf_kind, "".join(buf_parts)))
                buf_parts.clear()
            buf_kind = kind
            buf_parts.append(line)

    fence: tuple[str, int] | None = None
    in_indented_code = False
    in_paragraph = False
    list_indent: int | None = None

    for raw_line in raw_lines:
        line_no_nl = raw_line.rstrip("\r\n")
        stripped = line_no_nl.strip()

        if fence is not None:
            _emit("code", raw_line)
            if _is_fence_close(line_no_nl, fence[0], fence[1]):
                fence = None
                in_paragraph = False
            continue

        if not stripped:
            # Blank lines keep indented-code state alive if followed by another indented line,
            # and always end a paragraph.
            _emit("code" if in_indented_code else "prose", raw_line)
            in_paragraph = False
            continue

        first_ch = line_no_nl[0]
        indent = _leading_indent(line_no_nl) if first_ch in (" ", "\t") else 0
        if in_indented_code:
            if indent >= 4:
                _emit("code", raw_line)
                continue
            in_indented_code = False

        if not in_paragraph:
            is_indented = indent >= (list_indent + 4) if list_indent is not None else indent >= 4
            if is_indented:
                in_indented_code = True
                _emit("code", raw_line)
                continue

        if first_ch in (" ", "\t", "-", "+", "*") or first_ch.isdigit():
            list_match = LIST_MARKER_RE.match(line_no_nl)
            if list_match:
                list_indent = _leading_indent(line_no_nl[: list_match.end()])
            elif indent == 0:
                list_indent = None
        else:
            list_indent = None

        if first_ch in (" ", "`", "~", ">"):
            opened = _parse_fence_open(line_no_nl)
            if opened is not None:
                fence = opened
                in_paragraph = False
                _emit("code", raw_line)
                continue

        if first_ch in (" ", "#", "-", "*", "_"):
            in_paragraph = not (HEADING_RE.match(line_no_nl) or THEMATIC_BREAK_RE.match(line_no_nl))
        else:
            in_paragraph = True
        _emit("prose", raw_line)

    if buf_kind is not None:
        blocks.append((buf_kind, "".join(buf_parts)))
    return blocks


def _build_backtick_index(text: str) -> dict[int, list[tuple[int, int]]]:
    """Pre-index backtick runs by length for O(N) inline code span matching."""
    if "`" not in text:
        return {}
    runs: dict[int, list[tuple[int, int]]] = {}
    for m in BACKTICK_RUN_RE.finditer(text):
        tok = m.group(0)
        if tok[0] == "`":
            runs.setdefault(len(tok), []).append(m.span())
    return runs


def _parse_inline_destination(text: str, open_paren: int) -> tuple[int, int, int, bool] | None:
    """Parse '(' [ws] dest [ws title] [ws] ')' starting at open_paren.

    Returns (dest_start, dest_end, close_paren_idx, is_angle) or None.
    Bounded to prevent quadratic scanning on malformed input.
    """
    n = len(text)
    if text.find(")", open_paren + 1, min(n, open_paren + MAX_LINK_DEST_LEN + MAX_LINK_TITLE_LEN + 64)) == -1:
        return None
    i = open_paren + 1
    while i < n and text[i] in (" ", "\t"):
        i += 1
    if i >= n or text[i] == ")":
        return None
    is_angle = False
    if text[i] == "<":
        is_angle = True
        dest_start = i + 1
        i += 1
        limit = min(n, dest_start + MAX_LINK_DEST_LEN)
        while i < limit:
            if text[i] == "\\" and i + 1 < limit:
                i += 2
                continue
            if text[i] == ">":
                dest_end = i
                i += 1
                break
            if text[i] in ("\n", "\r", "<"):
                return None
            i += 1
        else:
            return None
    else:
        dest_start = i
        depth = 0
        limit = min(n, dest_start + MAX_LINK_DEST_LEN)
        while i < limit:
            ch = text[i]
            if ch == "\\" and i + 1 < limit:
                i += 2
                continue
            if ch == "(":
                depth += 1
                if depth > MAX_PAREN_DEPTH:
                    return None
                i += 1
                continue
            if ch == ")":
                if depth == 0:
                    return (dest_start, i, i, False)
                depth -= 1
                i += 1
                continue
            if ch in (" ", "\t", "\n", "\r"):
                break
            i += 1
        dest_end = i
        if dest_end == dest_start or depth != 0:
            return None

    ws_start = i
    while i < n and text[i] in (" ", "\t"):
        i += 1
    if i < n and text[i] == ")":
        return (dest_start, dest_end, i, is_angle)

    # Optional title must follow whitespace (or newline)
    if i == ws_start and not is_angle:
        return None
    if i < n and text[i] == "\n":
        i += 1
        while i < n and text[i] in (" ", "\t"):
            i += 1
    if i < n and text[i] in ('"', "'", "("):
        close_q = ")" if text[i] == "(" else text[i]
        i += 1
        tlimit = min(n, i + MAX_LINK_TITLE_LEN)
        while i < tlimit:
            if text[i] == "\\" and i + 1 < tlimit:
                i += 2
                continue
            if text[i] == close_q:
                i += 1
                break
            if text[i] == "\n" and i + 1 < tlimit and text[i + 1] == "\n":
                return None
            i += 1
        else:
            return None
        while i < n and text[i] in (" ", "\t"):
            i += 1
        if i < n and text[i] == ")":
            return (dest_start, dest_end, i, is_angle)
    return None


def _parse_ref_def(text: str, line_start: int) -> tuple[int, int, int, bool] | None:
    """Parse a CommonMark reference link definition (single-line or two-line) at line_start.

    Supports:
      - ``[ref]: path``
      - ``[ref]: path "title"``
      - ``[ref]:\\n  path``
      - ``[ref]:\\n  path\\n  "title"``
      - ``[multi\\nline]: path``

    Returns (dest_start, dest_end, next_pos_after_dest_line, is_angle) or None.
    """
    n = len(text)
    i = line_start
    spaces = 0
    while i < n and text[i] == " " and spaces < 3:
        i += 1
        spaces += 1
    if i >= n or text[i] != "[":
        return None
    j = i + 1
    label_limit = min(n, j + MAX_REF_LABEL_LEN)
    has_non_ws = False
    while j < label_limit:
        ch = text[j]
        if ch == "\\" and j + 1 < label_limit:
            has_non_ws = True
            j += 2
            continue
        if ch == "]":
            break
        if ch == "[":
            return None
        if ch == "\n" and j + 1 < label_limit and text[j + 1] == "\n":
            return None
        if not ch.isspace():
            has_non_ws = True
        j += 1
    else:
        return None
    if not has_non_ws or j + 1 >= n or text[j + 1] != ":":
        return None

    k = j + 2
    while k < n and text[k] in (" ", "\t"):
        k += 1
    # Allow at most one line break between '[label]:' and the destination.
    if k < n and text[k] == "\r":
        k += 1
    if k < n and text[k] == "\n":
        k += 1
        while k < n and text[k] in (" ", "\t"):
            k += 1
    if k >= n or text[k] in ("\n", "\r"):
        return None

    is_angle = False
    if text[k] == "<":
        is_angle = True
        dest_start = k + 1
        k += 1
        limit = min(n, dest_start + MAX_LINK_DEST_LEN)
        while k < limit:
            ch = text[k]
            if ord(ch) < 0x20 or ord(ch) == 0x7F:
                return None
            if ch == "\\" and k + 1 < limit:
                nxt = text[k + 1]
                if ord(nxt) < 0x20 or ord(nxt) == 0x7F:
                    return None
                k += 2
                continue
            if ch == ">":
                dest_end = k
                k += 1
                break
            if ch == "<":
                return None
            k += 1
        else:
            return None
    else:
        dest_start = k
        limit = min(n, dest_start + MAX_LINK_DEST_LEN)
        depth = 0
        while k < limit:
            ch = text[k]
            if ch in (" ", "\t", "\n", "\r"):
                break
            if ord(ch) < 0x20 or ord(ch) == 0x7F:
                return None
            if ch == "\\" and k + 1 < limit:
                nxt = text[k + 1]
                if ord(nxt) < 0x20 or ord(nxt) == 0x7F or nxt in (" ", "\t", "\n", "\r"):
                    return None
                k += 2
                continue
            if ch == "(":
                depth += 1
                if depth > MAX_PAREN_DEPTH:
                    return None
            elif ch == ")":
                if depth == 0:
                    return None
                depth -= 1
            k += 1
        dest_end = k
        if dest_end == dest_start or depth != 0:
            return None

    # Validate remainder of the destination line: only optional spaces and optional title allowed.
    rem = k
    while rem < n and text[rem] in (" ", "\t"):
        rem += 1
    if rem < n and text[rem] not in ("\n", "\r"):
        if text[rem] not in ('"', "'", "("):
            return None
        close_q = ")" if text[rem] == "(" else text[rem]
        rem += 1
        tlimit = min(n, rem + MAX_LINK_TITLE_LEN)
        while rem < tlimit:
            if text[rem] == "\\" and rem + 1 < tlimit:
                rem += 2
                continue
            if text[rem] == close_q:
                rem += 1
                break
            if text[rem] in ("\n", "\r"):
                return None
            rem += 1
        else:
            return None
        while rem < n and text[rem] in (" ", "\t"):
            rem += 1
        if rem < n and text[rem] not in ("\n", "\r"):
            return None

    if rem < n and text[rem] == "\r":
        rem += 1
    if rem < n and text[rem] == "\n":
        rem += 1
    return (dest_start, dest_end, rem, is_angle)


def _rewrite_link_target(
    raw_target: str,
    *,
    old_dir: str,
    new_dir: str,
    move_map: dict[str, str],
    post_move_files: frozenset[str],
    subfolder: str,
    strict: bool,
    src_label: str,
    broken_links: list[str],
) -> str:
    """Compute rewritten relative target for one Markdown link destination."""
    if not raw_target or raw_target.startswith(("#", "/", "//")):
        return raw_target
    if EXTERNAL_SCHEME_RE.match(raw_target):
        return raw_target

    # Split optional #fragment and ?query cleanly while preserving order.
    frag = ""
    base = raw_target
    hash_idx = base.find("#")
    if hash_idx != -1:
        frag = base[hash_idx:]
        base = base[:hash_idx]
    query = ""
    q_idx = base.find("?")
    if q_idx != -1:
        query = base[q_idx:]
        base = base[:q_idx]
    if not base:
        return raw_target

    # Check if this is an extensionless wiki-style Name link (e.g. 'Old-Page' -> 'wiki/Old-Page.md').
    is_extensionless_wiki = "." not in posixpath.basename(base) and "/" not in base
    candidates: list[tuple[str, bool]] = []
    joined = posixpath.normpath(posixpath.join(old_dir, base) if old_dir else base)
    if not joined.startswith("..") and joined != ".":
        candidates.append((joined, False))
    if is_extensionless_wiki:
        md_in_dir = posixpath.normpath(posixpath.join(old_dir, f"{base}.md") if old_dir else f"{base}.md")
        if not md_in_dir.startswith(".."):
            candidates.append((md_in_dir, True))
        if subfolder:
            md_in_sub = posixpath.normpath(posixpath.join(subfolder, f"{base}.md"))
            if md_in_sub not in {c[0] for c in candidates}:
                candidates.append((md_in_sub, True))

    # Resolve against move_map first, then against existing post_move_files.
    resolved_dst: str | None = None
    matched_as_wiki = False
    for cand_path, as_wiki in candidates:
        if cand_path in move_map:
            resolved_dst = move_map[cand_path]
            matched_as_wiki = as_wiki
            break
    if resolved_dst is None:
        for cand_path, as_wiki in candidates:
            if cand_path in post_move_files:
                resolved_dst = cand_path
                matched_as_wiki = as_wiki
                break

    if resolved_dst is None:
        if strict:
            broken_links.append(f"{src_label}: unresolved link {q(raw_target)}")
        return raw_target

    # Compute relative path from new_dir to resolved_dst.
    start_dir = new_dir if new_dir else "."
    rel_new = posixpath.relpath(resolved_dst, start=start_dir)
    if matched_as_wiki and "/" not in rel_new and rel_new.endswith(".md"):
        rel_new = rel_new[:-3]
    return f"{rel_new}{query}{frag}"


def _rewrite_wikilink_inner(
    inner: str,
    *,
    old_dir: str,
    move_map: dict[str, str],
    post_move_files: frozenset[str],
    subfolder: str,
    strict: bool,
    src_label: str,
    broken_links: list[str],
) -> str:
    """Rewrite [[Target]], [[Target#Frag]], [[Target|Alias]], or [[Target#Frag|Alias]]."""
    alias_sep = ""
    alias = ""
    target_part = inner
    if "|" in inner:
        target_part, alias = inner.split("|", 1)
        alias_sep = "|"
    frag = ""
    page_part = target_part
    if "#" in target_part:
        page_part, frag_rest = target_part.split("#", 1)
        frag = f"#{frag_rest}"
    clean_page = page_part.strip()
    if not clean_page:
        return inner
    if "/" in clean_page or "\\" in clean_page:
        if strict:
            broken_links.append(f"{src_label}: unresolved wikilink {q(inner)}")
        return inner

    fname = clean_page if clean_page.endswith(".md") else f"{clean_page}.md"
    had_ext = clean_page.endswith(".md")
    search_paths: list[str] = []
    if old_dir:
        search_paths.append(posixpath.normpath(posixpath.join(old_dir, fname)))
    else:
        search_paths.append(fname)
    if subfolder:
        sub_p = posixpath.normpath(posixpath.join(subfolder, fname))
        if sub_p not in search_paths:
            search_paths.append(sub_p)

    for cand in search_paths:
        if cand in move_map:
            dst = move_map[cand]
            dst_base = posixpath.basename(dst)
            new_name = dst_base if had_ext else dst_base.removesuffix(".md")
            return f"{new_name}{frag}{alias_sep}{alias}"
    for cand in search_paths:
        if cand in post_move_files:
            return inner
    if strict:
        broken_links.append(f"{src_label}: unresolved wikilink {q(inner)}")
    return inner


def rewrite_markdown(
    text: str,
    *,
    old_rel_path: str,
    new_rel_path: str,
    move_map: dict[str, str],
    post_move_files: frozenset[str],
    subfolder: str,
    strict: bool = False,
) -> tuple[str, list[str]]:
    """Rewrite relative Markdown links, reference definitions, and wikilinks in O(N) time.

    Fenced code blocks, indented code blocks, and inline code spans are left completely untouched.
    Returns (rewritten_text, broken_links_list).
    """
    old_dir = posixpath.dirname(old_rel_path)
    new_dir = posixpath.dirname(new_rel_path)
    broken_links: list[str] = []
    blocks = _split_markdown_blocks(text)
    out_blocks: list[str] = []

    for kind, chunk in blocks:
        if kind == "code":
            out_blocks.append(chunk)
            continue
        out_blocks.append(
            _rewrite_prose_chunk(
                chunk,
                old_dir=old_dir,
                new_dir=new_dir,
                move_map=move_map,
                post_move_files=post_move_files,
                subfolder=subfolder,
                strict=strict,
                src_label=old_rel_path,
                broken_links=broken_links,
            )
        )

    return ("".join(out_blocks), broken_links)


def _rewrite_prose_chunk(
    chunk: str,
    *,
    old_dir: str,
    new_dir: str,
    move_map: dict[str, str],
    post_move_files: frozenset[str],
    subfolder: str,
    strict: bool,
    src_label: str,
    broken_links: list[str],
) -> str:
    """Single-pass O(N) token-jumping scanner over a non-code Markdown chunk."""
    has_ref = "]:" in chunk
    has_wiki = "[[" in chunk and "]]" in chunk
    has_inline = "[" in chunk and "](" in chunk and ")" in chunk
    if not has_ref and not has_wiki and not has_inline:
        return chunk

    runs = _build_backtick_index(chunk)
    cursors: dict[int, int] = dict.fromkeys(runs, 0)
    token_re = PROSE_TOKEN_RE if has_ref else INLINE_TOKEN_RE
    out: list[str] = []
    i = 0
    n = len(chunk)

    while i < n:
        match = token_re.search(chunk, i)
        if match is None:
            out.append(chunk[i:])
            break
        start, end = match.span()
        if start > i:
            out.append(chunk[i:start])
        tok = match.group(0)

        # Backslash escape
        if tok[0] == "\\":
            out.append(tok)
            i = end
            continue

        # Inline code span (matching backtick run length)
        if tok[0] == "`":
            k = end - start
            lst = runs.get(k, [])
            cur = cursors.get(k, 0)
            while cur < len(lst) and lst[cur][0] <= start:
                cur += 1
            cursors[k] = cur
            if cur < len(lst):
                close_end = lst[cur][1]
                out.append(chunk[start:close_end])
                i = close_end
            else:
                out.append(tok)
                i = end
            continue

        # Reference link definition at line start: [label]:
        if tok.endswith("]:"):
            ref = _parse_ref_def(chunk, start)
            if ref is not None:
                dest_start, dest_end, next_pos, _is_angle = ref
                old_target = chunk[dest_start:dest_end]
                new_target = _rewrite_link_target(
                    old_target,
                    old_dir=old_dir,
                    new_dir=new_dir,
                    move_map=move_map,
                    post_move_files=post_move_files,
                    subfolder=subfolder,
                    strict=strict,
                    src_label=src_label,
                    broken_links=broken_links,
                )
                out.append(chunk[start:dest_start])
                out.append(new_target)
                out.append(chunk[dest_end:next_pos])
                i = next_pos
                continue
            bracket_pos = chunk.find("[", start, end)
            advance_to = bracket_pos + 1 if bracket_pos != -1 else start + 1
            out.append(chunk[start:advance_to])
            i = advance_to
            continue

        # Wikilink [[Target]] / [[Target|Alias]]
        if tok.startswith("[["):
            inner = tok[2:-2]
            rewritten_inner = _rewrite_wikilink_inner(
                inner,
                old_dir=old_dir,
                move_map=move_map,
                post_move_files=post_move_files,
                subfolder=subfolder,
                strict=strict,
                src_label=src_label,
                broken_links=broken_links,
            )
            out.append("[[")
            out.append(rewritten_inner)
            out.append("]]")
            i = end
            continue

        # Inline link/image destination: ](...)
        if tok == "](":
            parsed = _parse_inline_destination(chunk, start + 1)
            if parsed is not None:
                dest_start, dest_end, close_paren, _is_angle = parsed
                old_target = chunk[dest_start:dest_end]
                new_target = _rewrite_link_target(
                    old_target,
                    old_dir=old_dir,
                    new_dir=new_dir,
                    move_map=move_map,
                    post_move_files=post_move_files,
                    subfolder=subfolder,
                    strict=strict,
                    src_label=src_label,
                    broken_links=broken_links,
                )
                out.append(chunk[start:dest_start])
                out.append(new_target)
                out.append(chunk[dest_end : close_paren + 1])
                i = close_paren + 1
                continue
            out.append(tok)
            i = end
            continue

        out.append(tok)
        i = end

    return "".join(out)


# ---------------------------------------------------------------------------
# Literal repo-relative doc path rewriting in tracked non-Markdown text files
# ---------------------------------------------------------------------------


def _is_path_token_char(ch: str) -> bool:
    return ch.isalnum() or ch in ("_", "-", ".", "/")


def rewrite_literal_paths(text: str, move_map: dict[str, str]) -> str:
    """Rewrite exact repo-relative moved doc paths in non-Markdown text with safe token boundaries."""
    if not move_map:
        return text
    # Fast skip if none of the moved paths' suffixes could appear.
    sorted_keys = sorted(move_map, key=len, reverse=True)
    if all(posixpath.basename(k) not in text for k in sorted_keys):
        return text
    pattern = re.compile("|".join(re.escape(k) for k in sorted_keys))

    def _replace(match: re.Match[str]) -> str:
        start, end = match.span()
        matched = match.group(0)
        if start > 0:
            prev = text[start - 1]
            if prev == "/":
                # Allow leading "./" prefix (e.g. "./docs/old.md"), reject "foo/docs/old.md" or "/docs/old.md".
                if not (
                    start >= 2
                    and text[start - 2 : start] == "./"
                    and (start == 2 or not _is_path_token_char(text[start - 3]))
                ):
                    return matched
            elif _is_path_token_char(prev):
                return matched
        if end < len(text) and _is_path_token_char(text[end]):
            return matched
        return move_map[matched]

    return pattern.sub(_replace, text)


# ---------------------------------------------------------------------------
# Embedded lossless line check (mirrors splitcheck.py for standalone -I mode)
# ---------------------------------------------------------------------------


def _strip_html_comments_line(line: str, in_comment: bool) -> tuple[str, bool]:
    if not in_comment and "<!--" not in line:
        return (line, False)
    runs = _build_backtick_index(line)
    cursors: dict[int, int] = dict.fromkeys(runs, 0)
    out: list[str] = []
    i = 0
    n = len(line)
    while i < n:
        if in_comment:
            end_idx = line.find("-->", i)
            if end_idx == -1:
                return ("".join(out), True)
            in_comment = False
            i = end_idx + 3
            continue
        if line[i] == "\\" and i + 1 < n:
            out.append(line[i : i + 2])
            i += 2
            continue
        if line[i] == "`":
            j = i
            while j < n and line[j] == "`":
                j += 1
            k = j - i
            lst = runs.get(k, [])
            cur = cursors.get(k, 0)
            while cur < len(lst) and lst[cur][0] <= i:
                cur += 1
            cursors[k] = cur
            if cur < len(lst):
                close_end = lst[cur][1]
                out.append(line[i:close_end])
                i = close_end
            else:
                out.append(line[i:j])
                i = j
            continue
        if line.startswith("<!--", i):
            in_comment = True
            i += 4
            continue
        out.append(line[i])
        i += 1
    return ("".join(out), in_comment)


def _normalize_inline_links_for_check(line: str) -> str:
    has_wiki = "[[" in line and "]]" in line
    has_inline = "](" in line and ")" in line
    if not has_wiki and not has_inline:
        return line
    runs = _build_backtick_index(line)
    cursors: dict[int, int] = dict.fromkeys(runs, 0)
    out: list[str] = []
    i = 0
    n = len(line)
    while i < n:
        match = INLINE_TOKEN_RE.search(line, i)
        if match is None:
            out.append(line[i:])
            break
        start, end = match.span()
        if start > i:
            out.append(line[i:start])
        tok = match.group(0)
        if tok[0] == "\\":
            out.append(tok)
            i = end
            continue
        if tok[0] == "`":
            k = end - start
            lst = runs.get(k, [])
            cur = cursors.get(k, 0)
            while cur < len(lst) and lst[cur][0] <= start:
                cur += 1
            cursors[k] = cur
            if cur < len(lst):
                close_end = lst[cur][1]
                out.append(line[start:close_end])
                i = close_end
            else:
                out.append(tok)
                i = end
            continue
        if tok.startswith("[["):
            inner = tok[2:-2]
            if "|" in inner:
                _, alias = inner.split("|", 1)
                out.append(f"[[<LINK>|{alias}]]")
            else:
                out.append("[[<LINK>]]")
            i = end
            continue
        if tok == "](":
            parsed = _parse_inline_destination(line, start + 1)
            if parsed is not None:
                out.append("](<LINK>)")
                i = parsed[2] + 1
                continue
        out.append(tok)
        i = end
    return "".join(out)


def _match_ref_def_header(line: str) -> tuple[str, str] | None:
    i = 0
    n = len(line)
    while i < n and line[i] == " " and i < 3:
        i += 1
    if i >= n or line[i] != "[":
        return None
    j = i + 1
    limit = min(n, j + MAX_REF_LABEL_LEN)
    while j < limit:
        if line[j] == "\\" and j + 1 < limit:
            j += 2
            continue
        if line[j] == "]":
            break
        if line[j] == "[":
            return None
        j += 1
    else:
        return None
    if j == i + 1 or j + 1 >= n or line[j + 1] != ":":
        return None
    return (line[i : j + 2], line[j + 2 :])


def _is_ref_dest_line(line: str) -> bool:
    """Return True only when line is a valid CommonMark link-reference destination line."""
    if HEADING_RE.match(line) or THEMATIC_BREAK_RE.match(line) or LIST_MARKER_RE.match(line):
        return False
    stripped = line.lstrip(" \t")
    if not stripped or stripped.startswith(">"):
        return False
    n = len(stripped)
    i = 0
    if stripped[0] == "<":
        i = 1
        limit = min(n, 1 + MAX_LINK_DEST_LEN)
        while i < limit:
            ch = stripped[i]
            if ord(ch) < 0x20 or ord(ch) == 0x7F:
                return False
            if ch == "\\" and i + 1 < limit:
                nxt = stripped[i + 1]
                if ord(nxt) < 0x20 or ord(nxt) == 0x7F:
                    return False
                i += 2
                continue
            if ch == ">":
                i += 1
                break
            if ch == "<":
                return False
            i += 1
        else:
            return False
    else:
        limit = min(n, MAX_LINK_DEST_LEN)
        depth = 0
        while i < limit:
            ch = stripped[i]
            if ch in (" ", "\t", "\n", "\r"):
                break
            if ord(ch) < 0x20 or ord(ch) == 0x7F:
                return False
            if ch == "\\" and i + 1 < limit:
                nxt = stripped[i + 1]
                if ord(nxt) < 0x20 or ord(nxt) == 0x7F or nxt in (" ", "\t", "\n", "\r"):
                    return False
                i += 2
                continue
            if ch == "(":
                depth += 1
                if depth > MAX_PAREN_DEPTH:
                    return False
            elif ch == ")":
                if depth == 0:
                    return False
                depth -= 1
            i += 1
        if i == 0 or depth != 0:
            return False
    while i < n and stripped[i] in (" ", "\t"):
        i += 1
    if i == n:
        return True
    if stripped[i] not in ('"', "'", "("):
        return False
    close_q = ")" if stripped[i] == "(" else stripped[i]
    i += 1
    tlimit = min(n, i + MAX_LINK_TITLE_LEN)
    while i < tlimit:
        if stripped[i] == "\\" and i + 1 < tlimit:
            i += 2
            continue
        if stripped[i] == close_q:
            i += 1
            break
        i += 1
    else:
        return False
    return stripped[i:].strip(" \t") == ""


def _extract_normalized_counts(text: str) -> dict[tuple[str, str], int]:
    """Return multiset of (block_kind, normalized_line) for lossless verification."""
    counts: dict[tuple[str, str], int] = {}
    fence: tuple[str, int] | None = None
    in_indented_code = False
    in_paragraph = False
    list_indent: int | None = None
    in_html_comment = False
    awaiting_ref_dest = False

    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if fence is not None:
            if _is_fence_close(raw_line, fence[0], fence[1]):
                fence = None
                in_paragraph = False
            if stripped:
                key = ("code", raw_line.rstrip())
                counts[key] = counts.get(key, 0) + 1
            continue
        if not stripped:
            in_paragraph = False
            awaiting_ref_dest = False
            continue
        indent = _leading_indent(raw_line)
        if in_indented_code:
            if indent >= 4:
                key = ("code", raw_line.rstrip())
                counts[key] = counts.get(key, 0) + 1
                continue
            in_indented_code = False
        if not in_paragraph and not awaiting_ref_dest and not in_html_comment:
            is_indented = indent >= (list_indent + 4) if list_indent is not None else indent >= 4
            if is_indented:
                in_indented_code = True
                key = ("code", raw_line.rstrip())
                counts[key] = counts.get(key, 0) + 1
                continue
        list_match = LIST_MARKER_RE.match(raw_line)
        if list_match:
            list_indent = _leading_indent(raw_line[: list_match.end()])
        elif indent == 0:
            list_indent = None
        if not in_html_comment:
            opened = _parse_fence_open(raw_line)
            if opened is not None:
                fence = opened
                in_paragraph = False
                awaiting_ref_dest = False
                key = ("code", raw_line.rstrip())
                counts[key] = counts.get(key, 0) + 1
                continue
        cleaned, in_html_comment = _strip_html_comments_line(raw_line, in_html_comment)
        if not cleaned.strip():
            in_paragraph = False
            continue
        if awaiting_ref_dest:
            awaiting_ref_dest = False
            if _is_ref_dest_line(cleaned):
                in_paragraph = False
                ref_key = ("prose", "<LINK>")
                counts[ref_key] = counts.get(ref_key, 0) + 1
                continue
        ref_hdr = _match_ref_def_header(cleaned)
        if ref_hdr is not None and not in_paragraph:
            label_part, rest = ref_hdr
            if rest.strip() == "":
                awaiting_ref_dest = True
                key = ("prose", label_part.strip())
            else:
                key = ("prose", f"{label_part.strip()} <LINK>")
            counts[key] = counts.get(key, 0) + 1
            in_paragraph = False
            continue
        in_paragraph = not (HEADING_RE.match(cleaned) or THEMATIC_BREAK_RE.match(cleaned))
        norm = _normalize_inline_links_for_check(cleaned).strip()
        if norm:
            key = ("prose", norm)
            counts[key] = counts.get(key, 0) + 1
    return counts


def verify_no_lines_lost(source_texts: list[str], output_text: str, *, destination: str) -> None:
    """Fail closed if any non-blank normalized source line is missing from output_text."""
    expected: dict[tuple[str, str], int] = {}
    for src_text in source_texts:
        for line_key, count in _extract_normalized_counts(src_text).items():
            expected[line_key] = expected.get(line_key, 0) + count
    actual = _extract_normalized_counts(output_text)
    missing: list[str] = []
    for (block_kind, line), exp_count in expected.items():
        got = actual.get((block_kind, line), 0)
        if got < exp_count:
            missing.append(f"(lost {exp_count - got} [{block_kind}]) {sanitize_log_text(line, limit=80)}")
    if missing:
        detail = "; ".join(missing[:5])
        raise DocMoveError(f"lossless check failed for {q(destination)}: {detail}")


# ---------------------------------------------------------------------------
# Deterministic report rendering and execution engine
# ---------------------------------------------------------------------------


def render_report(plan: MovePlan) -> str:
    """Render a deterministic Markdown where-did-it-go report table (no clocks or hostnames)."""
    unique_sources = sorted({r.repo_path for r in plan.rows})
    lines: list[str] = [
        "# Where did it go",
        "",
        f"Source files accounted for: {len(unique_sources)}",
        "",
        "| Source | Destination | Action | Order |",
        "| --- | --- | --- | --- |",
    ]
    sorted_rows = sorted(
        plan.rows,
        key=lambda r: (r.repo_path, r.action, r.order if r.order is not None else 0, r.destination),
    )
    for row in sorted_rows:
        order_str = str(row.order) if row.order is not None else "-"
        lines.append(
            f"| `{escape_md_cell(row.repo_path)}` | `{escape_md_cell(row.destination)}` "
            f"| `{escape_md_cell(row.action)}` | {order_str} |"
        )
    lines.append("")
    return "\n".join(lines)


def _merge_rewritten_sources(entries: list[tuple[str, str]]) -> str:
    """Join rewritten sources deterministically; add provenance markers when merging 2+ files."""
    if len(entries) == 1:
        text = entries[0][1]
        return text if not text or text.endswith("\n") else text + "\n"
    parts: list[str] = []
    for src_path, content in entries:
        body = content.rstrip("\n")
        marker = f"<!-- docmove: source={sanitize_log_text(src_path, limit=MAX_PATH_LEN)} -->\n"
        parts.append(marker + body + "\n")
    return "\n".join(parts)


def _build_stub_content(stub_path: str, target_path: str) -> str:
    """Build a deterministic one-line redirect stub with escaped label and RFC 3986 link destination."""
    stub_dir = posixpath.dirname(stub_path) or "."
    rel_target = posixpath.relpath(target_path, start=stub_dir)
    safe_target = urllib.parse.quote(rel_target, safe="/-_.~")
    label = posixpath.basename(target_path).removesuffix(".md")
    return f"Moved to [{escape_md_link_label(label)}]({safe_target}).\n"


def _rmdir_confined(root_fd: int, dir_rel_path: str) -> None:
    """Best-effort removal of one empty directory created by this run under root_fd with O_NOFOLLOW."""
    parts = dir_rel_path.split("/")
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    cur_fd = root_fd
    opened_dirs: list[int] = []
    try:
        for seg in parts[:-1]:
            next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            opened_dirs.append(next_fd)
            cur_fd = next_fd
        os.rmdir(parts[-1], dir_fd=cur_fd)
    except OSError:
        return
    finally:
        for dfd in reversed(opened_dirs):
            os.close(dfd)


def _rollback_mutations(
    *,
    root_fd: int,
    git_bin: str,
    repo: Path,
    written_paths: list[str],
    created_dirs: list[str],
    unlinked_paths: list[str],
    prior_files: dict[str, tuple[bytes, int]],
    index_updated: bool,
    index_touched: set[str],
    prior_index: dict[str, tuple[str, str]],
) -> list[str]:
    """Restore working-tree files, newly created directories, and git index after a mid-migration failure."""
    warnings: list[str] = []

    for rel_path in reversed(written_paths):
        try:
            if rel_path in prior_files:
                orig_bytes, orig_mode = prior_files[rel_path]
                atomic_write_confined(root_fd, rel_path, orig_bytes, mode=orig_mode)
            elif path_exists_confined(root_fd, rel_path):
                unlink_confined(root_fd, rel_path)
        except DocMoveError as exc:
            warnings.append(f"restore {q(rel_path)}: {exc}")

    for rel_path in reversed(unlinked_paths):
        try:
            if rel_path in prior_files:
                orig_bytes, orig_mode = prior_files[rel_path]
                atomic_write_confined(root_fd, rel_path, orig_bytes, mode=orig_mode)
        except DocMoveError as exc:
            warnings.append(f"restore unlinked {q(rel_path)}: {exc}")

    for dir_rel_path in reversed(created_dirs):
        _rmdir_confined(root_fd, dir_rel_path)

    if index_updated:
        restore_removals: list[str] = []
        restore_additions: list[tuple[str, str, str]] = []
        for path in sorted(index_touched):
            if path in prior_index:
                old_mode, old_sha = prior_index[path]
                restore_additions.append((old_mode, old_sha, path))
            else:
                restore_removals.append(path)
        try:
            update_git_index(git_bin, repo, removals=restore_removals, additions=restore_additions)
        except DocMoveError as exc:
            warnings.append(f"restore git index: {exc}")

    return warnings


def execute_docmove(
    repo: Path,
    map_path: str,
    *,
    dry_run: bool = False,
    subfolder: str = "wiki",
    report_path: str | None = None,
    strict: bool = False,
) -> dict[str, int]:
    """Validate, plan, rewrite, execute (unless dry_run), and verify documentation moves."""
    clean_sub = validate_subfolder(subfolder)
    clean_report = validate_relpath(report_path, label="--report") if report_path else None
    git_bin = resolve_git_binary()
    root_fd = open_root_fd(repo)
    try:
        verify_git_repo_root(git_bin, repo, root_fd)
        tracked_index = list_tracked_index_entries(git_bin, repo)
        tracked = {path: mode for path, (mode, _sha) in tracked_index.items()}
        rows = load_registry_csv(map_path, subfolder=clean_sub)
        plan = build_plan(rows, tracked, root_fd, report_path=clean_report, strict=strict)

        # Determine if map_path resolves inside repo so literal rewrite skips it.
        map_rel_in_repo: str | None = None
        try:
            map_abs = Path(map_path).resolve(strict=False)
            repo_abs = repo.resolve(strict=False)
            rel_cand = map_abs.relative_to(repo_abs).as_posix()
            if rel_cand in tracked:
                map_rel_in_repo = rel_cand
        except ValueError:
            map_rel_in_repo = None

        # Step 1: Read all regular tracked files we need into memory (bounded cumulative size).
        total_read = 0
        src_originals: dict[str, tuple[str, int]] = {}
        md_unmoved: dict[str, tuple[str, int]] = {}
        non_md_files: dict[str, tuple[str, int]] = {}
        prior_files: dict[str, tuple[bytes, int]] = {}

        for rel_path, git_mode in sorted(tracked.items()):
            if git_mode not in ("100644", "100755"):
                continue
            if rel_path in plan.move_map:
                raw, mode = read_confined_file(root_fd, rel_path, max_bytes=MAX_FILE_BYTES, label="source")
                total_read += len(raw)
                if total_read > MAX_TOTAL_READ_BYTES:
                    raise DocMoveError(f"cumulative bytes read exceeded limit ({MAX_TOTAL_READ_BYTES})")
                prior_files[rel_path] = (raw, mode)
                src_originals[rel_path] = (decode_utf8(raw, label=f"source {q(rel_path)}"), mode)
            elif rel_path.endswith(".md"):
                if rel_path == clean_report:
                    continue
                raw, mode = read_confined_file(root_fd, rel_path, max_bytes=MAX_FILE_BYTES, label="markdown")
                total_read += len(raw)
                if total_read > MAX_TOTAL_READ_BYTES:
                    raise DocMoveError(f"cumulative bytes read exceeded limit ({MAX_TOTAL_READ_BYTES})")
                prior_files[rel_path] = (raw, mode)
                md_unmoved[rel_path] = (decode_utf8(raw, label=f"markdown {q(rel_path)}"), mode)
            else:
                if posixpath.basename(rel_path) in SKIP_LITERAL_BASENAMES:
                    continue
                if rel_path in (map_rel_in_repo, clean_report):
                    continue
                raw, mode = read_confined_file(root_fd, rel_path, max_bytes=MAX_FILE_BYTES, label="tracked file")
                total_read += len(raw)
                if total_read > MAX_TOTAL_READ_BYTES:
                    raise DocMoveError(f"cumulative bytes read exceeded limit ({MAX_TOTAL_READ_BYTES})")
                if b"\x00" in raw:
                    continue  # skip binary files cleanly
                try:
                    decoded = raw.decode("utf-8")
                except UnicodeDecodeError:
                    continue  # skip non-UTF-8 files cleanly
                prior_files[rel_path] = (raw, mode)
                non_md_files[rel_path] = (decoded, mode)

        # Step 2: Compute all rewritten/merged contents in memory and check strict links + lossless invariant.
        all_broken_links: list[str] = []
        dest_contents: dict[str, tuple[str, int]] = {}
        group_raw_sources: dict[str, list[str]] = {}

        for group in plan.groups:
            rewritten_entries: list[tuple[str, str]] = []
            raw_list: list[str] = []
            primary_mode = 0o644
            for idx_in_grp, row in enumerate(group.sources):
                orig_text, orig_mode = src_originals[row.repo_path]
                if idx_in_grp == 0:
                    primary_mode = orig_mode
                raw_list.append(orig_text)
                rewritten, broken = rewrite_markdown(
                    orig_text,
                    old_rel_path=row.repo_path,
                    new_rel_path=group.destination,
                    move_map=plan.move_map,
                    post_move_files=plan.post_move_files,
                    subfolder=clean_sub,
                    strict=strict,
                )
                all_broken_links.extend(broken)
                rewritten_entries.append((row.repo_path, rewritten))
            merged = _merge_rewritten_sources(rewritten_entries)
            verify_no_lines_lost(raw_list, merged, destination=group.destination)
            dest_contents[group.destination] = (merged, primary_mode)
            group_raw_sources[group.destination] = raw_list

        rewritten_unmoved_md: dict[str, tuple[str, int]] = {}
        for rel_path, (orig_text, orig_mode) in sorted(md_unmoved.items()):
            rewritten, broken = rewrite_markdown(
                orig_text,
                old_rel_path=rel_path,
                new_rel_path=rel_path,
                move_map=plan.move_map,
                post_move_files=plan.post_move_files,
                subfolder=clean_sub,
                strict=strict,
            )
            all_broken_links.extend(broken)
            if rewritten != orig_text:
                rewritten_unmoved_md[rel_path] = (rewritten, orig_mode)

        if strict and all_broken_links:
            sample = "; ".join(all_broken_links[:10])
            extra = f" (+{len(all_broken_links) - 10} more)" if len(all_broken_links) > 10 else ""
            raise DocMoveError(f"--strict: broken relative link(s): {sample}{extra}")

        rewritten_non_md: dict[str, tuple[str, int]] = {}
        for rel_path, (orig_text, orig_mode) in sorted(non_md_files.items()):
            updated = rewrite_literal_paths(orig_text, plan.move_map)
            if updated != orig_text:
                rewritten_non_md[rel_path] = (updated, orig_mode)

        stub_contents: dict[str, str] = {
            stub_src: _build_stub_content(stub_src, stub_dst)
            for stub_src, stub_dst in sorted(plan.stub_targets.items())
        }
        report_content = render_report(plan) if clean_report is not None else None

        stats = {
            "moves": sum(1 for g in plan.groups if g.action == "move"),
            "merges": sum(1 for g in plan.groups if g.action == "merge-into"),
            "archives": sum(1 for g in plan.groups if g.action == "archive-into"),
            "stubs": len(stub_contents),
            "md_rewrites": len(rewritten_unmoved_md)
            + sum(
                1
                for g in plan.groups
                if len(g.sources) > 1 or dest_contents[g.destination][0] != src_originals[g.sources[0].repo_path][0]
            ),
            "literal_rewrites": len(rewritten_non_md),
            "report_written": 1 if report_content is not None else 0,
        }

        if dry_run:
            return stats

        # Step 3a: Pre-hash all staged blobs (destinations, stubs, and report) before mutating
        # the working tree or git index, so any git object-db error fails with zero tree changes.
        staged_writes: list[tuple[str, bytes, int, bool]] = []
        index_additions: list[tuple[str, str, str]] = []
        for dst, (content, mode) in sorted(dest_contents.items()):
            encoded = content.encode("utf-8")
            blob_sha = hash_object_bytes(git_bin, repo, encoded)
            git_mode = "100755" if (mode & 0o111) else "100644"
            staged_writes.append((dst, encoded, mode, False))
            index_additions.append((git_mode, blob_sha, dst))

        for stub_src, content in sorted(stub_contents.items()):
            encoded = content.encode("utf-8")
            blob_sha = hash_object_bytes(git_bin, repo, encoded)
            staged_writes.append((stub_src, encoded, 0o644, False))
            index_additions.append(("100644", blob_sha, stub_src))

        if clean_report is not None and report_content is not None:
            encoded = report_content.encode("utf-8")
            blob_sha = hash_object_bytes(git_bin, repo, encoded)
            staged_writes.append((clean_report, encoded, 0o644, True))
            index_additions.append(("100644", blob_sha, clean_report))

        # Only remove/unlink moving sources that are not reused as a destination or redirect stub.
        removed_sources = sorted(set(plan.move_map) - set(dest_contents) - set(stub_contents))
        index_touched = set(removed_sources) | {path for _m, _s, path in index_additions}

        # Step 3b: Apply working-tree mutations and git index update with full rollback on error.
        written_paths: list[str] = []
        created_dirs: list[str] = []
        unlinked_paths: list[str] = []
        index_updated = False
        try:
            for rel_path, encoded, mode, exclusive in staged_writes:
                atomic_write_confined(
                    root_fd,
                    rel_path,
                    encoded,
                    mode=mode,
                    exclusive=exclusive,
                    created_dirs=created_dirs,
                    mutated_paths=written_paths,
                )

            for rel_path, (content, mode) in sorted(rewritten_unmoved_md.items()):
                atomic_write_confined(
                    root_fd,
                    rel_path,
                    content.encode("utf-8"),
                    mode=mode,
                    created_dirs=created_dirs,
                    mutated_paths=written_paths,
                )

            for rel_path, (content, mode) in sorted(rewritten_non_md.items()):
                atomic_write_confined(
                    root_fd,
                    rel_path,
                    content.encode("utf-8"),
                    mode=mode,
                    created_dirs=created_dirs,
                    mutated_paths=written_paths,
                )

            update_git_index(git_bin, repo, removals=removed_sources, additions=index_additions)
            index_updated = True

            for src_path in removed_sources:
                unlink_confined(root_fd, src_path)
                unlinked_paths.append(src_path)

            # Step 4: Post-write read-back lossless verification from disk.
            for dst, raw_list in sorted(group_raw_sources.items()):
                on_disk_bytes, _ = read_confined_file(root_fd, dst, max_bytes=MAX_FILE_BYTES, label="verified output")
                on_disk_text = decode_utf8(on_disk_bytes, label=f"verified output {q(dst)}")
                verify_no_lines_lost(raw_list, on_disk_text, destination=dst)
        except Exception as exc:
            rollback_warnings = _rollback_mutations(
                root_fd=root_fd,
                git_bin=git_bin,
                repo=repo,
                written_paths=written_paths,
                created_dirs=created_dirs,
                unlinked_paths=unlinked_paths,
                prior_files=prior_files,
                index_updated=index_updated,
                index_touched=index_touched,
                prior_index=tracked_index,
            )
            if rollback_warnings:
                raise DocMoveError(f"{exc} (rollback warnings: {'; '.join(rollback_warnings[:5])})") from exc
            raise

        return stats
    finally:
        os.close(root_fd)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Registry-driven git mv, ordered merge, link/path rewriter, and lossless verifier."
    )
    parser.add_argument("--repo", type=Path, required=True, help="Git repository root directory.")
    parser.add_argument("--map", dest="map_path", required=True, help="CSV migration registry path.")
    parser.add_argument("--dry-run", action="store_true", help="Validate and report plan without modifying files.")
    parser.add_argument(
        "--subfolder",
        default="wiki",
        help="Subfolder under --repo for registry 'page' entries (default: wiki; '' for repo root).",
    )
    parser.add_argument("--report", dest="report_path", help="Repo-relative path to write deterministic report table.")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Fail if any tracked *.md file is unmapped or if any relative link is unresolved.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    try:
        stats = execute_docmove(
            args.repo,
            args.map_path,
            dry_run=args.dry_run,
            subfolder=args.subfolder,
            report_path=args.report_path,
            strict=args.strict,
        )
        prefix = "docmove (dry-run)" if args.dry_run else "docmove"
        print(
            f"{prefix}: OK "
            f"(moves={stats['moves']}, merges={stats['merges']}, archives={stats['archives']}, "
            f"stubs={stats['stubs']}, md_rewrites={stats['md_rewrites']}, "
            f"literal_rewrites={stats['literal_rewrites']}, report={stats['report_written']})"
        )
        return 0
    except DocMoveError as exc:
        print(f"docmove: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
