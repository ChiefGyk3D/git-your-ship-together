#!/usr/bin/env python3
"""Verify that no non-blank content lines are lost when splitting, moving, or merging docs.

Stdlib only (Python 3.12+). Designed to run standalone (including under ``python3 -I``).

Two modes are supported:
  1. Direct file mode:
     ``splitcheck.py --source FILE [FILE ...] --out PAGE [PAGE ...] [--repo DIR] [--allow-duplicates]``
     (``--before`` and ``--after`` are accepted as aliases for ``--source`` and ``--out``.)
  2. Registry-driven git mode:
     ``splitcheck.py --repo DIR --map REGISTRY.csv [--ref HEAD] [--subfolder wiki] [--allow-duplicates]``
     Reads the "before" content from ``--ref`` in git and compares it against the working tree.

Line comparison rules:
  - Blank lines are ignored.
  - Outside fenced and indented code blocks:
    - HTML comments (including docmove provenance markers) are stripped before comparison.
    - Markdown link destinations (inline, reference definitions including two-line definitions,
      and wiki-style links) are normalized so link-only edits pass while prose edits fail.
    - Leading/trailing whitespace is stripped.
  - Inside fenced and indented code blocks:
    - Link targets and HTML comments are NOT stripped (code blocks must stay intact).
    - Only trailing whitespace and line endings are stripped.

Exit codes (GYST three-code contract):
  0  Every non-blank source line is accounted for (and not duplicated unless ``--allow-duplicates``).
  1  Missing and/or duplicated non-blank lines were detected.
  2  CLI usage, path confinement, symlink/non-regular file, size cap, registry, or git error.
"""

from __future__ import annotations

import argparse
import csv
import errno
import io
import json
import os
import re
import selectors
import shutil
import stat
import subprocess
import sys
import time
import unicodedata
from dataclasses import dataclass
from pathlib import Path

MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_MAP_BYTES = 4 * 1024 * 1024
MAX_MAP_ROWS = 5000
MAX_TOTAL_READ_BYTES = 128 * 1024 * 1024
MAX_PATH_LEN = 512
MAX_PATH_DEPTH = 32
MAX_REF_LEN = 256
MAX_LINK_DEST_LEN = 2048
MAX_LINK_TITLE_LEN = 1024
MAX_REF_LABEL_LEN = 999
MAX_WIKILINK_LEN = 512
MAX_PAREN_DEPTH = 32
GIT_TIMEOUT_SECONDS = 30.0
MAX_GIT_STDERR_BYTES = 64 * 1024
MAX_PREVIEW_CHARS = 120

ALLOWED_MAP_COLUMNS: frozenset[str] = frozenset(
    {"repo_path", "section", "page", "new_path", "action", "order", "notes"}
)
ALLOWED_ACTIONS: frozenset[str] = frozenset({"move", "merge-into", "archive-into", "split-into", "keep", "stub"})
SAFE_REF_RE = re.compile(r"^[A-Za-z0-9._/~^-]{1,256}$", re.ASCII)
ORDER_RE = re.compile(r"^[1-9][0-9]{0,5}$", re.ASCII)
LIST_MARKER_RE = re.compile(r"^([ \t]*)(?:[-+*]|[0-9]{1,9}[.)])[ \t]+")
HEADING_RE = re.compile(r"^ {0,3}#{1,6}(?:[ \t]|$)")
THEMATIC_BREAK_RE = re.compile(r"^ {0,3}(?:(?:\*[ \t]*){3,}|(?:-[ \t]*){3,}|(?:_[ \t]*){3,})$")
WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
BACKTICK_RUN_RE = re.compile(r"\\.|`+", re.DOTALL)
WIKILINK_ATOM = rf"\[\[(?:[^\[\]\r\n]|\](?!\])){{1,{MAX_WIKILINK_LEN}}}\]\]"
INLINE_TOKEN_RE = re.compile(rf"\\.|`+|{WIKILINK_ATOM}|\]\(", re.DOTALL)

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


class SplitCheckError(Exception):
    """Configuration, path confinement, IO, registry, or git error (exit 2)."""


@dataclass(frozen=True)
class LineIssue:
    """One missing or duplicated normalized source line."""

    text: str
    source_locs: tuple[tuple[str, int], ...]
    output_locs: tuple[tuple[str, int], ...]
    delta: int


@dataclass(frozen=True)
class CheckResult:
    """Result of comparing one source group against its output group."""

    label: str
    source_line_count: int
    output_file_count: int
    missing: tuple[LineIssue, ...]
    duplicated: tuple[LineIssue, ...]

    @property
    def ok(self) -> bool:
        return not self.missing and not self.duplicated


@dataclass(frozen=True)
class RegistryRow:
    """One validated row from a docmove registry CSV."""

    repo_path: str
    destination: str
    action: str
    order: int | None
    section: str
    row_num: int = 0


def q(value: object) -> str:
    """Return a JSON-escaped, single-line, length-bounded representation safe for terminal logs."""
    text = value if isinstance(value, str) else repr(value)
    return json.dumps(text[:200], ensure_ascii=True)


def sanitize_preview(text: str) -> str:
    """Strip control/bidi characters and bound length for terminal diagnostics."""
    cleaned = "".join(
        " " if ch in ("\r", "\n", "\t") else ch
        for ch in text
        if not _is_control_or_bidi(ch) or ch in ("\r", "\n", "\t")
    )
    if len(cleaned) > MAX_PREVIEW_CHARS:
        return cleaned[: MAX_PREVIEW_CHARS - 3] + "..."
    return cleaned


def _is_control_or_bidi(ch: str) -> bool:
    code = ord(ch)
    if ch in BIDI_CONTROL_CHARS:
        return True
    return code < 0x20 or code == 0x7F or (0x80 <= code <= 0x9F)


def _has_forbidden_path_chars(raw: str) -> bool:
    return any(_is_control_or_bidi(ch) for ch in raw)


def validate_relpath(raw: str, label: str = "path") -> str:
    """Validate a strict repository-relative POSIX path."""
    if not raw or len(raw) > MAX_PATH_LEN:
        raise SplitCheckError(f"{label} {q(raw)} must be 1..{MAX_PATH_LEN} characters")
    if _has_forbidden_path_chars(raw):
        raise SplitCheckError(f"{label} {q(raw)} contains forbidden control or bidi characters")
    if "\\" in raw:
        raise SplitCheckError(f"{label} {q(raw)} must use '/' separators, not backslashes")
    if WINDOWS_DRIVE_RE.match(raw):
        raise SplitCheckError(f"{label} {q(raw)} must not use a drive prefix")
    if raw.startswith(("/", "-", ":")):
        raise SplitCheckError(f"{label} {q(raw)} must be relative and must not start with '/', '-', or ':'")
    if raw.endswith("/"):
        raise SplitCheckError(f"{label} {q(raw)} must not end with '/'")
    parts = raw.split("/")
    if len(parts) > MAX_PATH_DEPTH:
        raise SplitCheckError(f"{label} {q(raw)} exceeds maximum directory depth ({MAX_PATH_DEPTH})")
    for seg in parts:
        if seg in ("", ".", ".."):
            raise SplitCheckError(f"{label} {q(raw)} must not contain empty, '.', or '..' segments")
        if seg.casefold() == ".git":
            raise SplitCheckError(f"{label} {q(raw)} must not reference .git")
    return raw


def validate_subfolder(raw: str) -> str:
    """Validate optional --subfolder (empty string means repository root)."""
    if raw == "":
        return ""
    return validate_relpath(raw, label="subfolder")


def validate_page_name(raw: str) -> str:
    """Validate a flat wiki page name (without directory separators)."""
    if not raw or len(raw) > 200:
        raise SplitCheckError(f"page name {q(raw)} must be 1..200 characters")
    if _has_forbidden_path_chars(raw):
        raise SplitCheckError(f"page name {q(raw)} contains forbidden control or bidi characters")
    if any(ch in raw for ch in ("/", "\\", ":", "\x00")) or any(ch.isspace() for ch in raw):
        raise SplitCheckError(f"page name {q(raw)} must be a single path segment without spaces or separators")
    if raw in (".", "..") or raw.startswith((".", "-")) or raw.endswith("."):
        raise SplitCheckError(f"page name {q(raw)} must not start with '.'/'-' or end with '.'")
    if raw.casefold() in (".git", ".git.md"):
        raise SplitCheckError(f"page name {q(raw)} must not reference .git")
    return raw


def validate_git_ref(raw: str) -> str:
    """Validate a git revision/ref string strictly."""
    if not raw or len(raw) > MAX_REF_LEN:
        raise SplitCheckError(f"git ref {q(raw)} must be 1..{MAX_REF_LEN} characters")
    if _has_forbidden_path_chars(raw) or not SAFE_REF_RE.fullmatch(raw):
        raise SplitCheckError(f"git ref {q(raw)} contains unsupported characters")
    if raw.startswith("-") or ".." in raw or raw.startswith("/") or raw.endswith("/") or raw.endswith("."):
        raise SplitCheckError(f"git ref {q(raw)} is not a safe revision name")
    return raw


def open_root_fd(root: Path) -> int:
    """Open a root directory without following a symlink at the final component."""
    raw = str(root)
    if not raw or _has_forbidden_path_chars(raw):
        raise SplitCheckError(f"directory path {q(raw)} contains forbidden characters")
    flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(root, flags)
    except OSError as exc:
        raise SplitCheckError(f"cannot open directory {q(raw)}: {exc.strerror or exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise SplitCheckError(f"path {q(raw)} is not a directory")
    except Exception:
        os.close(fd)
        raise
    return fd


def _read_bounded_fd(fd: int, *, max_bytes: int, label: str) -> bytes:
    """Verify regular-file status via fstat and read at most max_bytes."""
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        raise SplitCheckError(f"{label} is not a regular file")
    if st.st_size > max_bytes:
        raise SplitCheckError(f"{label} exceeds size limit ({max_bytes} bytes)")
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise SplitCheckError(f"{label} exceeds size limit ({max_bytes} bytes)")
        chunks.append(chunk)
    return b"".join(chunks)


def read_confined_regular_file(root_fd: int, rel_path: str, *, max_bytes: int, label: str) -> bytes:
    """Traverse from root_fd component-by-component with O_NOFOLLOW, verify S_ISREG, read bounded bytes."""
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
                raise SplitCheckError(
                    f"{label} {q(rel_path)}: directory component {q(seg)} is missing, a symlink, or not a directory"
                ) from exc
            opened_dirs.append(next_fd)
            cur_fd = next_fd
        try:
            file_fd = os.open(parts[-1], file_flags, dir_fd=cur_fd)
        except OSError as exc:
            reason = "is a symlink" if exc.errno == errno.ELOOP else (exc.strerror or str(exc))
            raise SplitCheckError(f"{label} {q(rel_path)}: cannot open regular file ({reason})") from exc
        return _read_bounded_fd(file_fd, max_bytes=max_bytes, label=f"{label} {q(rel_path)}")
    finally:
        if file_fd is not None:
            os.close(file_fd)
        for dfd in reversed(opened_dirs):
            os.close(dfd)


def read_standalone_file(raw_path: str, *, max_bytes: int, label: str) -> bytes:
    """Safely open a file path when --repo is not set (O_NOFOLLOW, O_NONBLOCK, S_ISREG, bounded).

    Relative paths are traversed component-by-component from cwd with O_NOFOLLOW and reject '..'.
    Absolute paths reject symlinks on the final component and verify S_ISREG via fstat.
    """
    if not raw_path or len(raw_path) > MAX_PATH_LEN:
        raise SplitCheckError(f"{label} {q(raw_path)} must be 1..{MAX_PATH_LEN} characters")
    if _has_forbidden_path_chars(raw_path):
        raise SplitCheckError(f"{label} {q(raw_path)} contains forbidden control or bidi characters")
    if "\\" in raw_path:
        raise SplitCheckError(f"{label} {q(raw_path)} must use '/' separators")
    if raw_path.startswith("-") or raw_path.endswith("/"):
        raise SplitCheckError(f"{label} {q(raw_path)} is not a valid file path")
    path = Path(raw_path)
    if not path.is_absolute():
        cwd_fd = open_root_fd(Path.cwd())
        try:
            return read_confined_regular_file(cwd_fd, raw_path, max_bytes=max_bytes, label=label)
        finally:
            os.close(cwd_fd)
    # Absolute path: reject '.' / '..' / '.git' segments and refuse final symlink or non-regular file.
    parts = [p for p in raw_path.split("/") if p]
    if any(seg in (".", "..") or seg.casefold() == ".git" for seg in parts):
        raise SplitCheckError(f"{label} {q(raw_path)} must not contain '.', '..', or '.git' segments")
    parent_fd = -1
    file_fd = -1
    try:
        try:
            parent_fd = os.open(str(path.parent), os.O_RDONLY | os.O_DIRECTORY)
        except OSError as exc:
            raise SplitCheckError(
                f"{label} {q(raw_path)}: cannot open parent directory ({exc.strerror or exc})"
            ) from exc
        file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            file_fd = os.open(path.name, file_flags, dir_fd=parent_fd)
        except OSError as exc:
            reason = "is a symlink" if exc.errno == errno.ELOOP else (exc.strerror or str(exc))
            raise SplitCheckError(f"{label} {q(raw_path)}: cannot open regular file ({reason})") from exc
        return _read_bounded_fd(file_fd, max_bytes=max_bytes, label=f"{label} {q(raw_path)}")
    finally:
        if file_fd >= 0:
            os.close(file_fd)
        if parent_fd >= 0:
            os.close(parent_fd)


def decode_utf8(raw: bytes, label: str) -> str:
    """Decode strict UTF-8 bytes without silent replacement."""
    if b"\x00" in raw:
        raise SplitCheckError(f"{label} contains NUL bytes (binary file)")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SplitCheckError(f"{label} is not valid UTF-8: {exc}") from exc


# ---------------------------------------------------------------------------
# Subprocess git helpers (scrubbed env, resolved binary, bounded reads)
# ---------------------------------------------------------------------------


def resolve_git_binary() -> str:
    """Resolve the git executable once."""
    git_bin = shutil.which("git")
    if not git_bin:
        raise SplitCheckError("git executable not found on PATH")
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


def _run_git_bounded(git_bin: str, repo: Path, args: list[str], *, max_bytes: int) -> bytes:
    """Run git with scrubbed env, wall-clock timeout, closed stdin, and bounded streaming stdout."""
    cmd = [git_bin, *args]
    try:
        proc = subprocess.Popen(  # noqa: S603
            cmd,
            cwd=repo,
            env=_git_env(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except OSError as exc:
        raise SplitCheckError(f"failed to execute git: {exc}") from exc

    if proc.stdout is None or proc.stderr is None:
        proc.kill()
        proc.wait()
        raise SplitCheckError("failed to capture git pipes")

    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    stdout_total = 0
    stderr_total = 0
    deadline = time.monotonic() + GIT_TIMEOUT_SECONDS

    sel = selectors.DefaultSelector()
    try:
        os.set_blocking(proc.stdout.fileno(), False)
        os.set_blocking(proc.stderr.fileno(), False)
        sel.register(proc.stdout, selectors.EVENT_READ, data="stdout")
        sel.register(proc.stderr, selectors.EVENT_READ, data="stderr")

        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                proc.kill()
                proc.wait()
                raise SplitCheckError(f"git {' '.join(args[:2])} timed out after {GIT_TIMEOUT_SECONDS}s")
            events = sel.select(timeout=min(remaining, 0.25))
            for key, _ in events:
                fd = key.fd
                kind = key.data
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
                        raise SplitCheckError(f"git output exceeded limit ({max_bytes} bytes)")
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
            raise SplitCheckError(f"git {' '.join(args[:2])} timed out after {GIT_TIMEOUT_SECONDS}s") from exc
    finally:
        sel.close()
        proc.stdout.close()
        proc.stderr.close()

    out = b"".join(stdout_chunks)
    err = b"".join(stderr_chunks)
    if proc.returncode != 0:
        err_text = sanitize_preview(err.decode("utf-8", errors="replace").strip())
        raise SplitCheckError(f"git {' '.join(args[:2])} failed (exit {proc.returncode}): {err_text}")
    return out


def read_git_blob_at_ref(git_bin: str, repo: Path, ref: str, rel_path: str) -> bytes:
    """Read a regular-file blob from a git ref, refusing symlinks, gitlinks, and oversize blobs."""
    validate_git_ref(ref)
    validate_relpath(rel_path, label="repo_path")
    tree_out = _run_git_bounded(git_bin, repo, ["ls-tree", "-z", ref, "--", rel_path], max_bytes=65536)
    if not tree_out:
        raise SplitCheckError(f"{q(rel_path)} does not exist at git ref {q(ref)}")
    entries = [entry for entry in tree_out.split(b"\x00") if entry]
    if len(entries) != 1:
        raise SplitCheckError(f"unexpected ls-tree result for {q(rel_path)} at {q(ref)}")
    header, _, entry_path = entries[0].partition(b"\t")
    if entry_path.decode("utf-8", errors="replace") != rel_path:
        raise SplitCheckError(f"ls-tree path mismatch for {q(rel_path)} at {q(ref)}")
    header_parts = header.decode("ascii", errors="replace").split(" ")
    if len(header_parts) != 3:
        raise SplitCheckError(f"malformed ls-tree entry for {q(rel_path)} at {q(ref)}")
    mode, obj_type, obj_sha = header_parts
    if obj_type != "blob" or mode not in ("100644", "100755"):
        raise SplitCheckError(
            f"{q(rel_path)} at {q(ref)} is not a regular file blob (mode={q(mode)}, type={q(obj_type)})"
        )
    size_out = _run_git_bounded(git_bin, repo, ["cat-file", "-s", obj_sha], max_bytes=1024)
    try:
        blob_size = int(size_out.decode("ascii").strip())
    except ValueError as exc:
        raise SplitCheckError(f"invalid blob size for {q(rel_path)} at {q(ref)}") from exc
    if blob_size < 0 or blob_size > MAX_FILE_BYTES:
        raise SplitCheckError(f"{q(rel_path)} at {q(ref)} exceeds size limit ({MAX_FILE_BYTES} bytes)")
    return _run_git_bounded(git_bin, repo, ["cat-file", "blob", obj_sha], max_bytes=MAX_FILE_BYTES)


# ---------------------------------------------------------------------------
# Linear-time O(N) Markdown line normalization
# ---------------------------------------------------------------------------


def _leading_indent(line: str) -> int:
    """Return CommonMark-style leading column indent (tabs expand to 4-column stops)."""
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
    """Strip leading CommonMark blockquote markers ('> ') for fence detection."""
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
    """Return (fence_char, fence_len) if line opens a CommonMark fenced code block."""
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
    """Return True if line closes the active CommonMark fenced code block."""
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


def _build_backtick_index(text: str) -> dict[int, list[tuple[int, int]]]:
    """Pre-index backtick runs by length for guaranteed O(N) inline code span scanning."""
    if "`" not in text:
        return {}
    runs: dict[int, list[tuple[int, int]]] = {}
    for m in BACKTICK_RUN_RE.finditer(text):
        tok = m.group(0)
        if tok[0] == "`":
            runs.setdefault(len(tok), []).append(m.span())
    return runs


def _strip_html_comments_line(line: str, in_comment: bool) -> tuple[str, bool]:
    """Strip HTML comments outside inline code spans in linear time."""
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


def _find_inline_dest_end(text: str, open_paren: int) -> int:
    """Given index of '(' starting a Markdown link destination, return index of closing ')' or -1."""
    n = len(text)
    if text.find(")", open_paren + 1, min(n, open_paren + MAX_LINK_DEST_LEN + MAX_LINK_TITLE_LEN + 64)) == -1:
        return -1
    i = open_paren + 1
    while i < n and text[i] in (" ", "\t"):
        i += 1
    if i >= n:
        return -1
    if text[i] == ")":
        return i
    if text[i] == "<":
        i += 1
        limit = min(n, i + MAX_LINK_DEST_LEN)
        while i < limit:
            if text[i] == "\\" and i + 1 < limit:
                i += 2
                continue
            if text[i] == ">":
                i += 1
                break
            if text[i] in ("\n", "\r", "<"):
                return -1
            i += 1
        else:
            return -1
    else:
        depth = 0
        limit = min(n, i + MAX_LINK_DEST_LEN)
        while i < limit:
            ch = text[i]
            if ch == "\\" and i + 1 < limit:
                i += 2
                continue
            if ch == "(":
                depth += 1
                if depth > MAX_PAREN_DEPTH:
                    return -1
                i += 1
                continue
            if ch == ")":
                if depth == 0:
                    return i
                depth -= 1
                i += 1
                continue
            if ch in (" ", "\t", "\n", "\r"):
                break
            i += 1
        if depth != 0:
            return -1
    while i < n and text[i] in (" ", "\t"):
        i += 1
    if i < n and text[i] == ")":
        return i
    # Optional title: "...", '...', or (...)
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
            i += 1
        else:
            return -1
        while i < n and text[i] in (" ", "\t"):
            i += 1
        if i < n and text[i] == ")":
            return i
    return -1


def _normalize_inline_links(line: str) -> str:
    """Normalize Markdown inline links and wikilinks outside inline code spans in linear time."""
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
            end_paren = _find_inline_dest_end(line, start + 1)
            if end_paren != -1:
                out.append("](<LINK>)")
                i = end_paren + 1
                continue
        out.append(tok)
        i = end
    return "".join(out)


def _match_ref_def_header(line: str) -> tuple[str, str] | None:
    """If line starts with 0-3 spaces + '[label]:', return (label_prefix, rest) else None."""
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


def extract_normalized_lines(text: str) -> list[tuple[int, str, str]]:
    """Extract (1-based line number, block_kind, normalized_line) for every non-blank content line.

    ``block_kind`` is ``"code"`` inside fenced/indented code blocks and ``"prose"`` otherwise so
    prose wrapped into a code fence (or code unwrapped into prose) never compares equal.
    """
    lines = text.splitlines()
    results: list[tuple[int, str, str]] = []
    fence: tuple[str, int] | None = None
    in_indented_code = False
    in_paragraph = False
    list_indent: int | None = None
    in_html_comment = False
    awaiting_ref_dest = False

    for lineno, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()

        # Inside fenced code block: preserve verbatim (rstrip only)
        if fence is not None:
            if _is_fence_close(raw_line, fence[0], fence[1]):
                fence = None
                in_paragraph = False
            if stripped:
                results.append((lineno, "code", raw_line.rstrip()))
            continue

        # Blank line resets paragraph and pending two-line ref dest
        if not stripped:
            in_paragraph = False
            awaiting_ref_dest = False
            continue

        # Check indented code block
        first_ch = raw_line[0]
        indent = _leading_indent(raw_line) if first_ch in (" ", "\t") else 0
        if in_indented_code:
            if indent >= 4:
                results.append((lineno, "code", raw_line.rstrip()))
                continue
            in_indented_code = False

        if not in_paragraph and not awaiting_ref_dest and not in_html_comment:
            is_indented = indent >= (list_indent + 4) if list_indent is not None else indent >= 4
            if is_indented:
                in_indented_code = True
                results.append((lineno, "code", raw_line.rstrip()))
                continue

        # Reset list_indent if a non-indented non-list line begins
        if first_ch in (" ", "\t", "-", "+", "*") or first_ch.isdigit():
            list_match = LIST_MARKER_RE.match(raw_line)
            if list_match:
                list_indent = _leading_indent(raw_line[: list_match.end()])
            elif indent == 0:
                list_indent = None
        else:
            list_indent = None

        # Check opening fence (outside HTML comment)
        if not in_html_comment and first_ch in (" ", "`", "~", ">"):
            opened = _parse_fence_open(raw_line)
            if opened is not None:
                fence = opened
                in_paragraph = False
                awaiting_ref_dest = False
                results.append((lineno, "code", raw_line.rstrip()))
                continue

        # Strip HTML comments outside code blocks
        cleaned, in_html_comment = _strip_html_comments_line(raw_line, in_html_comment)
        if not cleaned.strip():
            in_paragraph = False
            continue

        # Handle second line of a two-line reference definition: "[ref]:\n  dest"
        if awaiting_ref_dest:
            awaiting_ref_dest = False
            if _is_ref_dest_line(cleaned):
                in_paragraph = False
                results.append((lineno, "prose", "<LINK>"))
                continue

        # Check single-line or two-line reference definition: "[ref]: dest" or "[ref]:"
        ref_hdr = _match_ref_def_header(cleaned) if not in_paragraph and "]:" in cleaned else None
        if ref_hdr is not None:
            label_part, rest = ref_hdr
            if rest.strip() == "":
                awaiting_ref_dest = True
                results.append((lineno, "prose", label_part.strip()))
            else:
                results.append((lineno, "prose", f"{label_part.strip()} <LINK>"))
            in_paragraph = False
            continue

        # Update paragraph tracking
        if cleaned[0] in (" ", "#", "-", "*", "_"):
            in_paragraph = not (HEADING_RE.match(cleaned) or THEMATIC_BREAK_RE.match(cleaned))
        else:
            in_paragraph = True

        normalized = _normalize_inline_links(cleaned).strip()
        if normalized:
            results.append((lineno, "prose", normalized))

    return results


def compare_documents(
    sources: list[tuple[str, str]],
    outputs: list[tuple[str, str]],
    *,
    label: str = "splitcheck",
    allow_duplicates: bool = False,
) -> CheckResult:
    """Compare non-blank normalized (block_kind, line) entries from sources against outputs."""
    src_map: dict[tuple[str, str], list[tuple[str, int]]] = {}
    total_src_lines = 0
    for src_name, src_text in sources:
        for lineno, block_kind, norm in extract_normalized_lines(src_text):
            src_map.setdefault((block_kind, norm), []).append((src_name, lineno))
            total_src_lines += 1

    out_map: dict[tuple[str, str], list[tuple[str, int]]] = {}
    for out_name, out_text in outputs:
        for lineno, block_kind, norm in extract_normalized_lines(out_text):
            out_map.setdefault((block_kind, norm), []).append((out_name, lineno))

    missing: list[LineIssue] = []
    duplicated: list[LineIssue] = []
    for (block_kind, norm), src_locs in src_map.items():
        out_locs = out_map.get((block_kind, norm), [])
        display_text = f"[{block_kind}] {norm}" if block_kind == "code" else norm
        if len(out_locs) < len(src_locs):
            missing.append(
                LineIssue(
                    text=display_text,
                    source_locs=tuple(src_locs),
                    output_locs=tuple(out_locs),
                    delta=len(src_locs) - len(out_locs),
                )
            )
        elif not allow_duplicates and len(out_locs) > len(src_locs):
            duplicated.append(
                LineIssue(
                    text=display_text,
                    source_locs=tuple(src_locs),
                    output_locs=tuple(out_locs),
                    delta=len(out_locs) - len(src_locs),
                )
            )

    return CheckResult(
        label=label,
        source_line_count=total_src_lines,
        output_file_count=len(outputs),
        missing=tuple(missing),
        duplicated=tuple(duplicated),
    )


# ---------------------------------------------------------------------------
# Registry CSV loader for git-ref mode
# ---------------------------------------------------------------------------


def _resolve_destination(page: str, new_path: str, subfolder: str, action: str, repo_path: str) -> str:
    if action == "keep":
        if new_path:
            dest = validate_relpath(new_path, label="new_path")
            if dest != repo_path:
                raise SplitCheckError(f"keep row for {q(repo_path)} must not specify different new_path {q(dest)}")
        if page:
            pname = validate_page_name(page)
            fname = pname if pname.endswith(".md") else f"{pname}.md"
            dest = f"{subfolder}/{fname}" if subfolder else fname
            if dest != repo_path:
                raise SplitCheckError(f"keep row for {q(repo_path)} must not specify different page {q(page)}")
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
        raise SplitCheckError(
            f"row for {q(repo_path)} specifies conflicting new_path {q(dest_from_new)} and page {q(dest_from_page)}"
        )
    resolved = dest_from_new or dest_from_page
    if not resolved:
        raise SplitCheckError(f"row for {q(repo_path)} (action={q(action)}) requires a destination")
    return resolved


def load_registry_csv(map_path: str, *, subfolder: str) -> list[RegistryRow]:
    """Read and strictly validate a docmove CSV registry."""
    raw = read_standalone_file(map_path, max_bytes=MAX_MAP_BYTES, label="registry")
    text = decode_utf8(raw, label=f"registry {q(map_path)}")
    if text.startswith("\ufeff"):
        text = text[1:]
    reader = csv.reader(io.StringIO(text, newline=""))
    try:
        headers = next(reader)
    except StopIteration as exc:
        raise SplitCheckError(f"registry {q(map_path)} is empty") from exc

    cleaned_headers = [h.strip() for h in headers]
    if any(not h for h in cleaned_headers):
        raise SplitCheckError("registry header contains an empty column name")
    if len(set(cleaned_headers)) != len(cleaned_headers):
        raise SplitCheckError("registry header contains duplicate column names")
    unknown = sorted(set(cleaned_headers) - ALLOWED_MAP_COLUMNS)
    if unknown:
        raise SplitCheckError(f"registry header contains unknown column(s): {', '.join(q(u) for u in unknown)}")
    if "repo_path" not in cleaned_headers or "action" not in cleaned_headers:
        raise SplitCheckError("registry header must include 'repo_path' and 'action'")
    if "page" not in cleaned_headers and "new_path" not in cleaned_headers:
        raise SplitCheckError("registry header must include 'page' or 'new_path'")

    idx = {name: i for i, name in enumerate(cleaned_headers)}
    rows: list[RegistryRow] = []
    for row_num, raw_row in enumerate(reader, start=2):
        if not raw_row or all(not cell.strip() for cell in raw_row):
            continue
        if len(raw_row) != len(cleaned_headers):
            raise SplitCheckError(
                f"registry row {row_num}: expected {len(cleaned_headers)} columns, got {len(raw_row)}"
            )
        if len(rows) >= MAX_MAP_ROWS:
            raise SplitCheckError(f"registry exceeds maximum row limit ({MAX_MAP_ROWS})")

        def _cell(col: str, row_data: list[str] = raw_row) -> str:
            return row_data[idx[col]].strip() if col in idx else ""

        repo_path = validate_relpath(_cell("repo_path"), label=f"row {row_num} repo_path")
        action = _cell("action")
        if action not in ALLOWED_ACTIONS:
            raise SplitCheckError(f"registry row {row_num}: invalid action {q(action)}")
        order_raw = _cell("order")
        order_val: int | None = None
        if order_raw:
            if not ORDER_RE.fullmatch(order_raw):
                raise SplitCheckError(f"registry row {row_num}: order {q(order_raw)} must be a positive integer")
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
        raise SplitCheckError(f"registry {q(map_path)} contains no data rows")
    return rows


def _validate_registry_groups(
    rows: list[RegistryRow],
) -> tuple[dict[str, list[RegistryRow]], dict[str, list[str]]]:
    """Enforce per-source, destination-action, order, and case-collision rules matching docmove.py."""
    by_source: dict[str, list[RegistryRow]] = {}
    for row in rows:
        by_source.setdefault(row.repo_path, []).append(row)

    dst_groups: dict[str, list[RegistryRow]] = {}
    split_groups: dict[str, list[str]] = {}
    for src, src_rows in sorted(by_source.items()):
        non_stub = [r for r in src_rows if r.action != "stub"]
        stubs = [r for r in src_rows if r.action == "stub"]
        if len(stubs) > 1:
            raise SplitCheckError(f"duplicate stub rows for {q(src)}")
        if stubs and stubs[0].destination == src:
            raise SplitCheckError(f"stub for {q(src)} cannot point to itself")
        if not non_stub:
            continue

        actions = {r.action for r in non_stub}
        if actions == {"split-into"}:
            if stubs:
                raise SplitCheckError(f"split-into source {q(src)} cannot also declare a stub row")
            seen_dests: set[str] = set()
            dest_list: list[str] = []
            for r in non_stub:
                if r.destination in seen_dests:
                    raise SplitCheckError(f"split-into source {q(src)} lists duplicate destination {q(r.destination)}")
                seen_dests.add(r.destination)
                dest_list.append(r.destination)
            split_groups[src] = dest_list
        else:
            if len(non_stub) > 1:
                raise SplitCheckError(f"ambiguous multiple non-split rows for source {q(src)}")
            only = non_stub[0]
            if only.action == "keep" and stubs:
                raise SplitCheckError(f"keep source {q(src)} cannot also declare a stub row")
            if stubs and only.destination == src:
                raise SplitCheckError(f"cannot create stub at {q(src)} when file stays in place")
            dst_groups.setdefault(only.destination, []).append(only)

    # Validate destination-action compatibility and deterministic ordering for multi-source merges.
    validated_dst_groups: dict[str, list[RegistryRow]] = {}
    for dst, grp in sorted(dst_groups.items()):
        grp_actions = {r.action for r in grp}
        if len(grp_actions) > 1:
            raise SplitCheckError(
                f"destination {q(dst)} mixes incompatible actions: {', '.join(sorted(q(a) for a in grp_actions))}"
            )
        action = next(iter(grp_actions))
        if action == "move" and len(grp) > 1:
            srcs = ", ".join(q(r.repo_path) for r in grp)
            raise SplitCheckError(f"multiple sources cannot 'move' to the same destination {q(dst)}: {srcs}")
        if action == "keep" and len(grp) > 1:
            raise SplitCheckError(f"multiple 'keep' rows cannot target the same destination {q(dst)}")
        if action in ("merge-into", "archive-into") and len(grp) > 1:
            seen_orders: set[int] = set()
            for r in grp:
                if r.order is None:
                    raise SplitCheckError(
                        f"{action} destination {q(dst)} has multiple sources; row {r.row_num} ({q(r.repo_path)}) "
                        "requires an explicit positive integer 'order'"
                    )
                if r.order in seen_orders:
                    raise SplitCheckError(f"{action} destination {q(dst)} has duplicate order {r.order}")
                seen_orders.add(r.order)
            validated_dst_groups[dst] = sorted(grp, key=lambda r: (r.order if r.order is not None else 0, r.repo_path))
        else:
            validated_dst_groups[dst] = sorted(grp, key=lambda r: (r.order if r.order is not None else 1, r.repo_path))

    # Refuse overlap between split-into destinations and move/merge/keep destinations.
    split_dest_owners: dict[str, str] = {}
    for src, dests in sorted(split_groups.items()):
        for d in dests:
            if d in validated_dst_groups:
                raise SplitCheckError(f"split-into destination {q(d)} collides with another registry destination")
            if d in split_dest_owners:
                raise SplitCheckError(
                    f"split-into destination {q(d)} is targeted by multiple sources: "
                    f"{q(split_dest_owners[d])} and {q(src)}"
                )
            split_dest_owners[d] = src

    # Ensure case-folded destination keys do not collide across distinct destinations.
    folded: dict[str, str] = {}
    all_dests = sorted(set(validated_dst_groups) | set(split_dest_owners))
    for d in all_dests:
        key = unicodedata.normalize("NFC", d).casefold()
        if key in folded and folded[key] != d:
            raise SplitCheckError(f"case-colliding destinations in registry: {q(folded[key])} and {q(d)}")
        folded[key] = d

    return (validated_dst_groups, split_groups)


def check_registry_against_ref(
    repo: Path,
    map_path: str,
    *,
    ref: str = "HEAD",
    subfolder: str = "wiki",
    allow_duplicates: bool = False,
) -> list[CheckResult]:
    """Verify every registry group by comparing git <ref> source blobs to working-tree outputs."""
    validate_git_ref(ref)
    clean_sub = validate_subfolder(subfolder)
    git_bin = resolve_git_binary()
    root_fd = open_root_fd(repo)
    try:
        rows = load_registry_csv(map_path, subfolder=clean_sub)
        dst_groups, split_groups = _validate_registry_groups(rows)

        total_bytes = 0
        results: list[CheckResult] = []

        # Check move / merge-into / archive-into / keep groups (grouped by destination).
        for dst in sorted(dst_groups):
            group = dst_groups[dst]
            sources_data: list[tuple[str, str]] = []
            for row in sorted(group, key=lambda r: (r.order if r.order is not None else 0, r.repo_path)):
                blob = read_git_blob_at_ref(git_bin, repo, ref, row.repo_path)
                total_bytes += len(blob)
                if total_bytes > MAX_TOTAL_READ_BYTES:
                    raise SplitCheckError(f"cumulative bytes read exceeded limit ({MAX_TOTAL_READ_BYTES})")
                sources_data.append((f"{ref}:{row.repo_path}", decode_utf8(blob, f"{ref}:{row.repo_path}")))
            out_bytes = read_confined_regular_file(root_fd, dst, max_bytes=MAX_FILE_BYTES, label="output")
            total_bytes += len(out_bytes)
            if total_bytes > MAX_TOTAL_READ_BYTES:
                raise SplitCheckError(f"cumulative bytes read exceeded limit ({MAX_TOTAL_READ_BYTES})")
            outputs_data = [(dst, decode_utf8(out_bytes, dst))]
            results.append(
                compare_documents(
                    sources_data,
                    outputs_data,
                    label=f"dest:{dst}",
                    allow_duplicates=allow_duplicates,
                )
            )

        # Check split-into groups (grouped by source repo_path).
        for src in sorted(split_groups):
            blob = read_git_blob_at_ref(git_bin, repo, ref, src)
            total_bytes += len(blob)
            if total_bytes > MAX_TOTAL_READ_BYTES:
                raise SplitCheckError(f"cumulative bytes read exceeded limit ({MAX_TOTAL_READ_BYTES})")
            sources_data = [(f"{ref}:{src}", decode_utf8(blob, f"{ref}:{src}"))]
            outputs_data = []
            for dst in sorted(split_groups[src]):
                out_bytes = read_confined_regular_file(root_fd, dst, max_bytes=MAX_FILE_BYTES, label="output")
                total_bytes += len(out_bytes)
                if total_bytes > MAX_TOTAL_READ_BYTES:
                    raise SplitCheckError(f"cumulative bytes read exceeded limit ({MAX_TOTAL_READ_BYTES})")
                outputs_data.append((dst, decode_utf8(out_bytes, dst)))
            results.append(
                compare_documents(
                    sources_data,
                    outputs_data,
                    label=f"split:{src}",
                    allow_duplicates=allow_duplicates,
                )
            )

        return results
    finally:
        os.close(root_fd)


def _format_locs(locs: tuple[tuple[str, int], ...]) -> str:
    return ", ".join(f"{sanitize_preview(name)}:{lineno}" for name, lineno in locs[:10]) + (
        f" (+{len(locs) - 10} more)" if len(locs) > 10 else ""
    )


def format_report(results: list[CheckResult]) -> tuple[str, bool]:
    """Render deterministic human-readable report and overall pass boolean."""
    lines: list[str] = []
    all_ok = True
    total_src = 0
    total_out = 0
    for res in results:
        total_src += res.source_line_count
        total_out += res.output_file_count
        if not res.ok:
            all_ok = False
            lines.append(f"FAIL [{sanitize_preview(res.label)}]:")
            for issue in res.missing:
                lines.append(
                    f"  MISSING (x{issue.delta}) from {_format_locs(issue.source_locs)}: {sanitize_preview(issue.text)}"
                )
            for issue in res.duplicated:
                lines.append(
                    f"  DUPLICATED (+{issue.delta}) source {_format_locs(issue.source_locs)} "
                    f"in {_format_locs(issue.output_locs)}: {sanitize_preview(issue.text)}"
                )
    if all_ok:
        lines.append(f"splitcheck: OK ({total_src} non-blank source lines verified across {total_out} output file(s))")
    return ("\n".join(lines), all_ok)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Verify no non-blank content lines are lost across split, moved, or merged Markdown files."
    )
    parser.add_argument(
        "--source",
        "--before",
        dest="sources",
        nargs="+",
        action="extend",
        help="Source Markdown file(s) before split/move.",
    )
    parser.add_argument(
        "--out",
        "--after",
        dest="outputs",
        nargs="+",
        action="extend",
        help="Output Markdown page(s) after split/move.",
    )
    parser.add_argument("--repo", type=Path, help="Repository root directory for confined path checks or --map mode.")
    parser.add_argument("--map", dest="map_path", help="Registry CSV file for git-ref vs working-tree mode.")
    parser.add_argument("--ref", default="HEAD", help="Git ref for 'before' blobs in --map mode (default: HEAD).")
    parser.add_argument(
        "--subfolder",
        default="wiki",
        help="Subfolder for 'page' column in --map mode (default: wiki).",
    )
    parser.add_argument(
        "--allow-duplicates",
        action="store_true",
        help="Allow source lines to appear more than once across outputs (check for missing lines only).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    try:
        direct_mode = bool(args.sources or args.outputs)
        map_mode = bool(args.map_path)
        if direct_mode and map_mode:
            raise SplitCheckError("cannot combine --source/--out with --map mode")
        if not direct_mode and not map_mode:
            raise SplitCheckError("specify either --source/--out (or --before/--after) or --repo with --map")

        if map_mode:
            if args.repo is None:
                raise SplitCheckError("--map mode requires --repo")
            results = check_registry_against_ref(
                args.repo,
                args.map_path,
                ref=args.ref,
                subfolder=args.subfolder,
                allow_duplicates=args.allow_duplicates,
            )
        else:
            if not args.sources or not args.outputs:
                raise SplitCheckError("both --source/--before and --out/--after are required")
            root_fd: int | None = None
            try:
                if args.repo is not None:
                    root_fd = open_root_fd(args.repo)
                total_bytes = 0
                src_docs: list[tuple[str, str]] = []
                for path_str in args.sources:
                    raw = (
                        read_confined_regular_file(root_fd, path_str, max_bytes=MAX_FILE_BYTES, label="source")
                        if root_fd is not None
                        else read_standalone_file(path_str, max_bytes=MAX_FILE_BYTES, label="source")
                    )
                    total_bytes += len(raw)
                    if total_bytes > MAX_TOTAL_READ_BYTES:
                        raise SplitCheckError(f"cumulative bytes read exceeded limit ({MAX_TOTAL_READ_BYTES})")
                    src_docs.append((path_str, decode_utf8(raw, label=f"source {q(path_str)}")))
                out_docs: list[tuple[str, str]] = []
                for path_str in args.outputs:
                    raw = (
                        read_confined_regular_file(root_fd, path_str, max_bytes=MAX_FILE_BYTES, label="output")
                        if root_fd is not None
                        else read_standalone_file(path_str, max_bytes=MAX_FILE_BYTES, label="output")
                    )
                    total_bytes += len(raw)
                    if total_bytes > MAX_TOTAL_READ_BYTES:
                        raise SplitCheckError(f"cumulative bytes read exceeded limit ({MAX_TOTAL_READ_BYTES})")
                    out_docs.append((path_str, decode_utf8(raw, label=f"output {q(path_str)}")))
                results = [
                    compare_documents(
                        src_docs,
                        out_docs,
                        label="direct",
                        allow_duplicates=args.allow_duplicates,
                    )
                ]
            finally:
                if root_fd is not None:
                    os.close(root_fd)

        report, ok = format_report(results)
        print(report)
        return 0 if ok else 1
    except SplitCheckError as exc:
        print(f"splitcheck: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
