#!/usr/bin/env python3
"""Run a pinned rumdl binary over repository-relative Markdown globs safely.

Stdlib only (Python 3.12+). The workflow ``markdown-lint.yml`` carries a
byte-identical copy of this file (``tests/test_markdown_lint.py`` holds the two
identical) because a reusable workflow cannot read files from its own commit.

Inputs reach the script through environment variables (or CLI flags for local
runs), never through shell interpolation:

  MD_FILES             newline-separated repository-relative globs or paths
                       (default: ``**/*.md``)
  MD_CONFIG            optional repository-relative path to a rumdl config file
  MD_FAIL_ON_FINDINGS  ``true`` (default) or ``false`` (advisory annotations)
  RUMDL_BIN            path to the verified executable rumdl binary
  MD_ROOT              checkout root directory (default: current working dir)

All matched Markdown files and any explicit or auto-discovered configuration
files (root and per-directory ancestors of matched files, plus confined
``extends`` targets) are read through descriptor-relative ``O_NOFOLLOW`` opens,
verified with ``fstat`` as regular files within size bounds, and materialized
into a private ``0700`` staging directory bounded by a ``.git`` marker before
``rumdl`` runs. ``rumdl`` never reads the checkout tree directly, closing both
auto-discovered symlink configs and TOCTOU path swaps while preserving rumdl's
per-directory config discovery.

Exit codes follow GYST's standard three-code contract (docs/wiki/Exit-codes.md):

  0  Every matched file passed rumdl, or findings were reported with
     ``fail-on-findings: false`` and zero tool/config errors occurred.
  1  Confirmed Markdown lint findings with ``fail-on-findings: true`` and zero
     tool/config errors.
  2  Input, configuration, path confinement, symlink/non-regular file, empty
     or unmatched pattern, timeout, oversize output, or rumdl execution error.
     Always takes precedence over 1 and fails even when
     ``fail-on-findings: false``.
"""

from __future__ import annotations

import argparse
import errno
import json
import os
import posixpath
import re
import selectors
import signal
import stat
import subprocess
import sys
import tempfile
import time
import tomllib
from functools import cache
from pathlib import Path

DEFAULT_FILES = "**/*.md"
MAX_PATTERNS = 100
MAX_PATTERN_LENGTH = 256
MAX_GLOBSTARS_PER_PATTERN = 4
MAX_DEPTH = 32
MAX_DIR_ENTRIES = 5000
MAX_SCANNED_FILES = 50_000
MAX_MATCHED_FILES = 5000
MAX_CONFIG_BYTES = 1 * 1024 * 1024
MAX_MARKDOWN_BYTES = 16 * 1024 * 1024
MAX_TOTAL_STAGED_BYTES = 64 * 1024 * 1024
MAX_EXTENDS_DEPTH = 8
BATCH_SIZE = 200
BATCH_TIMEOUT_SECONDS = 120.0
TOTAL_TIMEOUT_SECONDS = 300.0
MAX_OUTPUT_BYTES = 4 * 1024 * 1024
SKIP_DIRS = frozenset({".git"})
DIR_CONFIG_CANDIDATES = (
    ".rumdl.toml",
    "rumdl.toml",
    "pyproject.toml",
    ".markdownlint.json",
    ".markdownlint.jsonc",
    ".markdownlint.yaml",
    ".markdownlint.yml",
    "markdownlint.json",
    "markdownlint.jsonc",
    "markdownlint.yaml",
    "markdownlint.yml",
    ".markdownlint-cli2.jsonc",
    ".markdownlint-cli2.yaml",
    ".markdownlint-cli2.yml",
)
ROOT_ONLY_CONFIG_CANDIDATES = (".config/rumdl.toml",)

ALLOWED_ANNOTATION_RE = re.compile(r"^::(?P<cmd>error|warning|notice)(?P<rest>(?:\s+(?:(?!::).)*)?::.*)$")
CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
YAML_DOC_MARKER_RE = re.compile(r"^\s*(?:---|\.\.\.)\s*$")
YAML_MAPPING_LINE_RE = re.compile(
    r"""^(?P<indent>[ ]*)(?P<key>[A-Za-z0-9_.-]+|'[A-Za-z0-9_.-]+'|"[A-Za-z0-9_.-]+")\s*:(?:[ \t]+(?P<val>.*?))?\s*$"""
)
YAML_SEQ_LINE_RE = re.compile(r"""^(?P<indent>[ ]*)-[ \t]+(?P<val>.+?)\s*$""")
YAML_SIMPLE_SCALAR_RE = re.compile(r"""^(?:'[^'\r\n]*'|"[^"\\\r\n]*"|[^\s#'"\[\]{}:,&*!?|>\\,\r\n]+)$""")
YAML_SCALAR_LIST_RE = re.compile(
    r"""^\[\s*(?:(?:'[^'\r\n]*'|"[^"\\\r\n]*"|[^\s#'"\[\]{}:,&*!?|>\\,\r\n]+)(?:\s*,\s*(?:'[^'\r\n]*'|"[^"\\\r\n]*"|[^\s#'"\[\]{}:,&*!?|>\\,\r\n]+))*)?\s*\]$"""
)


class LintError(Exception):
    """Any configuration, confinement, input, or tool error (exit 2)."""


def workflow_escape(value: str) -> str:
    """Keep arbitrary text inside one GitHub Actions workflow-command line."""
    escaped = value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return CONTROL_CHARS_RE.sub("", escaped)


def strip_control_chars(value: str) -> str:
    """Remove C0 and DEL control characters from one output line."""
    return CONTROL_CHARS_RE.sub("", value)


def emit_annotation(level: str, message: str) -> None:
    print(f"::{level} title=Markdown lint::{workflow_escape(message)}", flush=True)


def parse_bool(raw: str, name: str) -> bool:
    if raw == "true":
        return True
    if raw == "false":
        return False
    raise LintError(f"{name} must be exactly 'true' or 'false'")


def _has_control_or_nul(text: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in text)


def parse_patterns(raw: str) -> list[tuple[str, ...]]:
    """Parse and validate newline-separated repository-relative glob patterns."""
    if "\x00" in raw:
        raise LintError("files contains a NUL byte")
    patterns: list[tuple[str, ...]] = []
    for raw_line in raw.split("\n"):
        line = raw_line[:-1] if raw_line.endswith("\r") else raw_line
        if _has_control_or_nul(line):
            raise LintError("files contains control characters")
        pattern = line.strip()
        if not pattern:
            continue
        if len(pattern) > MAX_PATTERN_LENGTH:
            raise LintError(f"pattern exceeds {MAX_PATTERN_LENGTH} characters")
        if "\\" in pattern:
            raise LintError("pattern must use '/' separators, not backslashes")
        if pattern.startswith(("/", "-", "!")):
            raise LintError("pattern must be repository-relative and must not start with '/', '-', or '!'")
        if pattern.endswith("/"):
            raise LintError("pattern must not end with '/'")
        segments = pattern.split("/")
        collapsed: list[str] = []
        globstars = 0
        for seg in segments:
            if seg in ("", ".", ".."):
                raise LintError("pattern must not contain empty, '.', or '..' path segments")
            if "**" in seg and seg != "**":
                raise LintError("'**' must be its own path segment (for example '**/*.md' or 'docs/**/*.md')")
            if seg == "**":
                if collapsed and collapsed[-1] == "**":
                    continue
                globstars += 1
            collapsed.append(seg)
        if globstars > MAX_GLOBSTARS_PER_PATTERN:
            raise LintError(f"pattern contains more than {MAX_GLOBSTARS_PER_PATTERN} '**' segments")
        if collapsed[0] == ".git":
            raise LintError("pattern must not target the .git directory")
        patterns.append(tuple(collapsed))
        if len(patterns) > MAX_PATTERNS:
            raise LintError(f"files exceeds the maximum of {MAX_PATTERNS} patterns")
    if not patterns:
        raise LintError("files must contain at least one pattern")
    return patterns


def match_segment(pat: str, text: str) -> bool:
    """Linear/polynomial wildcard matcher for one path segment ('*' and '?')."""

    @cache
    def dp(pi: int, ti: int) -> bool:
        if pi == len(pat):
            return ti == len(text)
        ch = pat[pi]
        if ch == "*":
            return dp(pi + 1, ti) or (ti < len(text) and dp(pi, ti + 1))
        if ch == "?":
            return ti < len(text) and dp(pi + 1, ti + 1)
        return ti < len(text) and text[ti] == ch and dp(pi + 1, ti + 1)

    return dp(0, 0)


def match_path(pat_parts: tuple[str, ...], path_parts: tuple[str, ...]) -> bool:
    """Anchored glob matcher over path segments ('**' crosses zero or more dirs)."""

    @cache
    def dp(pi: int, si: int) -> bool:
        if pi == len(pat_parts):
            return si == len(path_parts)
        seg = pat_parts[pi]
        if seg == "**":
            return dp(pi + 1, si) or (si < len(path_parts) and dp(pi, si + 1))
        return si < len(path_parts) and match_segment(seg, path_parts[si]) and dp(pi + 1, si + 1)

    return dp(0, 0)


def pattern_prefix_matches_dir(pat_parts: tuple[str, ...], dir_parts: tuple[str, ...]) -> bool:
    """True when a directory prefix could still match ``pat_parts`` below it."""
    if not dir_parts:
        return True
    for i, dseg in enumerate(dir_parts):
        if i >= len(pat_parts):
            return False
        pseg = pat_parts[i]
        if pseg == "**":
            return True
        if not match_segment(pseg, dseg):
            return False
    return len(pat_parts) > len(dir_parts)


def validate_config_relpath(raw: str) -> str:
    """Validate optional config path string before descriptor-relative opening."""
    if _has_control_or_nul(raw):
        raise LintError("config contains control characters or NUL bytes")
    if "\\" in raw:
        raise LintError("config must use '/' separators, not backslashes")
    if "=" in raw:
        raise LintError("config must be a repository-relative file path, not an inline key=value override")
    if raw.startswith(("/", "-")) or raw.endswith("/"):
        raise LintError("config must be a repository-relative file path")
    parts = raw.split("/")
    if any(seg in ("", ".", "..") for seg in parts):
        raise LintError("config must not contain empty, '.', or '..' path segments")
    if parts[0] == ".git":
        raise LintError("config must not point inside .git")
    if len(raw) > MAX_PATTERN_LENGTH:
        raise LintError(f"config path exceeds {MAX_PATTERN_LENGTH} characters")
    return raw


def open_root_fd(root: Path) -> int:
    """Open the checkout root without following a symlink at the final component."""
    flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(root, flags)
    except OSError as exc:
        raise LintError(f"cannot open root directory: {exc.strerror or exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise LintError("root path is not a directory")
    except Exception:
        os.close(fd)
        raise
    return fd


def _read_bounded_fd(fd: int, *, max_bytes: int, label: str, rel_path: str) -> bytes:
    """Read at most ``max_bytes`` from an already-opened regular-file descriptor."""
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise LintError(f"{label} {rel_path!r} exceeds the {max_bytes}-byte size limit")
        chunks.append(chunk)
    return b"".join(chunks)


def read_confined_regular_file(
    root_fd: int,
    rel_path: str,
    *,
    max_bytes: int,
    label: str,
    missing_ok: bool = False,
) -> bytes | None:
    """Traverse from root_fd with O_NOFOLLOW, verify S_ISREG, and read bounded bytes."""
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
                if missing_ok and exc.errno == errno.ENOENT:
                    return None
                if missing_ok and exc.errno == errno.ENOTDIR:
                    try:
                        seg_st = os.lstat(seg, dir_fd=cur_fd)
                    except OSError:
                        seg_st = None
                    if seg_st is not None and not stat.S_ISLNK(seg_st.st_mode):
                        return None
                raise LintError(
                    f"{label} directory component {seg!r} is missing, a symlink, or not a directory"
                ) from exc
            opened_dirs.append(next_fd)
            cur_fd = next_fd
        try:
            file_fd = os.open(parts[-1], file_flags, dir_fd=cur_fd)
        except OSError as exc:
            if missing_ok and exc.errno == errno.ENOENT:
                return None
            raise LintError(f"{label} {rel_path!r} is missing, a symlink, or unreadable") from exc
        st = os.fstat(file_fd)
        if not stat.S_ISREG(st.st_mode):
            raise LintError(f"{label} {rel_path!r} is not a regular file")
        if st.st_size > max_bytes:
            raise LintError(f"{label} {rel_path!r} exceeds the {max_bytes}-byte size limit")
        return _read_bounded_fd(file_fd, max_bytes=max_bytes, label=label, rel_path=rel_path)
    finally:
        if file_fd is not None:
            os.close(file_fd)
        for fd in reversed(opened_dirs):
            os.close(fd)


def _strip_jsonc(text: str) -> str:
    """Strip // and /* */ comments and trailing commas outside JSON strings."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_string = False
    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            if end == -1:
                raise LintError("unterminated block comment in JSONC config")
            i = end + 2
            continue
        out.append(ch)
        i += 1

    # Strip trailing commas before '}' or ']' outside strings.
    cleaned = "".join(out)
    res: list[str] = []
    i = 0
    m = len(cleaned)
    in_string = False
    while i < m:
        ch = cleaned[i]
        if in_string:
            res.append(ch)
            if ch == "\\" and i + 1 < m:
                res.append(cleaned[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            res.append(ch)
            i += 1
            continue
        if ch == ",":
            j = i + 1
            while j < m and cleaned[j] in " \t\r\n":
                j += 1
            if j < m and cleaned[j] in "}]":
                i += 1
                continue
        res.append(ch)
        i += 1
    return "".join(res)


def _coerce_extends_targets(rel_path: str, raw_target: object) -> list[str]:
    """Validate and return list of string ``extends`` targets (failing closed on unexpected types)."""
    if raw_target is None:
        return []
    if isinstance(raw_target, str):
        if not raw_target:
            raise LintError(f"config {rel_path!r} has an empty extends value")
        return [raw_target]
    if isinstance(raw_target, list):
        targets: list[str] = []
        for item in raw_target:
            if not isinstance(item, str) or not item:
                raise LintError(f"config {rel_path!r} has a non-string extends entry")
            targets.append(item)
        return targets
    raise LintError(f"config {rel_path!r} has an unsupported extends value")


def _strip_yaml_comment(line: str) -> str:
    """Remove an unquoted '#' comment from one YAML line."""
    quote: str | None = None
    i = 0
    while i < len(line):
        ch = line[i]
        if quote is not None:
            if ch == "\\" and quote == '"' and i + 1 < len(line):
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            i += 1
            continue
        if ch == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i]
        i += 1
    return line


def _collect_nested_extends(rel_path: str, obj: object, *, depth: int = 0) -> list[str]:
    """Recursively collect every ``extends`` value in a parsed JSON/JSONC/TOML mapping."""
    if depth > 16:
        raise LintError(f"config {rel_path!r} nesting exceeds depth 16")
    found: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == "extends":
                found.extend(_coerce_extends_targets(rel_path, v))
            else:
                found.extend(_collect_nested_extends(rel_path, v, depth=depth + 1))
    elif isinstance(obj, list):
        for item in obj:
            found.extend(_collect_nested_extends(rel_path, item, depth=depth + 1))
    return found


def _unquote_yaml_scalar(raw: str) -> str:
    """Unquote a validated simple YAML scalar (already verified escape-free)."""
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in ("'", '"'):
        return raw[1:-1]
    return raw


def _extract_yaml_extends_targets(rel_path: str, text: str) -> list[str]:
    """Validate a YAML config under a strict line-shape whitelist and return all ``extends`` targets.

    Accepts either a strict JSON object (which resolves JSON Unicode escapes natively) or a
    plain block-style YAML subset (ASCII identifier keys, simple scalars, and simple lists;
    no explicit '?' keys, anchors, aliases, tags, flow mappings, or backslash-escaped keys).
    Any YAML line outside this whitelist fails closed so exotic syntax cannot hide ``extends``.
    """
    stripped = text.strip()
    if stripped.startswith("{"):
        try:
            parsed = json.loads(_strip_jsonc(stripped))
        except (json.JSONDecodeError, LintError) as exc:
            raise LintError(f"config {rel_path!r} uses unsupported flow YAML syntax") from exc
        if not isinstance(parsed, dict):
            raise LintError(f"config {rel_path!r} must be a YAML mapping")
        return _collect_nested_extends(rel_path, parsed)

    lines = text.splitlines()
    targets: list[str] = []
    i = 0
    while i < len(lines):
        code_line = _strip_yaml_comment(lines[i])
        if not code_line.strip() or YAML_DOC_MARKER_RE.match(code_line):
            i += 1
            continue
        if "\t" in code_line[: len(code_line) - len(code_line.lstrip(" \t"))]:
            raise LintError(f"config {rel_path!r} contains tab indentation in YAML")

        map_m = YAML_MAPPING_LINE_RE.match(code_line)
        if map_m:
            raw_key = map_m.group("key")
            key = _unquote_yaml_scalar(raw_key)
            val = (map_m.group("val") or "").strip()
            if key == "extends":
                if val:
                    if not YAML_SIMPLE_SCALAR_RE.match(val):
                        raise LintError(f"config {rel_path!r} has an unsupported YAML extends value")
                    unquoted = _unquote_yaml_scalar(val)
                    if unquoted in ("null", "~"):
                        i += 1
                        continue
                    if not unquoted or unquoted in ("true", "false"):
                        raise LintError(f"config {rel_path!r} has an unsupported YAML extends value")
                    targets.append(unquoted)
                    i += 1
                    continue
                base_indent = len(map_m.group("indent"))
                j = i + 1
                block_items: list[str] = []
                while j < len(lines):
                    sub = _strip_yaml_comment(lines[j])
                    if not sub.strip():
                        j += 1
                        continue
                    sub_indent = len(sub) - len(sub.lstrip(" "))
                    if sub_indent < base_indent or (sub_indent == base_indent and not sub.lstrip(" ").startswith("-")):
                        break
                    seq_m = YAML_SEQ_LINE_RE.match(sub)
                    if not seq_m or not YAML_SIMPLE_SCALAR_RE.match(seq_m.group("val")):
                        raise LintError(f"config {rel_path!r} has an unsupported YAML extends list entry")
                    item_val = _unquote_yaml_scalar(seq_m.group("val"))
                    if not item_val:
                        raise LintError(f"config {rel_path!r} has an empty YAML extends list entry")
                    block_items.append(item_val)
                    j += 1
                if not block_items:
                    raise LintError(f"config {rel_path!r} has an empty YAML extends declaration")
                targets.extend(block_items)
                i = j
                continue
            if val and not (YAML_SIMPLE_SCALAR_RE.match(val) or YAML_SCALAR_LIST_RE.match(val)):
                raise LintError(f"config {rel_path!r} has an unsupported YAML value for key {key!r}")
            i += 1
            continue

        seq_m = YAML_SEQ_LINE_RE.match(code_line)
        if seq_m and YAML_SIMPLE_SCALAR_RE.match(seq_m.group("val")):
            i += 1
            continue

        raise LintError(f"config {rel_path!r} contains unsupported YAML syntax")
    return targets


def _extract_extends_targets(rel_path: str, data: bytes) -> list[str]:
    """Return all ``extends`` targets declared inside a config file, failing closed on parse errors."""
    lower = rel_path.lower()
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise LintError(f"config {rel_path!r} is not valid UTF-8") from exc
    if lower.endswith(".toml"):
        try:
            parsed = tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            raise LintError(f"config {rel_path!r} is not valid TOML") from exc
        if posixpath.basename(lower) == "pyproject.toml":
            tool = parsed.get("tool")
            rumdl_cfg = tool.get("rumdl") if isinstance(tool, dict) else None
            return _collect_nested_extends(rel_path, rumdl_cfg) if isinstance(rumdl_cfg, dict) else []
        return _collect_nested_extends(rel_path, parsed)
    if lower.endswith((".json", ".jsonc")):
        try:
            obj = json.loads(_strip_jsonc(text))
        except json.JSONDecodeError as exc:
            raise LintError(f"config {rel_path!r} is not valid JSON/JSONC") from exc
        if not isinstance(obj, dict):
            raise LintError(f"config {rel_path!r} must be a JSON object")
        return _collect_nested_extends(rel_path, obj)
    if lower.endswith((".yaml", ".yml")):
        return _extract_yaml_extends_targets(rel_path, text)
    return []


def _resolve_extends_relpath(config_rel: str, extends_target: str) -> str:
    """Resolve a config ``extends`` path relative to ``config_rel`` inside the repo."""
    if _has_control_or_nul(extends_target):
        raise LintError(f"config {config_rel!r} extends path contains control characters")
    if "\\" in extends_target or extends_target.startswith("/"):
        raise LintError(f"config {config_rel!r} extends path must be repository-relative")
    parent = posixpath.dirname(config_rel)
    joined = posixpath.normpath(posixpath.join(parent, extends_target) if parent else extends_target)
    if joined in ("", ".", "..") or joined.startswith("../") or joined.startswith("/"):
        raise LintError(f"config {config_rel!r} extends path {extends_target!r} escapes the repository")
    parts = joined.split("/")
    if parts[0] == ".git":
        raise LintError(f"config {config_rel!r} extends path must not point inside .git")
    return joined


def _stage_config_with_extends(
    root_fd: int,
    stage_dir: Path,
    rel_path: str,
    data: bytes,
    *,
    staged: set[str],
    validated_configs: set[str],
    staged_bytes: list[int],
    depth: int = 0,
) -> None:
    """Validate and stage a confined config file and its entire ``extends`` chain."""
    if depth > MAX_EXTENDS_DEPTH:
        raise LintError(f"config extends chain exceeds depth {MAX_EXTENDS_DEPTH}")
    if rel_path in validated_configs:
        return
    validated_configs.add(rel_path)

    if rel_path not in staged:
        staged_bytes[0] += len(data)
        if staged_bytes[0] > MAX_TOTAL_STAGED_BYTES:
            raise LintError(f"total staged size exceeds {MAX_TOTAL_STAGED_BYTES} bytes")
        _write_staged_file(stage_dir, rel_path, data)
        staged.add(rel_path)

    for extends_target in _extract_extends_targets(rel_path, data):
        target_rel = _resolve_extends_relpath(rel_path, extends_target)
        if target_rel in validated_configs:
            continue
        target_data = read_confined_regular_file(
            root_fd,
            target_rel,
            max_bytes=MAX_CONFIG_BYTES,
            label="extended config",
            missing_ok=True,
        )
        if target_data is None:
            continue
        _stage_config_with_extends(
            root_fd,
            stage_dir,
            target_rel,
            target_data,
            staged=staged,
            validated_configs=validated_configs,
            staged_bytes=staged_bytes,
            depth=depth + 1,
        )


def _ancestor_dirs_of(matched: list[str]) -> list[tuple[str, ...]]:
    """Return sorted unique repository-relative ancestor directories (always including root)."""
    dirs: set[tuple[str, ...]] = {()}
    for rel_path in matched:
        parts = rel_path.split("/")[:-1]
        for i in range(1, len(parts) + 1):
            dirs.add(tuple(parts[:i]))
    return sorted(dirs)


def discover_and_stage_configs(
    root_fd: int,
    stage_dir: Path,
    matched: list[str],
    *,
    staged: set[str],
    validated_configs: set[str],
    staged_bytes: list[int],
) -> list[str]:
    """Verify and stage all confined root and per-directory rumdl config candidates."""
    discovered: list[str] = []
    for dir_parts in _ancestor_dirs_of(matched):
        candidates: tuple[str, ...] = (
            (*DIR_CONFIG_CANDIDATES, *ROOT_ONLY_CONFIG_CANDIDATES) if not dir_parts else DIR_CONFIG_CANDIDATES
        )
        prefix = "/".join(dir_parts)
        for name in candidates:
            rel_cfg = f"{prefix}/{name}" if prefix else name
            data = read_confined_regular_file(
                root_fd,
                rel_cfg,
                max_bytes=MAX_CONFIG_BYTES,
                label="discovered config",
                missing_ok=True,
            )
            if data is None:
                continue
            if name == "pyproject.toml":
                try:
                    parsed = tomllib.loads(data.decode("utf-8"))
                except (UnicodeDecodeError, tomllib.TOMLDecodeError):
                    continue
                tool = parsed.get("tool")
                if not isinstance(tool, dict) or "rumdl" not in tool:
                    continue
            _stage_config_with_extends(
                root_fd,
                stage_dir,
                rel_cfg,
                data,
                staged=staged,
                validated_configs=validated_configs,
                staged_bytes=staged_bytes,
            )
            discovered.append(rel_cfg)
    return discovered


def verify_rumdl_bin(raw_bin: str) -> str:
    """Verify that RUMDL_BIN is an executable non-symlink regular file and return its absolute path."""
    if not raw_bin or _has_control_or_nul(raw_bin):
        raise LintError("RUMDL_BIN must be a non-empty executable path")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(raw_bin, flags)
    except OSError as exc:
        raise LintError(f"rumdl binary is missing, a symlink, or unreadable: {exc.strerror or exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise LintError("rumdl binary path is not a regular file")
        if (st.st_mode & 0o111) == 0:
            raise LintError("rumdl binary is not executable")
    finally:
        os.close(fd)
    return os.path.abspath(raw_bin)


def _write_staged_file(stage_dir: Path, rel_path: str, data: bytes) -> None:
    """Write verified bytes into the private staging tree at ``rel_path``."""
    dest = stage_dir / rel_path
    dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        view = memoryview(data)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
    finally:
        os.close(fd)


def collect_and_stage_matched_files(
    root_fd: int,
    patterns: list[tuple[str, ...]],
    stage_dir: Path,
    *,
    staged: set[str],
    staged_bytes: list[int],
) -> list[str]:
    """Walk root_fd without following symlinks, verify every match, and stage its bytes."""
    matched: list[str] = []
    pattern_hits: dict[tuple[str, ...], bool] = {p: False for p in patterns}
    scanned_files = 0
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)

    def walk(dir_fd: int, rel_parts: tuple[str, ...], depth: int) -> None:
        nonlocal scanned_files
        if depth > MAX_DEPTH:
            raise LintError(f"repository directory depth exceeds {MAX_DEPTH}")
        try:
            with os.scandir(dir_fd) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError as exc:
            raise LintError(f"cannot list directory: {exc.strerror or exc}") from exc
        if len(entries) > MAX_DIR_ENTRIES:
            raise LintError(f"directory entry count exceeds {MAX_DIR_ENTRIES}")

        for entry in entries:
            name = entry.name
            if name in SKIP_DIRS:
                continue
            child_parts = (*rel_parts, name)
            try:
                lst = os.lstat(name, dir_fd=dir_fd)
            except OSError as exc:
                raise LintError(f"cannot lstat entry in repository: {exc.strerror or exc}") from exc

            if stat.S_ISLNK(lst.st_mode):
                if any(match_path(p, child_parts) for p in patterns):
                    raise LintError(f"matched path {'/'.join(child_parts)!r} is a symlink")
                if any(
                    len(p) > len(child_parts)
                    and all(seg != "**" and "*" not in seg and "?" not in seg for seg in p[: len(child_parts)])
                    and p[: len(child_parts)] == child_parts
                    for p in patterns
                ):
                    raise LintError(f"path prefix {'/'.join(child_parts)!r} traverses a symlink")
                continue

            if stat.S_ISDIR(lst.st_mode):
                if not any(pattern_prefix_matches_dir(p, child_parts) for p in patterns):
                    continue
                try:
                    sub_fd = os.open(name, dir_flags, dir_fd=dir_fd)
                except OSError as exc:
                    raise LintError(
                        f"cannot open subdirectory {'/'.join(child_parts)!r}: {exc.strerror or exc}"
                    ) from exc
                try:
                    sub_st = os.fstat(sub_fd)
                    if not stat.S_ISDIR(sub_st.st_mode):
                        raise LintError(f"entry {'/'.join(child_parts)!r} changed to non-directory")
                    walk(sub_fd, child_parts, depth + 1)
                finally:
                    os.close(sub_fd)
                continue

            scanned_files += 1
            if scanned_files > MAX_SCANNED_FILES:
                raise LintError(f"scanned file count exceeds {MAX_SCANNED_FILES}")

            hit_patterns = [p for p in patterns if match_path(p, child_parts)]
            if not hit_patterns:
                continue

            rel_str = "/".join(child_parts)
            if _has_control_or_nul(rel_str):
                raise LintError("matched file path contains control characters")
            if not stat.S_ISREG(lst.st_mode):
                raise LintError(f"matched path {rel_str!r} is not a regular file")
            try:
                file_fd = os.open(name, file_flags, dir_fd=dir_fd)
            except OSError as exc:
                raise LintError(f"cannot open matched file {rel_str!r}: {exc.strerror or exc}") from exc
            try:
                fst = os.fstat(file_fd)
                if not stat.S_ISREG(fst.st_mode):
                    raise LintError(f"matched path {rel_str!r} is not a regular file")
                if fst.st_size > MAX_MARKDOWN_BYTES:
                    raise LintError(f"matched file {rel_str!r} exceeds the {MAX_MARKDOWN_BYTES}-byte size limit")
                data = _read_bounded_fd(file_fd, max_bytes=MAX_MARKDOWN_BYTES, label="matched file", rel_path=rel_str)
            finally:
                os.close(file_fd)

            if rel_str not in staged:
                staged_bytes[0] += len(data)
                if staged_bytes[0] > MAX_TOTAL_STAGED_BYTES:
                    raise LintError(f"total staged size exceeds {MAX_TOTAL_STAGED_BYTES} bytes")
                _write_staged_file(stage_dir, rel_str, data)
                staged.add(rel_str)

            matched.append(rel_str)
            if len(matched) > MAX_MATCHED_FILES:
                raise LintError(f"matched file count exceeds {MAX_MATCHED_FILES}")
            for p in hit_patterns:
                pattern_hits[p] = True

    walk(root_fd, (), 0)
    unmatched = ["/".join(p) for p, seen in pattern_hits.items() if not seen]
    if unmatched:
        raise LintError(f"pattern matched no regular files in the repository: {unmatched[0]!r}")
    if not matched:
        raise LintError("no Markdown files matched the configured files patterns")
    return sorted(matched)


def sanitize_rumdl_stdout(text: str, *, fail_on_findings: bool) -> list[str]:
    """Allow only error/warning/notice workflow annotations from rumdl stdout."""
    out: list[str] = []
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    for raw_line in normalized.split("\n"):
        if raw_line == "":
            continue
        clean = strip_control_chars(raw_line)
        stripped = clean.lstrip()
        if stripped.startswith("::"):
            match = ALLOWED_ANNOTATION_RE.match(stripped)
            if match:
                cmd = match.group("cmd")
                if not fail_on_findings and cmd == "error":
                    cmd = "warning"
                out.append(f"::{cmd}{match.group('rest')}")
            else:
                out.append(f"[rumdl] {stripped}")
        else:
            out.append(clean)
    return out


def sanitize_rumdl_stderr(text: str) -> list[str]:
    """Neutralize any workflow-command lines on stderr and strip control chars."""
    out: list[str] = []
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    for raw_line in normalized.split("\n"):
        if raw_line == "":
            continue
        clean = strip_control_chars(raw_line)
        if clean.lstrip().startswith("::"):
            out.append(f"[rumdl] {clean.lstrip()}")
        else:
            out.append(clean)
    return out


def _kill_process_group(proc: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        try:
            proc.kill()
        except OSError:
            pass


def run_bounded_batch(
    argv: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout_seconds: float,
) -> tuple[int, str, str]:
    """Execute one rumdl batch with strict timeout and output-byte ceilings."""
    if timeout_seconds <= 0:
        raise LintError("total lint timeout exceeded")
    try:
        proc = subprocess.Popen(
            argv,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
    except OSError as exc:
        raise LintError(f"failed to execute rumdl: {exc.strerror or exc}") from exc

    assert proc.stdout is not None and proc.stderr is not None
    stdout_fd = proc.stdout.fileno()
    stderr_fd = proc.stderr.fileno()
    sel = selectors.DefaultSelector()
    buffers: dict[int, bytearray] = {stdout_fd: bytearray(), stderr_fd: bytearray()}
    total_bytes = 0
    deadline = time.monotonic() + timeout_seconds
    try:
        for stream in (proc.stdout, proc.stderr):
            os.set_blocking(stream.fileno(), False)
            sel.register(stream, selectors.EVENT_READ)

        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _kill_process_group(proc)
                proc.wait(timeout=5)
                raise LintError(f"rumdl timed out after {timeout_seconds:g}s")
            events = sel.select(timeout=min(remaining, 0.5))
            for key, _ in events:
                fd = key.fd
                try:
                    chunk = os.read(fd, 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    sel.unregister(key.fileobj)
                    continue
                total_bytes += len(chunk)
                if total_bytes > MAX_OUTPUT_BYTES:
                    _kill_process_group(proc)
                    proc.wait(timeout=5)
                    raise LintError(f"rumdl output exceeded {MAX_OUTPUT_BYTES} bytes")
                buffers[fd].extend(chunk)

        remaining = max(0.1, deadline - time.monotonic())
        try:
            rc = proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired as exc:
            _kill_process_group(proc)
            proc.wait(timeout=5)
            raise LintError(f"rumdl timed out after {timeout_seconds:g}s") from exc
    finally:
        sel.close()
        proc.stdout.close()
        proc.stderr.close()

    stdout_text = buffers[stdout_fd].decode("utf-8", errors="replace")
    stderr_text = buffers[stderr_fd].decode("utf-8", errors="replace")
    return rc, stdout_text, stderr_text


def run_lint(
    *,
    root: Path,
    rumdl_bin: str,
    files_raw: str,
    config_raw: str,
    fail_on_findings: bool,
    total_timeout: float = TOTAL_TIMEOUT_SECONDS,
    batch_timeout: float = BATCH_TIMEOUT_SECONDS,
) -> int:
    patterns = parse_patterns(files_raw)
    explicit_config = validate_config_relpath(config_raw) if config_raw else ""
    verified_bin = verify_rumdl_bin(rumdl_bin)

    with (
        tempfile.TemporaryDirectory(prefix="rumdl-home.") as clean_home,
        tempfile.TemporaryDirectory(prefix="rumdl-stage.") as stage_root,
    ):
        stage_dir = Path(stage_root)
        # Empty .git directory bounds rumdl's upward config discovery to stage_dir.
        (stage_dir / ".git").mkdir(mode=0o700)
        staged: set[str] = set()
        validated_configs: set[str] = set()
        staged_bytes = [0]
        discovered_configs: list[str] = []

        root_fd = open_root_fd(root)
        try:
            if explicit_config:
                cfg_bytes = read_confined_regular_file(
                    root_fd,
                    explicit_config,
                    max_bytes=MAX_CONFIG_BYTES,
                    label="config",
                )
                assert cfg_bytes is not None
                _stage_config_with_extends(
                    root_fd,
                    stage_dir,
                    explicit_config,
                    cfg_bytes,
                    staged=staged,
                    validated_configs=validated_configs,
                    staged_bytes=staged_bytes,
                )
            matched = collect_and_stage_matched_files(
                root_fd,
                patterns,
                stage_dir,
                staged=staged,
                staged_bytes=staged_bytes,
            )
            if not explicit_config:
                discovered_configs = discover_and_stage_configs(
                    root_fd,
                    stage_dir,
                    matched,
                    staged=staged,
                    validated_configs=validated_configs,
                    staged_bytes=staged_bytes,
                )
        finally:
            os.close(root_fd)

        findings = False
        started = time.monotonic()
        clean_env = {
            "PATH": "/usr/bin:/bin",
            "HOME": clean_home,
            "XDG_CONFIG_HOME": clean_home,
            "LC_ALL": "C.UTF-8",
            "LANG": "C.UTF-8",
            "NO_COLOR": "1",
        }
        for i in range(0, len(matched), BATCH_SIZE):
            batch = matched[i : i + BATCH_SIZE]
            argv = [verified_bin, "check", "--output-format", "github", "--no-cache"]
            if explicit_config:
                argv.extend(["--config", f"./{explicit_config}"])
            elif not discovered_configs:
                argv.append("--no-config")
            argv.append("--")
            argv.extend(f"./{path}" for path in batch)

            remaining = total_timeout - (time.monotonic() - started)
            rc, stdout_text, stderr_text = run_bounded_batch(
                argv,
                cwd=stage_dir,
                env=clean_env,
                timeout_seconds=min(batch_timeout, remaining),
            )
            for line in sanitize_rumdl_stdout(stdout_text, fail_on_findings=fail_on_findings):
                print(line, flush=True)
            for line in sanitize_rumdl_stderr(stderr_text):
                print(line, file=sys.stderr, flush=True)

            if rc == 0:
                continue
            if rc == 1:
                findings = True
                continue
            raise LintError(f"rumdl exited with unexpected status {rc}")

    if findings:
        if fail_on_findings:
            return 1
        emit_annotation(
            "notice",
            f"Checked {len(matched)} Markdown file(s); findings reported as warnings (fail-on-findings is false).",
        )
        return 0

    emit_annotation("notice", f"Checked {len(matched)} Markdown file(s) with no findings.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run a pinned rumdl binary over repository-relative Markdown globs.")
    parser.add_argument("--root", default=os.environ.get("MD_ROOT", "."), help="Repository checkout root directory.")
    parser.add_argument("--rumdl-bin", default=os.environ.get("RUMDL_BIN", ""), help="Path to verified rumdl binary.")
    parser.add_argument("--files", default=os.environ.get("MD_FILES", DEFAULT_FILES), help="Newline-separated globs.")
    parser.add_argument("--config", default=os.environ.get("MD_CONFIG", ""), help="Optional repo-relative config path.")
    parser.add_argument(
        "--fail-on-findings",
        default=os.environ.get("MD_FAIL_ON_FINDINGS", "true"),
        help="true or false",
    )
    args = parser.parse_args(argv)

    try:
        fail_on_findings = parse_bool(args.fail_on_findings, "fail-on-findings")
        return run_lint(
            root=Path(args.root),
            rumdl_bin=args.rumdl_bin,
            files_raw=args.files,
            config_raw=args.config,
            fail_on_findings=fail_on_findings,
        )
    except LintError as exc:
        emit_annotation("error", str(exc))
        return 2


if __name__ == "__main__":
    sys.exit(main())
