#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build a deterministic flat GitHub wiki tree from Markdown documentation.

Lifted and generalized from SAFO's hardened ``gen_wiki.py`` into GYST as a
canonical Python 3.12+ stdlib-only core builder (issue #167, designed for
byte-for-byte inlining into ``wiki-publish.yml`` via outside-workspace
``python3 -I``).

Exit codes:
    0: Wiki built cleanly, or ``--check`` confirmed source docs (and ``--out``
       when provided) are valid and up to date.
    1: Validation, security, or drift error (``WikiError``).
    2: CLI usage error (``argparse``).

Usage:
    scripts/wiki_build.py --out DIR [--root DIR] [--config FILE]
        [--source DIR ...] [--recursive] [--exclude PATTERN ...]
        [--page-names RULE] [--repo-url URL] [--branch REF] [--commit SHA]
        [--drop-h1]
    scripts/wiki_build.py --check [--out DIR] [--root DIR] [--config FILE]
        [--source DIR ...] [--recursive] [--exclude PATTERN ...]
        [--page-names RULE] [--repo-url URL] [--branch REF] [--commit SHA]
        [--drop-h1]
"""

from __future__ import annotations

import argparse
import contextlib
import errno
import hashlib
import os
import posixpath
import re
import secrets
import stat
import sys
import tomllib
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote

MAX_LINE = 20_000
MAX_FILE_BYTES = 10 * 1024 * 1024
MAX_TOTAL_BYTES = 50 * 1024 * 1024
MAX_CONFIG_BYTES = 1 * 1024 * 1024
MAX_FILES = 5000
MAX_WALK_ENTRIES = 10_000
MAX_DIR_DEPTH = 32
MAX_FILENAME_LEN = 200
MAX_SOURCES = 64
MAX_EXCLUDE_PATTERNS = 500
MAX_EXCLUDE_LEN = 256
MAX_EXCLUDE_WILDCARDS = 8
MAX_SLUG_PART_LEN = 100
_RECORD_HEADER_MAX_BYTES = 128
_RECORD_LINE_MAX_BYTES = MAX_FILENAME_LEN + 3 + 66  # max "<name>.md <64-hex>\n"


def _record_size_limit(max_files: int) -> int:
    """Upper byte bound for an ownership record covering up to `max_files` pages plus `_Sidebar.md`."""
    return _RECORD_HEADER_MAX_BYTES + (max_files + 1) * _RECORD_LINE_MAX_BYTES


MAX_RECORD_BYTES = _record_size_limit(MAX_FILES)
MAX_FRONTMATTER_LINES = 100
MAX_BRANCH_LEN = 256
MAX_REPO_URL_LEN = 512
_READ_CHUNK = 65_536

SIDEBAR_SOURCE = "_sidebar.md"
RECORD_HEADER = "wiki_build-v1"

_SCHEME = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*):|^//")
_ALLOWED_SCHEMES = frozenset({"https", "http", "mailto"})
_REFDEF = re.compile(r"[ ]*(?:(?:>|[-*+]|\d{1,9}[.)])[ ]*)*\[(?:[^\]\\]|\\.)+\]:[ \t]*")
_ATTR = re.compile(
    r"(?:^|(?<=[\s<\"']))((?:xlink:)?(?:href|src|srcset|poster|formaction|action))[ \t]*=[ \t]*",
    re.IGNORECASE,
)
_DANGLING_ATTR = re.compile(
    r"(?:^|(?<=[\s<\"']))((?:xlink:)?(?:href|src|srcset|poster|formaction|action))[ \t]*$",
    re.IGNORECASE,
)
_SETEXT_EQ = re.compile(r"={2,}[ \t]*")
_FENCE = re.compile(r" {0,3}(`{3,}|~{3,})(.*)")
_FENCE_CLOSE = re.compile(r" {0,3}(`{3,}|~{3,})[ \t]*")
_QUOTE = re.compile(r" {0,3}>[ ]?")
_ITEM = re.compile(r"( *)([-*+]|\d{1,9}[.)])( +|$)")
_BLOCK_START = re.compile(r"#{1,6}(?:[ \t]|$)|(?:[-*_][ \t]*){3,}$|[=-]+[ \t]*$")
_SHA = re.compile(r"^[0-9a-fA-F]{40}$")
_HASH = re.compile(r"^[0-9a-f]{64}$")
_FILE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*\.md$")
_SAFE_SEGMENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_PAGE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_OWNED_NAME = re.compile(r"^[A-Za-z0-9._-]+\.md$")
_LABEL_META = re.compile(r"([\\\[\]<>`|*_&])")
_SIDEBAR_ITEM = re.compile(r"^- \[([^\]\\]+)\]\(([^)\s]+)\)$")
_FRONTMATTER_KV = re.compile(r"^([A-Za-z_][A-Za-z0-9_-]*):[ \t]*(.*)$")
_REPO_URL_RE = re.compile(
    r"^https://([A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)(?::([0-9]{1,5}))?"
    r"/([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+)$"
)
_SERVER_URL_RE = re.compile(r"^https://([A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)(?::([0-9]{1,5}))?$")
_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9_-]{0,98}[A-Za-z0-9])?$")
_REPO_PART_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_READING_LINK_RE = re.compile(r"\]\(([A-Za-z0-9._-]+)(?=[#\s)])")

PAGE_NAME_RULES = frozenset({"as-is", "capitalize", "map"})
_TOML_TOP_KEYS = frozenset({"sources", "recursive", "exclude", "pages"})
_TOML_PAGES_KEYS = frozenset({"rule", "map", "drop_h1", "strip_frontmatter", "include_notice"})
_ALLOWED_HIDDEN_CONFIG_DIRS = frozenset({".github"})


class WikiError(Exception):
    """A validation, confinement, or drift problem with the docs or arguments."""


def page_name(filename: str) -> str:
    """Default capitalize filename-to-wiki-page mapping (``home.md`` -> ``Home``, ``a-b.md`` -> ``A-b``)."""
    stem = filename.removesuffix(".md")
    if stem.lower() == "home":
        return "Home"
    return stem[:1].upper() + stem[1:]


def page_name_as_is(filename: str) -> str:
    """Keep the filename stem unchanged (``Getting-started.md`` -> ``Getting-started``)."""
    return filename.removesuffix(".md")


@dataclass(frozen=True)
class WikiTomlConfig:
    """Validated settings loaded from a strict ``wiki.toml`` file."""

    sources: tuple[Path, ...]
    recursive: bool = False
    exclude: tuple[str, ...] = ()
    page_name_rule: str = "capitalize"
    page_map: tuple[tuple[str, str], ...] = ()
    drop_h1: bool = False
    strip_frontmatter: bool = True
    include_notice: bool = True


@dataclass(frozen=True)
class BuildConfig:
    """Explicit configuration for one deterministic wiki build or check."""

    root: Path
    source: Path = Path("docs")
    sources: tuple[Path, ...] | None = None
    recursive: bool = False
    exclude: tuple[str, ...] = ()
    page_name_rule: str = "capitalize"
    page_map: Mapping[str, str] | tuple[tuple[str, str], ...] | None = None
    config_path: Path | None = None
    out: Path | None = None
    commit: str | None = None
    repo_url: str | None = None
    branch: str | None = None
    drop_h1: bool = False
    strip_frontmatter: bool = True
    include_notice: bool = True
    page_namer: Callable[[str], str] | None = None
    max_file_bytes: int = MAX_FILE_BYTES
    max_total_bytes: int = MAX_TOTAL_BYTES
    max_files: int = MAX_FILES
    max_walk_entries: int = MAX_WALK_ENTRIES
    max_dir_depth: int = MAX_DIR_DEPTH


def _has_ctrl(text: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text)


def _sanitize_log(text: str) -> str:
    """Neutralize control characters so untrusted input cannot inject log lines or escapes."""
    return "".join("?" if (ord(ch) < 0x20 or ord(ch) == 0x7F) else ch for ch in text)


def _validate_port(port_str: str | None, label: str) -> None:
    if port_str is None:
        return
    port = int(port_str)
    if port < 1 or port > 65535:
        raise WikiError(f"{label} port must be between 1 and 65535")


def validate_owner(owner: str, label: str = "owner") -> str:
    """Validate a repository owner slug without echoing raw values on error."""
    if not owner or len(owner) > MAX_SLUG_PART_LEN or _has_ctrl(owner) or not _OWNER_RE.fullmatch(owner):
        raise WikiError(f"{label} must be a valid repository owner slug")
    return owner


def validate_repo_name(repo: str, label: str = "repo") -> str:
    """Validate a repository name slug without echoing raw values on error."""
    if (
        not repo
        or len(repo) > MAX_SLUG_PART_LEN
        or _has_ctrl(repo)
        or not _REPO_PART_RE.fullmatch(repo)
        or repo in (".", "..")
        or ".." in repo
        or repo.startswith(".")
        or repo.endswith(".")
    ):
        raise WikiError(f"{label} must be a valid repository name")
    return repo


def validate_repo_slug(slug: str, label: str = "GITHUB_REPOSITORY") -> tuple[str, str]:
    """Validate an ``owner/repo`` slug without echoing raw values on error."""
    if not slug or len(slug) > MAX_SLUG_PART_LEN * 2 + 1 or _has_ctrl(slug):
        raise WikiError(f"{label} must be owner/repo")
    parts = slug.split("/")
    if len(parts) != 2:
        raise WikiError(f"{label} must be owner/repo")
    try:
        return validate_owner(parts[0], label), validate_repo_name(parts[1], label)
    except WikiError as err:
        raise WikiError(f"{label} must be owner/repo") from err


def validate_server_url(server_url: str, label: str = "GITHUB_SERVER_URL") -> str:
    """Validate an ``https://host[:port]`` server URL without echoing credentials or raw values."""
    if not server_url or len(server_url) > MAX_REPO_URL_LEN or _has_ctrl(server_url):
        raise WikiError(f"{label} must be a valid https://host URL")
    cleaned = server_url.rstrip("/")
    match = _SERVER_URL_RE.fullmatch(cleaned)
    if not cleaned or match is None:
        raise WikiError(f"{label} must be a valid https://host URL")
    _validate_port(match.group(2), label)
    return cleaned


def validate_commit(commit: str) -> str:
    """Validate and normalize a full 40-hex commit SHA to lowercase without echoing raw values."""
    if not _SHA.fullmatch(commit):
        raise WikiError(f"--commit must be the full 40 hex character commit id (got {len(commit)} characters)")
    return commit.lower()


def validate_repo_url(repo_url: str) -> str:
    """Validate an https:// repository URL without echoing credentials or raw values on error."""
    if not repo_url or len(repo_url) > MAX_REPO_URL_LEN or _has_ctrl(repo_url):
        raise WikiError("--repo-url must be a valid https://host/owner/repo URL (no credentials, query, or fragment)")
    cleaned = repo_url.rstrip("/")
    match = _REPO_URL_RE.fullmatch(cleaned)
    if not cleaned or match is None:
        raise WikiError("--repo-url must be a valid https://host/owner/repo URL (no credentials, query, or fragment)")
    _validate_port(match.group(2), "--repo-url")
    owner_part, repo_part = match.group(3), match.group(4)
    if owner_part in (".", "..") or repo_part in (".", ".."):
        raise WikiError("--repo-url must not contain dot segments")
    try:
        validate_owner(owner_part, "--repo-url")
        validate_repo_name(repo_part, "--repo-url")
    except WikiError as err:
        raise WikiError(
            "--repo-url must be a valid https://host/owner/repo URL (no credentials, query, or fragment)"
        ) from err
    return cleaned


def validate_branch(branch: str) -> str:
    """Validate a git branch/ref name used in repository blob/tree URLs without echoing raw values."""
    if not branch or len(branch) > MAX_BRANCH_LEN or _has_ctrl(branch) or any(ch.isspace() for ch in branch):
        raise WikiError(f"--branch must be a valid git ref name (got {len(branch)} characters)")
    if branch.startswith(("-", "/")) or branch.endswith(("/", ".lock")):
        raise WikiError(f"--branch must be a valid git ref name (got {len(branch)} characters)")
    for bad in ("..", "//", "@{", "\\", "*", "?", "[", "]", "~", "^", ":"):
        if bad in branch:
            raise WikiError(f"--branch must be a valid git ref name (got {len(branch)} characters)")
    if any(not seg or seg.startswith(".") or seg.endswith((".lock", ".")) for seg in branch.split("/")):
        raise WikiError(f"--branch must be a valid git ref name (got {len(branch)} characters)")
    return branch


def validate_relative_dir(rel: Path, label: str, *, strict_raw: str | None = None) -> tuple[str, ...]:
    """Validate a normalized relative directory path inside the repository root."""
    raw = str(rel) if strict_raw is None else strict_raw
    if not raw or _has_ctrl(raw) or "\\" in raw or raw.startswith(("/", "-")):
        raise WikiError(f"{label} {rel} must be a normalized relative directory inside the repository")
    if strict_raw is not None and (
        raw.endswith("/") or "//" in raw or raw.startswith("./") or any(seg in ("", ".") for seg in raw.split("/"))
    ):
        raise WikiError(f"{label} must be a canonical relative directory without '.', '//', or trailing '/'")
    if rel.is_absolute():
        raise WikiError(f"{label} {rel} must be a normalized relative directory inside the repository")
    parts = rel.parts
    if not parts:
        raise WikiError(f"{label} {rel} must be a normalized relative directory inside the repository")
    if len(parts) > MAX_DIR_DEPTH:
        raise WikiError(f"{label} {rel} exceeds maximum directory depth ({MAX_DIR_DEPTH})")
    for part in parts:
        if (
            not part
            or part in (".", "..")
            or part.startswith((".", "-"))
            or _has_ctrl(part)
            or len(part) > MAX_FILENAME_LEN
            or not _SAFE_SEGMENT.fullmatch(part)
        ):
            raise WikiError(f"{label} {rel} contains a disallowed path component {part!r}")
    return parts


def validate_exclude_pattern(pattern: str) -> tuple[str, ...]:
    """Validate one repo-relative exclude pattern and return its path segments without echoing raw values."""
    if not isinstance(pattern, str) or not pattern:
        raise WikiError("exclude patterns must be non-empty strings")
    if len(pattern) > MAX_EXCLUDE_LEN or _has_ctrl(pattern) or "\\" in pattern:
        raise WikiError(f"exclude pattern (len {len(pattern)}) is invalid or exceeds {MAX_EXCLUDE_LEN} characters")
    if pattern.startswith(("/", "-")) or pattern.endswith("/") or "//" in pattern:
        raise WikiError(f"exclude pattern (len {len(pattern)}) must be a canonical repo-relative path or glob")
    segs = tuple(pattern.split("/"))
    if len(segs) > MAX_DIR_DEPTH:
        raise WikiError(f"exclude pattern exceeds maximum depth ({MAX_DIR_DEPTH})")
    wildcards = 0
    for seg in segs:
        if not seg or seg in (".", ".."):
            raise WikiError("exclude pattern contains a disallowed path segment")
        if seg == "**":
            wildcards += 1
        else:
            if "**" in seg:
                raise WikiError("exclude pattern may only use '**' as a full path segment")
            wildcards += seg.count("*") + seg.count("?")
        if wildcards > MAX_EXCLUDE_WILDCARDS:
            raise WikiError(f"exclude pattern exceeds maximum wildcard count ({MAX_EXCLUDE_WILDCARDS})")
    return segs


def _match_segment(text: str, pattern: str) -> bool:
    """Linear-time O(N+M) glob match for one path segment (``*`` and ``?`` only)."""
    ti = pi = 0
    star_pi = -1
    star_ti = 0
    tn, pn = len(text), len(pattern)
    while ti < tn:
        if pi < pn and (pattern[pi] == "?" or pattern[pi] == text[ti]):
            ti += 1
            pi += 1
        elif pi < pn and pattern[pi] == "*":
            star_pi = pi
            star_ti = ti
            pi += 1
        elif star_pi != -1:
            pi = star_pi + 1
            star_ti += 1
            ti = star_ti
        else:
            return False
    while pi < pn and pattern[pi] == "*":
        pi += 1
    return pi == pn


def _match_segments(path_segs: tuple[str, ...], pat_segs: tuple[str, ...]) -> bool:
    """Linear-time O(P+Q) path-segment matcher where ``**`` matches zero or more segments."""
    si = pi = 0
    star_pi = -1
    star_si = 0
    sn, pn = len(path_segs), len(pat_segs)
    while si < sn:
        if pi < pn and pat_segs[pi] == "**":
            star_pi = pi
            star_si = si
            pi += 1
        elif pi < pn and _match_segment(path_segs[si], pat_segs[pi]):
            si += 1
            pi += 1
        elif star_pi != -1:
            pi = star_pi + 1
            star_si += 1
            si = star_si
        else:
            return False
    while pi < pn and pat_segs[pi] == "**":
        pi += 1
    return pi == pn


def _is_excluded_path(rel_parts: tuple[str, ...], compiled_excludes: tuple[tuple[str, ...], ...]) -> bool:
    """True when `rel_parts` or any ancestor directory prefix matches an exclude pattern."""
    if not compiled_excludes:
        return False
    for pat_segs in compiled_excludes:
        if _match_segments(rel_parts, pat_segs):
            return True
        # An exclude rule naming a directory path (without trailing '/**') also excludes its descendants.
        if pat_segs[-1] != "**":
            for end in range(1, len(rel_parts)):
                if _match_segments(rel_parts[:end], pat_segs):
                    return True
    return False


def _validate_page_name(name: str, label: str) -> str:
    if not isinstance(name, str) or not name:
        raise WikiError(f"{label}: page name must be a non-empty string")
    if _has_ctrl(name) or len(name) > MAX_FILENAME_LEN - 3 or not _PAGE_NAME_RE.fullmatch(name):
        raise WikiError(f"{label}: mapped page name {name!r} is not a valid wiki page name")
    if name.lower().endswith(".md"):
        raise WikiError(f"{label}: mapped page name {name!r} must not include the .md extension")
    return name


def _validate_map_source_path(
    src_path: str,
    source_parts_list: tuple[tuple[str, ...], ...],
    *,
    recursive: bool,
    compiled_excludes: tuple[tuple[str, ...], ...],
) -> str:
    if not isinstance(src_path, str) or not src_path:
        raise WikiError("pages.map keys must be non-empty repo-relative .md paths")
    if _has_ctrl(src_path) or "\\" in src_path or src_path.startswith(("/", "-")) or src_path.endswith("/"):
        raise WikiError(f"pages.map key {src_path!r} must be a canonical repo-relative path")
    if "//" in src_path or src_path.startswith("./"):
        raise WikiError(f"pages.map key {src_path!r} must be a canonical repo-relative path")
    segs = tuple(src_path.split("/"))
    if len(segs) < 2 or len(segs) - 1 > MAX_DIR_DEPTH:
        raise WikiError(f"pages.map key {src_path!r} must be inside a configured source directory within depth bounds")
    for seg in segs[:-1]:
        if not seg or seg in (".", "..") or not _SAFE_SEGMENT.fullmatch(seg):
            raise WikiError(f"pages.map key {src_path!r} contains a disallowed path segment {seg!r}")
    leaf = segs[-1]
    if len(leaf) > MAX_FILENAME_LEN or not _FILE.fullmatch(leaf):
        raise WikiError(
            f"pages.map key {src_path!r}: file name must match [A-Za-z0-9][A-Za-z0-9._-]*.md (max 200 chars)"
        )
    matched_source: tuple[str, ...] | None = None
    for sp in source_parts_list:
        if len(segs) > len(sp) and segs[: len(sp)] == sp:
            matched_source = sp
            break
    if matched_source is None:
        allowed = ", ".join("/".join(sp) for sp in source_parts_list)
        raise WikiError(f"pages.map key {src_path!r} is outside configured sources ({allowed})")
    if not recursive and len(segs) != len(matched_source) + 1:
        raise WikiError(f"pages.map key {src_path!r} is in a subdirectory while recursive is false")
    if _is_excluded_path(segs, compiled_excludes):
        raise WikiError(f"pages.map key {src_path!r} is excluded by exclude rules")
    return src_path


def _effective_sources(config: BuildConfig) -> tuple[tuple[str, ...], ...]:
    """Validate and return deduplicated, non-overlapping source directory component tuples."""
    raw_sources = (config.source,) if config.sources is None else config.sources
    if not raw_sources:
        raise WikiError("sources must contain at least one source directory")
    if len(raw_sources) > MAX_SOURCES:
        raise WikiError(f"sources exceeds maximum count ({MAX_SOURCES})")
    validated: list[tuple[str, ...]] = []
    for src in raw_sources:
        parts = validate_relative_dir(src, "--source" if config.sources is None else "sources")
        validated.append(parts)
    ordered = sorted(validated)
    for idx in range(len(ordered)):
        a = ordered[idx]
        for b in ordered[idx + 1 :]:
            if a == b:
                raise WikiError(f"duplicate source directory {'/'.join(a)!r}")
            if len(a) < len(b) and b[: len(a)] == a:
                raise WikiError(f"overlapping source directories {'/'.join(a)!r} and {'/'.join(b)!r}")
    return tuple(validated)


def _validate_exclude_list(patterns: tuple[str, ...]) -> tuple[tuple[str, ...], ...]:
    if len(patterns) > MAX_EXCLUDE_PATTERNS:
        raise WikiError(f"exclude exceeds maximum pattern count ({MAX_EXCLUDE_PATTERNS})")
    return tuple(validate_exclude_pattern(p) for p in patterns)


def _normalize_page_map(
    raw_map: Mapping[str, str] | tuple[tuple[str, str], ...] | None,
    page_name_rule: str,
    source_parts_list: tuple[tuple[str, ...], ...],
    *,
    recursive: bool,
    compiled_excludes: tuple[tuple[str, ...], ...],
) -> dict[str, str]:
    if page_name_rule not in PAGE_NAME_RULES:
        raise WikiError(f"page_name_rule must be one of {sorted(PAGE_NAME_RULES)} (got {page_name_rule!r})")
    if page_name_rule != "map":
        if raw_map:
            raise WikiError("pages.map is only allowed when pages.rule is 'map'")
        return {}
    if not raw_map:
        raise WikiError("pages.map is required and must be non-empty when pages.rule is 'map'")
    items = list(raw_map.items()) if isinstance(raw_map, Mapping) else list(raw_map)
    if len(items) > MAX_FILES:
        raise WikiError(f"pages.map exceeds maximum entry count ({MAX_FILES})")
    normalized: dict[str, str] = {}
    seen_folded: dict[str, str] = {}
    for src_key, target_name in items:
        checked_src = _validate_map_source_path(
            src_key,
            source_parts_list,
            recursive=recursive,
            compiled_excludes=compiled_excludes,
        )
        if checked_src in normalized:
            raise WikiError(f"pages.map contains duplicate source path {checked_src!r}")
        checked_name = _validate_page_name(target_name, f"pages.map[{checked_src!r}]")
        folded = checked_name.casefold()
        if folded in seen_folded:
            raise WikiError(
                f"pages.map: {checked_src!r} maps to {checked_name!r}, colliding with "
                f"{seen_folded[folded]!r} (names are compared ignoring case)"
            )
        seen_folded[folded] = checked_src
        normalized[checked_src] = checked_name
    return normalized


def _validate_limits(config: BuildConfig) -> None:
    if (
        config.max_file_bytes < 1
        or config.max_total_bytes < 1
        or config.max_files < 1
        or config.max_walk_entries < 1
        or config.max_dir_depth < 1
        or config.max_dir_depth > MAX_DIR_DEPTH
    ):
        raise WikiError("size, file, and depth limits must be positive integers within bounds")


# ---------------------------------------------------------------------------
# Descriptor-relative confinement and safe I/O
# ---------------------------------------------------------------------------


def _after_listing() -> None:
    """Hook between listing source files and reading them; tests swap paths here."""


def _after_checks() -> None:
    """Hook between target checks and output writes; tests swap paths here."""


def _lstat(name: str, dir_fd: int) -> os.stat_result | None:
    try:
        return os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None


def _open_dir(name: str, dir_fd: int) -> int:
    try:
        return os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)
    except OSError as err:
        if err.errno in (errno.ELOOP, errno.ENOTDIR):
            raise WikiError(f"{name} is a symbolic link or not a directory; refusing to traverse it") from err
        raise


def _open_root(root: Path) -> tuple[Path, int]:
    """Resolve and open the repository root directory, refusing a symlinked root."""
    if root.is_symlink():
        raise WikiError(f"repository root {root} is a symbolic link; refusing")
    try:
        resolved = root.resolve(strict=True)
    except OSError as err:
        raise WikiError(f"cannot read the repository {root}: {err.strerror or err}") from err
    try:
        root_fd = os.open(resolved, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as err:
        raise WikiError(f"cannot read the repository {root}: {err.strerror or err}") from err
    if not stat.S_ISDIR(os.fstat(root_fd).st_mode):
        os.close(root_fd)
        raise WikiError(f"repository root {root} is not a directory")
    return resolved, root_fd


def _open_rel_dir(root_fd: int, parts: tuple[str, ...], label: str) -> int:
    """Walk `parts` from `root_fd` with O_NOFOLLOW; caller closes the returned descriptor."""
    cur_fd = os.dup(root_fd)
    try:
        for part in parts:
            try:
                nxt = _open_dir(part, cur_fd)
            except FileNotFoundError as err:
                raise WikiError(f"cannot read {label}: {'/'.join(parts)} does not exist") from err
            except OSError as err:
                raise WikiError(f"cannot read {label}: {err.strerror or err}") from err
            os.close(cur_fd)
            cur_fd = nxt
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _verify_rel_chain(root_resolved: Path, parts: tuple[str, ...], expected_id: tuple[int, int]) -> bool:
    """Verify no component in `parts` under `root_resolved` is a symlink and the leaf inode matches."""
    if not parts:
        return False
    cur = root_resolved
    st: os.stat_result | None = None
    try:
        for part in parts:
            cur = cur / part
            st = os.lstat(cur)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                return False
        return st is not None and (st.st_dev, st.st_ino) == expected_id
    except OSError:
        return False


def _read_bounded(name: str, dir_fd: int, max_bytes: int, *, label: str | None = None) -> bytes | None:
    """Read a regular file by descriptor with O_NOFOLLOW, O_NONBLOCK, S_ISREG, and a byte cap."""
    shown = label or name
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    except OSError as err:
        raise WikiError(f"{shown} is a symbolic link or cannot be read: {err.strerror or err}") from err
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise WikiError(f"{shown} is not a regular file; refusing to read it")
        if fst.st_size > max_bytes:
            raise WikiError(f"{shown} exceeds the {max_bytes}-byte file size limit")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, _READ_CHUNK)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise WikiError(f"{shown} exceeds the {max_bytes}-byte file size limit")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _write_atomic(dir_fd: int, name: str, data: bytes, mode: int = 0o600) -> None:
    """Write through a new temp file in `dir_fd`, fsync, and replace `name` without following links."""
    tmp = f".{name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode, dir_fd=dir_fd)
    try:
        try:
            view = memoryview(data)
            written = 0
            while written < len(view):
                written += os.write(fd, view[written:])
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp, dir_fd=dir_fd)
        raise


def _resolve_config_parts(config_path: Path, root: Path, root_resolved: Path) -> tuple[str, ...]:
    """Validate `--config` lexically inside `root_resolved` without following symlinks."""
    raw = str(config_path)
    if not raw or _has_ctrl(raw) or "\\" in raw:
        raise WikiError(f"--config {config_path} must be a valid file path inside the repository {root_resolved}")
    if ".." in config_path.parts:
        raise WikiError(f"--config {config_path} must be a file inside the repository {root_resolved}")

    rel: Path | None = None
    if config_path.is_absolute():
        for base in (root_resolved, root):
            if config_path == base:
                raise WikiError(f"--config {config_path} must be a file inside the repository {root_resolved}")
            if config_path.is_relative_to(base):
                rel = config_path.relative_to(base)
                break
        if rel is None:
            raise WikiError(f"--config {config_path} must be a file inside the repository {root_resolved}")
    else:
        rel = config_path

    rel_raw = str(rel)
    if not rel_raw or _has_ctrl(rel_raw) or "\\" in rel_raw or rel_raw.startswith(("/", "-")):
        raise WikiError(f"--config {config_path} must be a normalized relative file inside the repository")
    parts = rel.parts
    if not parts or len(parts) > MAX_DIR_DEPTH:
        raise WikiError(f"--config {config_path} has an invalid path or exceeds maximum depth ({MAX_DIR_DEPTH})")
    for part in parts[:-1]:
        if part in _ALLOWED_HIDDEN_CONFIG_DIRS:
            continue
        if not part or part in (".", "..") or part.startswith((".", "-")) or _has_ctrl(part):
            raise WikiError(f"--config {config_path} contains a disallowed directory component {part!r}")
    leaf = parts[-1]
    if len(leaf) > MAX_FILENAME_LEN or not _SAFE_SEGMENT.fullmatch(leaf):
        raise WikiError(f"--config {config_path} contains a disallowed file name {leaf!r}")
    return parts


def _require_bool(table: Mapping[str, object], key: str, default: bool, section: str) -> bool:
    if key not in table:
        return default
    val = table[key]
    if type(val) is not bool:
        raise WikiError(f"{section}: {key!r} must be a boolean")
    return val


def load_wiki_config(
    root: Path,
    config_path: Path,
    *,
    max_bytes: int = MAX_CONFIG_BYTES,
) -> WikiTomlConfig:
    """Load and strictly validate a confined ``wiki.toml`` configuration file."""
    if max_bytes < 1:
        raise WikiError("config size limit must be a positive integer")
    root_resolved, root_fd = _open_root(root)
    try:
        parts = _resolve_config_parts(config_path, root, root_resolved)
        shown = "/".join(parts)
        if len(parts) > 1:
            parent_parts = parts[:-1]
            parent_fd = _open_rel_dir(root_fd, parent_parts, f"--config {shown}")
            parent_st = os.fstat(parent_fd)
            parent_id = (parent_st.st_dev, parent_st.st_ino)
        else:
            parent_parts = ()
            parent_fd = os.dup(root_fd)
            parent_id = None
        try:
            raw = _read_bounded(parts[-1], parent_fd, max_bytes, label=f"--config {shown}")
            if raw is None:
                raise WikiError(f"--config {shown} does not exist")
            if parent_parts and parent_id is not None and not _verify_rel_chain(root_resolved, parent_parts, parent_id):
                raise WikiError(f"--config {shown} changed while wiki_build was running; refusing")
        finally:
            os.close(parent_fd)
    finally:
        os.close(root_fd)

    if b"\x00" in raw:
        raise WikiError(f"--config {shown} contains a NUL byte; refusing to parse")
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError as err:
        raise WikiError(f"--config {shown} is not valid UTF-8") from err
    normalized_text = decoded.replace("\r\n", "\n")
    if "\r" in normalized_text:
        raise WikiError(f"--config {shown} contains a bare carriage return; refusing to parse")

    try:
        doc = tomllib.loads(normalized_text)
    except (tomllib.TOMLDecodeError, RecursionError, ValueError) as err:
        raise WikiError(f"--config {shown}: invalid TOML ({type(err).__name__})") from err
    if not isinstance(doc, dict):
        raise WikiError(f"--config {shown}: root document must be a TOML table")

    unknown_top = sorted(set(doc) - _TOML_TOP_KEYS)
    if unknown_top:
        allowed_top = ", ".join(sorted(_TOML_TOP_KEYS))
        raise WikiError(f"--config {shown}: {len(unknown_top)} unknown top-level key(s) (allowed: {allowed_top})")

    if "sources" not in doc:
        raise WikiError(f"--config {shown}: 'sources' is required and must be a non-empty list of directories")
    raw_sources = doc["sources"]
    if not isinstance(raw_sources, list) or not raw_sources:
        raise WikiError(f"--config {shown}: 'sources' must be a non-empty list of directory strings")
    if len(raw_sources) > MAX_SOURCES:
        raise WikiError(f"--config {shown}: 'sources' exceeds maximum count ({MAX_SOURCES})")
    source_paths: list[Path] = []
    source_parts_list: list[tuple[str, ...]] = []
    for item in raw_sources:
        if not isinstance(item, str) or not item:
            raise WikiError(f"--config {shown}: every entry in 'sources' must be a non-empty string")
        sp = validate_relative_dir(Path(item), f"--config {shown} sources", strict_raw=item)
        source_paths.append(Path(*sp))
        source_parts_list.append(sp)
    ordered_sources = sorted(source_parts_list)
    for idx in range(len(ordered_sources)):
        a = ordered_sources[idx]
        for b in ordered_sources[idx + 1 :]:
            if a == b:
                raise WikiError(f"--config {shown}: duplicate source directory {'/'.join(a)!r}")
            if len(a) < len(b) and b[: len(a)] == a:
                raise WikiError(f"--config {shown}: overlapping source directories {'/'.join(a)!r} and {'/'.join(b)!r}")

    recursive = _require_bool(doc, "recursive", False, f"--config {shown}")

    raw_exclude = doc.get("exclude", [])
    if not isinstance(raw_exclude, list):
        raise WikiError(f"--config {shown}: 'exclude' must be a list of strings")
    if len(raw_exclude) > MAX_EXCLUDE_PATTERNS:
        raise WikiError(f"--config {shown}: 'exclude' exceeds maximum pattern count ({MAX_EXCLUDE_PATTERNS})")
    exclude_list: list[str] = []
    for pat in raw_exclude:
        if not isinstance(pat, str) or not pat:
            raise WikiError(f"--config {shown}: every entry in 'exclude' must be a non-empty string")
        validate_exclude_pattern(pat)
        exclude_list.append(pat)
    compiled_excludes = tuple(validate_exclude_pattern(p) for p in exclude_list)

    raw_pages = doc.get("pages", {})
    if not isinstance(raw_pages, dict):
        raise WikiError(f"--config {shown}: [pages] must be a TOML table")
    unknown_pages = sorted(set(raw_pages) - _TOML_PAGES_KEYS)
    if unknown_pages:
        allowed_pages = ", ".join(sorted(_TOML_PAGES_KEYS))
        raise WikiError(f"--config {shown}: {len(unknown_pages)} unknown key(s) in [pages] (allowed: {allowed_pages})")

    raw_rule = raw_pages.get("rule", "capitalize")
    if not isinstance(raw_rule, str) or raw_rule not in PAGE_NAME_RULES:
        raise WikiError(f"--config {shown}: pages.rule must be one of {sorted(PAGE_NAME_RULES)}")

    raw_map_obj = raw_pages.get("map")
    if raw_rule != "map":
        if "map" in raw_pages:
            raise WikiError(f"--config {shown}: [pages.map] is only allowed when pages.rule is 'map'")
        normalized_map: dict[str, str] = {}
    else:
        if not isinstance(raw_map_obj, dict) or not raw_map_obj:
            raise WikiError(f"--config {shown}: [pages.map] is required and must be a non-empty table")
        for k, v in raw_map_obj.items():
            if not isinstance(k, str) or not isinstance(v, str):
                raise WikiError(f"--config {shown}: [pages.map] keys and values must be strings")
        normalized_map = _normalize_page_map(
            raw_map_obj,
            raw_rule,
            tuple(source_parts_list),
            recursive=recursive,
            compiled_excludes=compiled_excludes,
        )

    drop_h1 = _require_bool(raw_pages, "drop_h1", False, f"--config {shown} [pages]")
    strip_frontmatter = _require_bool(raw_pages, "strip_frontmatter", True, f"--config {shown} [pages]")
    include_notice = _require_bool(raw_pages, "include_notice", True, f"--config {shown} [pages]")

    return WikiTomlConfig(
        sources=tuple(source_paths),
        recursive=recursive,
        exclude=tuple(exclude_list),
        page_name_rule=raw_rule,
        page_map=tuple(sorted(normalized_map.items())),
        drop_h1=drop_h1,
        strip_frontmatter=strip_frontmatter,
        include_notice=include_notice,
    )


def _walk_source_fd(
    dir_fd: int,
    dir_parts: tuple[str, ...],
    config: BuildConfig,
    compiled_excludes: tuple[tuple[str, ...], ...],
    walk_state: list[int],
    dir_inodes: dict[tuple[str, ...], tuple[int, int]],
    collected: list[tuple[tuple[str, ...], str]],
    sidebar_candidates: list[tuple[tuple[str, ...], str]],
    depth: int = 0,
) -> None:
    """Descriptor-relative recursive walk enforcing symlinks, FIFOs, hidden dirs, depth, and byte caps.

    When ``config.recursive`` is false (issue #167 flat SAFO-parity mode), nested subdirectories
    are traversed only for security checks and total-byte accounting and are intentionally not
    collected as wiki pages.
    """
    prefix = "/".join(dir_parts)
    if depth > config.max_dir_depth or len(dir_parts) > config.max_dir_depth:
        raise WikiError(f"{prefix} exceeds maximum directory depth ({config.max_dir_depth})")
    fst = os.fstat(dir_fd)
    if not stat.S_ISDIR(fst.st_mode):
        raise WikiError(f"{prefix} is not a directory; refusing to traverse it")
    dir_inodes[dir_parts] = (fst.st_dev, fst.st_ino)

    names: list[str] = []
    with os.scandir(dir_fd) as it:
        for entry in it:
            walk_state[0] += 1
            if walk_state[0] > config.max_walk_entries:
                raise WikiError(f"{prefix} exceeds maximum entry count ({config.max_walk_entries})")
            names.append(entry.name)

    for name in sorted(names):
        entry_parts = (*dir_parts, name)
        rel = "/".join(entry_parts)
        if name == ".git":
            raise WikiError(f"{rel} is a hidden .git entry; refusing to traverse it")
        if _has_ctrl(name):
            raise WikiError(f"{_sanitize_log(rel)} contains a control character; refusing to traverse it")
        found = _lstat(name, dir_fd)
        if found is None:
            continue
        if stat.S_ISLNK(found.st_mode):
            raise WikiError(f"{rel} is a symbolic link; refusing to publish through it")
        if stat.S_ISDIR(found.st_mode):
            if name.startswith("."):
                raise WikiError(f"{rel} is a hidden directory; refusing to traverse it")
            if name.endswith(".md"):
                raise WikiError(f"{rel} is not a regular file; refusing to publish it")
            dir_excluded = _is_excluded_path(entry_parts, compiled_excludes)
            if not dir_excluded and (len(name) > MAX_FILENAME_LEN or not _SAFE_SEGMENT.fullmatch(name)):
                raise WikiError(
                    f"{_sanitize_log(rel)} has a disallowed directory name "
                    "(must match [A-Za-z0-9][A-Za-z0-9._-]*, max 200 chars); refusing to traverse it"
                )
            sub_fd = _open_dir(name, dir_fd)
            try:
                _walk_source_fd(
                    sub_fd,
                    entry_parts,
                    config,
                    compiled_excludes,
                    walk_state,
                    dir_inodes,
                    collected,
                    sidebar_candidates,
                    depth + 1,
                )
            finally:
                os.close(sub_fd)
        elif stat.S_ISREG(found.st_mode):
            size = max(found.st_size, 0)
            if size > config.max_file_bytes:
                raise WikiError(f"{rel} exceeds the {config.max_file_bytes}-byte file size limit")
            walk_state[1] += size
            if walk_state[1] > config.max_total_bytes:
                raise WikiError(f"{prefix} exceeds total size limit ({config.max_total_bytes} bytes)")
            excluded = _is_excluded_path(entry_parts, compiled_excludes)
            is_top_sidebar = depth == 0 and name == SIDEBAR_SOURCE and not excluded
            should_collect = name.endswith(".md") and not excluded and (depth == 0 or config.recursive)
            if is_top_sidebar:
                sidebar_candidates.append((dir_parts, name))
            elif should_collect:
                if len(collected) >= config.max_files:
                    raise WikiError(f"{prefix} exceeds maximum file count ({config.max_files})")
                collected.append((dir_parts, name))
            else:
                walk_state[2] += size
        else:
            raise WikiError(f"{rel} is not a regular file; refusing to publish it")


def _stat_confined_target(root_fd: int, joined: str, where: str, max_dir_depth: int = MAX_DIR_DEPTH) -> os.stat_result:
    """Walk `joined` from `root_fd` with O_NOFOLLOW and lstat the leaf without following symlinks."""
    parts = joined.split("/")
    if not parts or any(not p or p in (".", "..") or "\x00" in p or "\\" in p for p in parts):
        raise WikiError(f"{where} points at an invalid repository path {joined!r}")
    if len(parts[:-1]) > max_dir_depth:
        raise WikiError(f"{where} exceeds maximum repository path depth ({max_dir_depth})")
    cur_fd = os.dup(root_fd)
    try:
        for part in parts[:-1]:
            try:
                nxt = _open_dir(part, cur_fd)
            except FileNotFoundError as err:
                raise WikiError(f"{where} points at {joined}, which does not exist") from err
            except WikiError as err:
                raise WikiError(
                    f"{where} points at {joined}, which traverses a symbolic link or non-directory"
                ) from err
            except OSError as err:
                raise WikiError(f"{where} points at {joined}, which cannot be read: {err.strerror or err}") from err
            os.close(cur_fd)
            cur_fd = nxt
        found = _lstat(parts[-1], cur_fd)
        if found is None:
            raise WikiError(f"{where} points at {joined}, which does not exist")
        if stat.S_ISLNK(found.st_mode):
            raise WikiError(f"{where} points at {joined}, which is a symbolic link")
        if not (stat.S_ISREG(found.st_mode) or stat.S_ISDIR(found.st_mode)):
            raise WikiError(f"{where} points at {joined}, which is not a regular file or directory")
        return found
    finally:
        os.close(cur_fd)


def _read_source_pages(
    root_resolved: Path,
    root_fd: int,
    source_parts_list: tuple[tuple[str, ...], ...],
    compiled_excludes: tuple[tuple[str, ...], ...],
    config: BuildConfig,
) -> tuple[dict[str, str], tuple[str, str] | None]:
    """Read collected ``*.md`` pages and optional ``_sidebar.md`` across all sources by descriptor."""
    # walk_state = [entries_seen, all_regular_bytes, non_collected_regular_bytes]
    walk_state = [0, 0, 0]
    dir_inodes: dict[tuple[str, ...], tuple[int, int]] = {}
    collected: list[tuple[tuple[str, ...], str]] = []
    sidebar_candidates: list[tuple[tuple[str, ...], str]] = []

    for source_parts in source_parts_list:
        source_rel = "/".join(source_parts)
        docs_fd = _open_rel_dir(root_fd, source_parts, f"source directory {source_rel}")
        try:
            _walk_source_fd(
                docs_fd,
                source_parts,
                config,
                compiled_excludes,
                walk_state,
                dir_inodes,
                collected,
                sidebar_candidates,
                depth=0,
            )
        finally:
            os.close(docs_fd)

    if len(sidebar_candidates) > 1:
        found_list = ", ".join("/".join((*d, n)) for d, n in sidebar_candidates)
        raise WikiError(f"multiple {SIDEBAR_SOURCE} files found ({found_list}); keep at most one")
    if not collected:
        shown = ", ".join("/".join(sp) for sp in source_parts_list)
        raise WikiError(f"no *.md pages in {shown}")

    _after_listing()

    by_dir: dict[tuple[str, ...], list[str]] = {}
    for dparts, fname in collected:
        by_dir.setdefault(dparts, []).append(fname)
    for dparts, fname in sidebar_candidates:
        by_dir.setdefault(dparts, []).append(fname)

    texts: dict[str, str] = {}
    sidebar_entry: tuple[str, str] | None = None
    total_bytes = walk_state[2]
    for dparts in sorted(by_dir):
        dir_rel = "/".join(dparts)
        expected_id = dir_inodes[dparts]
        try:
            cur_fd = _open_rel_dir(root_fd, dparts, f"source directory {dir_rel}")
        except WikiError as err:
            raise WikiError(f"{root_resolved / dir_rel} changed while wiki_build was running ({err})") from err
        try:
            cur_st = os.fstat(cur_fd)
            if (cur_st.st_dev, cur_st.st_ino) != expected_id:
                raise WikiError(f"{root_resolved / dir_rel} changed while wiki_build was running; refusing")
            for fname in sorted(by_dir[dparts]):
                rel_path = f"{dir_rel}/{fname}"
                raw = _read_bounded(fname, cur_fd, config.max_file_bytes, label=rel_path)
                if raw is None:
                    raise WikiError(f"cannot read {rel_path}: it disappeared")
                total_bytes += len(raw)
                if total_bytes > config.max_total_bytes:
                    raise WikiError(f"{dir_rel} exceeds total size limit ({config.max_total_bytes} bytes)")
                if b"\x00" in raw:
                    raise WikiError(f"{rel_path} contains a NUL byte; refusing to publish it")
                try:
                    decoded = raw.decode("utf-8")
                except UnicodeDecodeError as err:
                    raise WikiError(f"cannot read {rel_path}: {err}") from err
                normalized = decoded.replace("\r\n", "\n")
                if "\r" in normalized:
                    raise WikiError(f"{rel_path} contains a bare carriage return; refusing to publish it")
                if sidebar_candidates and (dparts, fname) == sidebar_candidates[0]:
                    sidebar_entry = (rel_path, normalized)
                else:
                    texts[rel_path] = normalized
        finally:
            os.close(cur_fd)

    for dparts, expected_id in dir_inodes.items():
        if not _verify_rel_chain(root_resolved, dparts, expected_id):
            raise WikiError(f"{root_resolved / '/'.join(dparts)} changed while wiki_build was running; refusing")

    return texts, sidebar_entry


# ---------------------------------------------------------------------------
# Front-matter, headings, and Markdown link rewriting (linear-time O(N))
# ---------------------------------------------------------------------------


def _split_frontmatter(text: str) -> tuple[dict[str, str], str]:
    """Extract simple ``key: value`` YAML front-matter when present at line 1, without PyYAML."""
    if not text.startswith("---\n"):
        return {}, text
    lines = text.split("\n")
    limit = min(len(lines), MAX_FRONTMATTER_LINES + 2)
    meta: dict[str, str] = {}
    end_idx: int | None = None
    for idx in range(1, limit):
        line = lines[idx]
        if line in ("---", "..."):
            end_idx = idx
            break
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = _FRONTMATTER_KV.match(line)
        if not match:
            return {}, text
        key = match.group(1).lower()
        val = match.group(2).strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        meta[key] = val
    if end_idx is None or not meta:
        return {}, text
    rest = lines[end_idx + 1 :]
    while rest and not rest[0].strip():
        rest.pop(0)
    return meta, "\n".join(rest)


def _heading_text(line: str) -> str | None:
    """Return the text of an ATX level-1 heading without backtracking, or None."""
    if not line.startswith("#") or not line[1:2].isspace():
        return None
    body = line[1:].strip()
    bare = body.rstrip("#")
    if bare != body and (not bare or bare[-1].isspace()):
        body = bare.rstrip()
    return body or None


def _fence_open(line: str) -> str | None:
    """The fence a line opens (CommonMark: up to 3 spaces; a backtick info string has no backtick)."""
    m = _FENCE.fullmatch(line)
    if not m or (m[1][0] == "`" and "`" in m[2]):
        return None
    return m[1]


def _fence_closes(line: str, fence: str) -> bool:
    """A closer is the same character, at least as long, up to 3 spaces indent and only trailing whitespace."""
    m = _FENCE_CLOSE.fullmatch(line)
    return bool(m and m[1][0] == fence[0] and len(m[1]) >= len(fence))


class _Blocks:
    """Distinguish code lines from prose line by line across CommonMark block containers.

    Handles top-level fenced blocks, fenced blocks inside blockquotes and list items, and
    indented code blocks (4+ columns, tabs to 4-column stops, not continuing a paragraph).
    Refuses code or fences inside a blockquote nested inside a list item instead of guessing.
    """

    def __init__(self, fail: Callable[[str], WikiError]) -> None:
        self.fail = fail
        self.lists: list[int] = []
        self.fence: tuple[str, int, int] | None = None  # (fence, quote depth, content column)
        self.paragraph = False

    def is_code(self, line: str) -> bool:
        ex = line.expandtabs(4)
        if self.fence is not None:
            if self._in_fence(ex, self.fence):
                return True
            self.fence = None
        rest, quotes = ex, 0
        while m := _QUOTE.match(rest):
            rest, quotes = rest[m.end() :], quotes + 1
        if not rest.strip():
            self.paragraph = False
            return False
        indent = len(rest) - len(rest.lstrip(" "))
        while self.lists and self.lists[-1] > indent:
            self.lists.pop()
        col = self.lists[-1] if self.lists else 0
        rest = rest[col:]
        started = False
        in_list_quote = False
        while True:
            if len(rest) - len(rest.lstrip(" ")) >= 4:
                break
            if item := _ITEM.match(rest):
                width = len(item[1]) + len(item[2])
                gap = len(item[3])
                gap = 1 if gap == 0 or gap > 4 else gap
                col += width + gap
                self.lists.append(col)
                rest, started = rest[width + gap :], True
            elif (m := _QUOTE.match(rest)) and self.lists:
                rest, in_list_quote = rest[m.end() :], True
            else:
                break
        deep = len(rest) - len(rest.lstrip(" ")) >= 4
        if deep and (not self.paragraph or started):
            if in_list_quote:
                raise self.fail("code inside a blockquote inside a list item is not supported; restructure it")
            return True
        if deep:
            self.paragraph = True
            return False
        opened = _fence_open(rest)
        if opened is not None:
            if in_list_quote:
                raise self.fail(
                    "a fenced block inside a blockquote inside a list item is not supported; restructure it"
                )
            self.fence = (opened, quotes, col)
            self.paragraph = False
            return True
        self.paragraph = bool(rest.strip()) and not _BLOCK_START.match(rest.lstrip(" "))
        return False

    def _in_fence(self, ex: str, state: tuple[str, int, int]) -> bool:
        fence, quotes, col = state
        rest = ex
        for _ in range(quotes):
            m = _QUOTE.match(rest)
            if not m:
                return False
            rest = rest[m.end() :]
        if not rest.strip():
            return True
        if len(rest) - len(rest.lstrip(" ")) < col:
            return False
        if _fence_closes(rest[col:], fence):
            self.fence = None
            self.paragraph = False
        return True


def _title(text: str, fallback: str) -> str:
    blocks = _Blocks(WikiError)
    for line in text.split("\n"):
        if not blocks.is_code(line) and (heading := _heading_text(line)) is not None:
            return heading
    return fallback


def _drop_first_h1(text: str) -> str:
    """Remove the first ATX level-1 heading outside code blocks (and one following blank line)."""
    lines = text.split("\n")
    blocks = _Blocks(WikiError)
    for idx, line in enumerate(lines):
        if not blocks.is_code(line) and _heading_text(line) is not None:
            del lines[idx]
            if idx < len(lines) and not lines[idx].strip():
                del lines[idx]
            break
    return "\n".join(lines)


def _resolve(
    target: str,
    source_path: str,
    pages: dict[str, str],
    root_fd: int,
    source_rels: tuple[str, ...],
    compiled_excludes: tuple[tuple[str, ...], ...],
    repo_url: str | None,
    ref: str | None,
    image: bool,
    max_dir_depth: int = MAX_DIR_DEPTH,
) -> str:
    """Return the wiki destination for a link target written in repo-relative ``source_path``."""
    where = f"{source_path}: link '{target}'"
    if target == "":
        raise WikiError(f"{where} has an empty target")
    if _has_ctrl(target):
        raise WikiError(f"{where} contains a control character, which is not allowed")
    if target.startswith("#"):
        return target
    scheme_match = _SCHEME.match(target)
    if scheme_match:
        scheme = scheme_match.group(1)
        if scheme is None or scheme.lower() in _ALLOWED_SCHEMES:
            return target
        raise WikiError(f"{where} uses disallowed URL scheme '{scheme.lower()}:'")
    if "\\" in target or "&" in target:
        raise WikiError(
            f"{where} uses an escape or entity, which this generator does not support; write the plain path"
        )
    path, hash_, frag = target.partition("#")
    suffix = hash_ + frag
    if path.startswith("/"):
        raise WikiError(f"{where} uses an absolute path, which is not allowed")
    source_dir = posixpath.dirname(source_path)
    joined = posixpath.normpath(posixpath.join(source_dir, path))
    if joined in (".", "..") or joined.startswith(("../", "/")) or joined in source_rels:
        raise WikiError(f"{where} leaves the repository or points at a source directory itself")
    if joined in pages:
        if image:
            raise WikiError(f"{where} is an image but points at the page {joined}")
        return pages[joined] + suffix

    joined_parts = tuple(joined.split("/"))
    excluded = _is_excluded_path(joined_parts, compiled_excludes)
    containing_source = next((s for s in source_rels if joined.startswith(f"{s}/")), None)
    if containing_source is not None and not excluded and joined.endswith(".md"):
        raise WikiError(f"{where} points at {joined}, which is not a wiki page")

    found = _stat_confined_target(root_fd, joined, where, max_dir_depth=max_dir_depth)
    is_dir = stat.S_ISDIR(found.st_mode)
    if image and is_dir:
        raise WikiError(f"{where} is an image but points at the directory {joined}")
    if repo_url is None:
        raise WikiError(
            f"{where} points at {joined} (a non-wiki repository path), which requires --repo-url "
            "(or GITHUB_SERVER_URL and GITHUB_REPOSITORY)"
        )
    if ref is None:
        raise WikiError(
            f"{where} points at {joined} (a non-wiki repository path), which requires --commit or --branch "
            "(or GITHUB_SHA / GITHUB_REF_NAME)"
        )
    kind = "tree" if is_dir else "blob"
    encoded_ref = quote(ref, safe="/")
    return f"{repo_url}/{kind}/{encoded_ref}/{quote(joined)}{'?raw=true' if image else ''}{suffix}"


class _Ctx:
    def __init__(
        self,
        source_path: str,
        pages: dict[str, str],
        root_fd: int,
        source_rels: tuple[str, ...],
        compiled_excludes: tuple[tuple[str, ...], ...],
        repo_url: str | None,
        ref: str | None,
        max_dir_depth: int = MAX_DIR_DEPTH,
    ) -> None:
        self.source_path = source_path
        self.pages = pages
        self.root_fd = root_fd
        self.source_rels = source_rels
        self.compiled_excludes = compiled_excludes
        self.repo_url = repo_url
        self.ref = ref
        self.max_dir_depth = max_dir_depth

    def fix(self, target: str, image: bool) -> str:
        return _resolve(
            target,
            self.source_path,
            self.pages,
            self.root_fd,
            self.source_rels,
            self.compiled_excludes,
            self.repo_url,
            self.ref,
            image,
            max_dir_depth=self.max_dir_depth,
        )

    def fail(self, why: str) -> WikiError:
        return WikiError(f"{self.source_path}: {why}")


def _parse_destination(line: str, start: int, ctx: _Ctx) -> tuple[int, int, str, int]:
    """Parse a link destination at `start`: (span start, span end, target, index after it)."""
    j = start
    while j < len(line) and line[j] in " \t":
        j += 1
    if j < len(line) and line[j] == "<":
        k = line.find(">", j + 1)
        if k < 0:
            raise ctx.fail(f"an unclosed <destination> in: {line.strip()[:80]}")
        return j, k + 1, line[j + 1 : k], k + 1
    depth = 0
    k = j
    while k < len(line) and line[k] not in " \t":
        if line[k] == "(":
            depth += 1
        elif line[k] == ")":
            if depth == 0:
                break
            depth -= 1
        k += 1
    return j, k, line[j:k], k


def _skip_title(line: str, i: int, ctx: _Ctx) -> int:
    """Skip optional whitespace and a quoted title; return the index after them."""
    while i < len(line) and line[i] in " \t":
        i += 1
    if i >= len(line):
        return i
    if line[i] in "\"'(":
        end = ")" if line[i] == "(" else line[i]
        k = i + 1
        while k < len(line) and line[k] != end:
            k += 2 if line[k] == "\\" else 1
        if k >= len(line):
            raise ctx.fail(f"an unterminated link title in: {line.strip()[:80]}")
        i = k + 1
        while i < len(line) and line[i] in " \t":
            i += 1
    return i


def _escaped(text: str, i: int) -> bool:
    """True if the character at `i` is preceded by an odd number of backslashes."""
    n = 0
    while i - n - 1 >= 0 and text[i - n - 1] == "\\":
        n += 1
    return n % 2 == 1


def _mask_code(line: str) -> str:
    """Replace every CommonMark code span (N backticks to next run of N) with NULs in O(N)."""
    runs: list[tuple[int, int]] = []
    i, n = 0, len(line)
    while i < n:
        if line[i] != "`":
            i += 1
            continue
        j = i
        while j < n and line[j] == "`":
            j += 1
        start = i + 1 if _escaped(line, i) else i
        if j > start:
            runs.append((start, j - start))
        i = j
    following: list[int] = [-1] * len(runs)
    latest: dict[int, int] = {}
    for k in range(len(runs) - 1, -1, -1):
        following[k] = latest.get(runs[k][1], -1)
        latest[runs[k][1]] = k
    chars = list(line)
    k = 0
    while k < len(runs):
        close = following[k]
        if close < 0:
            k += 1
            continue
        for x in range(runs[k][0], runs[close][0] + runs[close][1]):
            chars[x] = "\x00"
        k = close + 1
    return "".join(chars)


def _bracket_openers(mask: str) -> dict[int, int]:
    """Map each unescaped `]` to the unescaped `[` it closes in one linear pass."""
    stack: list[int] = []
    found: dict[int, int] = {}
    escaped = False
    for i, ch in enumerate(mask):
        if escaped:
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == "[":
            stack.append(i)
        elif ch == "]" and stack:
            found[i] = stack.pop()
    return found


def _apply_edits(line: str, edits: list[tuple[int, int, str]]) -> str:
    """Apply sorted, non-overlapping (start, end, replacement) edits in one O(N) pass."""
    if not edits:
        return line
    parts: list[str] = []
    cursor = 0
    for start, end, replacement in edits:
        if start < cursor:
            raise WikiError("internal error: overlapping link edits")
        parts.append(line[cursor:start])
        parts.append(replacement)
        cursor = end
    parts.append(line[cursor:])
    return "".join(parts)


def _rewrite_line(line: str, ctx: _Ctx) -> str:
    mask = _mask_code(line)
    link_edits: list[tuple[int, int, str]] = []
    definition = _REFDEF.match(mask)
    if definition:
        d0, d1, target, after = _parse_destination(line, definition.end(), ctx)
        if _skip_title(line, after, ctx) != len(line.rstrip()):
            raise ctx.fail(f"cannot read the reference definition: {line.strip()[:80]}")
        link_edits.append((d0, d1, ctx.fix(target, False)))
    else:
        openers = _bracket_openers(mask)
        pos = 0
        for at in sorted(openers):
            if at < pos or mask[at + 1 : at + 2] != "(":
                continue
            opener = openers[at]
            image = opener > 0 and mask[opener - 1] == "!" and not _escaped(mask, opener - 1)
            d0, d1, target, after = _parse_destination(line, at + 2, ctx)
            end = _skip_title(line, after, ctx)
            if end >= len(line) or line[end] != ")":
                raise ctx.fail(
                    f"a link that is not closed on its line (multi-line links are not supported): {line.strip()[:80]}"
                )
            link_edits.append((d0, d1, ctx.fix(target, image)))
            pos = end + 1

    attr_edits: list[tuple[int, int, str]] = []
    edit_idx = 0
    num_link_edits = len(link_edits)
    attr_pos = 0
    for attr in _ATTR.finditer(mask):
        start = attr.start()
        if start < attr_pos:
            continue
        while edit_idx < num_link_edits and link_edits[edit_idx][1] <= start:
            edit_idx += 1
        if edit_idx < num_link_edits and link_edits[edit_idx][0] <= start < link_edits[edit_idx][1]:
            continue
        name = attr.group(1).lower()
        value = line[attr.end() :]
        quote_char = value[:1]
        if name not in ("href", "src") or quote_char not in ("'", '"'):
            raise ctx.fail(
                f"HTML attribute {name}= is not supported here (use href or src, quoted): {line.strip()[:80]}"
            )
        close = value.find(quote_char, 1)
        if close < 0:
            raise ctx.fail(f"an unterminated HTML attribute in: {line.strip()[:80]}")
        val_start = attr.end() + 1
        val_end = attr.end() + close
        attr_edits.append((val_start, val_end, ctx.fix(value[1:close], name == "src")))
        attr_pos = val_end + 1

    if not attr_edits:
        return _apply_edits(line, link_edits)
    if not link_edits:
        return _apply_edits(line, attr_edits)

    merged: list[tuple[int, int, str]] = []
    i = j = 0
    cursor = 0
    while i < len(link_edits) and j < len(attr_edits):
        if attr_edits[j][0] <= link_edits[i][0]:
            candidate = attr_edits[j]
            j += 1
        else:
            candidate = link_edits[i]
            i += 1
        if candidate[0] >= cursor:
            merged.append(candidate)
            cursor = candidate[1]
    for candidate in link_edits[i:]:
        if candidate[0] >= cursor:
            merged.append(candidate)
            cursor = candidate[1]
    for candidate in attr_edits[j:]:
        if candidate[0] >= cursor:
            merged.append(candidate)
            cursor = candidate[1]
    return _apply_edits(line, merged)


def rewrite_links(
    text: str,
    source_path: str,
    pages: dict[str, str],
    root_fd: int,
    source_rels: tuple[str, ...],
    compiled_excludes: tuple[tuple[str, ...], ...],
    repo_url: str | None,
    ref: str | None,
    *,
    max_output_bytes: int = MAX_FILE_BYTES,
    max_dir_depth: int = MAX_DIR_DEPTH,
) -> str:
    """Rewrite links, images, reference definitions, and href/src attributes outside code."""
    ctx = _Ctx(
        source_path,
        pages,
        root_fd,
        source_rels,
        compiled_excludes,
        repo_url,
        ref,
        max_dir_depth=max_dir_depth,
    )
    out: list[str] = []
    out_bytes = 0
    number = 0

    def fail(why: str) -> WikiError:
        return ctx.fail(f"line {number}: {why}")

    blocks = _Blocks(fail)
    prev_dangling_attr: str | None = None
    for number, line in enumerate(text.split("\n"), 1):
        if len(line) > MAX_LINE:
            raise ctx.fail(f"line {number} is longer than {MAX_LINE} characters; refusing to scan it")
        if blocks.is_code(line):
            prev_dangling_attr = None
            rewritten = line
        else:
            probe = line
            while qm := _QUOTE.match(probe):
                probe = probe[qm.end() :]
            stripped = probe.lstrip(" \t")
            if prev_dangling_attr is not None and stripped:
                if stripped.startswith("=") and not _SETEXT_EQ.fullmatch(stripped):
                    raise fail(
                        f"multi-line HTML attribute {prev_dangling_attr}= is not supported; "
                        "keep the attribute name and quoted value on one line"
                    )
                prev_dangling_attr = None
            if stripped:
                dangling = _DANGLING_ATTR.search(_mask_code(probe))
                prev_dangling_attr = dangling.group(1).lower() if dangling is not None else None
            rewritten = _rewrite_line(line, ctx)
        out_bytes += len(rewritten.encode("utf-8")) + (1 if out else 0)
        if out_bytes > max_output_bytes:
            raise ctx.fail(f"rendered output exceeds the {max_output_bytes}-byte limit")
        out.append(rewritten)
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Sidebar and page rendering
# ---------------------------------------------------------------------------


def _escape_label(text: str) -> str:
    """Strip control chars and backslash-escape Markdown metacharacters in sidebar labels."""
    clean = " ".join(_sanitize_log(text).split())
    return _LABEL_META.sub(lambda m: "\\" + m[1], clean)


def _reading_order(home: str, names: set[str]) -> list[str]:
    """Page names linked from the rewritten home page's 'Read in this order' section, in list order."""
    section = re.split(r"^## ", home, flags=re.MULTILINE)
    body = next((x for x in section if x.startswith("Read in this order")), "")
    found: list[str] = []
    for m in _READING_LINK_RE.finditer(body):
        if m[1] in names and m[1] not in found:
            found.append(m[1])
    return found


def _grouped_sidebar(source: str, pages: dict[str, str], sidebar_path: str) -> str:
    """Build ``_Sidebar.md`` from ``_sidebar.md`` (``## Group`` headings and ``- [label](page.md)`` items)."""
    sidebar_dir = posixpath.dirname(sidebar_path)
    groups: list[tuple[str, list[tuple[str, str]]]] = []
    seen: set[str] = set()
    for number, line in enumerate(source.split("\n"), 1):
        where = f"{sidebar_path}:{number}"
        if len(line) > MAX_LINE:
            raise WikiError(f"{where}: line is longer than {MAX_LINE} characters")
        if not line.strip() or (line.startswith("<!--") and line.endswith("-->")):
            continue
        if line.startswith("## ") and line[3:] and line[3:] == line[3:].strip():
            groups.append((line[3:], []))
        elif (item := _SIDEBAR_ITEM.match(line)) is not None:
            if not groups:
                raise WikiError(f"{where}: an item before the first '## Group' heading")
            raw_target = item[2]
            if (
                _has_ctrl(raw_target)
                or "\\" in raw_target
                or raw_target.startswith("/")
                or not raw_target.endswith(".md")
            ):
                raise WikiError(f"{where}: {raw_target} is not a docs page")
            resolved = posixpath.normpath(posixpath.join(sidebar_dir, raw_target))
            if (
                resolved.startswith(("../", "/"))
                or posixpath.basename(resolved) == SIDEBAR_SOURCE
                or resolved not in pages
            ):
                raise WikiError(f"{where}: {raw_target} is not a docs page")
            if resolved in seen:
                raise WikiError(f"{where}: {raw_target} is listed twice")
            seen.add(resolved)
            groups[-1][1].append((item[1], pages[resolved]))
        else:
            raise WikiError(f"{where}: only '## Group' headings and '- [label](page.md)' items are allowed")
    rest = sorted(n for f, n in pages.items() if f not in seen)
    if rest:
        groups.append(("More", [(n, n) for n in rest]))
    return "\n".join(
        f"**{_escape_label(title)}**\n\n" + "".join(f"- [{_escape_label(label)}]({name})\n" for label, name in items)
        for title, items in groups
    )


def render(config: BuildConfig) -> dict[str, str]:
    """Render every wiki page and ``_Sidebar.md`` in memory with zero filesystem writes."""
    _validate_limits(config)
    source_parts_list = _effective_sources(config)
    source_rels = tuple("/".join(sp) for sp in source_parts_list)
    compiled_excludes = _validate_exclude_list(config.exclude)
    page_map = _normalize_page_map(
        config.page_map,
        config.page_name_rule,
        source_parts_list,
        recursive=config.recursive,
        compiled_excludes=compiled_excludes,
    )
    commit = validate_commit(config.commit) if config.commit is not None else None
    repo_url = validate_repo_url(config.repo_url) if config.repo_url is not None else None
    branch = validate_branch(config.branch) if config.branch is not None else None
    ref = commit if commit is not None else branch
    short = commit[:7] if commit is not None else "an unknown commit"

    root_resolved, root_fd = _open_root(config.root)
    try:
        texts, sidebar_entry = _read_source_pages(
            root_resolved,
            root_fd,
            source_parts_list,
            compiled_excludes,
            config,
        )
        pages: dict[str, str] = {}
        seen_folded: dict[str, str] = {}
        for source_path in sorted(texts):
            filename = posixpath.basename(source_path)
            if len(filename) > MAX_FILENAME_LEN or not _FILE.fullmatch(filename):
                raise WikiError(
                    f"{source_path}: file name must match "
                    "[A-Za-z0-9][A-Za-z0-9._-]*.md (max 200 chars) to become a wiki page"
                )
            if config.page_namer is not None:
                name = config.page_namer(filename)
            elif config.page_name_rule == "capitalize":
                name = page_name(filename)
            elif config.page_name_rule == "as-is":
                name = page_name_as_is(filename)
            else:
                if source_path not in page_map:
                    raise WikiError(f"{source_path} is not listed in pages.map; add it to [pages.map] or exclude it")
                name = page_map[source_path]
            if not name or len(name) > MAX_FILENAME_LEN - 3 or not _FILE.fullmatch(f"{name}.md"):
                raise WikiError(f"{source_path}: mapped page name {name!r} is not a valid wiki page name")
            folded = name.casefold()
            if folded in seen_folded:
                raise WikiError(
                    f"{source_path} maps to the page name {name}, which {seen_folded[folded]} already uses "
                    "(names are compared ignoring case)"
                )
            seen_folded[folded] = source_path
            pages[source_path] = name

        if config.page_namer is None and config.page_name_rule == "map":
            missing_mapped = sorted(set(page_map) - set(pages))
            if missing_mapped:
                raise WikiError(f"pages.map references missing source file(s): {', '.join(missing_mapped[:8])}")

        if "Home" not in pages.values():
            raise WikiError("Home page is missing: a page must map to 'Home' (for example home.md or Home.md)")

        result: dict[str, str] = {}
        titles: dict[str, str] = {}
        rendered_total_bytes = 0
        for source_path in sorted(pages):
            name = pages[source_path]
            raw_text = texts[source_path]
            meta, body_src = _split_frontmatter(raw_text) if config.strip_frontmatter else ({}, raw_text)
            fallback_title = meta.get("title") or name
            titles[name] = _title(body_src, fallback_title)
            if config.drop_h1:
                body_src = _drop_first_h1(body_src)
            notice = (
                f"> Generated from {source_path} at {short}. Edit the repository file, not the wiki.\n\n"
                if config.include_notice
                else ""
            )
            notice_bytes = len(notice.encode("utf-8"))
            remaining = config.max_total_bytes - rendered_total_bytes - notice_bytes
            page_budget = min(config.max_file_bytes - notice_bytes, remaining)
            if page_budget < 0:
                raise WikiError(f"rendered output exceeds total size limit ({config.max_total_bytes} bytes)")
            body = rewrite_links(
                body_src,
                source_path,
                pages,
                root_fd,
                source_rels,
                compiled_excludes,
                repo_url,
                ref,
                max_output_bytes=page_budget,
                max_dir_depth=config.max_dir_depth,
            )
            rendered = notice + body
            rendered_bytes = len(rendered.encode("utf-8"))
            if rendered_bytes > config.max_file_bytes:
                raise WikiError(f"{name}.md exceeds the {config.max_file_bytes}-byte rendered file size limit")
            rendered_total_bytes += rendered_bytes
            if rendered_total_bytes > config.max_total_bytes:
                raise WikiError(f"rendered output exceeds total size limit ({config.max_total_bytes} bytes)")
            result[f"{name}.md"] = rendered

        if sidebar_entry is not None:
            sidebar_path, sidebar_source = sidebar_entry
            sidebar = _grouped_sidebar(sidebar_source, pages, sidebar_path)
        else:
            ordered = ["Home", *[n for n in _reading_order(result["Home.md"], set(pages.values())) if n != "Home"]]
            ordered += sorted(n for n in pages.values() if n not in ordered)
            sidebar = "".join(f"- [{_escape_label(titles[n])}]({n})\n" for n in ordered)
        sidebar_bytes = len(sidebar.encode("utf-8"))
        if sidebar_bytes > config.max_file_bytes:
            raise WikiError(f"_Sidebar.md exceeds the {config.max_file_bytes}-byte rendered file size limit")
        rendered_total_bytes += sidebar_bytes
        if rendered_total_bytes > config.max_total_bytes:
            raise WikiError(f"rendered output exceeds total size limit ({config.max_total_bytes} bytes)")
        result["_Sidebar.md"] = sidebar
        return result
    finally:
        os.close(root_fd)


# ---------------------------------------------------------------------------
# Output directory confinement, ownership record, generate, and --check
# ---------------------------------------------------------------------------


def _record_name(out_name: str) -> str:
    """Ownership record kept beside the output tree (never inside it)."""
    return f".{out_name}.wiki_build"


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _record_body(hashes: dict[str, str]) -> str:
    lines = [f"{name} {hashes[name]}" for name in sorted(hashes)]
    return f"{RECORD_HEADER} {_digest(chr(10).join(lines).encode())}\n" + "".join(f"{x}\n" for x in lines)


def _owned(parent_fd: int, out_name: str, max_record_bytes: int = MAX_RECORD_BYTES) -> dict[str, str] | None:
    """Return ``{name: sha256}`` from an intact ownership record, or None if absent/invalid."""
    try:
        raw = _read_bounded(_record_name(out_name), parent_fd, max_record_bytes)
        text = raw.decode("utf-8") if raw is not None else ""
    except (WikiError, UnicodeDecodeError):
        return None
    head, _, rest = text.partition("\n")
    hashes: dict[str, str] = {}
    for line in rest.split("\n"):
        if not line:
            continue
        name, _, digest = line.partition(" ")
        if not _OWNED_NAME.fullmatch(name) or not _HASH.fullmatch(digest) or name in hashes:
            return None
        hashes[name] = digest
    if not hashes or text != _record_body(hashes) or head.split(" ")[0] != RECORD_HEADER:
        return None
    return hashes


def _resolve_out_parts(
    out: Path,
    root: Path,
    root_resolved: Path,
    source_parts_list: tuple[tuple[str, ...], ...],
    config_parts: tuple[str, ...] | None = None,
) -> tuple[Path, tuple[str, ...]]:
    """Validate `--out` lexically inside `root_resolved` without following symlinks."""
    raw = str(out)
    if not raw or _has_ctrl(raw) or "\\" in raw:
        raise WikiError(f"--out {out} must be a valid directory path inside the repository {root_resolved}")
    if ".." in out.parts:
        raise WikiError(f"--out {out} must be a directory inside the repository {root_resolved}")

    rel: Path | None = None
    if out.is_absolute():
        for base in (root_resolved, root):
            if out == base:
                raise WikiError(f"--out {out} must be a directory inside the repository {root_resolved}")
            if out.is_relative_to(base):
                rel = out.relative_to(base)
                break
        if rel is None:
            raise WikiError(f"--out {out} must be a directory inside the repository {root_resolved}")
    else:
        rel = out

    parts = validate_relative_dir(rel, "--out")
    for source_parts in source_parts_list:
        if parts == source_parts or parts[: len(source_parts)] == source_parts or source_parts[: len(parts)] == parts:
            raise WikiError(f"--out {out} must not overlap the source directory {'/'.join(source_parts)}")
    if config_parts is not None and (
        parts == config_parts or parts[: len(config_parts)] == config_parts or config_parts[: len(parts)] == parts
    ):
        raise WikiError(f"--out {out} must not overlap --config {'/'.join(config_parts)}")
    return root_resolved.joinpath(*parts), parts


class _Target:
    """Validated output directory and its parent, held open by file descriptor."""

    def __init__(
        self,
        root_resolved: Path,
        rel_parts: tuple[str, ...],
        parent_fd: int,
        out_fd: int,
    ) -> None:
        self.root_resolved = root_resolved
        self.rel_parts = rel_parts
        self.resolved = root_resolved.joinpath(*rel_parts)
        self.parent_fd = parent_fd
        self.out_fd = out_fd
        self.name = rel_parts[-1]
        self.ids = (self._id(parent_fd), self._id(out_fd))

    @staticmethod
    def _id(fd: int) -> tuple[int, int]:
        st = os.fstat(fd)
        return st.st_dev, st.st_ino

    def close(self) -> None:
        os.close(self.out_fd)
        os.close(self.parent_fd)

    def verify(self) -> None:
        """Fail unless the path still leads without symlinks to the exact checked directories."""
        parent_ok = (
            self.ids[0] == (os.lstat(self.root_resolved).st_dev, os.lstat(self.root_resolved).st_ino)
            if len(self.rel_parts) == 1
            else _verify_rel_chain(self.root_resolved, self.rel_parts[:-1], self.ids[0])
        )
        out_ok = _verify_rel_chain(self.root_resolved, self.rel_parts, self.ids[1])
        if not (parent_ok and out_ok):
            raise WikiError(f"{self.resolved} changed while wiki_build was running (a path was swapped); refusing")


def _open_target(
    out: Path,
    root: Path,
    root_resolved: Path,
    root_fd: int,
    source_parts_list: tuple[tuple[str, ...], ...],
    *,
    create: bool,
    config_parts: tuple[str, ...] | None = None,
) -> _Target:
    """Open `--out` inside `root_fd` by descriptor, creating directories only when `create=True`."""
    _, parts = _resolve_out_parts(out, root, root_resolved, source_parts_list, config_parts=config_parts)
    current = os.dup(root_fd)
    try:
        for part in parts[:-1]:
            try:
                nxt = _open_dir(part, current)
            except FileNotFoundError as err:
                if not create:
                    raise WikiError(f"--out {out} does not exist") from err
                os.mkdir(part, 0o700, dir_fd=current)
                nxt = _open_dir(part, current)
            os.close(current)
            current = nxt

        name = parts[-1]
        if create:
            record = _lstat(_record_name(name), current)
            if record is not None and not stat.S_ISREG(record.st_mode):
                raise WikiError(f"the ownership record for {out} is a symbolic link or not a regular file; refusing")
        existing = _lstat(name, current)
        if existing is None:
            if not create:
                raise WikiError(f"--out {out} does not exist")
            os.mkdir(name, 0o700, dir_fd=current)
        elif stat.S_ISLNK(existing.st_mode):
            raise WikiError(f"--out {out} is a symbolic link; refusing")
        elif not stat.S_ISDIR(existing.st_mode):
            raise WikiError(f"--out {out} exists and is not a directory")
        out_fd = _open_dir(name, current)
        return _Target(root_resolved, parts, current, out_fd)
    except BaseException:
        os.close(current)
        raise


def _check_clean(
    target: _Target,
    out: Path,
    max_file_bytes: int,
    max_record_bytes: int = MAX_RECORD_BYTES,
) -> dict[str, str]:
    """Return owned files in a non-empty output tree; refuse foreign, emptied, or hand-edited trees."""
    entries = os.listdir(target.out_fd)
    if not entries:
        if _lstat(_record_name(target.name), target.parent_fd) is not None:
            raise WikiError(
                f"--out {out} is empty but its ownership record already exists; refusing to overwrite modified tree"
            )
        return {}
    owned = _owned(target.parent_fd, target.name, max_record_bytes)
    if owned is None:
        raise WikiError(f"--out {out} is not empty and was not written by wiki_build; refusing to write into it")
    stray: list[str] = []
    for entry in entries:
        found = _lstat(entry, target.out_fd)
        if entry not in owned or found is None or not stat.S_ISREG(found.st_mode):
            stray.append(entry)
    if stray:
        raise WikiError(f"--out {out} holds files not written by wiki_build ({', '.join(sorted(stray))}); refusing")
    entry_set = set(entries)
    missing = sorted(set(owned) - entry_set)
    if missing:
        raise WikiError(f"--out {out}: {', '.join(missing)} missing since wiki_build wrote it; refusing")
    changed = [
        name
        for name, digest in owned.items()
        if _digest(_read_bounded(name, target.out_fd, max_file_bytes) or b"") != digest
    ]
    if changed:
        raise WikiError(f"--out {out}: {', '.join(sorted(changed))} changed since wiki_build wrote it; refusing")
    return owned


def generate(config: BuildConfig) -> list[str]:
    """Render and atomically write the wiki tree to ``config.out``."""
    if config.out is None:
        raise WikiError("--out is required for generate")
    source_parts_list = _effective_sources(config)
    pages = render(config)
    data = {name: text.encode("utf-8") for name, text in pages.items()}
    record_limit = _record_size_limit(config.max_files)
    record_bytes = _record_body({n: _digest(r) for n, r in data.items()}).encode("utf-8")
    if len(record_bytes) > record_limit:
        raise WikiError(f"ownership record exceeds the {record_limit}-byte size limit")
    root_resolved, root_fd = _open_root(config.root)
    try:
        config_parts = (
            _resolve_config_parts(config.config_path, config.root, root_resolved)
            if config.config_path is not None
            else None
        )
        target = _open_target(
            config.out,
            config.root,
            root_resolved,
            root_fd,
            source_parts_list,
            create=True,
            config_parts=config_parts,
        )
        try:
            owned = _check_clean(target, config.out, config.max_file_bytes, record_limit)
            _after_checks()
            target.verify()
            for name, raw in sorted(data.items()):
                _write_atomic(target.out_fd, name, raw, mode=0o600)
            for old in sorted(set(owned) - set(data)):
                found = _lstat(old, target.out_fd)
                if found is not None and stat.S_ISREG(found.st_mode):
                    os.unlink(old, dir_fd=target.out_fd)
            target.verify()
            _write_atomic(target.parent_fd, _record_name(target.name), record_bytes, mode=0o600)
            target.verify()
        finally:
            target.close()
    finally:
        os.close(root_fd)
    return sorted(pages)


def check(config: BuildConfig) -> list[str]:
    """Validate source docs and, when ``config.out`` is set, verify exact bytes with zero writes."""
    source_parts_list = _effective_sources(config)
    pages = render(config)
    if config.out is None:
        return sorted(pages)

    expected = {name: text.encode("utf-8") for name, text in pages.items()}
    record_limit = _record_size_limit(config.max_files)
    root_resolved, root_fd = _open_root(config.root)
    try:
        config_parts = (
            _resolve_config_parts(config.config_path, config.root, root_resolved)
            if config.config_path is not None
            else None
        )
        target = _open_target(
            config.out,
            config.root,
            root_resolved,
            root_fd,
            source_parts_list,
            create=False,
            config_parts=config_parts,
        )
        try:
            entries = sorted(os.listdir(target.out_fd))
            if len(entries) > config.max_files + 1:
                raise WikiError(f"--out {config.out} exceeds maximum file count ({config.max_files + 1})")
            actual: dict[str, bytes] = {}
            total_bytes = 0
            for entry in entries:
                if entry.startswith("."):
                    raise WikiError(f"--out {config.out} contains hidden entry {entry!r}")
                found = _lstat(entry, target.out_fd)
                if found is None:
                    continue
                if stat.S_ISLNK(found.st_mode):
                    raise WikiError(f"--out {config.out} contains symbolic link {entry!r}")
                if not stat.S_ISREG(found.st_mode):
                    raise WikiError(f"--out {config.out} contains non-regular entry {entry!r}")
                raw = _read_bounded(entry, target.out_fd, config.max_file_bytes, label=f"{config.out}/{entry}")
                if raw is None:
                    raise WikiError(f"--out {config.out}/{entry} disappeared while checking")
                total_bytes += len(raw)
                if total_bytes > config.max_total_bytes:
                    raise WikiError(f"--out {config.out} exceeds total size limit ({config.max_total_bytes} bytes)")
                actual[entry] = raw
            record_stat = _lstat(_record_name(target.name), target.parent_fd)
            if record_stat is not None and not stat.S_ISREG(record_stat.st_mode):
                raise WikiError(
                    f"the ownership record for {config.out} is a symbolic link or not a regular file; refusing"
                )
            owned = _owned(target.parent_fd, target.name, record_limit)
            if owned is None:
                raise WikiError(f"--out {config.out} is missing a valid ownership record")
            target.verify()
        finally:
            target.close()
    finally:
        os.close(root_fd)

    drifted = sorted((set(actual) ^ set(expected)) | {n for n in expected if actual.get(n) != expected[n]})
    if drifted:
        shown = ", ".join(drifted[:8])
        suffix = f" (+{len(drifted) - 8} more)" if len(drifted) > 8 else ""
        raise WikiError(f"--out {config.out} is out of date ({shown}{suffix})")
    expected_hashes = {name: _digest(raw) for name, raw in expected.items()}
    if owned != expected_hashes:
        raise WikiError(f"--out {config.out} ownership record does not match the expected output")
    return sorted(pages)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _env_value(environ: Mapping[str, str], name: str) -> str | None:
    """Read an optional env var; reject whitespace-only values when the var is non-empty."""
    raw = environ.get(name)
    if raw is None or raw == "":
        return None
    stripped = raw.strip()
    if not stripped:
        raise WikiError(f"{name} must not be whitespace-only")
    return stripped


def _repo_url_from_env(
    environ: Mapping[str, str],
    *,
    cli_repo_url: str | None = None,
    cli_server_url: str | None = None,
    cli_owner: str | None = None,
    cli_repo: str | None = None,
) -> str | None:
    if (cli_owner is not None) != (cli_repo is not None):
        raise WikiError("--owner and --repo must be supplied together")
    if cli_repo_url is not None and (cli_owner is not None or cli_server_url is not None):
        raise WikiError("--repo-url cannot be combined with --owner, --repo, or --server-url")
    if cli_repo_url is not None:
        return validate_repo_url(cli_repo_url)

    env_explicit = _env_value(environ, "WIKI_REPO_URL")
    if cli_owner is not None and cli_repo is not None:
        owner = validate_owner(cli_owner, "--owner")
        repo = validate_repo_name(cli_repo, "--repo")
        server_raw = cli_server_url if cli_server_url is not None else _env_value(environ, "GITHUB_SERVER_URL")
        if server_raw is None:
            raise WikiError("--owner and --repo require --server-url or GITHUB_SERVER_URL")
        server_clean = validate_server_url(
            server_raw,
            "--server-url" if cli_server_url is not None else "GITHUB_SERVER_URL",
        )
        return validate_repo_url(f"{server_clean}/{owner}/{repo}")

    if env_explicit is not None and cli_server_url is None:
        return validate_repo_url(env_explicit)

    server_raw = cli_server_url if cli_server_url is not None else _env_value(environ, "GITHUB_SERVER_URL")
    repo_raw = _env_value(environ, "GITHUB_REPOSITORY")
    resolved_server: str | None = (
        validate_server_url(server_raw, "--server-url" if cli_server_url is not None else "GITHUB_SERVER_URL")
        if server_raw is not None
        else None
    )
    slug = validate_repo_slug(repo_raw, "GITHUB_REPOSITORY") if repo_raw is not None else None
    if resolved_server is not None and slug is not None:
        return validate_repo_url(f"{resolved_server}/{slug[0]}/{slug[1]}")
    if resolved_server is not None:
        raise WikiError("GITHUB_SERVER_URL/--server-url requires GITHUB_REPOSITORY (or --owner and --repo)")
    if slug is not None:
        raise WikiError("GITHUB_REPOSITORY requires GITHUB_SERVER_URL or --server-url")
    return None


def _build_config_from_args(
    args: argparse.Namespace,
    *,
    default_root: Path,
    environ: Mapping[str, str],
) -> BuildConfig:
    root = args.root if args.root is not None else default_root
    toml_cfg = load_wiki_config(root, args.config) if args.config is not None else None

    repo_url = _repo_url_from_env(
        environ,
        cli_repo_url=args.repo_url,
        cli_server_url=args.server_url,
        cli_owner=args.owner,
        cli_repo=args.repo,
    )
    branch = (
        args.branch
        if args.branch is not None
        else (_env_value(environ, "WIKI_BRANCH") or _env_value(environ, "GITHUB_REF_NAME"))
    )
    commit = (
        args.commit
        if args.commit is not None
        else (
            _env_value(environ, "WIKI_COMMIT") or _env_value(environ, "SOURCE_SHA") or _env_value(environ, "GITHUB_SHA")
        )
    )

    if args.sources is not None:
        validated_sources: list[Path] = []
        for raw_src in args.sources:
            sp = validate_relative_dir(Path(raw_src), "--source", strict_raw=raw_src)
            validated_sources.append(Path(*sp))
        sources: tuple[Path, ...] = tuple(validated_sources)
    elif toml_cfg is not None:
        sources = toml_cfg.sources
    else:
        sources = (Path("docs"),)

    recursive = True if args.recursive else (toml_cfg.recursive if toml_cfg is not None else False)
    base_exclude = toml_cfg.exclude if toml_cfg is not None else ()
    cli_exclude = tuple(args.exclude or ())
    exclude = (*base_exclude, *cli_exclude)

    page_name_rule = (
        args.page_names
        if args.page_names is not None
        else (toml_cfg.page_name_rule if toml_cfg is not None else "capitalize")
    )
    page_map = toml_cfg.page_map if (toml_cfg is not None and page_name_rule == "map") else None

    drop_h1 = True if args.drop_h1 else (toml_cfg.drop_h1 if toml_cfg is not None else False)
    strip_frontmatter = (
        False if args.keep_frontmatter else (toml_cfg.strip_frontmatter if toml_cfg is not None else True)
    )
    include_notice = False if args.no_notice else (toml_cfg.include_notice if toml_cfg is not None else True)

    return BuildConfig(
        root=root,
        source=sources[0],
        sources=sources,
        recursive=recursive,
        exclude=exclude,
        page_name_rule=page_name_rule,
        page_map=page_map,
        config_path=args.config,
        out=args.out,
        commit=commit,
        repo_url=repo_url,
        branch=branch,
        drop_h1=drop_h1,
        strip_frontmatter=strip_frontmatter,
        include_notice=include_notice,
    )


def main(
    argv: list[str] | None = None,
    *,
    root: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> int:
    """CLI entry point returning 0 on success, 1 on WikiError, or 2 on usage error."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", type=Path, default=None, help="repository root directory (default: cwd)")
    parser.add_argument("--config", type=Path, default=None, help="path to wiki.toml inside --root")
    parser.add_argument(
        "--source",
        dest="sources",
        action="append",
        type=str,
        default=None,
        help="source docs dir relative to --root (repeatable; defaults to docs or wiki.toml sources)",
    )
    parser.add_argument(
        "--recursive",
        action="store_true",
        help="recursively traverse configured source directories",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=None,
        help="repo-relative path or glob pattern to exclude (repeatable)",
    )
    parser.add_argument(
        "--page-names",
        choices=sorted(PAGE_NAME_RULES),
        default=None,
        help="page-name rule: as-is, capitalize, or map (requires --config with [pages.map])",
    )
    parser.add_argument(
        "--out",
        "--output",
        dest="out",
        type=Path,
        default=None,
        help="output directory inside --root (required unless --check)",
    )
    parser.add_argument("--commit", default=None, help="full 40-hex commit SHA for page notices and blob links")
    parser.add_argument("--repo-url", default=None, help="https://host/owner/repo URL for non-wiki links")
    parser.add_argument("--server-url", default=None, help="https://host server URL paired with --owner/--repo or env")
    parser.add_argument("--owner", default=None, help="repository owner slug (paired with --repo and server URL)")
    parser.add_argument("--repo", default=None, help="repository name slug (paired with --owner and server URL)")
    parser.add_argument(
        "--branch",
        "--ref",
        dest="branch",
        default=None,
        help="branch/ref for blob links when --commit is omitted",
    )
    parser.add_argument("--check", action="store_true", help="validate (and compare --out if set) with zero writes")
    parser.add_argument("--drop-h1", action="store_true", help="remove the first ATX H1 heading from rendered pages")
    parser.add_argument(
        "--keep-frontmatter",
        action="store_true",
        help="keep leading YAML front-matter verbatim instead of stripping it",
    )
    parser.add_argument("--no-notice", action="store_true", help="omit the top generated-file notice banner")
    args = parser.parse_args(argv)

    if not args.check and args.out is None:
        parser.error("--out is required unless --check")

    environ = os.environ if env is None else env
    default_root = Path.cwd() if root is None else root

    try:
        config = _build_config_from_args(args, default_root=default_root, environ=environ)
        if args.check:
            names = check(config)
            print(f"wiki is up to date ({len(names)} files checked)")
            return 0
        names = generate(config)
    except WikiError as err:
        print(f"error: {_sanitize_log(str(err))}", file=sys.stderr)
        return 1

    print(f"wrote {len(names)} files to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
