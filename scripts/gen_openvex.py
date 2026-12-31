#!/usr/bin/env python3
"""Generate and validate OpenVEX v0.2.0 documents from a risk register (issue #122).

Reads a risk-register YAML file (such as `baseline/risk-register.yaml`) through a
confined, descriptor-relative no-follow file open with strict YAML safety checks
(no anchors/aliases, no merge keys, no duplicate keys, bounded size/depth/nodes),
rejects malformed or expired entries fail-closed, and deterministically emits a
valid OpenVEX v0.2.0 JSON document (`https://openvex.dev/ns/v0.2.0`).

The stdlib-only validator between the BEGIN and END `openvex_validate` markers is
inlined byte for byte into `.github/workflows/container-release.yml` and
`.github/workflows/verify-published.yml` so reusable workflows validate caller
OpenVEX files with `python3 -I` and no third-party dependencies before passing them
to Trivy or attesting them with cosign.
"""

from __future__ import annotations

# BEGIN openvex_validate
import contextlib
import datetime as dt
import errno
import hashlib
import json
import os
import re
import stat
import sys
import urllib.parse
from collections.abc import Sequence
from pathlib import Path
from typing import Any

OPENVEX_CONTEXT = "https://openvex.dev/ns/v0.2.0"
VALID_STATUSES = frozenset({"not_affected", "under_investigation"})
VALID_JUSTIFICATIONS = frozenset(
    {
        "component_not_present",
        "vulnerable_code_not_present",
        "vulnerable_code_not_in_execute_path",
        "vulnerable_code_cannot_be_controlled_by_adversary",
        "inline_mitigations_already_exist",
    }
)
ADVISORY_RE = re.compile(r"^(GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}|PYSEC-\d{4}-\d+|CVE-\d{4}-\d{4,})$")
PURL_RE = re.compile(r"^pkg:[a-z][a-z0-9.+-]*/[^\s\x00-\x1f]{1,500}$")
ISO_TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:\d{2})$")
REVIEW_BY_RE = re.compile(r"\breview_by:\s*(\d{4}-\d{2}-\d{2})\b")
HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*$")
URN_URI_RE = re.compile(r"^urn:[a-z0-9][a-z0-9-]{0,31}:(?:[A-Za-z0-9()+,\-.:=@;$_!*'?/#]|%[0-9A-Fa-f]{2})+$")
HTTPS_PART_RE = re.compile(r"^(?:[A-Za-z0-9._~:/?\[\]@!$&'()*+,;=-]|%[0-9A-Fa-f]{2})*$")
MAX_URI_LEN = 512

MAX_VEX_BYTES = 1_048_576
MAX_VEX_DEPTH = 32
MAX_VEX_STATEMENTS = 1_000
MAX_PRODUCTS_PER_STATEMENT = 128
MAX_SUBCOMPONENTS_PER_PRODUCT = 128
MAX_ALIASES_PER_STATEMENT = 64
MAX_TEXT_LEN = 4_096

ALLOWED_DOC_KEYS = frozenset(
    {"@context", "@id", "author", "timestamp", "version", "statements", "last_updated", "tooling", "role"}
)
ALLOWED_STATEMENT_KEYS = frozenset(
    {
        "vulnerability",
        "products",
        "status",
        "justification",
        "impact_statement",
        "status_notes",
        "timestamp",
        "last_updated",
        "action_statement",
        "action_statement_timestamp",
    }
)
ALLOWED_VULN_KEYS = frozenset({"name", "aliases", "@id", "description"})
ALLOWED_PRODUCT_KEYS = frozenset({"@id", "subcomponents", "identifiers", "hashes"})
ALLOWED_SUBCOMPONENT_KEYS = frozenset({"@id", "identifiers", "hashes"})


class OpenVEXError(Exception):
    """Raised on any unsafe path, malformed YAML/JSON, schema violation, or expired advisory."""


def _sanitize_for_error(value: str, limit: int = 120) -> str:
    cleaned = json.dumps(value, allow_nan=False)[1:-1].replace("\x7f", "\\u007f")
    return cleaned if len(cleaned) <= limit else cleaned[: limit - 3] + "..."


def _format_unknown_keys(keys: Sequence[str]) -> str:
    shown = ", ".join(_sanitize_for_error(str(k), limit=60) for k in keys[:16])
    if len(keys) > 16:
        shown += f" (+{len(keys) - 16} more)"
    return shown


def _reject_json_constant(token: str) -> Any:
    raise OpenVEXError(f"non-standard JSON constant is not allowed: {_sanitize_for_error(token)}")


def _has_disallowed_control(text: str, *, allow_newlines: bool = False) -> bool:
    for ch in text:
        code = ord(ch)
        if code == 0x7F or (0x80 <= code <= 0x9F):
            return True
        if code < 0x20:
            if allow_newlines and ch in ("\n", "\r", "\t"):
                continue
            return True
    return False


def _check_path_syntax(path_str: str, *, allow_absolute: bool) -> list[str]:
    if not path_str or _has_disallowed_control(path_str):
        raise OpenVEXError("path must be a non-empty string without control characters")
    if "\\" in path_str:
        raise OpenVEXError(f"path must not contain backslashes: {_sanitize_for_error(path_str)}")
    if path_str.startswith("-"):
        raise OpenVEXError(f"path must not start with '-': {_sanitize_for_error(path_str)}")
    is_abs = path_str.startswith("/")
    if is_abs and not allow_absolute:
        raise OpenVEXError(f"path must be relative to the confinement root: {_sanitize_for_error(path_str)}")
    raw_parts = path_str.split("/")
    parts: list[str] = []
    for idx, part in enumerate(raw_parts):
        if part == "":
            if idx == 0 and is_abs:
                continue
            raise OpenVEXError(f"path contains empty or trailing slash segment: {_sanitize_for_error(path_str)}")
        if part in (".", ".."):
            raise OpenVEXError(f"path contains disallowed segment {part!r}: {_sanitize_for_error(path_str)}")
        parts.append(part)
    if not parts:
        raise OpenVEXError(f"path names no file: {_sanitize_for_error(path_str)}")
    return parts


def _open_dir_chain(base_fd: int, parts: Sequence[str], *, close_base: bool) -> int:
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    cur_fd = base_fd
    cur_owned = close_base
    try:
        for part in parts:
            next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            if cur_owned:
                os.close(cur_fd)
            cur_fd = next_fd
            cur_owned = True
    except OSError as exc:
        is_symlink = exc.errno == errno.ELOOP
        if not is_symlink and exc.errno == errno.ENOTDIR:
            with contextlib.suppress(OSError):
                is_symlink = stat.S_ISLNK(os.lstat(part, dir_fd=cur_fd).st_mode)
        if cur_owned:
            os.close(cur_fd)
        if is_symlink:
            raise OpenVEXError("refusing symlinked directory component") from exc
        raise OpenVEXError(f"cannot open directory component: {exc.strerror or type(exc).__name__}") from exc
    return cur_fd


def _open_root_dirfd(root: Path) -> int:
    root_str = str(root)
    if not root_str or _has_disallowed_control(root_str) or "\\" in root_str:
        raise OpenVEXError("invalid confinement root directory")
    if not root.is_absolute():
        root = Path.cwd() / root
        root_str = str(root)
    if ".." in root.parts:
        raise OpenVEXError("confinement root must not contain parent traversal")
    dir_parts = [p for p in root_str.split("/") if p]
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        slash_fd = os.open("/", dir_flags)
    except OSError as exc:
        raise OpenVEXError(f"cannot open filesystem root: {exc.strerror or type(exc).__name__}") from exc
    if not dir_parts:
        return slash_fd
    return _open_dir_chain(slash_fd, dir_parts, close_base=True)


def _resolve_open_target(path: str | Path, *, root: Path | None) -> tuple[int, str]:
    path_str = str(path)
    if root is not None:
        parts = _check_path_syntax(path_str, allow_absolute=False)
        root_fd = _open_root_dirfd(root)
        parent_parts = parts[:-1]
        parent_fd = _open_dir_chain(root_fd, parent_parts, close_base=True) if parent_parts else root_fd
        return parent_fd, parts[-1]

    is_abs = path_str.startswith("/")
    parts = _check_path_syntax(path_str, allow_absolute=True)
    base_dir = Path("/") if is_abs else Path.cwd()
    root_fd = _open_root_dirfd(base_dir)
    parent_parts = parts[:-1]
    parent_fd = _open_dir_chain(root_fd, parent_parts, close_base=True) if parent_parts else root_fd
    return parent_fd, parts[-1]


def _read_confined_bytes(path: str | Path, *, root: Path | None = None, max_bytes: int = MAX_VEX_BYTES) -> bytes:
    parent_fd, leaf = _resolve_open_target(path, root=root)
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd: int | None = None
    try:
        try:
            fd = os.open(leaf, open_flags, dir_fd=parent_fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise OpenVEXError(f"refusing symlink: {_sanitize_for_error(str(path))}") from exc
            raise OpenVEXError(
                f"cannot open {_sanitize_for_error(str(path))}: {exc.strerror or type(exc).__name__}"
            ) from exc
    finally:
        os.close(parent_fd)

    handle = None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OpenVEXError(f"not a regular file: {_sanitize_for_error(str(path))}")
        if st.st_size > max_bytes:
            raise OpenVEXError(f"file exceeds {max_bytes} byte cap: {_sanitize_for_error(str(path))}")
        handle = os.fdopen(fd, "rb")
        fd = None
        raw = handle.read(max_bytes + 1)
    except OSError as exc:
        raise OpenVEXError(
            f"cannot read {_sanitize_for_error(str(path))}: {exc.strerror or type(exc).__name__}"
        ) from exc
    finally:
        if handle is not None:
            handle.close()
        elif fd is not None:
            os.close(fd)

    if len(raw) > max_bytes:
        raise OpenVEXError(f"file exceeds {max_bytes} byte cap: {_sanitize_for_error(str(path))}")
    return raw


def _write_atomic_bytes(
    path: str | Path,
    data: bytes,
    *,
    root: Path | None = None,
    mode: int = 0o600,
) -> None:
    parent_fd, leaf = _resolve_open_target(path, root=root)
    tmp_name = f".{leaf}.tmp.{os.urandom(8).hex()}"
    tmp_created = False
    try:
        try:
            existing = os.lstat(leaf, dir_fd=parent_fd)
        except FileNotFoundError:
            existing = None
        except OSError as exc:
            raise OpenVEXError(
                f"cannot inspect output target {_sanitize_for_error(str(path))}: {exc.strerror or type(exc).__name__}"
            ) from exc

        if existing is not None:
            if stat.S_ISLNK(existing.st_mode):
                raise OpenVEXError(f"refusing to overwrite symlink: {_sanitize_for_error(str(path))}")
            if not stat.S_ISREG(existing.st_mode):
                raise OpenVEXError(f"refusing to overwrite non-regular file: {_sanitize_for_error(str(path))}")

        write_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        try:
            out_fd = os.open(tmp_name, write_flags, mode, dir_fd=parent_fd)
            tmp_created = True
        except OSError as exc:
            raise OpenVEXError(f"cannot create temporary output file: {exc.strerror or type(exc).__name__}") from exc

        try:
            view = memoryview(data)
            written = 0
            while written < len(view):
                written += os.write(out_fd, view[written:])
            os.fsync(out_fd)
        finally:
            os.close(out_fd)

        try:
            os.replace(tmp_name, leaf, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            tmp_created = False
        except OSError as exc:
            raise OpenVEXError(
                f"cannot atomically replace {_sanitize_for_error(str(path))}: {exc.strerror or type(exc).__name__}"
            ) from exc

        with contextlib.suppress(OSError):
            os.fsync(parent_fd)
    finally:
        if tmp_created:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name, dir_fd=parent_fd)
        os.close(parent_fd)


def _check_json_nesting_depth(text: str, max_depth: int) -> None:
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in ("{", "["):
            depth += 1
            if depth > max_depth:
                raise OpenVEXError(f"JSON nesting depth exceeds maximum of {max_depth}")
        elif ch in ("}", "]"):
            depth -= 1


def _loads_json_strict(raw: bytes) -> dict[str, Any]:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise OpenVEXError("OpenVEX document is not valid UTF-8") from exc
    _check_json_nesting_depth(text, MAX_VEX_DEPTH)

    def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in pairs:
            if key in out:
                raise OpenVEXError(f"duplicate JSON key: {_sanitize_for_error(key)}")
            out[key] = value
        return out

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_duplicates,
            parse_constant=_reject_json_constant,
        )
    except OpenVEXError:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise OpenVEXError(f"invalid OpenVEX JSON: {_sanitize_for_error(str(exc), limit=200)}") from exc
    if not isinstance(parsed, dict):
        raise OpenVEXError("OpenVEX document root must be a JSON object")
    return parsed


def _require_non_empty_str(
    mapping: dict[str, Any],
    key: str,
    context: str,
    *,
    allow_newlines: bool = False,
) -> str:
    val = mapping.get(key)
    if not isinstance(val, str) or not val.strip():
        raise OpenVEXError(f"{context}: {key!r} must be a non-empty string")
    if len(val) > MAX_TEXT_LEN:
        raise OpenVEXError(f"{context}: {key!r} exceeds {MAX_TEXT_LEN} characters")
    if _has_disallowed_control(val, allow_newlines=allow_newlines):
        raise OpenVEXError(f"{context}: {key!r} contains disallowed control characters")
    return val


def _check_embedded_review_by(text: str, today: dt.date, context: str) -> None:
    matches = list(REVIEW_BY_RE.finditer(text))
    if not matches:
        raise OpenVEXError(f"{context}: missing required 'review_by: YYYY-MM-DD' expiry metadata")
    for match in matches:
        raw_date = match.group(1)
        try:
            review_by = dt.date.fromisoformat(raw_date)
        except ValueError as exc:
            raise OpenVEXError(f"{context}: invalid review_by date {raw_date!r}") from exc
        if review_by < today:
            raise OpenVEXError(
                f"{context}: review_by {review_by.isoformat()} has expired (today is {today.isoformat()})"
            )


def _validate_optional_iso_timestamp(mapping: dict[str, Any], key: str, context: str) -> None:
    if key not in mapping:
        return
    ts = _require_non_empty_str(mapping, key, context)
    if not ISO_TIMESTAMP_RE.fullmatch(ts):
        raise OpenVEXError(f"{context}: {key!r} must be an ISO-8601 UTC timestamp")
    try:
        dt.datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError as exc:
        raise OpenVEXError(f"{context}: {key!r} is not a valid calendar timestamp") from exc


def _validate_optional_str_map(mapping: dict[str, Any], key: str, context: str) -> None:
    if key not in mapping:
        return
    val = mapping[key]
    if not isinstance(val, dict) or len(val) > 32:
        raise OpenVEXError(f"{context}: {key!r} must be a JSON object with at most 32 entries")
    for k, v in val.items():
        if not isinstance(k, str) or not k.strip() or _has_disallowed_control(k):
            raise OpenVEXError(f"{context}.{key}: keys must be non-empty strings without control characters")
        if not isinstance(v, str) or not v.strip() or len(v) > MAX_TEXT_LEN or _has_disallowed_control(v):
            raise OpenVEXError(f"{context}.{key}: values must be non-empty strings without control characters")


def _validate_purl(value: Any, context: str) -> str:
    if not isinstance(value, str) or not PURL_RE.fullmatch(value):
        raise OpenVEXError(f"{context}: invalid Package URL (PURL): {_sanitize_for_error(str(value))}")
    return value


def _validate_document_id(value: Any, context: str) -> str:
    if not isinstance(value, str) or not value or len(value) > MAX_URI_LEN:
        raise OpenVEXError(f"{context}: '@id' must be a non-empty URI of at most {MAX_URI_LEN} characters")
    if _has_disallowed_control(value) or any(ch.isspace() for ch in value):
        raise OpenVEXError(f"{context}: '@id' must not contain whitespace or control characters")
    try:
        parsed = urllib.parse.urlsplit(value)
    except ValueError as exc:
        raise OpenVEXError(f"{context}: '@id' is not a valid URI: {_sanitize_for_error(value)}") from exc
    if parsed.scheme == "https":
        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            raise OpenVEXError(f"{context}: '@id' https URI must not contain userinfo")
        host = parsed.hostname or ""
        if not host or not HOSTNAME_RE.fullmatch(host):
            raise OpenVEXError(f"{context}: '@id' https URI has an invalid host: {_sanitize_for_error(value)}")
        try:
            port = parsed.port
        except ValueError as exc:
            raise OpenVEXError(f"{context}: '@id' https URI has an invalid port") from exc
        if port is not None and not (1 <= port <= 65535):
            raise OpenVEXError(f"{context}: '@id' https URI port out of range")
        if not parsed.path or not parsed.path.startswith("/"):
            raise OpenVEXError(f"{context}: '@id' https URI must include an absolute path")
        if any(seg in (".", "..") for seg in parsed.path.split("/")):
            raise OpenVEXError(f"{context}: '@id' https URI path must not contain dot segments")
        for part in (parsed.path, parsed.query, parsed.fragment):
            if not HTTPS_PART_RE.fullmatch(part):
                raise OpenVEXError(
                    f"{context}: '@id' https URI contains invalid characters or percent encoding: "
                    f"{_sanitize_for_error(value)}"
                )
        return value
    if parsed.scheme == "urn":
        if not URN_URI_RE.fullmatch(value):
            raise OpenVEXError(f"{context}: '@id' is not a valid URN URI: {_sanitize_for_error(value)}")
        return value
    raise OpenVEXError(f"{context}: '@id' must be an absolute https:// or urn: URI, got {_sanitize_for_error(value)}")


def validate_openvex_doc(doc: dict[str, Any], *, today: dt.date | None = None) -> dict[str, Any]:
    """Validate an OpenVEX v0.2.0 JSON object, failing closed on any schema or expiry violation."""
    eval_today = today or dt.datetime.now(dt.UTC).date()
    unknown_top = sorted(set(doc) - ALLOWED_DOC_KEYS)
    if unknown_top:
        raise OpenVEXError(f"OpenVEX document has unknown top-level keys: {_format_unknown_keys(unknown_top)}")

    if doc.get("@context") != OPENVEX_CONTEXT:
        raise OpenVEXError(f"OpenVEX @context must be {OPENVEX_CONTEXT!r}")
    _validate_document_id(doc.get("@id"), "OpenVEX document")
    _require_non_empty_str(doc, "author", "OpenVEX document")
    _validate_optional_iso_timestamp(doc, "timestamp", "OpenVEX document")
    if "timestamp" not in doc:
        raise OpenVEXError("OpenVEX document: 'timestamp' must be a non-empty string")
    _validate_optional_iso_timestamp(doc, "last_updated", "OpenVEX document")
    for opt_key in ("tooling", "role"):
        if opt_key in doc:
            _require_non_empty_str(doc, opt_key, "OpenVEX document")

    version = doc.get("version")
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise OpenVEXError("OpenVEX document: 'version' must be a positive integer")

    statements = doc.get("statements")
    if not isinstance(statements, list):
        raise OpenVEXError("OpenVEX document: 'statements' must be a list")
    if len(statements) > MAX_VEX_STATEMENTS:
        raise OpenVEXError(f"OpenVEX document: exceeds maximum of {MAX_VEX_STATEMENTS} statements")

    for idx, stmt in enumerate(statements):
        ctx = f"statement[{idx}]"
        if not isinstance(stmt, dict):
            raise OpenVEXError(f"{ctx}: must be a JSON object")
        unknown_stmt = sorted(set(stmt) - ALLOWED_STATEMENT_KEYS)
        if unknown_stmt:
            raise OpenVEXError(f"{ctx}: unknown keys: {_format_unknown_keys(unknown_stmt)}")

        vuln = stmt.get("vulnerability")
        if not isinstance(vuln, dict):
            raise OpenVEXError(f"{ctx}: 'vulnerability' must be an object")
        unknown_vuln = sorted(set(vuln) - ALLOWED_VULN_KEYS)
        if unknown_vuln:
            raise OpenVEXError(f"{ctx}.vulnerability: unknown keys: {_format_unknown_keys(unknown_vuln)}")
        vname = _require_non_empty_str(vuln, "name", f"{ctx}.vulnerability")
        if not ADVISORY_RE.fullmatch(vname):
            raise OpenVEXError(f"{ctx}.vulnerability: invalid advisory ID {_sanitize_for_error(vname)}")
        if "@id" in vuln:
            _validate_document_id(vuln.get("@id"), f"{ctx}.vulnerability")
        if "description" in vuln:
            _require_non_empty_str(vuln, "description", f"{ctx}.vulnerability", allow_newlines=True)
        if "aliases" in vuln:
            aliases = vuln["aliases"]
            if not isinstance(aliases, list):
                raise OpenVEXError(f"{ctx}.vulnerability: 'aliases' must be a list")
            if len(aliases) > MAX_ALIASES_PER_STATEMENT:
                raise OpenVEXError(f"{ctx}.vulnerability: exceeds maximum of {MAX_ALIASES_PER_STATEMENT} aliases")
            for alias in aliases:
                if not isinstance(alias, str) or not ADVISORY_RE.fullmatch(alias):
                    raise OpenVEXError(f"{ctx}.vulnerability: invalid alias {_sanitize_for_error(str(alias))}")

        products = stmt.get("products")
        if not isinstance(products, list) or not products:
            raise OpenVEXError(f"{ctx}: 'products' must be a non-empty list")
        if len(products) > MAX_PRODUCTS_PER_STATEMENT:
            raise OpenVEXError(f"{ctx}: exceeds maximum of {MAX_PRODUCTS_PER_STATEMENT} products")
        for pidx, prod in enumerate(products):
            pctx = f"{ctx}.products[{pidx}]"
            if not isinstance(prod, dict):
                raise OpenVEXError(f"{pctx}: must be an object")
            unknown_prod = sorted(set(prod) - ALLOWED_PRODUCT_KEYS)
            if unknown_prod:
                raise OpenVEXError(f"{pctx}: unknown keys: {_format_unknown_keys(unknown_prod)}")
            _validate_purl(prod.get("@id"), pctx)
            _validate_optional_str_map(prod, "identifiers", pctx)
            _validate_optional_str_map(prod, "hashes", pctx)
            if "subcomponents" in prod:
                subs = prod["subcomponents"]
                if not isinstance(subs, list) or not subs:
                    raise OpenVEXError(f"{pctx}: 'subcomponents' must be a non-empty list")
                if len(subs) > MAX_SUBCOMPONENTS_PER_PRODUCT:
                    raise OpenVEXError(f"{pctx}: exceeds maximum of {MAX_SUBCOMPONENTS_PER_PRODUCT} subcomponents")
                for sidx, sub in enumerate(subs):
                    sctx = f"{pctx}.subcomponents[{sidx}]"
                    if not isinstance(sub, dict):
                        raise OpenVEXError(f"{sctx}: must be an object")
                    unknown_sub = sorted(set(sub) - ALLOWED_SUBCOMPONENT_KEYS)
                    if unknown_sub:
                        raise OpenVEXError(f"{sctx}: unknown keys: {_format_unknown_keys(unknown_sub)}")
                    _validate_purl(sub.get("@id"), sctx)
                    _validate_optional_str_map(sub, "identifiers", sctx)
                    _validate_optional_str_map(sub, "hashes", sctx)

        _validate_optional_iso_timestamp(stmt, "timestamp", f"{ctx} ({vname})")
        _validate_optional_iso_timestamp(stmt, "last_updated", f"{ctx} ({vname})")
        _validate_optional_iso_timestamp(stmt, "action_statement_timestamp", f"{ctx} ({vname})")
        if "action_statement" in stmt:
            _require_non_empty_str(stmt, "action_statement", f"{ctx} ({vname})", allow_newlines=True)

        status = stmt.get("status")
        if not isinstance(status, str) or status not in VALID_STATUSES:
            raise OpenVEXError(
                f"{ctx} ({vname}): status must be one of {sorted(VALID_STATUSES)}, "
                f"got {_sanitize_for_error(str(status))}"
            )

        if status == "not_affected":
            justification = stmt.get("justification")
            if not isinstance(justification, str) or justification not in VALID_JUSTIFICATIONS:
                raise OpenVEXError(
                    f"{ctx} ({vname}): status 'not_affected' requires a valid OpenVEX justification "
                    f"({', '.join(sorted(VALID_JUSTIFICATIONS))})"
                )
            impact = _require_non_empty_str(stmt, "impact_statement", f"{ctx} ({vname})", allow_newlines=True)
            _check_embedded_review_by(impact, eval_today, f"{ctx} ({vname})")
            if "status_notes" in stmt:
                notes = _require_non_empty_str(stmt, "status_notes", f"{ctx} ({vname})", allow_newlines=True)
                _check_embedded_review_by(notes, eval_today, f"{ctx} ({vname})")
        elif status == "under_investigation":
            if "justification" in stmt and stmt["justification"] is not None:
                raise OpenVEXError(f"{ctx} ({vname}): 'justification' is only allowed when status is 'not_affected'")
            notes = _require_non_empty_str(stmt, "status_notes", f"{ctx} ({vname})", allow_newlines=True)
            _check_embedded_review_by(notes, eval_today, f"{ctx} ({vname})")
            if "impact_statement" in stmt:
                impact = _require_non_empty_str(stmt, "impact_statement", f"{ctx} ({vname})", allow_newlines=True)
                _check_embedded_review_by(impact, eval_today, f"{ctx} ({vname})")

    return doc


def validate_openvex_file(
    src: str | Path,
    *,
    copy_to: str | Path | None = None,
    root: Path | None = None,
    copy_root: Path | None = None,
    today: dt.date | None = None,
) -> str:
    """Read, strictly validate, and optionally atomically copy an OpenVEX JSON file; return its SHA-256.

    `src` is confined under `root` (when given); `copy_to` is validated independently under `copy_root`
    (or its own ancestor-checked path when `copy_root` is None) so workflow temp destinations outside
    the repository checkout work without relaxing repository-root confinement on `src`.
    """
    raw = _read_confined_bytes(src, root=root, max_bytes=MAX_VEX_BYTES)
    doc = _loads_json_strict(raw)
    validate_openvex_doc(doc, today=today)
    canonical = (json.dumps(doc, indent=2, ensure_ascii=True, allow_nan=False) + "\n").encode("utf-8")
    digest = hashlib.sha256(canonical).hexdigest()
    if copy_to is not None:
        _write_atomic_bytes(copy_to, canonical, root=copy_root, mode=0o600)
    return digest


def _validate_cli(argv: Sequence[str]) -> int:
    if len(argv) != 2:
        print("openvex-validate: expected <src> <dst>", file=sys.stderr)
        return 1
    try:
        dst_str = argv[1]
        if not dst_str.startswith("/"):
            raise OpenVEXError("validated output destination must be an absolute path")
        parts = _check_path_syntax(dst_str, allow_absolute=True)
        if len(parts) < 2:
            raise OpenVEXError("validated output destination must sit inside a directory")
        copy_root = Path("/") / Path(*parts[:-1])
        copy_name = parts[-1]
        # Verify copy_root exists without symlinks and does not write back inside the checked-out workspace.
        fd = _open_root_dirfd(copy_root)
        os.close(fd)
        repo_root = Path.cwd().resolve(strict=True)
        dest_root_resolved = copy_root.resolve(strict=True)
        if dest_root_resolved.is_relative_to(repo_root):
            raise OpenVEXError("validated output destination directory must be outside the repository workspace")
        digest = validate_openvex_file(argv[0], copy_to=copy_name, root=Path.cwd(), copy_root=copy_root)
    except OpenVEXError as exc:
        print(f"openvex-validate: {_sanitize_for_error(str(exc), limit=500)}", file=sys.stderr)
        return 1
    print(digest)
    return 0


# END openvex_validate

import argparse  # noqa: E402

REPO_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
ALLOWED_WHERE = frozenset({"pip-audit", "dependency-review", "trivy"})
ALLOWED_TOP_KEYS = frozenset({"entries", "author", "document_id"})
REQUIRED_ENTRY_KEYS = frozenset(
    {"id", "package", "versions", "repos", "where", "reason", "mitigation", "accepted", "review_by", "owner"}
)
OPTIONAL_ENTRY_KEYS = frozenset({"aliases", "status", "justification", "impact_statement", "products", "subcomponents"})
ALLOWED_ENTRY_KEYS = REQUIRED_ENTRY_KEYS | OPTIONAL_ENTRY_KEYS
MAX_REVIEW_DAYS = 90
MAX_YAML_DEPTH = 32
MAX_YAML_NODES = 10_000
MAX_ENTRIES = 1_000
DEFAULT_AUTHOR = "OpenVEX Risk Register"


def _parse_strict_yaml(raw: bytes) -> dict[str, Any]:
    """Parse YAML safely, rejecting anchors/aliases, merge keys, duplicate keys, deep nesting, and large graphs."""
    import yaml

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise OpenVEXError("risk register is not valid UTF-8") from exc

    class _StrictSafeLoader(yaml.SafeLoader):
        def __init__(self, stream: str) -> None:
            super().__init__(stream)
            self._node_count = 0

        def _bump_nodes(self) -> None:
            self._node_count += 1
            if self._node_count > MAX_YAML_NODES:
                raise OpenVEXError(f"YAML node count exceeds maximum of {MAX_YAML_NODES}")

        def compose_node(self, parent: Any, index: Any, depth: int = 0) -> Any:
            if depth > MAX_YAML_DEPTH:
                raise OpenVEXError(f"YAML nesting depth exceeds maximum of {MAX_YAML_DEPTH}")
            if self.check_event(yaml.AliasEvent):
                raise OpenVEXError("YAML aliases are not allowed in the risk register")
            event = self.peek_event()
            if getattr(event, "anchor", None) is not None:
                raise OpenVEXError("YAML anchors are not allowed in the risk register")
            self._bump_nodes()
            if self.check_event(yaml.ScalarEvent):
                return self.compose_scalar_node(None)
            if self.check_event(yaml.SequenceStartEvent):
                return self._compose_seq(depth + 1)
            if self.check_event(yaml.MappingStartEvent):
                return self._compose_map(depth + 1)
            raise OpenVEXError("unexpected YAML event while parsing risk register")

        def _compose_seq(self, depth: int) -> Any:
            start_event = self.get_event()
            node = yaml.SequenceNode(
                start_event.tag or "tag:yaml.org,2002:seq",
                [],
                start_event.start_mark,
                None,
                flow_style=start_event.flow_style,
            )
            index = 0
            while not self.check_event(yaml.SequenceEndEvent):
                node.value.append(self.compose_node(node, index, depth))
                index += 1
            end_event = self.get_event()
            node.end_mark = end_event.end_mark
            return node

        def _compose_map(self, depth: int) -> Any:
            start_event = self.get_event()
            node = yaml.MappingNode(
                start_event.tag or "tag:yaml.org,2002:map",
                [],
                start_event.start_mark,
                None,
                flow_style=start_event.flow_style,
            )
            while not self.check_event(yaml.MappingEndEvent):
                item_key = self.compose_node(node, None, depth)
                item_value = self.compose_node(node, item_key, depth)
                node.value.append((item_key, item_value))
            end_event = self.get_event()
            node.end_mark = end_event.end_mark
            return node

        def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
            mapping: dict[Any, Any] = {}
            for key_node, value_node in node.value:
                if key_node.tag == "tag:yaml.org,2002:merge":
                    raise OpenVEXError("YAML merge keys ('<<') are not allowed in the risk register")
                key = self.construct_object(key_node, deep=True)
                if not isinstance(key, str):
                    raise OpenVEXError(f"YAML mapping keys must be strings, got {type(key).__name__}")
                if key in mapping:
                    raise OpenVEXError(f"duplicate YAML key: {_sanitize_for_error(key)}")
                mapping[key] = self.construct_object(value_node, deep=True)
            return mapping

    try:
        loader = _StrictSafeLoader(text)
        try:
            if not loader.check_event(yaml.StreamStartEvent):
                raise OpenVEXError("invalid YAML stream")
            loader.get_event()
            if loader.check_event(yaml.StreamEndEvent):
                return {}
            node = loader.compose_document()
            if not loader.check_event(yaml.StreamEndEvent):
                raise OpenVEXError("multi-document YAML streams are not allowed in the risk register")
            data = loader.construct_document(node) if node is not None else {}
        finally:
            loader.dispose()
    except OpenVEXError:
        raise
    except (yaml.YAMLError, RecursionError, ValueError) as exc:
        raise OpenVEXError(f"invalid risk register YAML: {_sanitize_for_error(str(exc), limit=200)}") from exc

    if data is None:
        return {}
    if not isinstance(data, dict):
        raise OpenVEXError("risk register root must be a YAML mapping")
    return data


def _validate_str_list(
    entry: dict[str, Any],
    key: str,
    context: str,
    *,
    required: bool,
) -> list[str]:
    if key not in entry:
        if required:
            raise OpenVEXError(f"{context}: missing required field {key!r}")
        return []
    val = entry[key]
    if val is None and not required:
        return []
    if not isinstance(val, list) or (required and not val):
        raise OpenVEXError(f"{context}: {key!r} must be a non-empty list of strings")
    out: list[str] = []
    for item in val:
        if not isinstance(item, str) or not item.strip():
            raise OpenVEXError(f"{context}: {key!r} entries must be non-empty strings")
        if _has_disallowed_control(item):
            raise OpenVEXError(f"{context}: {key!r} entry contains disallowed control characters")
        out.append(item.strip())
    return out


def _validate_register_entry(raw: Any, idx: int, seen_ids: set[str]) -> dict[str, Any]:
    ctx = f"entries[{idx}]"
    if not isinstance(raw, dict):
        raise OpenVEXError(f"{ctx}: must be a YAML mapping")
    unknown = sorted(set(raw) - ALLOWED_ENTRY_KEYS)
    if unknown:
        raise OpenVEXError(f"{ctx}: unknown keys: {_format_unknown_keys(unknown)}")
    missing = sorted(REQUIRED_ENTRY_KEYS - set(raw))
    if missing:
        raise OpenVEXError(f"{ctx}: missing required keys: {', '.join(missing)}")

    advisory_id = _require_non_empty_str(raw, "id", ctx).strip()
    if not ADVISORY_RE.fullmatch(advisory_id):
        raise OpenVEXError(f"{ctx}: invalid advisory ID {_sanitize_for_error(advisory_id)}")
    ctx = f"{ctx} ({advisory_id})"

    aliases = _validate_str_list(raw, "aliases", ctx, required=False)
    if len(aliases) > MAX_ALIASES_PER_STATEMENT:
        raise OpenVEXError(f"{ctx}: exceeds maximum of {MAX_ALIASES_PER_STATEMENT} aliases")
    for alias in aliases:
        if not ADVISORY_RE.fullmatch(alias):
            raise OpenVEXError(f"{ctx}: invalid alias {_sanitize_for_error(alias)}")

    for ident in (advisory_id, *aliases):
        if ident in seen_ids:
            raise OpenVEXError(f"{ctx}: duplicate advisory ID {_sanitize_for_error(ident)}")
        seen_ids.add(ident)

    package = _require_non_empty_str(raw, "package", ctx).strip()
    versions = _require_non_empty_str(raw, "versions", ctx).strip()
    reason = _require_non_empty_str(raw, "reason", ctx, allow_newlines=True).strip()
    mitigation = _require_non_empty_str(raw, "mitigation", ctx, allow_newlines=True).strip()
    owner = _require_non_empty_str(raw, "owner", ctx).strip()

    repos = _validate_str_list(raw, "repos", ctx, required=True)
    for repo in repos:
        if not REPO_RE.fullmatch(repo):
            raise OpenVEXError(f"{ctx}: invalid repository {_sanitize_for_error(repo)}")

    where = _validate_str_list(raw, "where", ctx, required=True)
    for tool in where:
        if tool not in ALLOWED_WHERE:
            raise OpenVEXError(f"{ctx}: unknown check {_sanitize_for_error(tool)} in 'where'")

    accepted = raw.get("accepted")
    review_by = raw.get("review_by")
    if type(accepted) is not dt.date:
        raise OpenVEXError(f"{ctx}: 'accepted' must be a YYYY-MM-DD date")
    if type(review_by) is not dt.date:
        raise OpenVEXError(f"{ctx}: 'review_by' must be a YYYY-MM-DD date")
    if review_by <= accepted:
        raise OpenVEXError(f"{ctx}: 'review_by' ({review_by}) must be after 'accepted' ({accepted})")
    if (review_by - accepted).days > MAX_REVIEW_DAYS:
        raise OpenVEXError(f"{ctx}: 'review_by' is more than {MAX_REVIEW_DAYS} days after 'accepted'")

    if "status" in raw:
        status = raw["status"]
        if not isinstance(status, str) or status not in VALID_STATUSES:
            raise OpenVEXError(
                f"{ctx}: 'status' must be one of {sorted(VALID_STATUSES)}, got {_sanitize_for_error(str(status))}"
            )
    else:
        status = "not_affected"

    justification: str | None = None
    if status == "not_affected":
        raw_just = raw.get("justification")
        if not isinstance(raw_just, str) or raw_just not in VALID_JUSTIFICATIONS:
            raise OpenVEXError(
                f"{ctx}: status 'not_affected' requires a valid OpenVEX 'justification' "
                f"({', '.join(sorted(VALID_JUSTIFICATIONS))})"
            )
        justification = raw_just
    elif "justification" in raw and raw["justification"] is not None:
        raise OpenVEXError(f"{ctx}: 'justification' is only allowed when status is 'not_affected'")

    impact_statement: str | None = None
    if "impact_statement" in raw and raw["impact_statement"] is not None:
        impact_statement = _require_non_empty_str(raw, "impact_statement", ctx, allow_newlines=True).strip()

    products: list[str] = []
    if "products" in raw:
        products = _validate_str_list(raw, "products", ctx, required=True)
        for purl in products:
            _validate_purl(purl, f"{ctx}.products")

    subcomponents: list[str] = []
    if "subcomponents" in raw:
        subcomponents = _validate_str_list(raw, "subcomponents", ctx, required=True)
        for purl in subcomponents:
            _validate_purl(purl, f"{ctx}.subcomponents")

    return {
        "id": advisory_id,
        "aliases": sorted(aliases),
        "package": package,
        "versions": versions,
        "repos": repos,
        "where": where,
        "reason": reason,
        "mitigation": mitigation,
        "accepted": accepted,
        "review_by": review_by,
        "owner": owner,
        "status": status,
        "justification": justification,
        "impact_statement": impact_statement,
        "products": sorted(set(products)),
        "subcomponents": sorted(set(subcomponents)),
    }


def load_risk_register(path: str | Path, *, root: Path | None = None) -> dict[str, Any]:
    """Load and strictly validate a risk-register YAML file."""
    raw = _read_confined_bytes(path, root=root, max_bytes=MAX_VEX_BYTES)
    data = _parse_strict_yaml(raw)
    unknown_top = sorted(set(data) - ALLOWED_TOP_KEYS)
    if unknown_top:
        raise OpenVEXError(f"risk register has unknown top-level keys: {_format_unknown_keys(unknown_top)}")

    author: str | None = None
    if "author" in data and data["author"] is not None:
        author = _require_non_empty_str(data, "author", "risk register").strip()

    document_id: str | None = None
    if "document_id" in data and data["document_id"] is not None:
        document_id = _validate_document_id(
            _require_non_empty_str(data, "document_id", "risk register").strip(),
            "risk register",
        )

    raw_entries = data.get("entries")
    if raw_entries is None:
        raw_entries = []
    if not isinstance(raw_entries, list):
        raise OpenVEXError("risk register 'entries' must be a list")
    if len(raw_entries) > MAX_ENTRIES:
        raise OpenVEXError(f"risk register exceeds maximum of {MAX_ENTRIES} entries")

    seen_ids: set[str] = set()
    entries = [_validate_register_entry(item, idx, seen_ids) for idx, item in enumerate(raw_entries)]
    return {"author": author, "document_id": document_id, "entries": entries}


def _repo_to_oci_purl(repo: str) -> str:
    owner, name = repo.lower().split("/", 1)
    return f"pkg:oci/{name}?repository_url=ghcr.io/{owner}/{name}"


def _normalize_whitespace(text: str) -> str:
    return " ".join(text.split())


def generate_openvex(
    register: dict[str, Any],
    *,
    repo: str | None = None,
    where: str | None = "trivy",
    products: Sequence[str] | None = None,
    author: str | None = None,
    document_id: str | None = None,
    today: dt.date | None = None,
    timestamp: str | None = None,
) -> dict[str, Any]:
    """Deterministically build a validated OpenVEX v0.2.0 document from a loaded risk register.

    Defaults `where` to `'trivy'` so pip-audit-only or dependency-review-only entries never
    suppress Trivy container or SBOM scans unless the caller explicitly passes `where='all'`.
    """
    eval_today = today or dt.datetime.now(dt.UTC).date()

    repo_clean: str | None = None
    repo_filter: str | None = None
    if repo is not None and repo.strip():
        repo_clean = repo.strip()
        if not REPO_RE.fullmatch(repo_clean):
            raise OpenVEXError(f"invalid --repo value: {_sanitize_for_error(repo_clean)}")
        repo_filter = repo_clean.lower()

    where_filter: str | None = None
    if where is None:
        where_filter = "trivy"
    else:
        where_clean = where.strip()
        if not where_clean:
            raise OpenVEXError("invalid --where tool: value must not be empty")
        if where_clean.lower() != "all":
            if where_clean not in ALLOWED_WHERE:
                raise OpenVEXError(f"invalid --where tool: {_sanitize_for_error(where_clean)}")
            where_filter = where_clean

    cli_products: list[str] = []
    if products:
        for purl in products:
            cli_products.append(_validate_purl(purl, "--product"))
        cli_products = sorted(set(cli_products))

    if timestamp is not None:
        if not ISO_TIMESTAMP_RE.fullmatch(timestamp):
            raise OpenVEXError("timestamp must be an ISO-8601 UTC timestamp (YYYY-MM-DDTHH:MM:SSZ)")
        try:
            dt.datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        except ValueError as exc:
            raise OpenVEXError("timestamp is not a valid calendar timestamp") from exc

    statements: list[dict[str, Any]] = []
    accepted_dates: list[dt.date] = []
    matched_repos: set[str] = set()

    for entry in register.get("entries") or []:
        if repo_filter is not None and repo_filter not in {r.lower() for r in entry["repos"]}:
            continue
        if where_filter is not None and where_filter not in entry["where"]:
            continue

        # Never silently suppress an expired advisory: fail closed immediately.
        review_by: dt.date = entry["review_by"]
        if review_by < eval_today:
            raise OpenVEXError(
                f"{entry['id']}: review_by {review_by.isoformat()} has expired "
                f"(today is {eval_today.isoformat()}); renew or remove before generating OpenVEX"
            )

        accepted_dates.append(entry["accepted"])
        scoped_repos = [r for r in entry["repos"] if repo_filter is None or r.lower() == repo_filter]
        matched_repos.update(r.lower() for r in scoped_repos)

        if entry["products"]:
            product_purls = list(entry["products"])
        elif cli_products:
            product_purls = list(cli_products)
        else:
            product_purls = sorted({_repo_to_oci_purl(r) for r in scoped_repos})

        product_objs: list[dict[str, Any]] = []
        for purl in product_purls:
            pobj: dict[str, Any] = {"@id": purl}
            if entry["subcomponents"]:
                pobj["subcomponents"] = [{"@id": sc} for sc in entry["subcomponents"]]
            product_objs.append(pobj)

        vuln_obj: dict[str, Any] = {"name": entry["id"]}
        if entry["aliases"]:
            vuln_obj["aliases"] = list(entry["aliases"])

        audit_suffix = (
            f"Package: {entry['package']} ({entry['versions']}). "
            f"Mitigation: {_normalize_whitespace(entry['mitigation'])} "
            f"(review_by: {review_by.isoformat()}, owner: {entry['owner']})"
        )
        base_text = (
            _normalize_whitespace(entry["impact_statement"])
            if entry["impact_statement"]
            else f"{_normalize_whitespace(entry['reason'])} {audit_suffix}"
        )
        if f"review_by: {review_by.isoformat()}" not in base_text:
            base_text = f"{base_text} (review_by: {review_by.isoformat()}, owner: {entry['owner']})"

        stmt: dict[str, Any] = {
            "vulnerability": vuln_obj,
            "products": product_objs,
            "status": entry["status"],
        }
        if entry["status"] == "not_affected":
            stmt["justification"] = entry["justification"]
            stmt["impact_statement"] = base_text
        else:
            stmt["status_notes"] = base_text
        statements.append(stmt)

    statements.sort(key=lambda s: (s["vulnerability"]["name"], s["products"][0]["@id"]))

    if author is not None and author.strip():
        resolved_author = author.strip()
    elif register.get("author"):
        resolved_author = str(register["author"]).strip()
    elif repo_clean is not None:
        resolved_author = repo_clean.split("/", 1)[0]
    else:
        owners = {r.split("/", 1)[0] for r in matched_repos}
        resolved_author = next(iter(owners)) if len(owners) == 1 else DEFAULT_AUTHOR
    if not resolved_author or _has_disallowed_control(resolved_author):
        raise OpenVEXError("author must be a non-empty string without control characters")

    if timestamp is not None:
        resolved_timestamp = timestamp
    elif accepted_dates:
        resolved_timestamp = f"{max(accepted_dates).isoformat()}T00:00:00Z"
    else:
        resolved_timestamp = "1970-01-01T00:00:00Z"

    if document_id is not None:
        resolved_doc_id = _validate_document_id(document_id.strip(), "--document-id")
    elif register.get("document_id"):
        resolved_doc_id = _validate_document_id(str(register["document_id"]).strip(), "risk register")
    else:
        digest_seed = json.dumps(
            {"author": resolved_author, "timestamp": resolved_timestamp, "statements": statements},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("utf-8")
        digest_hex = hashlib.sha256(digest_seed).hexdigest()
        if repo_clean is not None:
            resolved_doc_id = f"https://github.com/{repo_clean.lower()}/openvex/{digest_hex[:16]}"
        elif len(matched_repos) == 1:
            sole_repo = next(iter(matched_repos))
            resolved_doc_id = f"https://github.com/{sole_repo}/openvex/{digest_hex[:16]}"
        else:
            resolved_doc_id = f"urn:openvex:sha256:{digest_hex[:32]}"

    doc: dict[str, Any] = {
        "@context": OPENVEX_CONTEXT,
        "@id": resolved_doc_id,
        "author": resolved_author,
        "timestamp": resolved_timestamp,
        "version": 1,
        "statements": statements,
    }
    return validate_openvex_doc(doc, today=eval_today)


def _parse_iso_date_arg(raw: str | None) -> dt.date | None:
    if raw is None:
        return None
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", raw):
        raise OpenVEXError(f"invalid --today date (expected YYYY-MM-DD): {_sanitize_for_error(raw)}")
    try:
        return dt.date.fromisoformat(raw)
    except ValueError as exc:
        raise OpenVEXError(f"invalid --today date: {_sanitize_for_error(raw)}") from exc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate or validate deterministic OpenVEX v0.2.0 JSON documents from a risk register."
    )
    parser.add_argument(
        "--input",
        default="baseline/risk-register.yaml",
        help="Path to risk-register YAML (default: baseline/risk-register.yaml).",
    )
    parser.add_argument(
        "--output",
        default="-",
        help="Output OpenVEX JSON file path, or '-' for stdout (default: '-').",
    )
    parser.add_argument(
        "--root",
        default=None,
        help="Optional confinement root directory; --input/--validate-vex paths must stay inside it.",
    )
    parser.add_argument("--repo", default=None, help="Filter entries to one owner/name repository.")
    parser.add_argument(
        "--where",
        default="trivy",
        help=(
            "Filter entries to one tool: trivy (default, prevents pip-audit/dependency-review "
            "exceptions from suppressing Trivy scans), pip-audit, dependency-review, or all."
        ),
    )
    parser.add_argument(
        "--product",
        action="append",
        default=None,
        help="Product PURL to attach to generated statements (repeatable).",
    )
    parser.add_argument("--author", default=None, help="Override OpenVEX document author.")
    parser.add_argument("--document-id", default=None, help="Override OpenVEX document @id URI.")
    parser.add_argument(
        "--today",
        default=None,
        help="Evaluation date YYYY-MM-DD for expiry checks (default: UTC today).",
    )
    parser.add_argument("--timestamp", default=None, help="Explicit ISO-8601 UTC document timestamp.")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify that --output already matches the deterministic OpenVEX output without writing.",
    )
    parser.add_argument(
        "--validate-vex",
        default=None,
        help="Validate an existing OpenVEX v0.2.0 JSON file instead of generating from YAML.",
    )
    parser.add_argument(
        "--copy-to",
        default=None,
        help="With --validate-vex, atomically write canonical validated bytes to this destination.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        root = Path(args.root) if args.root is not None else None
        eval_today = _parse_iso_date_arg(args.today)

        if args.validate_vex is not None:
            digest = validate_openvex_file(
                args.validate_vex,
                copy_to=args.copy_to,
                root=root,
                today=eval_today,
            )
            print(digest)
            return 0

        register = load_risk_register(args.input, root=root)
        doc = generate_openvex(
            register,
            repo=args.repo,
            where=args.where,
            products=args.product,
            author=args.author,
            document_id=args.document_id,
            today=eval_today,
            timestamp=args.timestamp,
        )
        rendered = (json.dumps(doc, indent=2, ensure_ascii=True, allow_nan=False) + "\n").encode("utf-8")

        if args.check:
            if args.output == "-":
                raise OpenVEXError("--check requires a file path in --output")
            existing = _read_confined_bytes(args.output, root=root, max_bytes=MAX_VEX_BYTES)
            if existing != rendered:
                raise OpenVEXError(f"{_sanitize_for_error(args.output)} is out of date; regenerate with gen_openvex.py")
            return 0

        if args.output == "-":
            sys.stdout.write(rendered.decode("utf-8"))
        else:
            _write_atomic_bytes(args.output, rendered, root=root, mode=0o600)
        return 0
    except OpenVEXError as exc:
        print(f"gen_openvex: {_sanitize_for_error(str(exc), limit=500)}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
