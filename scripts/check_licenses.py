#!/usr/bin/env python3
"""Audit installed Python dependency licenses against a denied-license policy.

Reads distribution metadata from a target site-packages directory using Python
3.12 stdlib only (PEP 639 ``License-Expression``, legacy ``Classifier`` entries
under ``License ::``, and legacy ``License`` headers). Fails closed on denied
licenses, unknown/missing licenses (unless explicitly opted out), duplicate
single-use metadata headers, empty target directories, symlinks, non-regular
files, oversized metadata, and malformed configuration.
"""

from __future__ import annotations

import argparse
import email.parser
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

DEFAULT_DENY_LICENSES = "AGPL-3.0, GPL-3.0, GPL-2.0, LGPL-3.0, SSPL-1.0"
MAX_DISTRIBUTIONS = 5000
MAX_METADATA_BYTES = 1_048_576
MAX_EXPR_LENGTH = 1024
MAX_TOKENS = 128
MAX_DEPTH = 32
MAX_CLASSIFIERS = 500
MAX_CLASSIFIER_LEN = 512
MAX_SUMMARY_ROWS = 100

Status = Literal["ALLOWED", "DENIED", "UNKNOWN"]

SPDX_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]*\+?$")
PKG_NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$")
PEP503_RE = re.compile(r"[-_.]+")
TOKENIZER_RE = re.compile(r"\s*([()]|[A-Za-z0-9][A-Za-z0-9.-]*\+?)")

KNOWN_SPDX: dict[str, str] = {
    tag.lower(): tag
    for tag in (
        "0BSD",
        "AFL-3.0",
        "AGPL-1.0",
        "AGPL-1.0-only",
        "AGPL-1.0-or-later",
        "AGPL-3.0",
        "AGPL-3.0-only",
        "AGPL-3.0-or-later",
        "Apache-1.1",
        "Apache-2.0",
        "Artistic-2.0",
        "BlueOak-1.0.0",
        "BSD",
        "BSD-2-Clause",
        "BSD-2-Clause-Patent",
        "BSD-3-Clause",
        "BSD-3-Clause-Clear",
        "BSD-4-Clause",
        "BSL-1.0",
        "BUSL-1.1",
        "CC-BY-4.0",
        "CC-BY-SA-4.0",
        "CC0-1.0",
        "CDDL-1.0",
        "CDLA-Permissive-2.0",
        "CPAL-1.0",
        "CPL-1.0",
        "EPL-1.0",
        "EPL-2.0",
        "EUPL-1.1",
        "EUPL-1.2",
        "Elastic-2.0",
        "GPL-1.0",
        "GPL-1.0-only",
        "GPL-1.0-or-later",
        "GPL-2.0",
        "GPL-2.0-only",
        "GPL-2.0-or-later",
        "GPL-3.0",
        "GPL-3.0-only",
        "GPL-3.0-or-later",
        "HPND",
        "ISC",
        "LGPL-2.0",
        "LGPL-2.0-only",
        "LGPL-2.0-or-later",
        "LGPL-2.1",
        "LGPL-2.1-only",
        "LGPL-2.1-or-later",
        "LGPL-3.0",
        "LGPL-3.0-only",
        "LGPL-3.0-or-later",
        "MIT",
        "MIT-0",
        "MPL-1.1",
        "MPL-2.0",
        "NCSA",
        "OSL-3.0",
        "PSF-2.0",
        "PostgreSQL",
        "Public-Domain",
        "Python-2.0",
        "SSPL-1.0",
        "UPL-1.0",
        "Unlicense",
        "WTFPL",
        "X11",
        "ZPL-2.1",
        "Zlib",
    )
}

KNOWN_EXCEPTIONS: frozenset[str] = frozenset(
    tag.lower()
    for tag in (
        "Autoconf-exception-2.0",
        "Autoconf-exception-3.0",
        "Bison-exception-2.2",
        "Classpath-exception-2.0",
        "Font-exception-2.0",
        "GCC-exception-3.1",
        "LLVM-exception",
        "Libtool-exception",
        "Linux-syscall-note",
        "OpenSSL-exception",
        "PSF-2.0",
        "Rust-exception",
        "Swift-exception",
        "Universal-FOSS-exception-1.0",
    )
)

FAMILY_BASES: frozenset[str] = frozenset(
    {
        "agpl-1.0",
        "agpl-3.0",
        "gpl-1.0",
        "gpl-2.0",
        "gpl-3.0",
        "lgpl-2.0",
        "lgpl-2.1",
        "lgpl-3.0",
    }
)

UNVERSIONED_FAMILIES: frozenset[str] = frozenset({"agpl", "gpl", "lgpl"})

# Short legacy aliases for single-line ``License`` header values.
LEGACY_ALIASES: dict[str, str] = {
    "agpl": "AGPL",
    "agpl-3": "AGPL-3.0-only",
    "agplv3": "AGPL-3.0-only",
    "agplv3+": "AGPL-3.0-or-later",
    "apache": "Apache-2.0",
    "apache 2": "Apache-2.0",
    "apache 2.0": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "apache license, version 2.0": "Apache-2.0",
    "apache software license": "Apache-2.0",
    "apache v2": "Apache-2.0",
    "apache-2": "Apache-2.0",
    "bsd": "BSD-3-Clause",
    "bsd 2-clause": "BSD-2-Clause",
    "bsd 3-clause": "BSD-3-Clause",
    "bsd license": "BSD-3-Clause",
    "2-clause bsd": "BSD-2-Clause",
    "2-clause bsd license": "BSD-2-Clause",
    "3-clause bsd": "BSD-3-Clause",
    "3-clause bsd license": "BSD-3-Clause",
    "modified bsd": "BSD-3-Clause",
    "modified bsd license": "BSD-3-Clause",
    "new bsd": "BSD-3-Clause",
    "new bsd license": "BSD-3-Clause",
    "cc0": "CC0-1.0",
    "gpl": "GPL",
    "gpl-2": "GPL-2.0-only",
    "gpl-3": "GPL-3.0-only",
    "gpl v2": "GPL-2.0-only",
    "gpl v3": "GPL-3.0-only",
    "gplv2": "GPL-2.0-only",
    "gplv2+": "GPL-2.0-or-later",
    "gplv3": "GPL-3.0-only",
    "gplv3+": "GPL-3.0-or-later",
    "isc license": "ISC",
    "isc license (iscl)": "ISC",
    "lgpl": "LGPL",
    "lgpl-2.1": "LGPL-2.1-only",
    "lgpl-3": "LGPL-3.0-only",
    "lgplv2": "LGPL-2.0-only",
    "lgplv2+": "LGPL-2.0-or-later",
    "lgplv2.1": "LGPL-2.1-only",
    "lgplv2.1+": "LGPL-2.1-or-later",
    "lgplv3": "LGPL-3.0-only",
    "lgplv3+": "LGPL-3.0-or-later",
    "mit license": "MIT",
    "mpl 2.0": "MPL-2.0",
    "mpl-2": "MPL-2.0",
    "psf": "PSF-2.0",
    "psf license": "PSF-2.0",
    "psfl": "PSF-2.0",
    "public domain": "Public-Domain",
    "python software foundation license": "PSF-2.0",
    "sspl": "SSPL-1.0",
    "sspl 1.0": "SSPL-1.0",
    "the unlicense": "Unlicense",
    "the unlicense (unlicense)": "Unlicense",
    "zlib": "Zlib",
}

# Ordered regex rules mapping the leaf segment of PyPI ``License ::`` classifiers to SPDX tags.
CLASSIFIER_LEAF_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bsspl\b|\bserver\s+side\s+public\b"), "SSPL-1.0"),
    (re.compile(r"\bagplv3\+|\baffero\b.*\bv3\s+or\s+later\b"), "AGPL-3.0-or-later"),
    (re.compile(r"\bagplv3\b|\baffero\b.*\bv3\b"), "AGPL-3.0-only"),
    (re.compile(r"\blgplv3\+|\blesser\b.*\bv3\s+or\s+later\b"), "LGPL-3.0-or-later"),
    (re.compile(r"\blgplv3\b|\blesser\b.*\bv3\b"), "LGPL-3.0-only"),
    (re.compile(r"\blgplv2\.1\+|\blesser\b.*\bv2\.1\s+or\s+later\b"), "LGPL-2.1-or-later"),
    (re.compile(r"\blgplv2\.1\b|\blesser\b.*\bv2\.1\b"), "LGPL-2.1-only"),
    (re.compile(r"\blgplv2\+|\blesser\b.*\bv2\s+or\s+later\b"), "LGPL-2.0-or-later"),
    (re.compile(r"\blgplv2\b|\blesser\b.*\bv2\b"), "LGPL-2.0-only"),
    (re.compile(r"\bgplv3\+|\bgeneral\s+public\b.*\bv3\s+or\s+later\b"), "GPL-3.0-or-later"),
    (re.compile(r"\bgplv3\b|\bgeneral\s+public\b.*\bv3\b"), "GPL-3.0-only"),
    (re.compile(r"\bgplv2\+|\bgeneral\s+public\b.*\bv2\s+or\s+later\b"), "GPL-2.0-or-later"),
    (re.compile(r"\bgplv2\b|\bgeneral\s+public\b.*\bv2\b"), "GPL-2.0-only"),
    (re.compile(r"\(gpl\)$"), "GPL"),
    (re.compile(r"\(lgpl\)$"), "LGPL"),
    (re.compile(r"^mit\s+no\s+attribution\b|\(mit-0\)$"), "MIT-0"),
    (re.compile(r"^mit\b"), "MIT"),
    (re.compile(r"^apache\b"), "Apache-2.0"),
    (re.compile(r"^bsd\b"), "BSD"),
    (re.compile(r"^isc\b"), "ISC"),
    (re.compile(r"^mozilla\b.*2\.0"), "MPL-2.0"),
    (re.compile(r"^mozilla\b.*1\.1"), "MPL-1.1"),
    (re.compile(r"^python\s+software\s+foundation\b"), "PSF-2.0"),
    (re.compile(r"^zlib/libpng\b"), "Zlib"),
    (re.compile(r"^zope\b"), "ZPL-2.1"),
    (re.compile(r"^artistic\b"), "Artistic-2.0"),
    (re.compile(r"^boost\b.*1\.0"), "BSL-1.0"),
    (re.compile(r"^eclipse\b.*2\.0"), "EPL-2.0"),
    (re.compile(r"^eclipse\b.*1\.0"), "EPL-1.0"),
    (re.compile(r"^common\s+public\b"), "CPL-1.0"),
    (re.compile(r"^academic\s+free\b"), "AFL-3.0"),
    (re.compile(r"^historical\s+permission\b|\bhpnd\b"), "HPND"),
    (re.compile(r"^postgresql\b"), "PostgreSQL"),
    (re.compile(r"^universal\s+permissive\b|\bupl\b"), "UPL-1.0"),
    (re.compile(r"^cc0\s+1\.0\b"), "CC0-1.0"),
    (re.compile(r"^the\s+unlicense\b|^unlicense$"), "Unlicense"),
    (re.compile(r"^university\s+of\s+illinois/ncsa\b"), "NCSA"),
    (re.compile(r"^public\s+domain$"), "Public-Domain"),
)


class ConfigError(ValueError):
    """Invalid input configuration for the license audit."""


class ParseError(ValueError):
    """Malformed SPDX license expression."""


@dataclass(frozen=True)
class LeafNode:
    license_id: str
    exception_id: str | None = None


@dataclass(frozen=True)
class BinNode:
    op: Literal["AND", "OR"]
    left: ExprNode
    right: ExprNode


ExprNode = LeafNode | BinNode


@dataclass(frozen=True)
class AuditResult:
    name: str
    normalized_name: str
    version: str
    status: Status
    exempt: bool
    license_display: str
    source: str
    detail: str


def sanitize(value: object, limit: int = 200) -> str:
    """Keep arbitrary metadata inside one printable ASCII line without workflow commands."""
    text = " ".join(str(value or "").split())
    cleaned = "".join(ch for ch in text if 32 <= ord(ch) < 127)
    cleaned = cleaned.replace("::", ": :")
    return cleaned[:limit]


def normalize_pkg(name: str) -> str:
    return PEP503_RE.sub("-", name.strip()).lower()


def parse_deny_licenses(raw: str) -> frozenset[str]:
    denied: set[str] = set()
    for chunk in re.split(r"[,\n\r]+", raw):
        token = chunk.strip()
        if not token:
            continue
        if not SPDX_TOKEN_RE.fullmatch(token):
            raise ConfigError(f"invalid SPDX identifier in deny-licenses (length {len(token)})")
        denied.add(canonical_spdx_key(token))
    return frozenset(denied)


def parse_allow_packages(raw: str) -> frozenset[str]:
    allowed: set[str] = set()
    for chunk in re.split(r"[,\n\r]+", raw):
        entry = chunk.strip()
        if not entry:
            continue
        if entry.lower().startswith("pkg:pypi/"):
            pkg = entry[len("pkg:pypi/") :]
            if "@" in pkg or "?" in pkg or "#" in pkg or "/" in pkg:
                raise ConfigError(
                    f"allow-packages PURL must name pkg:pypi/<name> without version/qualifiers (length {len(entry)})"
                )
        else:
            pkg = entry
        if not PKG_NAME_RE.fullmatch(pkg):
            raise ConfigError(f"invalid package name in allow-packages (length {len(entry)})")
        allowed.add(normalize_pkg(pkg))
    return frozenset(allowed)


def parse_strict_bool(raw: str, name: str) -> bool:
    if raw == "true":
        return True
    if raw == "false":
        return False
    raise ConfigError(f"{name} must be exactly 'true' or 'false' (length {len(raw)})")


def canonical_spdx_key(token: str) -> str:
    low = token.strip().lower()
    if low.endswith("+"):
        base = low[:-1]
        if base in FAMILY_BASES:
            return f"{base}-or-later"
    return low


def is_denied_license(license_id: str, deny_set: frozenset[str]) -> bool:
    key = canonical_spdx_key(license_id)
    if key in deny_set:
        return True
    if key in UNVERSIONED_FAMILIES and any(d == key or d.startswith(f"{key}-") for d in deny_set):
        return True
    if key in FAMILY_BASES and (f"{key}-only" in deny_set or f"{key}-or-later" in deny_set):
        return True
    for suffix in ("-only", "-or-later"):
        if key.endswith(suffix):
            base = key[: -len(suffix)]
            if base in FAMILY_BASES and base in deny_set:
                return True
    return False


def tokenize_spdx(expr: str) -> list[str]:
    if not expr or len(expr) > MAX_EXPR_LENGTH:
        raise ParseError("expression empty or too long")
    tokens: list[str] = []
    pos = 0
    while pos < len(expr):
        if expr[pos].isspace():
            pos += 1
            continue
        match = TOKENIZER_RE.match(expr, pos)
        if not match:
            raise ParseError("unexpected character in SPDX expression")
        tokens.append(match.group(1))
        pos = match.end()
        if len(tokens) > MAX_TOKENS:
            raise ParseError("too many tokens in SPDX expression")
    if not tokens:
        raise ParseError("empty SPDX expression")
    return tokens


class _Parser:
    def __init__(self, tokens: list[str]) -> None:
        self.tokens = tokens
        self.pos = 0

    def peek(self) -> str | None:
        if self.pos < len(self.tokens):
            return self.tokens[self.pos]
        return None

    def consume(self) -> str:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def parse(self) -> ExprNode:
        node = self.parse_or(0)
        if self.pos != len(self.tokens):
            raise ParseError("trailing tokens in SPDX expression")
        return node

    def parse_or(self, depth: int) -> ExprNode:
        if depth > MAX_DEPTH:
            raise ParseError("expression nesting too deep")
        node = self.parse_and(depth + 1)
        while (tok := self.peek()) is not None and tok.upper() == "OR":
            self.consume()
            right = self.parse_and(depth + 1)
            node = BinNode("OR", node, right)
        return node

    def parse_and(self, depth: int) -> ExprNode:
        if depth > MAX_DEPTH:
            raise ParseError("expression nesting too deep")
        node = self.parse_atom(depth + 1)
        while (tok := self.peek()) is not None and tok.upper() == "AND":
            self.consume()
            right = self.parse_atom(depth + 1)
            node = BinNode("AND", node, right)
        return node

    def parse_atom(self, depth: int) -> ExprNode:
        if depth > MAX_DEPTH:
            raise ParseError("expression nesting too deep")
        tok = self.peek()
        if tok is None:
            raise ParseError("unexpected end of SPDX expression")
        if tok == "(":
            self.consume()
            node = self.parse_or(depth + 1)
            if self.peek() != ")":
                raise ParseError("missing closing parenthesis")
            self.consume()
            return node
        if tok == ")" or tok.upper() in ("AND", "OR", "WITH"):
            raise ParseError("unexpected operator or delimiter")
        lic = self.consume()
        exc: str | None = None
        if (nxt := self.peek()) is not None and nxt.upper() == "WITH":
            self.consume()
            exc_tok = self.peek()
            if exc_tok is None or exc_tok in ("(", ")") or exc_tok.upper() in ("AND", "OR", "WITH"):
                raise ParseError("expected exception identifier after WITH")
            exc = self.consume()
        return LeafNode(lic, exc)


def parse_spdx_expression(expr: str) -> ExprNode:
    return _Parser(tokenize_spdx(expr)).parse()


def evaluate_ast(node: ExprNode, deny_set: frozenset[str]) -> tuple[Status, list[str], list[str]]:
    """Evaluate parsed SPDX AST under three-valued logic.

    Returns ``(status, denied_ids, unknown_ids)``.
    """
    if isinstance(node, LeafNode):
        key = canonical_spdx_key(node.license_id)
        display = f"{node.license_id} WITH {node.exception_id}" if node.exception_id else node.license_id
        if is_denied_license(node.license_id, deny_set):
            return ("DENIED", [display], [])
        if key not in KNOWN_SPDX:
            return ("UNKNOWN", [], [display])
        if node.exception_id is not None and node.exception_id.lower() not in KNOWN_EXCEPTIONS:
            return ("UNKNOWN", [], [display])
        return ("ALLOWED", [], [])

    left_status, left_denied, left_unknown = evaluate_ast(node.left, deny_set)
    right_status, right_denied, right_unknown = evaluate_ast(node.right, deny_set)

    if node.op == "AND":
        denied = left_denied + right_denied
        unknown = left_unknown + right_unknown
        if left_status == "DENIED" or right_status == "DENIED":
            return ("DENIED", denied, unknown)
        if left_status == "UNKNOWN" or right_status == "UNKNOWN":
            return ("UNKNOWN", denied, unknown)
        return ("ALLOWED", [], [])

    # OR: consumer may choose any compliant branch.
    if left_status == "ALLOWED" or right_status == "ALLOWED":
        return ("ALLOWED", [], [])
    denied = left_denied + right_denied
    unknown = left_unknown + right_unknown
    if left_status == "UNKNOWN" or right_status == "UNKNOWN":
        return ("UNKNOWN", denied, unknown)
    return ("DENIED", denied, unknown)


def combine_and(nodes: list[ExprNode]) -> ExprNode:
    result = nodes[0]
    for node in nodes[1:]:
        result = BinNode("AND", result, node)
    return result


def map_classifier(classifier: str) -> str | None:
    if len(classifier) > MAX_CLASSIFIER_LEN:
        return None
    parts = [part.strip() for part in classifier.split("::")]
    if not parts or parts[0].lower() != "license":
        return None
    if len(parts) == 2 and parts[1].lower() == "public domain":
        return "Public-Domain"
    if len(parts) != 3 or parts[1].lower() != "osi approved":
        return None
    leaf = parts[2].lower()
    if "proprietary" in leaf or "other/" in leaf:
        return None
    for pattern, spdx in CLASSIFIER_LEAF_RULES:
        if pattern.search(leaf):
            return spdx
    return None


DENIED_ALIAS_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bsspl(?:\b|[-_ ]?1\.0\b)", re.IGNORECASE), "SSPL-1.0"),
    (re.compile(r"\bagpl[-_ ]?v?3(?:\.0)?\+", re.IGNORECASE), "AGPL-3.0-or-later"),
    (re.compile(r"\bagpl[-_ ]?v?3(?:\.0)?\b", re.IGNORECASE), "AGPL-3.0-only"),
    (re.compile(r"\blgpl[-_ ]?v?3(?:\.0)?\+", re.IGNORECASE), "LGPL-3.0-or-later"),
    (re.compile(r"\blgpl[-_ ]?v?3(?:\.0)?\b", re.IGNORECASE), "LGPL-3.0-only"),
    (re.compile(r"\blgpl[-_ ]?v?2\.1\+", re.IGNORECASE), "LGPL-2.1-or-later"),
    (re.compile(r"\blgpl[-_ ]?v?2\.1\b", re.IGNORECASE), "LGPL-2.1-only"),
    (re.compile(r"\blgpl[-_ ]?v?2(?:\.0)?\+", re.IGNORECASE), "LGPL-2.0-or-later"),
    (re.compile(r"\blgpl[-_ ]?v?2(?:\.0)?\b", re.IGNORECASE), "LGPL-2.0-only"),
    (re.compile(r"\bgpl[-_ ]?v?3(?:\.0)?\+", re.IGNORECASE), "GPL-3.0-or-later"),
    (re.compile(r"\bgpl[-_ ]?v?3(?:\.0)?\b", re.IGNORECASE), "GPL-3.0-only"),
    (re.compile(r"\bgpl[-_ ]?v?2(?:\.0)?\+", re.IGNORECASE), "GPL-2.0-or-later"),
    (re.compile(r"\bgpl[-_ ]?v?2(?:\.0)?\b", re.IGNORECASE), "GPL-2.0-only"),
)


def _is_placeholder_license(raw: str | None) -> bool:
    if raw is None:
        return True
    stripped = raw.strip()
    return not stripped or stripped.lower() in ("unknown", "none", "n/a")


def _find_denied_in_unparseable_header(raw: str, deny_set: frozenset[str]) -> list[str]:
    found: list[str] = []
    for tok in re.findall(r"[A-Za-z0-9][A-Za-z0-9.-]*\+?", raw):
        if is_denied_license(tok, deny_set):
            found.append(tok)
    for pattern, spdx in DENIED_ALIAS_PATTERNS:
        if pattern.search(raw) and is_denied_license(spdx, deny_set):
            found.append(spdx)
    return sorted(set(found))


def parse_legacy_license_header(raw: str | None) -> tuple[ExprNode | None, str]:
    if raw is None or _is_placeholder_license(raw):
        return None, ""
    stripped = raw.strip()
    if len(stripped) > 200:
        return None, ""
    unfolded = re.sub(r"\r?\n[ \t]+", " ", stripped)
    if "\n" in unfolded or "\r" in unfolded or len(unfolded) > 200:
        return None, ""
    alias = LEGACY_ALIASES.get(unfolded.lower())
    if alias is not None:
        return LeafNode(alias), alias
    try:
        node = parse_spdx_expression(unfolded)
    except ParseError:
        return None, ""
    return node, unfolded


def evaluate_metadata(
    name: str,
    version: str,
    license_expression: str | None,
    license_header: str | None,
    classifiers: list[str],
    *,
    deny_set: frozenset[str],
    allow_packages: frozenset[str],
    extra_license_expressions: list[str] | None = None,
    extra_license_headers: list[str] | None = None,
) -> AuditResult:
    norm = normalize_pkg(name)
    exempt = norm in allow_packages

    # Fail closed on oversized classifier lists or oversized License classifiers
    # instead of silently truncating (truncation could discard a denied license).
    if len(classifiers) > MAX_CLASSIFIERS:
        raise ConfigError(
            f"package {sanitize(name, 80)} declares {len(classifiers)} classifiers; limit is {MAX_CLASSIFIERS}"
        )

    lic_classifiers: list[str] = []
    for raw_clf in classifiers:
        clf = raw_clf.strip()
        if not clf.lower().startswith("license ::"):
            continue
        if len(clf) > MAX_CLASSIFIER_LEN:
            raise ConfigError(
                f"package {sanitize(name, 80)} has a License classifier exceeding {MAX_CLASSIFIER_LEN} characters"
            )
        lic_classifiers.append(clf)

    all_exprs = [license_expression] if license_expression is not None else []
    if extra_license_expressions:
        all_exprs.extend(extra_license_expressions)

    raw_hdrs = [h for h in ([license_header, *(extra_license_headers or [])]) if h is not None and h.strip()]
    all_hdrs = [h for h in raw_hdrs if not _is_placeholder_license(h)]

    # Parse legacy headers and classifiers up front so contradictory legacy
    # metadata is never silently ignored when License-Expression is also present.
    parsed_hdrs: list[tuple[ExprNode, str]] = []
    unparseable_hdrs: list[str] = []
    unparseable_denied: list[str] = []
    legacy_denied: list[str] = []
    for raw_hdr in all_hdrs:
        node, label = parse_legacy_license_header(raw_hdr)
        if node is not None:
            parsed_hdrs.append((node, label))
            st, denied_ids, _ = evaluate_ast(node, deny_set)
            if st == "DENIED":
                legacy_denied.extend(denied_ids)
        else:
            unparseable_hdrs.append(raw_hdr)
            found_denied = _find_denied_in_unparseable_header(raw_hdr, deny_set)
            unparseable_denied.extend(found_denied)
            legacy_denied.extend(found_denied)

    specific_classifiers = [c for c in lic_classifiers if c.lower() != "license :: osi approved"]
    active_classifiers = specific_classifiers if (specific_classifiers or all_exprs) else lic_classifiers

    cls_nodes: list[ExprNode] = []
    cls_labels: list[str] = []
    cls_unmapped: list[str] = []
    for clf in active_classifiers:
        mapped = map_classifier(clf)
        if mapped is None:
            cls_unmapped.append(clf)
            cls_nodes.append(LeafNode("UNMAPPED-CLASSIFIER"))
        else:
            cls_labels.append(mapped)
            cls_nodes.append(LeafNode(mapped))
            st, denied_ids, _ = evaluate_ast(LeafNode(mapped), deny_set)
            if st == "DENIED":
                legacy_denied.extend(denied_ids)

    # 1. PEP 639 License-Expression (single-use per PEP 639), cross-checked against
    #    any legacy License headers and License :: classifiers so contradictions fail closed.
    if all_exprs:
        if len(all_exprs) > 1:
            denied_any = list(legacy_denied)
            for raw_expr in all_exprs:
                try:
                    ast = parse_spdx_expression(raw_expr.strip())
                except ParseError:
                    denied_any.extend(_find_denied_in_unparseable_header(raw_expr, deny_set))
                    continue
                st, denied_ids, _ = evaluate_ast(ast, deny_set)
                if st == "DENIED":
                    denied_any.extend(denied_ids)
            if denied_any:
                return AuditResult(
                    name=name,
                    normalized_name=norm,
                    version=version,
                    status="DENIED",
                    exempt=exempt,
                    license_display=sanitize("; ".join(all_exprs), limit=80),
                    source="License-Expression",
                    detail=_format_detail("DENIED", denied_any, []),
                )
            return AuditResult(
                name=name,
                normalized_name=norm,
                version=version,
                status="UNKNOWN",
                exempt=exempt,
                license_display=sanitize("; ".join(all_exprs), limit=80),
                source="License-Expression",
                detail="duplicate License-Expression headers",
            )
        expr_text = all_exprs[0].strip()
        if not expr_text:
            if legacy_denied:
                return AuditResult(
                    name=name,
                    normalized_name=norm,
                    version=version,
                    status="DENIED",
                    exempt=exempt,
                    license_display="UNKNOWN",
                    source="License-Expression+Legacy",
                    detail=_format_detail("DENIED", legacy_denied, []),
                )
            return AuditResult(
                name=name,
                normalized_name=norm,
                version=version,
                status="UNKNOWN",
                exempt=exempt,
                license_display="UNKNOWN",
                source="License-Expression",
                detail="empty License-Expression header",
            )
        try:
            ast = parse_spdx_expression(expr_text)
        except ParseError as err:
            all_err_denied = sorted(set(legacy_denied + _find_denied_in_unparseable_header(expr_text, deny_set)))
            if all_err_denied:
                return AuditResult(
                    name=name,
                    normalized_name=norm,
                    version=version,
                    status="DENIED",
                    exempt=exempt,
                    license_display=sanitize(expr_text, limit=80),
                    source="License-Expression+Legacy" if legacy_denied else "License-Expression",
                    detail=_format_detail("DENIED", all_err_denied, []),
                )
            return AuditResult(
                name=name,
                normalized_name=norm,
                version=version,
                status="UNKNOWN",
                exempt=exempt,
                license_display=sanitize(expr_text, limit=80),
                source="License-Expression",
                detail=str(err),
            )
        if len(raw_hdrs) > 1:
            expr_st, expr_denied, _ = evaluate_ast(ast, deny_set)
            all_denied = list(legacy_denied) + (expr_denied if expr_st == "DENIED" else [])
            if all_denied:
                return AuditResult(
                    name=name,
                    normalized_name=norm,
                    version=version,
                    status="DENIED",
                    exempt=exempt,
                    license_display=sanitize(f"{expr_text}; {'; '.join(raw_hdrs)}", limit=80),
                    source="License-Expression+License",
                    detail=_format_detail("DENIED", all_denied, []),
                )
            return AuditResult(
                name=name,
                normalized_name=norm,
                version=version,
                status="UNKNOWN",
                exempt=exempt,
                license_display=sanitize(f"{expr_text}; {'; '.join(raw_hdrs)}", limit=80),
                source="License-Expression+License",
                detail="duplicate License headers",
            )

        combined_nodes: list[ExprNode] = [ast]
        source_parts = ["License-Expression"]
        display_parts = [expr_text]
        if parsed_hdrs:
            expr_hdr_node, expr_hdr_label = parsed_hdrs[0]
            combined_nodes.append(expr_hdr_node)
            source_parts.append("License")
            if expr_hdr_label.lower() != expr_text.lower():
                display_parts.append(f"license={expr_hdr_label}")
        elif unparseable_hdrs:
            source_parts.append("License")
            if unparseable_denied:
                for denied_id in sorted(set(unparseable_denied)):
                    combined_nodes.append(LeafNode(denied_id))
                display_parts.append(f"license={sanitize(unparseable_hdrs[0], limit=40)}")
            else:
                combined_nodes.append(LeafNode("UNPARSEABLE-LEGACY-LICENSE"))
                display_parts.append("license=unparseable")
        if cls_nodes:
            combined_nodes.append(combine_and(cls_nodes))
            source_parts.append("Classifier")
            cls_summary = ", ".join(cls_labels) if cls_labels and not cls_unmapped else "unmapped"
            display_parts.append(f"classifiers={cls_summary}")

        combined_ast = combine_and(combined_nodes)
        status, denied, unknown = evaluate_ast(combined_ast, deny_set)
        return AuditResult(
            name=name,
            normalized_name=norm,
            version=version,
            status=status,
            exempt=exempt,
            license_display=sanitize("; ".join(display_parts), limit=80),
            source="+".join(source_parts),
            detail=_format_detail(status, denied, unknown),
        )

    # 2. Legacy metadata: reject duplicate non-empty License headers (fail closed).
    if len(raw_hdrs) > 1:
        if legacy_denied:
            return AuditResult(
                name=name,
                normalized_name=norm,
                version=version,
                status="DENIED",
                exempt=exempt,
                license_display=sanitize("; ".join(raw_hdrs), limit=80),
                source="License",
                detail=_format_detail("DENIED", legacy_denied, []),
            )
        return AuditResult(
            name=name,
            normalized_name=norm,
            version=version,
            status="UNKNOWN",
            exempt=exempt,
            license_display=sanitize("; ".join(raw_hdrs), limit=80),
            source="License",
            detail="duplicate License headers",
        )

    if unparseable_denied:
        return AuditResult(
            name=name,
            normalized_name=norm,
            version=version,
            status="DENIED",
            exempt=exempt,
            license_display=sanitize(unparseable_hdrs[0], limit=80),
            source="License+Classifier" if cls_nodes else "License",
            detail=_format_detail("DENIED", unparseable_denied, []),
        )

    hdr_node: ExprNode | None = parsed_hdrs[0][0] if parsed_hdrs else None
    hdr_label = parsed_hdrs[0][1] if parsed_hdrs else ""

    # If a single-line License header parsed only into unrecognized words (e.g. "Dual License"),
    # defer to valid classifiers when present; otherwise keep it for fail-closed UNKNOWN reporting.
    if hdr_node is not None and cls_nodes and not cls_unmapped:
        hdr_status, hdr_denied, _ = evaluate_ast(hdr_node, deny_set)
        if hdr_status == "UNKNOWN" and not hdr_denied:
            hdr_node = None
            hdr_label = ""

    if hdr_node is not None and cls_nodes:
        combined = BinNode("AND", hdr_node, combine_and(cls_nodes))
        status, denied, unknown = evaluate_ast(combined, deny_set)
        display = f"{hdr_label}; classifiers={', '.join(cls_labels) if cls_labels else 'unmapped'}"
        return AuditResult(
            name=name,
            normalized_name=norm,
            version=version,
            status=status,
            exempt=exempt,
            license_display=sanitize(display, limit=80),
            source="License+Classifier",
            detail=_format_detail(status, denied, unknown),
        )

    if cls_nodes:
        ast = combine_and(cls_nodes)
        status, denied, unknown = evaluate_ast(ast, deny_set)
        display = ", ".join(cls_labels) if cls_labels and not cls_unmapped else "unmapped classifier"
        return AuditResult(
            name=name,
            normalized_name=norm,
            version=version,
            status=status,
            exempt=exempt,
            license_display=sanitize(display, limit=80),
            source="Classifier",
            detail=_format_detail(status, denied, unknown),
        )

    if hdr_node is not None:
        status, denied, unknown = evaluate_ast(hdr_node, deny_set)
        return AuditResult(
            name=name,
            normalized_name=norm,
            version=version,
            status=status,
            exempt=exempt,
            license_display=sanitize(hdr_label, limit=80),
            source="License",
            detail=_format_detail(status, denied, unknown),
        )

    return AuditResult(
        name=name,
        normalized_name=norm,
        version=version,
        status="UNKNOWN",
        exempt=exempt,
        license_display="UNKNOWN",
        source="none",
        detail="no recognized license metadata",
    )


def _format_detail(status: Status, denied: list[str], unknown: list[str]) -> str:
    if status == "DENIED":
        return f"denied: {', '.join(sorted(set(denied)))}"
    if status == "UNKNOWN":
        if unknown:
            return f"unrecognized: {', '.join(sorted(set(unknown)))}"
        return "unrecognized license metadata"
    return "ok"


def _read_regular_file_bounded(path: Path, label: str) -> bytes:
    if path.is_symlink():
        raise OSError(f"refusing symlinked metadata file in {label}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as handle:
        st = os.fstat(handle.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"refusing non-regular metadata file in {label}")
        if st.st_size > MAX_METADATA_BYTES:
            raise OSError(f"metadata file in {label} exceeds {MAX_METADATA_BYTES} bytes")
        raw = handle.read(MAX_METADATA_BYTES + 1)
    if len(raw) > MAX_METADATA_BYTES:
        raise OSError(f"metadata file in {label} exceeds {MAX_METADATA_BYTES} bytes")
    return raw


def _read_distribution_metadata(entry_path: Path) -> bytes:
    if entry_path.is_symlink():
        raise OSError(f"refusing symlinked distribution metadata: {entry_path.name}")
    st = os.lstat(entry_path)
    if entry_path.name.endswith(".dist-info"):
        if not stat.S_ISDIR(st.st_mode):
            raise OSError(f"refusing non-directory dist-info entry: {entry_path.name}")
        return _read_regular_file_bounded(entry_path / "METADATA", entry_path.name)
    # .egg-info can be either a directory with PKG-INFO or a single regular file.
    if stat.S_ISDIR(st.st_mode):
        return _read_regular_file_bounded(entry_path / "PKG-INFO", entry_path.name)
    if stat.S_ISREG(st.st_mode):
        return _read_regular_file_bounded(entry_path, entry_path.name)
    raise OSError(f"refusing non-regular egg-info entry: {entry_path.name}")


def audit_site_packages(
    site_packages: Path,
    *,
    deny_set: frozenset[str],
    allow_packages: frozenset[str],
) -> list[AuditResult]:
    if site_packages.is_symlink():
        raise ConfigError("site-packages path must not be a symlink")
    try:
        st = os.lstat(site_packages)
    except OSError as err:
        raise ConfigError(f"cannot inspect site-packages directory: {err}") from err
    if not stat.S_ISDIR(st.st_mode):
        raise ConfigError("site-packages path is not a directory")

    meta_entries: list[Path] = []
    with os.scandir(site_packages) as entries:
        for entry in entries:
            if not entry.name.endswith((".dist-info", ".egg-info")):
                continue
            if entry.is_symlink():
                raise ConfigError(f"refusing symlinked distribution metadata: {sanitize(entry.name)}")
            meta_entries.append(Path(entry.path))
            if len(meta_entries) > MAX_DISTRIBUTIONS:
                raise ConfigError(f"more than {MAX_DISTRIBUTIONS} distributions found; refusing unbounded scan")

    meta_entries.sort(key=lambda p: p.name.lower())
    parser = email.parser.Parser()
    results: list[AuditResult] = []
    for meta_entry in meta_entries:
        raw = _read_distribution_metadata(meta_entry)
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as err:
            raise ConfigError(f"metadata file in {sanitize(meta_entry.name)} is not valid UTF-8") from err
        meta = parser.parsestr(text)
        names = [str(v).strip() for v in (meta.get_all("Name") or ()) if str(v).strip()]
        if len(names) != 1:
            raise ConfigError(f"metadata file in {sanitize(meta_entry.name)} must declare exactly one Name header")
        pkg_name = names[0]
        pkg_version = str(meta.get("Version") or "").strip()
        expr_headers = [str(v) for v in (meta.get_all("License-Expression") or ())]
        lic_expr = expr_headers[0] if expr_headers else None
        extra_exprs = expr_headers[1:] if len(expr_headers) > 1 else None
        lic_headers = [str(v) for v in (meta.get_all("License") or ())]
        lic_hdr = lic_headers[0] if lic_headers else None
        extra_hdrs = lic_headers[1:] if len(lic_headers) > 1 else None
        classifiers = [str(v) for v in (meta.get_all("Classifier") or ())]
        results.append(
            evaluate_metadata(
                pkg_name,
                pkg_version,
                lic_expr,
                lic_hdr,
                classifiers,
                deny_set=deny_set,
                allow_packages=allow_packages,
                extra_license_expressions=extra_exprs,
                extra_license_headers=extra_hdrs,
            )
        )
    results.sort(key=lambda r: (r.normalized_name, r.version))
    return results


def _md_cell(value: object, limit: int = 80) -> str:
    """Format an arbitrary value as a safe inline-code Markdown table cell."""
    cleaned = sanitize(value, limit=limit).replace("\\", "/").replace("|", "/").replace("`", "'")
    return f"`{cleaned}`" if cleaned else "-"


def write_step_summary(results: list[AuditResult], *, fail_on_unknown: bool, failed: bool) -> None:
    summary_raw = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if not summary_raw:
        return
    summary_path = Path(summary_raw)
    if summary_path.is_symlink():
        raise OSError("refusing symlinked GITHUB_STEP_SUMMARY")
    denied = [r for r in results if r.status == "DENIED" and not r.exempt]
    unknown = [r for r in results if r.status == "UNKNOWN" and not r.exempt]
    exempted = [r for r in results if r.exempt]
    status_label = "failed" if failed else "passed"
    lines = [
        f"### License audit ({status_label})",
        "",
        f"- Distributions audited: `{len(results)}`",
        f"- Denied: `{len(denied)}`",
        f"- Unknown: `{len(unknown)}` (`fail-on-unknown`: `{str(fail_on_unknown).lower()}`)",
        f"- Exempt: `{len(exempted)}`",
    ]
    flagged = denied + unknown + exempted
    if flagged:
        lines.extend(["", "| Package | Version | Outcome | License | Source |", "|---|---|---|---|---|"])
        for item in flagged[:MAX_SUMMARY_ROWS]:
            outcome = f"EXEMPT ({item.status})" if item.exempt else item.status
            lines.append(
                f"| {_md_cell(item.name, 80)} | {_md_cell(item.version, 40)} | {_md_cell(outcome, 40)} "
                f"| {_md_cell(item.license_display, 80)} | {_md_cell(item.source, 30)} |"
            )
        if len(flagged) > MAX_SUMMARY_ROWS:
            lines.append(f"\n... and {len(flagged) - MAX_SUMMARY_ROWS} more entries not shown.")
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(summary_path, flags, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise OSError("refusing non-regular GITHUB_STEP_SUMMARY")
        fh.write("\n".join(lines) + "\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit Python dependency licenses in a site-packages directory.")
    parser.add_argument("--site-packages", default=os.environ.get("LICENSE_SITE_PACKAGES", ""))
    parser.add_argument("--deny-licenses", default=os.environ.get("DENY_LICENSES", DEFAULT_DENY_LICENSES))
    parser.add_argument("--allow-packages", default=os.environ.get("ALLOW_PACKAGES", ""))
    parser.add_argument("--fail-on-unknown", default=os.environ.get("FAIL_ON_UNKNOWN", "true"))
    args = parser.parse_args(argv)

    try:
        if not args.site_packages.strip():
            raise ConfigError("LICENSE_SITE_PACKAGES / --site-packages is required")
        deny_set = parse_deny_licenses(args.deny_licenses)
        allow_packages = parse_allow_packages(args.allow_packages)
        fail_on_unknown = parse_strict_bool(args.fail_on_unknown, "fail-on-unknown")
        results = audit_site_packages(
            Path(args.site_packages),
            deny_set=deny_set,
            allow_packages=allow_packages,
        )
    except (ConfigError, OSError) as err:
        print(f"::error title=license-audit::{sanitize(err, limit=300)}")
        return 1

    if not results:
        print("::error title=license-audit::no installed distributions found to audit; failing closed")
        return 1

    denied = [r for r in results if r.status == "DENIED" and not r.exempt]
    unknown = [r for r in results if r.status == "UNKNOWN" and not r.exempt]
    exempted = [r for r in results if r.exempt]

    for item in results:
        label = f"EXEMPT({item.status})" if item.exempt else item.status
        print(
            f"{label:16s} {sanitize(item.name, 80)}=={sanitize(item.version, 40)} "
            f"[{sanitize(item.license_display, 80)}] ({sanitize(item.source, 30)})"
        )

    for item in denied:
        print(
            f"::error title=license-audit::{sanitize(item.name, 80)}=={sanitize(item.version, 40)} "
            f"uses a denied license ({sanitize(item.detail, 120)})"
        )
    for item in unknown:
        level = "error" if fail_on_unknown else "warning"
        print(
            f"::{level} title=license-audit::{sanitize(item.name, 80)}=={sanitize(item.version, 40)} "
            f"has unrecognized or missing license metadata ({sanitize(item.detail, 120)})"
        )

    failed = bool(denied) or (fail_on_unknown and bool(unknown))
    try:
        write_step_summary(results, fail_on_unknown=fail_on_unknown, failed=failed)
    except OSError as err:
        print(f"::error title=license-audit::{sanitize(err, limit=300)}")
        return 1

    if failed:
        print(
            f"::error title=license-audit::license audit failed: "
            f"{len(denied)} denied, {len(unknown)} unknown out of {len(results)} packages"
        )
        return 1

    print(
        f"::notice title=license-audit::license audit passed: "
        f"{len(results)} packages audited, {len(exempted)} exempt, {len(unknown)} unknown"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
