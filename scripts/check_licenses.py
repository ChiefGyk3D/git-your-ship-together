#!/usr/bin/env python3
"""Audit installed Python dependency licenses against a denied-license policy (Python 3.12 stdlib)."""

from __future__ import annotations

import argparse
import email.parser
import os
import re
import stat
from pathlib import Path
from typing import Literal, NamedTuple

DEFAULT_DENY_LICENSES = "AGPL-3.0, GPL-3.0, GPL-2.0, LGPL-3.0, SSPL-1.0"
MAX_DISTRIBUTIONS, MAX_METADATA_BYTES = 5000, 1_048_576
MAX_EXPR_LENGTH, MAX_TOKENS, MAX_DEPTH = 1024, 128, 32
MAX_CLASSIFIERS, MAX_CLASSIFIER_LEN, MAX_SUMMARY_ROWS = 500, 512, 100

Status = Literal["ALLOWED", "DENIED", "UNKNOWN"]
SPDX_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]*\+?$")
PKG_NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$")
PEP503_RE = re.compile(r"[-_.]+")
TOKENIZER_RE = re.compile(r"\s*([()]|[A-Za-z0-9][A-Za-z0-9.-]*\+?)")

FAMILY_BASES = frozenset({"agpl-1.0", "agpl-3.0", "gpl-1.0", "gpl-2.0", "gpl-3.0", "lgpl-2.0", "lgpl-2.1", "lgpl-3.0"})
UNVERSIONED_FAMILIES = frozenset({"agpl", "gpl", "lgpl"})
_SPDX_W = (
    "0BSD AFL-3.0 Apache-1.1 Apache-2.0 Artistic-2.0 BlueOak-1.0.0 BSD BSD-2-Clause BSD-2-Clause-Patent "
    "BSD-3-Clause BSD-3-Clause-Clear BSD-4-Clause BSL-1.0 BUSL-1.1 CC-BY-4.0 CC-BY-SA-4.0 CC0-1.0 CDDL-1.0 "
    "CDLA-Permissive-2.0 CPAL-1.0 CPL-1.0 EPL-1.0 EPL-2.0 EUPL-1.1 EUPL-1.2 Elastic-2.0 HPND ISC MIT MIT-0 "
    "MPL-1.1 MPL-2.0 NCSA OSL-3.0 PSF-2.0 PostgreSQL Public-Domain Python-2.0 SSPL-1.0 UPL-1.0 Unlicense "
    "WTFPL X11 ZPL-2.1 Zlib"
)
_EXC_W = (
    "Autoconf-exception-2.0 Autoconf-exception-3.0 Bison-exception-2.2 Classpath-exception-2.0 Font-exception-2.0 "
    "GCC-exception-3.1 LLVM-exception Libtool-exception Linux-syscall-note OpenSSL-exception PSF-2.0 "
    "Rust-exception Swift-exception Universal-FOSS-exception-1.0"
)
KNOWN_SPDX = frozenset(
    {t.lower() for t in re.findall(r"\S+", _SPDX_W)}
    | {f"{b}{s}" for b in FAMILY_BASES for s in ("", "-only", "-or-later")}
)
KNOWN_EXCEPTIONS = frozenset(t.lower() for t in re.findall(r"\S+", _EXC_W))

_ALIASES = (
    "AGPL=agpl\nAGPL-3.0-only=agpl-3|agplv3\nAGPL-3.0-or-later=agplv3+\n"
    "Apache-2.0=apache|apache 2|apache 2.0|apache license 2.0|apache license, version 2.0|"
    "apache software license|apache v2|apache-2\n"
    "BSD-2-Clause=bsd 2-clause|2-clause bsd|2-clause bsd license\n"
    "BSD-3-Clause=bsd|bsd 3-clause|bsd license|3-clause bsd|3-clause bsd license|"
    "modified bsd|modified bsd license|new bsd|new bsd license\n"
    "CC0-1.0=cc0\nGPL=gpl\nGPL-2.0-only=gpl-2|gpl v2|gplv2\nGPL-2.0-or-later=gplv2+\n"
    "GPL-3.0-only=gpl-3|gpl v3|gplv3\nGPL-3.0-or-later=gplv3+\nISC=isc license|isc license (iscl)\n"
    "LGPL=lgpl\nLGPL-2.0-only=lgplv2\nLGPL-2.0-or-later=lgplv2+\nLGPL-2.1-only=lgpl-2.1|lgplv2.1\n"
    "LGPL-2.1-or-later=lgplv2.1+\nLGPL-3.0-only=lgpl-3|lgplv3\nLGPL-3.0-or-later=lgplv3+\n"
    "MIT=mit license\nMPL-2.0=mpl 2.0|mpl-2\nPSF-2.0=psf|psf license|psfl|python software foundation license\n"
    "Public-Domain=public domain\nSSPL-1.0=sspl|sspl 1.0\nUnlicense=the unlicense|the unlicense (unlicense)\nZlib=zlib"
)
LEGACY_ALIASES = {a: spdx for row in _ALIASES.splitlines() for spdx, v in [row.split("=", 1)] for a in v.split("|")}

_GNU = (
    ("agpl", "affero", "3.0", "3", r"3(?:\.0)?"),
    ("lgpl", "lesser", "3.0", "3", r"3(?:\.0)?"),
    ("lgpl", "lesser", "2.1", r"2\.1", r"2\.1"),
    ("lgpl", "lesser", "2.0", "2", r"2(?:\.0)?"),
    ("gpl", r"general\s+public", "3.0", "3", r"3(?:\.0)?"),
    ("gpl", r"general\s+public", "2.0", "2", r"2(?:\.0)?"),
)
_LEAVES = (
    "\\(gpl\\)$=GPL\n\\(lgpl\\)$=LGPL\n^mit\\s+no\\s+attribution\\b|\\(mit-0\\)$=MIT-0\n^mit\\b=MIT\n"
    "^apache\\b=Apache-2.0\n^bsd\\b=BSD\n^isc\\b=ISC\n^mozilla\\b.*2\\.0=MPL-2.0\n^mozilla\\b.*1\\.1=MPL-1.1\n"
    "^python\\s+software\\s+foundation\\b=PSF-2.0\n^zlib/libpng\\b=Zlib\n^zope\\b=ZPL-2.1\n"
    "^artistic\\b=Artistic-2.0\n^boost\\b.*1\\.0=BSL-1.0\n^eclipse\\b.*2\\.0=EPL-2.0\n^eclipse\\b.*1\\.0=EPL-1.0\n"
    "^common\\s+public\\b=CPL-1.0\n^academic\\s+free\\b=AFL-3.0\n^historical\\s+permission\\b|\\bhpnd\\b=HPND\n"
    "^postgresql\\b=PostgreSQL\n^universal\\s+permissive\\b|\\bupl\\b=UPL-1.0\n^cc0\\s+1\\.0\\b=CC0-1.0\n"
    "^the\\s+unlicense\\b|^unlicense$=Unlicense\n^university\\s+of\\s+illinois/ncsa\\b=NCSA\n^public\\s+domain$=Public-Domain"
)
CLASSIFIER_LEAF_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bsspl\b|\bserver\s+side\s+public\b"), "SSPL-1.0"),
    *(
        (re.compile(rf"\b{f}v{vs}{t}|\b{w}\b.*\bv(?:ersion)?\.?\s*{vs}{ws}"), f"{f.upper()}-{v}-{s}")
        for f, w, v, vs, _ in _GNU
        for t, ws, s in ((r"\+", r"\s+or\s+later\b", "or-later"), (r"\b", r"\b", "only"))
    ),
    *((re.compile(p), s) for row in _LEAVES.splitlines() for p, s in [row.split("=", 1)]),
)
DENIED_ALIAS_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bsspl(?:\b|[-_ ]?1\.0\b)", re.IGNORECASE), "SSPL-1.0"),
    *(
        (re.compile(rf"\b{f}[-_ ]?v?{vr}{t}", re.IGNORECASE), f"{f.upper()}-{v}-{s}")
        for f, _, v, _, vr in _GNU
        for t, s in ((r"\+", "or-later"), (r"\b", "only"))
    ),
)


class ConfigError(ValueError):
    pass


class ParseError(ValueError):
    pass


class LeafNode(NamedTuple):
    license_id: str
    exception_id: str | None = None


class BinNode(NamedTuple):
    op: Literal["AND", "OR"]
    left: ExprNode
    right: ExprNode


ExprNode = LeafNode | BinNode


class AuditResult(NamedTuple):
    name: str
    normalized_name: str
    version: str
    status: Status
    exempt: bool
    license_display: str
    source: str
    detail: str


def sanitize(v: object, limit: int = 200) -> str:
    return "".join(c for c in " ".join(str(v or "").split()) if 32 <= ord(c) < 127).replace("::", ": :")[:limit]


def _norm(name: str) -> str:
    return PEP503_RE.sub("-", name.strip()).lower()


def _canon(tok: str) -> str:
    low = tok.strip().lower()
    return f"{low[:-1]}-or-later" if low.endswith("+") and low[:-1] in FAMILY_BASES else low


def parse_deny_licenses(raw: str) -> frozenset[str]:
    out: set[str] = set()
    for chunk in re.split(r"[,\n\r]+", raw):
        if not (tok := chunk.strip()):
            continue
        if not SPDX_TOKEN_RE.fullmatch(tok):
            raise ConfigError(f"invalid SPDX id (len {len(tok)})")
        out.add(_canon(tok))
    return frozenset(out)


def parse_allow_packages(raw: str) -> frozenset[str]:
    out: set[str] = set()
    for chunk in re.split(r"[,\n\r]+", raw):
        if not (ent := chunk.strip()):
            continue
        is_purl = ent.lower().startswith("pkg:pypi/")
        pkg = ent[9:] if is_purl else ent
        if (is_purl and any(c in pkg for c in "@?#/")) or not PKG_NAME_RE.fullmatch(pkg):
            raise ConfigError(f"invalid allow-packages entry (len {len(ent)})")
        out.add(_norm(pkg))
    return frozenset(out)


def is_denied_license(license_id: str, deny_set: frozenset[str]) -> bool:
    k = _canon(license_id)
    if k in deny_set:
        return True
    if k in UNVERSIONED_FAMILIES and any(d == k or d.startswith(f"{k}-") for d in deny_set):
        return True
    if k in FAMILY_BASES and (f"{k}-only" in deny_set or f"{k}-or-later" in deny_set):
        return True
    return any(
        k.endswith(s) and k[: -len(s)] in FAMILY_BASES and k[: -len(s)] in deny_set for s in ("-only", "-or-later")
    )


def parse_spdx_expression(expr: str) -> ExprNode:
    if not expr or len(expr) > MAX_EXPR_LENGTH:
        raise ParseError("expression empty or too long")
    tokens: list[str] = []
    pos = 0
    while pos < len(expr):
        if expr[pos].isspace():
            pos += 1
            continue
        if not (m := TOKENIZER_RE.match(expr, pos)):
            raise ParseError("unexpected char in SPDX expression")
        tokens.append(m.group(1))
        pos = m.end()
        if len(tokens) > MAX_TOKENS:
            raise ParseError("too many tokens")
    if not tokens:
        raise ParseError("empty SPDX expression")
    idx = 0

    def peek() -> str | None:
        return tokens[idx] if idx < len(tokens) else None

    def take() -> str:
        nonlocal idx
        t = tokens[idx]
        idx += 1
        return t

    def p_or(d: int) -> ExprNode:
        if d > MAX_DEPTH:
            raise ParseError("expression nesting too deep")
        node = p_and(d + 1)
        while (t := peek()) is not None and t.upper() == "OR":
            take()
            node = BinNode("OR", node, p_and(d + 1))
        return node

    def p_and(d: int) -> ExprNode:
        if d > MAX_DEPTH:
            raise ParseError("expression nesting too deep")
        node = p_atom(d + 1)
        while (t := peek()) is not None and t.upper() == "AND":
            take()
            node = BinNode("AND", node, p_atom(d + 1))
        return node

    def p_atom(d: int) -> ExprNode:
        if d > MAX_DEPTH:
            raise ParseError("expression nesting too deep")
        if (t := peek()) is None:
            raise ParseError("unexpected end of SPDX expression")
        if t == "(":
            take()
            node = p_or(d + 1)
            if peek() != ")":
                raise ParseError("missing ')'")
            take()
            return node
        if t == ")" or t.upper() in ("AND", "OR", "WITH"):
            raise ParseError("unexpected operator")
        lic = take()
        exc: str | None = None
        if (n := peek()) is not None and n.upper() == "WITH":
            take()
            et = peek()
            if et is None or et in ("(", ")") or et.upper() in ("AND", "OR", "WITH"):
                raise ParseError("expected exception after WITH")
            exc = take()
        return LeafNode(lic, exc)

    root = p_or(0)
    if idx != len(tokens):
        raise ParseError("trailing tokens")
    return root


def evaluate_ast(node: ExprNode, deny_set: frozenset[str]) -> tuple[Status, list[str], list[str]]:
    if isinstance(node, LeafNode):
        k = _canon(node.license_id)
        disp = f"{node.license_id} WITH {node.exception_id}" if node.exception_id else node.license_id
        if is_denied_license(node.license_id, deny_set):
            return ("DENIED", [disp], [])
        if k not in KNOWN_SPDX or (node.exception_id is not None and node.exception_id.lower() not in KNOWN_EXCEPTIONS):
            return ("UNKNOWN", [], [disp])
        return ("ALLOWED", [], [])
    ls, ld, lu = evaluate_ast(node.left, deny_set)
    rs, rd, ru = evaluate_ast(node.right, deny_set)
    if node.op == "AND":
        if "DENIED" in (ls, rs):
            return ("DENIED", ld + rd, lu + ru)
        return ("UNKNOWN", ld + rd, lu + ru) if "UNKNOWN" in (ls, rs) else ("ALLOWED", [], [])
    if "ALLOWED" in (ls, rs):
        return ("ALLOWED", [], [])
    return ("UNKNOWN", ld + rd, lu + ru) if "UNKNOWN" in (ls, rs) else ("DENIED", ld + rd, lu + ru)


def _and(nodes: list[ExprNode]) -> ExprNode:
    res = nodes[0]
    for n in nodes[1:]:
        res = BinNode("AND", res, n)
    return res


def map_classifier(clf: str) -> str | None:
    if len(clf) > MAX_CLASSIFIER_LEN:
        return None
    parts = [p.strip() for p in clf.split("::")]
    if not parts or parts[0].lower() != "license":
        return None
    if len(parts) == 2 and parts[1].lower() == "public domain":
        return "Public-Domain"
    if len(parts) != 3 or parts[1].lower() != "osi approved":
        return None
    leaf = parts[2].lower()
    if "proprietary" in leaf or "other/" in leaf:
        return None
    return next((spdx for pat, spdx in CLASSIFIER_LEAF_RULES if pat.search(leaf)), None)


def _placeholder(raw: str | None) -> bool:
    return raw is None or not raw.strip() or raw.strip().lower() in ("unknown", "none", "n/a")


def _denied_in_text(raw: str, deny_set: frozenset[str]) -> list[str]:
    low = raw.lower()
    f = [t for t in re.findall(r"[A-Za-z0-9][A-Za-z0-9.-]*\+?", raw) if is_denied_license(t, deny_set)]
    f.extend(s for p, s in DENIED_ALIAS_PATTERNS if p.search(raw) and is_denied_license(s, deny_set))
    f.extend(s for p, s in CLASSIFIER_LEAF_RULES if p.search(low) and is_denied_license(s, deny_set))
    return sorted(set(f))


def _parse_legacy_hdr(raw: str | None) -> tuple[ExprNode | None, str]:
    if raw is None or _placeholder(raw) or len(raw.strip()) > 200:
        return None, ""
    unf = re.sub(r"\r?\n[ \t]+", " ", raw.strip())
    if "\n" in unf or "\r" in unf or len(unf) > 200:
        return None, ""
    if (a := LEGACY_ALIASES.get(unf.lower())) is not None:
        return LeafNode(a), a
    try:
        return parse_spdx_expression(unf), unf
    except ParseError:
        return None, ""


def _detail(st: Status, d: list[str], u: list[str]) -> str:
    if st == "DENIED":
        return f"denied: {', '.join(sorted(set(d)))}"
    if st == "UNKNOWN":
        return f"unrecognized: {', '.join(sorted(set(u)))}" if u else "unrecognized license metadata"
    return "ok"


def evaluate_metadata(
    name: str,
    version: str,
    lic_expr: str | None,
    lic_hdr: str | None,
    classifiers: list[str],
    *,
    deny_set: frozenset[str],
    allow_packages: frozenset[str],
    extra_exprs: list[str] | None = None,
    extra_hdrs: list[str] | None = None,
) -> AuditResult:
    norm = _norm(name)
    exempt = norm in allow_packages

    def res(st: Status, disp: str, src: str, det: str) -> AuditResult:
        return AuditResult(name, norm, version, st, exempt, sanitize(disp, 80), src, det)

    def f_unk(d_ids: list[str], disp: str, src: str, why: str) -> AuditResult:
        return res("DENIED", disp, src, _detail("DENIED", d_ids, [])) if d_ids else res("UNKNOWN", disp, src, why)

    if len(classifiers) > MAX_CLASSIFIERS:
        raise ConfigError(f"{sanitize(name, 80)} has {len(classifiers)} classifiers; limit is {MAX_CLASSIFIERS}")
    lic_clfs: list[str] = []
    for rc in classifiers:
        c = rc.strip()
        if not c.lower().startswith("license ::"):
            continue
        if len(c) > MAX_CLASSIFIER_LEN:
            raise ConfigError(f"{sanitize(name, 80)} License classifier exceeding {MAX_CLASSIFIER_LEN} chars")
        lic_clfs.append(c)

    exprs = ([lic_expr] if lic_expr is not None else []) + list(extra_exprs or ())
    raw_hdrs = [h for h in (lic_hdr, *(extra_hdrs or ())) if h is not None and h.strip()]
    parsed_hdrs: list[tuple[ExprNode, str]] = []
    unp_hdrs: list[str] = []
    unp_denied: list[str] = []
    leg_denied: list[str] = []
    for h in (x for x in raw_hdrs if not _placeholder(x)):
        node, lbl = _parse_legacy_hdr(h)
        if node is not None:
            parsed_hdrs.append((node, lbl))
            st, d_ids, _ = evaluate_ast(node, deny_set)
            if st == "DENIED":
                leg_denied.extend(d_ids)
        else:
            unp_hdrs.append(h)
            found = _denied_in_text(h, deny_set)
            unp_denied.extend(found)
            leg_denied.extend(found)

    spec_clfs = [c for c in lic_clfs if c.lower() != "license :: osi approved"]
    cls_nodes: list[ExprNode] = []
    cls_labels: list[str] = []
    cls_unmapped: list[str] = []
    for c in spec_clfs if (spec_clfs or exprs) else lic_clfs:
        if (m := map_classifier(c)) is None:
            cls_unmapped.append(c)
            cls_nodes.append(LeafNode("UNMAPPED-CLASSIFIER"))
        else:
            cls_labels.append(m)
            cls_nodes.append(LeafNode(m))
            st, d_ids, _ = evaluate_ast(LeafNode(m), deny_set)
            if st == "DENIED":
                leg_denied.extend(d_ids)

    if exprs:
        le, le_leg = "License-Expression", "License-Expression+Legacy"
        if len(exprs) > 1:
            d_any = list(leg_denied)
            for rexp in exprs:
                try:
                    st, d_ids, _ = evaluate_ast(parse_spdx_expression(rexp.strip()), deny_set)
                    if st == "DENIED":
                        d_any.extend(d_ids)
                except ParseError:
                    d_any.extend(_denied_in_text(rexp, deny_set))
            return f_unk(d_any, "; ".join(exprs), le, "duplicate License-Expression headers")
        et = exprs[0].strip()
        if not et:
            return f_unk(leg_denied, "UNKNOWN", le_leg if leg_denied else le, "empty License-Expression")
        try:
            ast = parse_spdx_expression(et)
        except ParseError as err:
            d_err = sorted(set(leg_denied + _denied_in_text(et, deny_set)))
            return f_unk(d_err, et, le_leg if leg_denied else le, str(err))
        if len(raw_hdrs) > 1:
            est, ed, _ = evaluate_ast(ast, deny_set)
            all_d = list(leg_denied) + (ed if est == "DENIED" else [])
            return f_unk(all_d, f"{et}; {'; '.join(raw_hdrs)}", f"{le}+License", "duplicate License headers")
        nodes: list[ExprNode] = [ast]
        srcs, disps = [le], [et]
        if parsed_hdrs:
            en, el = parsed_hdrs[0]
            nodes.append(en)
            srcs.append("License")
            if el.lower() != et.lower():
                disps.append(f"license={el}")
        elif unp_hdrs:
            srcs.append("License")
            if unp_denied:
                nodes.extend(LeafNode(d) for d in sorted(set(unp_denied)))
                disps.append(f"license={sanitize(unp_hdrs[0], 40)}")
            else:
                nodes.append(LeafNode("UNPARSEABLE-LEGACY-LICENSE"))
                disps.append("license=unparseable")
        if cls_nodes:
            nodes.append(_and(cls_nodes))
            srcs.append("Classifier")
            disps.append(f"classifiers={', '.join(cls_labels) if cls_labels and not cls_unmapped else 'unmapped'}")
        st, d_ids, u_ids = evaluate_ast(_and(nodes), deny_set)
        return res(st, "; ".join(disps), "+".join(srcs), _detail(st, d_ids, u_ids))

    if len(raw_hdrs) > 1:
        return f_unk(leg_denied, "; ".join(raw_hdrs), "License", "duplicate License headers")
    if unp_denied:
        src = "License+Classifier" if cls_nodes else "License"
        return res("DENIED", unp_hdrs[0], src, _detail("DENIED", unp_denied, []))
    hdr_node: ExprNode | None = parsed_hdrs[0][0] if parsed_hdrs else None
    hdr_lbl = parsed_hdrs[0][1] if parsed_hdrs else ""
    if hdr_node is not None and cls_nodes and not cls_unmapped:
        hst, hd, _ = evaluate_ast(hdr_node, deny_set)
        if hst == "UNKNOWN" and not hd:
            hdr_node, hdr_lbl = None, ""
    if hdr_node is not None and cls_nodes:
        st, d_ids, u_ids = evaluate_ast(BinNode("AND", hdr_node, _and(cls_nodes)), deny_set)
        cd = ", ".join(cls_labels) if cls_labels else "unmapped"
        return res(st, f"{hdr_lbl}; classifiers={cd}", "License+Classifier", _detail(st, d_ids, u_ids))
    if cls_nodes:
        st, d_ids, u_ids = evaluate_ast(_and(cls_nodes), deny_set)
        cd = ", ".join(cls_labels) if cls_labels and not cls_unmapped else "unmapped classifier"
        return res(st, cd, "Classifier", _detail(st, d_ids, u_ids))
    if hdr_node is not None:
        st, d_ids, u_ids = evaluate_ast(hdr_node, deny_set)
        return res(st, hdr_lbl, "License", _detail(st, d_ids, u_ids))
    return res("UNKNOWN", "UNKNOWN", "none", "no recognized license metadata")


def _read_bounded(p: Path, lbl: str) -> bytes:
    if p.is_symlink():
        raise OSError(f"symlinked metadata in {lbl}")
    fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_METADATA_BYTES:
            raise OSError(f"non-regular or oversized metadata in {lbl}")
        raw = fh.read(MAX_METADATA_BYTES + 1)
    if len(raw) > MAX_METADATA_BYTES:
        raise OSError(f"oversized metadata in {lbl}")
    return raw


def audit_site_packages(site: Path, *, deny_set: frozenset[str], allow_packages: frozenset[str]) -> list[AuditResult]:
    if site.is_symlink():
        raise ConfigError("site-packages must not be a symlink")
    try:
        if not stat.S_ISDIR(os.lstat(site).st_mode):
            raise ConfigError("site-packages is not a directory")
    except OSError as err:
        raise ConfigError(f"cannot inspect site-packages: {err}") from err
    entries: list[Path] = []
    with os.scandir(site) as it:
        for e in it:
            if not e.name.endswith((".dist-info", ".egg-info")):
                continue
            if e.is_symlink():
                raise ConfigError(f"symlinked metadata: {sanitize(e.name)}")
            entries.append(Path(e.path))
            if len(entries) > MAX_DISTRIBUTIONS:
                raise ConfigError(f"more than {MAX_DISTRIBUTIONS} distributions")
    entries.sort(key=lambda p: p.name.lower())
    parser = email.parser.Parser()
    out: list[AuditResult] = []
    for ep in entries:
        if ep.is_symlink():
            raise OSError(f"symlinked metadata: {ep.name}")
        mode = os.lstat(ep).st_mode
        if ep.name.endswith(".dist-info"):
            if not stat.S_ISDIR(mode):
                raise OSError(f"non-dir dist-info: {ep.name}")
            raw = _read_bounded(ep / "METADATA", ep.name)
        elif stat.S_ISDIR(mode):
            raw = _read_bounded(ep / "PKG-INFO", ep.name)
        elif stat.S_ISREG(mode):
            raw = _read_bounded(ep, ep.name)
        else:
            raise OSError(f"non-regular egg-info: {ep.name}")
        try:
            meta = parser.parsestr(raw.decode("utf-8"))
        except UnicodeDecodeError as err:
            raise ConfigError(f"non-UTF-8 metadata in {sanitize(ep.name)}") from err
        names = [str(v).strip() for v in (meta.get_all("Name") or ()) if str(v).strip()]
        if len(names) != 1:
            raise ConfigError(f"{sanitize(ep.name)} must declare one Name")
        ex = [str(v) for v in (meta.get_all("License-Expression") or ())]
        lh = [str(v) for v in (meta.get_all("License") or ())]
        out.append(
            evaluate_metadata(
                names[0],
                str(meta.get("Version") or "").strip(),
                ex[0] if ex else None,
                lh[0] if lh else None,
                [str(v) for v in (meta.get_all("Classifier") or ())],
                deny_set=deny_set,
                allow_packages=allow_packages,
                extra_exprs=ex[1:] or None,
                extra_hdrs=lh[1:] or None,
            )
        )
    out.sort(key=lambda r: (r.normalized_name, r.version))
    return out


def _cell(v: object, lim: int = 80) -> str:
    c = sanitize(v, lim).replace("\\", "/").replace("|", "/").replace("`", "'")
    return f"`{c}`" if c else "-"


def write_step_summary(results: list[AuditResult], *, fail_on_unknown: bool, failed: bool) -> None:
    if not (raw := os.environ.get("GITHUB_STEP_SUMMARY", "").strip()):
        return
    sp = Path(raw)
    if sp.is_symlink():
        raise OSError("symlinked GITHUB_STEP_SUMMARY")
    denied = [r for r in results if r.status == "DENIED" and not r.exempt]
    unknown = [r for r in results if r.status == "UNKNOWN" and not r.exempt]
    exempt = [r for r in results if r.exempt]
    lines = [
        f"### License audit ({'failed' if failed else 'passed'})",
        "",
        f"- Distributions audited: `{len(results)}`",
        f"- Denied: `{len(denied)}`",
        f"- Unknown: `{len(unknown)}` (`fail-on-unknown`: `{str(fail_on_unknown).lower()}`)",
        f"- Exempt: `{len(exempt)}`",
    ]
    flagged = denied + unknown + exempt
    if flagged:
        lines.extend(["", "| Package | Version | Outcome | License | Source |", "|---|---|---|---|---|"])
        for it in flagged[:MAX_SUMMARY_ROWS]:
            oc = f"EXEMPT ({it.status})" if it.exempt else it.status
            cells = (
                _cell(it.name),
                _cell(it.version, 40),
                _cell(oc, 40),
                _cell(it.license_display),
                _cell(it.source, 30),
            )
            lines.append("| " + " | ".join(cells) + " |")
        if len(flagged) > MAX_SUMMARY_ROWS:
            lines.append(f"\n... and {len(flagged) - MAX_SUMMARY_ROWS} more.")
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(sp, flags, 0o600), "a", encoding="utf-8") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise OSError("non-regular GITHUB_STEP_SUMMARY")
        fh.write("\n".join(lines) + "\n")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Audit Python dependency licenses.")
    for opt, env_k, dflt in (
        ("--site-packages", "LICENSE_SITE_PACKAGES", ""),
        ("--deny-licenses", "DENY_LICENSES", DEFAULT_DENY_LICENSES),
        ("--allow-packages", "ALLOW_PACKAGES", ""),
        ("--fail-on-unknown", "FAIL_ON_UNKNOWN", "true"),
    ):
        ap.add_argument(opt, default=os.environ.get(env_k, dflt))
    args = ap.parse_args(argv)
    try:
        if not args.site_packages.strip():
            raise ConfigError("LICENSE_SITE_PACKAGES is required")
        if args.fail_on_unknown not in ("true", "false"):
            raise ConfigError(f"fail-on-unknown must be 'true' or 'false' (len {len(args.fail_on_unknown)})")
        fail_unk = args.fail_on_unknown == "true"
        results = audit_site_packages(
            Path(args.site_packages),
            deny_set=parse_deny_licenses(args.deny_licenses),
            allow_packages=parse_allow_packages(args.allow_packages),
        )
    except (ConfigError, OSError) as err:
        print(f"::error title=license-audit::{sanitize(err, 300)}")
        return 1
    if not results:
        print("::error title=license-audit::no installed distributions found to audit; failing closed")
        return 1
    denied = [r for r in results if r.status == "DENIED" and not r.exempt]
    unknown = [r for r in results if r.status == "UNKNOWN" and not r.exempt]
    exempt = [r for r in results if r.exempt]
    for it in results:
        lbl = f"EXEMPT({it.status})" if it.exempt else it.status
        pkg = f"{sanitize(it.name, 80)}=={sanitize(it.version, 40)}"
        print(f"{lbl:16s} {pkg} [{sanitize(it.license_display, 80)}] ({sanitize(it.source, 30)})")
        if not it.exempt and it.status == "DENIED":
            print(f"::error title=license-audit::{pkg} denied ({sanitize(it.detail, 120)})")
        elif not it.exempt and it.status == "UNKNOWN":
            lvl = "error" if fail_unk else "warning"
            print(f"::{lvl} title=license-audit::{pkg} unknown ({sanitize(it.detail, 120)})")
    failed = bool(denied) or (fail_unk and bool(unknown))
    try:
        write_step_summary(results, fail_on_unknown=fail_unk, failed=failed)
    except OSError as err:
        print(f"::error title=license-audit::{sanitize(err, 300)}")
        return 1
    if failed:
        print(f"::error title=license-audit::failed: {len(denied)} denied, {len(unknown)} unknown / {len(results)}")
        return 1
    print(f"::notice title=license-audit::passed: {len(results)} audited, {len(exempt)} exempt, {len(unknown)} unknown")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
