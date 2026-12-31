#!/usr/bin/env python3
"""Check that a pull request links a tracked issue from environment variables.

Pull request metadata (title, body, number, author, author type, repository) is
read from environment variables so untrusted event data never becomes shell
source.  Accepted links (in title or body, outside HTML comments, fenced code
blocks, and inline code spans):

- GitHub closing or reference keywords (`Closes`, `Fixes`, `Resolves`, `Refs`,
  `References`, `Part of`, and standard GitHub tenses) followed by `#N`,
  `owner/repo#N`, or `https://github.com/owner/repo/issues/N`.
- Jira issue keys (`KEY-N`, uppercase project prefix and positive integer) when
  `ALLOW_JIRA` is `true` (default).

Self-references to the pull request itself (`#<PR_NUMBER>` in the same
repository) are ignored.  `EXEMPT_AUTHORS` applies only when GitHub reports
`PR_AUTHOR_TYPE=Bot`; human logins never bypass the check.  `EXEMPT_REPOS`
exempts exact `owner/repo` matches.

Exit codes:
- 0: valid issue link found, or repository/bot author is exempt.
- 1: no valid issue link found.
- 2: invalid configuration, malformed event metadata, or oversized input.
"""

from __future__ import annotations

import os
import re
import sys
from collections import defaultdict, deque
from collections.abc import Mapping

MAX_TITLE_CHARS = 1024
MAX_BODY_CHARS = 131_072
MAX_CONFIG_CHARS = 4096
MAX_CONFIG_ITEMS = 100
MAX_REPO_CHARS = 200
MAX_AUTHOR_CHARS = 256
MAX_NUMBER_DIGITS = 20

_OWNER = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?"
_REPO_NAME = r"[A-Za-z0-9._-]{1,100}"
_KEYWORD = r"\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?|refs?|references?|part[ \t]+of)\b:?[ \t]+"
_LINK_BOUNDARY = r"(?=$|[ \t\r\n,;:\)\]\}>\"'!]|\.(?:$|[ \t\r\n,;:\)\]\}>\"'!]))"

PR_NUMBER_RE = re.compile(rf"^[1-9][0-9]{{0,{MAX_NUMBER_DIGITS - 1}}}$", re.ASCII)
REPO_RE = re.compile(rf"^{_OWNER}/{_REPO_NAME}$", re.ASCII)
AUTHOR_RE = re.compile(rf"^{_OWNER}(?:\[bot\])?$", re.ASCII)

GITHUB_SHORTHAND_RE = re.compile(
    _KEYWORD
    + rf"(?:(?P<repo>{_OWNER}/{_REPO_NAME}))?#(?P<num>[1-9][0-9]{{0,{MAX_NUMBER_DIGITS - 1}}})"
    + _LINK_BOUNDARY,
    re.IGNORECASE | re.ASCII,
)
GITHUB_URL_RE = re.compile(
    _KEYWORD
    + rf"https://github\.com/(?P<repo>{_OWNER}/{_REPO_NAME})/issues/(?P<num>[1-9][0-9]{{0,{MAX_NUMBER_DIGITS - 1}}})"
    + r"(?:#[A-Za-z0-9_-]{1,64})?"
    + _LINK_BOUNDARY,
    re.IGNORECASE | re.ASCII,
)
JIRA_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9_/-])(?P<prefix>[A-Z][A-Z0-9]{1,9})-(?P<num>[1-9][0-9]{0,9})(?![A-Za-z0-9_-])",
    re.ASCII,
)

# Common uppercase technical standard identifiers that share the `KEY-N` shape
# but are never Jira project issue keys.
NON_JIRA_PREFIXES = frozenset(
    {
        "AES",
        "ANSI",
        "ASCII",
        "BASE",
        "CVE",
        "CVSS",
        "CWE",
        "FIPS",
        "HTTP",
        "HTTPS",
        "IEEE",
        "ISO",
        "MD",
        "NIST",
        "PEP",
        "RFC",
        "RSA",
        "SHA",
        "SSL",
        "TLS",
        "UTF",
        "WCAG",
    }
)

_LIST_MARKER_RE = re.compile(r"(?:[-*+]|[0-9]{1,9}[.)])[ \t]+", re.ASCII)
_FENCE_OPEN_REST_RE = re.compile(r"^[ ]{0,3}(?P<fence>`{3,}|~{3,})(?P<info>.*)$", re.ASCII)
_FENCE_CLOSE_REST_RE = re.compile(r"^[ ]{0,3}(?P<fence>`{3,}|~{3,})[ \t]*$", re.ASCII)

_STRIP_CONTROL_CHARS = frozenset(
    {
        *(chr(c) for c in range(0x00, 0x20) if c not in (0x0A, 0x0D)),
        "\x7f",
        "\u0085",
        "\u061c",
        "\u200e",
        "\u200f",
        "\u2028",
        "\u2029",
        *(chr(c) for c in range(0x202A, 0x202F)),
        *(chr(c) for c in range(0x2066, 0x206A)),
    }
)


class ConfigError(ValueError):
    """Invalid workflow configuration, malformed event metadata, or oversized input."""


def workflow_escape(value: str) -> str:
    """Neutralize control/bidi characters and keep data inside one GitHub workflow-command line."""
    cleaned = "".join(" " if ch in _STRIP_CONTROL_CHARS else ch for ch in value)
    return cleaned.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def annotation(level: str, message: str) -> None:
    """Emit one GitHub Actions workflow command annotation."""
    if level not in ("notice", "warning", "error"):
        raise ValueError(f"unsupported annotation level: {level!r}")
    print(f"::{level} title=Require linked issue::{workflow_escape(message)}")


def _valid_repo_name(repo: str) -> bool:
    if len(repo) > MAX_REPO_CHARS or not REPO_RE.fullmatch(repo):
        return False
    _, name = repo.split("/", 1)
    return name not in (".", "..")


def parse_pr_number(raw: str | None) -> int:
    if raw is None or "\x00" in raw or not PR_NUMBER_RE.fullmatch(raw):
        raise ConfigError("PR_NUMBER must be a positive integer")
    return int(raw)


def parse_pr_repo(raw: str | None) -> str:
    if raw is None or "\x00" in raw or not _valid_repo_name(raw):
        raise ConfigError("PR_REPO must be a valid owner/repo")
    return raw


def author_key(login: str) -> str:
    """Normalize a GitHub login for comparison (lowercase, without trailing `[bot]`)."""
    return login.lower().removesuffix("[bot]")


def parse_exempt_authors(raw: str) -> frozenset[str]:
    if "\x00" in raw or len(raw) > MAX_CONFIG_CHARS:
        raise ConfigError(f"exempt-authors must be at most {MAX_CONFIG_CHARS} characters with no NUL bytes")
    items = [entry.strip() for entry in raw.split(",") if entry.strip()]
    if len(items) > MAX_CONFIG_ITEMS:
        raise ConfigError(f"exempt-authors must list at most {MAX_CONFIG_ITEMS} entries")
    normalized: set[str] = set()
    for entry in items:
        if not AUTHOR_RE.fullmatch(entry):
            raise ConfigError("exempt-authors contains an invalid GitHub bot login")
        normalized.add(author_key(entry))
    return frozenset(normalized)


def parse_exempt_repos(raw: str) -> frozenset[str]:
    if "\x00" in raw or len(raw) > MAX_CONFIG_CHARS:
        raise ConfigError(f"exempt-repos must be at most {MAX_CONFIG_CHARS} characters with no NUL bytes")
    items = [entry.strip() for entry in raw.split(",") if entry.strip()]
    if len(items) > MAX_CONFIG_ITEMS:
        raise ConfigError(f"exempt-repos must list at most {MAX_CONFIG_ITEMS} entries")
    normalized: set[str] = set()
    for entry in items:
        if not _valid_repo_name(entry):
            raise ConfigError("exempt-repos contains an invalid owner/repo entry")
        normalized.add(entry.lower())
    return frozenset(normalized)


def parse_bool(name: str, raw: str | None, *, default: bool) -> bool:
    if raw is None:
        return default
    if "\x00" in raw or len(raw) > 16:
        raise ConfigError(f"{name} must be 'true' or 'false'")
    norm = raw.strip().lower()
    if norm == "true":
        return True
    if norm == "false":
        return False
    raise ConfigError(f"{name} must be 'true' or 'false'")


def _strip_container_prefix(
    line: str,
    *,
    allow_list: bool,
    lead_indent: int = 0,
    post_indent: int = 0,
) -> tuple[int, int, int, str]:
    """Strip CommonMark blockquote (`>`) and optional list markers in strict O(L) time.

    Returns `(quote_depth, first_quote_indent, post_quote_indent, remainder)`.
    """
    depth = 0
    first_quote_indent = 0
    post_quote_indent = 0
    idx = 0
    n = len(line)
    if not allow_list and lead_indent > 0:
        consumed = 0
        while idx < n and consumed < lead_indent and line[idx] == " ":
            idx += 1
            consumed += 1
    while idx < n:
        spaces = 0
        while idx + spaces < n and line[idx + spaces] == " " and spaces < 3:
            spaces += 1
        if idx + spaces < n and line[idx + spaces] == ">":
            if depth == 0:
                first_quote_indent = idx
            depth += 1
            post_quote_indent = 0
            idx += spaces + 1
            if idx < n and line[idx] == " ":
                idx += 1
            continue
        if allow_list and idx + spaces < n:
            marker = _LIST_MARKER_RE.match(line, idx + spaces)
            if marker is not None:
                post_quote_indent += marker.end() - idx
                idx = marker.end()
                continue
        break
    if not allow_list and post_indent > 0:
        consumed = 0
        while idx < n and consumed < post_indent and line[idx] == " ":
            idx += 1
            consumed += 1
    return depth, first_quote_indent, post_quote_indent, line[idx:]


def _is_fence_opener(line: str) -> tuple[int, int, int, str, int] | None:
    depth, lead_indent, post_indent, rest = _strip_container_prefix(line, allow_list=True)
    match = _FENCE_OPEN_REST_RE.match(rest)
    if match is None:
        return None
    fence = match.group("fence")
    info = match.group("info")
    if fence[0] == "`" and "`" in info:
        return None
    return depth, lead_indent, post_indent, fence[0], len(fence)


def _is_fence_closer(
    line: str,
    quote_depth: int,
    lead_indent: int,
    post_indent: int,
    fence_char: str,
    fence_len: int,
) -> bool:
    depth, _first_indent, _post, rest = _strip_container_prefix(
        line,
        allow_list=False,
        lead_indent=lead_indent,
        post_indent=post_indent,
    )
    if depth != quote_depth:
        return False
    match = _FENCE_CLOSE_REST_RE.match(rest)
    if match is None:
        return False
    fence = match.group("fence")
    return fence[0] == fence_char and len(fence) >= fence_len


def _compute_paragraph_ends(text: str) -> list[int]:
    """Map each line start index (via parallel arrays) or character offset to paragraph end.

    Paragraphs end at blank lines or fenced code block openers so an unmatched
    inline backtick cannot skip over a fenced code block boundary.
    """
    n = len(text)
    if n == 0:
        return []
    line_spans: list[tuple[int, int, bool]] = []
    pos = 0
    while pos < n:
        nl = text.find("\n", pos)
        line_end = n if nl == -1 else nl
        line = text[pos:line_end]
        is_break = (line.strip(" \t") == "") or (_is_fence_opener(line) is not None)
        next_pos = n if nl == -1 else nl + 1
        line_spans.append((pos, next_pos, is_break))
        pos = next_pos

    line_para_end = [n] * len(line_spans)
    current_end = n
    for idx in range(len(line_spans) - 1, -1, -1):
        start, _next_pos, is_break = line_spans[idx]
        if is_break:
            line_para_end[idx] = start
            current_end = start
        else:
            line_para_end[idx] = current_end
    return [line_para_end[idx] for idx, (start, next_pos, _) in enumerate(line_spans) for _ in range(start, next_pos)]


def strip_non_prose(raw: str) -> str:
    """Remove fenced code blocks, HTML comments, and inline code spans in O(N) time.

    Each removed span is replaced with a newline so surrounding tokens can never
    concatenate into a synthetic keyword or issue reference.
    """
    text = raw.replace("\r\n", "\n").replace("\r", "\n")
    n = len(text)
    if n == 0:
        return ""

    para_end = _compute_paragraph_ends(text)
    backtick_runs: dict[int, deque[int]] = defaultdict(deque)
    scan = 0
    while scan < n:
        if text[scan] == "`":
            end = scan + 1
            while end < n and text[end] == "`":
                end += 1
            backtick_runs[end - scan].append(scan)
            scan = end
        else:
            scan += 1

    out: list[str] = []
    i = 0
    at_line_start = True
    while i < n:
        if at_line_start:
            nl = text.find("\n", i)
            line_end = n if nl == -1 else nl
            opener = _is_fence_opener(text[i:line_end])
            if opener is not None:
                quote_depth, lead_indent, post_indent, fence_char, fence_len = opener
                i = n if nl == -1 else nl + 1
                while i < n:
                    next_nl = text.find("\n", i)
                    close_end = n if next_nl == -1 else next_nl
                    candidate_line = text[i:close_end]
                    if quote_depth > 0:
                        cand_depth, _, _, _ = _strip_container_prefix(
                            candidate_line,
                            allow_list=False,
                            lead_indent=lead_indent,
                        )
                        if cand_depth < quote_depth:
                            break
                    is_close = _is_fence_closer(
                        candidate_line,
                        quote_depth,
                        lead_indent,
                        post_indent,
                        fence_char,
                        fence_len,
                    )
                    i = n if next_nl == -1 else next_nl + 1
                    if is_close:
                        break
                out.append("\n")
                at_line_start = True
                continue

        if text.startswith("<!--", i):
            close = text.find("-->", i + 4)
            i = n if close == -1 else close + 3
            out.append("\n")
            at_line_start = False
            continue

        if text[i] == "`":
            run_end = i + 1
            while run_end < n and text[run_end] == "`":
                run_end += 1
            run_len = run_end - i
            candidates = backtick_runs[run_len]
            while candidates and candidates[0] < run_end:
                candidates.popleft()
            limit = para_end[i]
            if candidates and candidates[0] < limit:
                close_pos = candidates.popleft()
                i = close_pos + run_len
                out.append("\n")
            else:
                out.append(text[i:run_end])
                i = run_end
            at_line_start = False
            continue

        ch = text[i]
        out.append(ch)
        at_line_start = ch == "\n"
        i += 1

    return "".join(out)


def find_linked_issue(text: str, repo: str, pr_number: int, *, allow_jira: bool) -> tuple[str | None, bool]:
    """Return `(matched_reference, saw_self_reference)` for prose text."""
    repo_lower = repo.lower()
    saw_self_ref = False

    for match in GITHUB_SHORTHAND_RE.finditer(text):
        target_repo = match.group("repo")
        if target_repo is not None and not _valid_repo_name(target_repo):
            continue
        target_num = int(match.group("num"))
        if target_num == pr_number and (target_repo is None or target_repo.lower() == repo_lower):
            saw_self_ref = True
            continue
        label = f"{target_repo}#{target_num}" if target_repo is not None else f"#{target_num}"
        return label, saw_self_ref

    for match in GITHUB_URL_RE.finditer(text):
        target_repo = match.group("repo")
        if not _valid_repo_name(target_repo):
            continue
        target_num = int(match.group("num"))
        if target_num == pr_number and target_repo.lower() == repo_lower:
            saw_self_ref = True
            continue
        return f"{target_repo}#{target_num}", saw_self_ref

    if allow_jira:
        for match in JIRA_KEY_RE.finditer(text):
            prefix = match.group("prefix")
            if prefix in NON_JIRA_PREFIXES:
                continue
            return f"{prefix}-{match.group('num')}", saw_self_ref

    return None, saw_self_ref


def evaluate_pull_request(env: Mapping[str, str]) -> tuple[int, str, str]:
    """Validate configuration and check whether a pull request links an issue."""
    try:
        pr_repo = parse_pr_repo(env.get("PR_REPO"))
        pr_number = parse_pr_number(env.get("PR_NUMBER"))
        exempt_authors = parse_exempt_authors(env.get("EXEMPT_AUTHORS", ""))
        exempt_repos = parse_exempt_repos(env.get("EXEMPT_REPOS", ""))
        allow_jira = parse_bool("allow-jira", env.get("ALLOW_JIRA"), default=True)

        author = env.get("PR_AUTHOR", "")
        author_type = env.get("PR_AUTHOR_TYPE", "")
        if "\x00" in author or len(author) > MAX_AUTHOR_CHARS:
            raise ConfigError(f"PR_AUTHOR must be at most {MAX_AUTHOR_CHARS} characters with no NUL bytes")
        if "\x00" in author_type or len(author_type) > 64:
            raise ConfigError("PR_AUTHOR_TYPE is malformed")

        title = env.get("PR_TITLE", "")
        body = env.get("PR_BODY", "")
        if "\x00" in title or len(title) > MAX_TITLE_CHARS:
            raise ConfigError(f"PR_TITLE must be at most {MAX_TITLE_CHARS} characters with no NUL bytes")
        if "\x00" in body or len(body) > MAX_BODY_CHARS:
            raise ConfigError(f"PR_BODY must be at most {MAX_BODY_CHARS} characters with no NUL bytes")
    except ConfigError as exc:
        return 2, "error", f"rule=valid configuration; fix={exc}"

    if pr_repo.lower() in exempt_repos:
        return 0, "notice", f"pr={pr_repo}#{pr_number}; rule=exempt repository; fix=none"

    if author_type == "Bot" and author and AUTHOR_RE.fullmatch(author) and author_key(author) in exempt_authors:
        return 0, "notice", f"pr={pr_repo}#{pr_number}; rule=exempt bot author ({author}); fix=none"

    matched_title, self_title = find_linked_issue(strip_non_prose(title), pr_repo, pr_number, allow_jira=allow_jira)
    if matched_title is not None:
        return 0, "notice", f"pr={pr_repo}#{pr_number}; rule=linked issue found; match={matched_title}; fix=none"

    matched_body, self_body = find_linked_issue(strip_non_prose(body), pr_repo, pr_number, allow_jira=allow_jira)
    if matched_body is not None:
        return 0, "notice", f"pr={pr_repo}#{pr_number}; rule=linked issue found; match={matched_body}; fix=none"

    saw_self_ref = self_title or self_body
    forms = "Closes #N, Fixes #N, Resolves #N, Refs #N, Part of #N, owner/repo#N, or a GitHub issue URL"
    if allow_jira:
        forms += ", or a Jira key (KEY-N)"
    detail = "only self-reference found (ignored)" if saw_self_ref else "no linked issue found in title or body"
    return (
        1,
        "error",
        f"pr={pr_repo}#{pr_number}; rule=pull request must link an issue ({detail}); "
        f"fix=add {forms} outside code blocks and HTML comments",
    )


def main() -> int:
    code, level, message = evaluate_pull_request(os.environ)
    annotation(level, message)
    return code


if __name__ == "__main__":
    sys.exit(main())
