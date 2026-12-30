#!/usr/bin/env python3
"""Generate the GitHub wiki from docs/wiki/.

The wiki is not a second place to write. The pages are the Markdown under
`docs/wiki/`, rewritten for a flat namespace, and `.github/workflows/wiki.yml`
replaces the wiki's contents with this output on every push to main, so a page
edited in the wiki UI is overwritten and a page typed there cannot drift.

What is written into the directory named by `--out`:

* one wiki page per `docs/wiki/*.md`, under the same name (`Home.md` is the
  home page, `_Sidebar.md` the sidebar). A page's name is its file name, so
  `Doppler-and-OIDC.md` is the wiki page `Doppler-and-OIDC`.
* `_Footer.md`, naming the source commit given with `--commit`. Never a clock
  or a hostname: the output is a function of the tree and the commit.

Three things are generated rather than typed:

* **Input tables.** A page named `Workflow-<name>.md` is about
  `.github/workflows/<name>.yml`. Where it holds the line `<!-- inputs -->`,
  the generator writes that workflow's `workflow_call` inputs, secrets and
  outputs (name, type, default, whether required, description) read from the
  YAML, so the table cannot say what the workflow does not. A workflow page
  with no marker is an error, and so is a marker on any other page.
* **Links.** A relative link to another page of `docs/wiki/` becomes that
  page's wiki name (no extension, anchor kept). A relative link to anything
  else in the repository (a workflow file, BASELINE.md) becomes a link to the
  file on GitHub `main`. A link to something that does not exist is an error.

* **Release facts.** A hand page never types a version, a pin or a date that
  changes at every release. It writes a placeholder and the generator fills it
  from git: `{{latest_release}}` (the newest `vX.Y.Z` tag reachable from HEAD),
  `{{latest_pin}}` (that tag's commit SHA, peeled from the tag object),
  `{{latest_release_date}}` (that commit's date, `YYYY-MM-DD`), and
  `{{unreleased}}` (one bullet per first-parent merge in `<tag>..HEAD`, with
  its pull request number). Needs the tags: a shallow clone without them is an
  error that says how to fetch them. A historical mention ("since v1.10.0")
  stays literal.

Needs no network.

Usage:
    scripts/gen_wiki.py --out DIR [--commit SHA]     # write the wiki tree
    scripts/gen_wiki.py --check [--out DIR]          # validate wiki and README drift; compare DIR if it exists
"""

from __future__ import annotations

import argparse
import os
import posixpath
import re
import stat
import subprocess
import sys
import textwrap
from collections.abc import Hashable
from pathlib import Path
from typing import Any

import yaml

try:
    from yaml import CSafeLoader as _BaseSafeLoader
except ImportError:
    from yaml import SafeLoader as _BaseSafeLoader

REPO_ROOT = Path(__file__).resolve().parent.parent
SOURCE = REPO_ROOT / "docs" / "wiki"
WORKFLOWS = REPO_ROOT / ".github" / "workflows"
ACTIONS = REPO_ROOT / ".github" / "actions"
README = REPO_ROOT / "README.md"
REPO_URL = "https://github.com/ChiefGyk3D/git-your-ship-together"
REF = "main"

WORKFLOW_EXTENSIONS = frozenset({".yml", ".yaml"})
ACTION_FILENAMES = frozenset({"action.yml", "action.yaml"})
MAX_FILE_BYTES = 2_000_000
MAX_YAML_DEPTH = 64

MARKER = "<!-- inputs -->"
PAGE_PREFIX = "Workflow-"
RESERVED = {"_footer"}

FENCE = re.compile(r"^\s*(```|~~~)")
FENCE_OPEN = re.compile(r"^\s*(`{3,}|~{3,})[ \t]*([^\s`~]*)(.*)$")
FENCE_CLOSE = re.compile(r"^\s*(`{3,}|~{3,})\s*$")
INLINE = re.compile(r"(\]\()([^)\s]+)((?:\s+\"[^\"]*\")?\))")
REFDEF = re.compile(r"^(\s{0,3}\[[^\]]+\]:\s*)(\S+)(.*)$")
EXTERNAL = re.compile(r"^(?:[a-z][a-z0-9+.-]*:|//|#|/|<)", re.IGNORECASE)
COUNT_HEADING_RE = re.compile(r"^[A-Za-z0-9 -]+\s+reusable workflows?\s+and\s+[A-Za-z0-9 -]+\s+composite actions?:\s*$")
TABLE_SEP_RE = re.compile(r"^\|(?:\s*:?-{3,}:?\s*\|)+\s*$")
BACKTICK_RE = re.compile(r"`([^`]+)`")
GYST_WORKFLOW_USES_RE = re.compile(
    r"^(?:(?i:ChiefGyk3D/git-your-ship-together)|\.)/\.github/workflows/([^\s@]+)(?:@[^\s#]+)?$"
)
GYST_ACTION_USES_RE = re.compile(
    r"^(?:(?i:ChiefGyk3D/git-your-ship-together)|\.)/\.github/actions/([^\s@]+)(?:@[^\s#]+)?$"
)
GYST_REPO_PREFIX_RE = re.compile(r"^(?:(?i:ChiefGyk3D/git-your-ship-together/)|\./\.github/)")

_ONES = (
    "zero",
    "one",
    "two",
    "three",
    "four",
    "five",
    "six",
    "seven",
    "eight",
    "nine",
    "ten",
    "eleven",
    "twelve",
    "thirteen",
    "fourteen",
    "fifteen",
    "sixteen",
    "seventeen",
    "eighteen",
    "nineteen",
)
_TENS = (
    "",
    "",
    "twenty",
    "thirty",
    "forty",
    "fifty",
    "sixty",
    "seventy",
    "eighty",
    "ninety",
)


class WikiError(Exception):
    """A tree the wiki cannot be generated from."""


class _StrictSafeConstructor(yaml.constructor.SafeConstructor):
    """SafeConstructor that rejects merge keys, duplicate keys, and unhashable keys."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        mapping: dict[Any, Any] = {}
        for key_node, value_node in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    "merge keys are not allowed",
                    key_node.start_mark,
                )
            key = self.construct_object(key_node, deep=True)
            if not isinstance(key, Hashable):
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    "found unhashable key",
                    key_node.start_mark,
                )
            if key in mapping:
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    f"found duplicate key {key!r}",
                    key_node.start_mark,
                )
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping


def _load_yaml_strict(text: str, label: str) -> Any:
    try:
        for token in yaml.scan(text, Loader=_BaseSafeLoader):
            if isinstance(token, (yaml.AliasToken, yaml.AnchorToken)):
                raise yaml.YAMLError("YAML aliases and anchors are not allowed")
        node = yaml.compose(text, Loader=_BaseSafeLoader)
        if node is None:
            return None
        stack: list[tuple[yaml.Node, int]] = [(node, 1)]
        while stack:
            current, depth = stack.pop()
            if depth > MAX_YAML_DEPTH:
                raise yaml.YAMLError(f"YAML nesting depth exceeds {MAX_YAML_DEPTH}")
            if isinstance(current, yaml.MappingNode):
                for key_node, value_node in current.value:
                    stack.append((key_node, depth + 1))
                    stack.append((value_node, depth + 1))
            elif isinstance(current, yaml.SequenceNode):
                for item_node in current.value:
                    stack.append((item_node, depth + 1))
        return _StrictSafeConstructor().construct_document(node)
    except (yaml.YAMLError, RecursionError) as e:
        raise WikiError(f"{label}: invalid YAML: {e}") from e


def _reject_symlink_ancestors(path: Path) -> Path:
    if ".." in path.parts:
        raise WikiError(f"refusing parent traversal in path: {path}")
    anchored = path if path.is_absolute() else Path.cwd() / path
    current = Path(anchored.anchor)
    for part in anchored.parts[1:]:
        current = current / part
        if current.is_symlink():
            raise WikiError(f"refusing symlinked path component: {current}")
    return anchored


def _read_regular_text(path: Path, max_bytes: int = MAX_FILE_BYTES) -> str:
    anchored = _reject_symlink_ancestors(path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(anchored, flags)
    except OSError as e:
        raise WikiError(f"cannot open {path}: {e}") from e
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise WikiError(f"refusing non-regular file: {path}")
        if st.st_size > max_bytes:
            raise WikiError(f"{path} exceeds size limit ({max_bytes} bytes)")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > max_bytes:
                raise WikiError(f"{path} exceeds size limit ({max_bytes} bytes)")
    except OSError as e:
        raise WikiError(f"cannot read {path}: {e}") from e
    finally:
        os.close(fd)
    try:
        return b"".join(chunks).decode("utf-8")
    except UnicodeDecodeError as e:
        raise WikiError(f"{path} is not valid UTF-8: {e}") from e


def _collect_workflow_paths(workflows_dir: Path | None = None) -> list[Path]:
    base = WORKFLOWS if workflows_dir is None else workflows_dir
    anchored = _reject_symlink_ancestors(base)
    if not anchored.exists():
        raise WikiError(f"workflows directory does not exist: {base}")
    if not anchored.is_dir():
        raise WikiError(f"workflows path is not a directory: {base}")
    found: list[Path] = []
    for entry in sorted(anchored.iterdir(), key=lambda p: p.name):
        if entry.suffix.lower() not in WORKFLOW_EXTENSIONS:
            continue
        try:
            lstat = os.lstat(entry)
        except OSError as e:
            raise WikiError(f"cannot stat workflow {entry}: {e}") from e
        if stat.S_ISLNK(lstat.st_mode):
            raise WikiError(f"refusing symlinked workflow file: {entry}")
        if not stat.S_ISREG(lstat.st_mode):
            raise WikiError(f"refusing non-regular workflow entry: {entry}")
        found.append(base / entry.name)
    return sorted(found)


def _collect_action_paths(actions_dir: Path | None = None) -> list[Path]:
    base = ACTIONS if actions_dir is None else actions_dir
    anchored = _reject_symlink_ancestors(base)
    if not anchored.exists():
        raise WikiError(f"actions directory does not exist: {base}")
    if not anchored.is_dir():
        raise WikiError(f"actions path is not a directory: {base}")
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(anchored, followlinks=False):
        dir_p = Path(dirpath)
        for dirname in sorted(dirnames):
            if (dir_p / dirname).is_symlink():
                raise WikiError(f"refusing symlinked action directory: {dir_p / dirname}")
        dirnames.sort()
        for fname in sorted(filenames):
            if fname.lower() not in ACTION_FILENAMES:
                continue
            candidate = dir_p / fname
            try:
                lstat = os.lstat(candidate)
            except OSError as e:
                raise WikiError(f"cannot stat action manifest {candidate}: {e}") from e
            if stat.S_ISLNK(lstat.st_mode):
                raise WikiError(f"refusing symlinked action manifest: {candidate}")
            if not stat.S_ISREG(lstat.st_mode):
                raise WikiError(f"refusing non-regular action manifest: {candidate}")
            found.append(base / candidate.relative_to(anchored))
    return sorted(found)


# ---------------------------------------------------------------------------
# Release facts, from git
# ---------------------------------------------------------------------------

RELEASE_TAG = re.compile(r"v(\d+)\.(\d+)\.(\d+)")
PLACEHOLDER = re.compile(r"(\\?)\{\{(latest_release|latest_pin|latest_release_date|unreleased)\}\}")
PR_SUFFIX = re.compile(r"\s*\(#(\d+)\)\s*$")


def _git(*args: str) -> str:
    try:
        done = subprocess.run(
            ["git", *args],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
    except FileNotFoundError as e:
        raise WikiError("git is not installed; the release facts are read from it") from e
    except subprocess.TimeoutExpired as e:
        raise WikiError(f"git {' '.join(args)} timed out") from e
    if done.returncode != 0:
        raise WikiError(f"git {' '.join(args)} failed: {done.stderr.strip()}")
    return done.stdout


def _release_sort_key(tag: str) -> tuple[int, int, int]:
    match = RELEASE_TAG.fullmatch(tag)
    if match is None:
        raise WikiError(f"not a release tag: {tag!r}")
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def release_facts() -> dict[str, str]:
    """The values behind the placeholders, read from git (no network)."""
    tags = [t for t in _git("tag", "--merged", "HEAD", "--list", "v*").split() if RELEASE_TAG.fullmatch(t)]
    if not tags:
        raise WikiError(
            "no vX.Y.Z tag is reachable from HEAD; the wiki's release facts come from the tags. "
            "Fetch them: git fetch --tags --unshallow (checkout in CI needs fetch-depth: 0)"
        )
    tag = max(tags, key=_release_sort_key)
    # ^{commit} peels an annotated tag to the commit a caller pins; the tag object's own SHA is not that.
    sha = _git("rev-parse", "--verify", f"{tag}^{{commit}}").strip()
    date = _git("log", "-1", "--format=%cs", sha).strip()
    merges = [m for m in _git("log", "--first-parent", "--format=%s", f"{tag}..HEAD").splitlines() if m.strip()]
    return {
        "latest_release": tag,
        "latest_pin": sha,
        "latest_release_date": date,
        "unreleased": _unreleased(tag, merges),
    }


def _unreleased(tag: str, subjects: list[str]) -> str:
    if not subjects:
        return f"Nothing yet: `main` is at {tag}."
    bullets = []
    for subject in subjects:
        subject = subject.replace("\u2014", "-")  # the wiki carries no em dash
        pr = PR_SUFFIX.search(subject)
        if pr:
            text = subject[: pr.start()]
            bullets.append(f"- {text} ([#{pr.group(1)}]({REPO_URL}/pull/{pr.group(1)}))")
        else:
            bullets.append(f"- {subject}")
    return "\n".join(bullets)


def fill_placeholders(text: str, facts: dict[str, str]) -> str:
    """Fill the placeholders.

    A backslash before one (`\\{{latest_release}}`) writes it literally, for the docs about them.
    """
    return PLACEHOLDER.sub(lambda m: m.group(0)[1:] if m.group(1) else facts[m.group(2)], text)


# ---------------------------------------------------------------------------
# The workflow tables
# ---------------------------------------------------------------------------


def _require_optional_mapping(doc: dict[str, Any], field: str, label: str) -> dict[str, Any]:
    raw = doc.get(field)
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise WikiError(f"{label}: '{field}' must be a mapping")
    return raw


def _validate_workflow_call(call: Any, label: str) -> dict[str, Any]:
    if call is None:
        return {}
    if not isinstance(call, dict):
        raise WikiError(f"{label}: workflow_call must be a mapping")
    for field in ("inputs", "secrets", "outputs"):
        _require_optional_mapping(call, field, f"{label} workflow_call")
    return call


def workflow_call(path: Path) -> dict[str, Any]:
    doc = _load_yaml_strict(_read_regular_text(path), path.name)
    if not isinstance(doc, dict):
        raise WikiError(f"{path.name} is not a YAML mapping")
    # PyYAML reads the bare key `on` as the boolean True.
    triggers = doc.get("on") if "on" in doc else doc.get(True)
    if not isinstance(triggers, dict) or "workflow_call" not in triggers:
        raise WikiError(f"{path.name} is not a reusable workflow (no workflow_call)")
    return _validate_workflow_call(triggers["workflow_call"], path.name)


def classify_workflows(
    workflows_dir: Path | None = None,
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Split workflow files into (reusable_name -> workflow_call, own_workflow_names)."""
    reusable: dict[str, dict[str, Any]] = {}
    own: list[str] = []
    for path in _collect_workflow_paths(workflows_dir):
        doc = _load_yaml_strict(_read_regular_text(path), path.name)
        if not isinstance(doc, dict):
            raise WikiError(f"{path.name} is not a YAML mapping")
        triggers = doc.get("on") if "on" in doc else doc.get(True)
        if isinstance(triggers, dict) and "workflow_call" in triggers:
            reusable[path.name] = _validate_workflow_call(triggers["workflow_call"], path.name)
        else:
            own.append(path.name)
    return reusable, sorted(own)


def composite_actions(actions_dir: Path | None = None) -> dict[str, dict[str, Any]]:
    """Map composite action relative paths under `.github/actions/` to their parsed manifests."""
    base = ACTIONS if actions_dir is None else actions_dir
    out: dict[str, dict[str, Any]] = {}
    for path in _collect_action_paths(base):
        rel = path.relative_to(base)
        rel_dir = path.parent.relative_to(base).as_posix()
        if rel_dir in out:
            raise WikiError(f"duplicate action manifests in .github/actions/{rel_dir}")
        doc = _load_yaml_strict(_read_regular_text(path), str(rel))
        if not isinstance(doc, dict):
            raise WikiError(f"{rel} is not a YAML mapping")
        runs = doc.get("runs")
        using = runs.get("using") if isinstance(runs, dict) else None
        if using != "composite":
            raise WikiError(f"{rel} is not a composite action (runs.using={using!r}, expected 'composite')")
        _require_optional_mapping(doc, "inputs", str(rel))
        _require_optional_mapping(doc, "outputs", str(rel))
        out[rel_dir] = doc
    return out


def reusable_workflows(workflows_dir: Path | None = None) -> list[str]:
    """The stems of every workflow a caller may `uses:`."""
    reusable, _ = classify_workflows(workflows_dir)
    stems: list[str] = []
    seen: set[str] = set()
    for name in sorted(reusable):
        stem = Path(name).stem
        if stem in seen:
            raise WikiError(f"duplicate reusable workflow stem {stem!r} (.yml and .yaml)")
        seen.add(stem)
        stems.append(stem)
    return stems


def _workflow_path_for_stem(stem: str) -> Path:
    matches = [p for p in _collect_workflow_paths(WORKFLOWS) if p.stem == stem]
    if not matches:
        raise WikiError(f"no workflow file found for stem {stem!r}")
    if len(matches) > 1:
        names = ", ".join(p.name for p in matches)
        raise WikiError(f"ambiguous workflow files for stem {stem!r}: {names}")
    return matches[0]


def _cell(text: Any) -> str:
    """One Markdown table cell: one line, pipes escaped."""
    one_line = " ".join(str(text).split())
    return one_line.replace("|", "\\|")


def _default(spec: dict[str, Any]) -> str:
    if "default" not in spec:
        return "required" if spec.get("required") else "none"
    value = spec["default"]
    if isinstance(value, bool):
        return f"`{str(value).lower()}`"
    if value is None or value == "":
        return "empty"
    return "`" + _cell(value).replace("`", "'") + "`"


def _render_tables_from_call(stem: str, call: dict[str, Any]) -> str:
    out: list[str] = []
    label = f"{stem}.yml workflow_call"

    inputs = _require_optional_mapping(call, "inputs", label)
    if inputs:
        out.append(f"**Inputs** ({len(inputs)}), read from `{stem}.yml`:\n")
        out.append("| Input | Type | Default | Meaning |")
        out.append("|---|---|---|---|")
        for name, raw_spec in inputs.items():
            if raw_spec is not None and not isinstance(raw_spec, dict):
                raise WikiError(f"{label}: input '{name}' must be a mapping")
            spec = raw_spec or {}
            required = " (required)" if spec.get("required") else ""
            meaning = _cell(spec.get("description", "")) + required
            out.append(f"| `{name}` | {spec.get('type', 'string')} | {_default(spec)} | {meaning} |")
        out.append("")

    secrets = _require_optional_mapping(call, "secrets", label)
    if secrets:
        out.append("**Secrets** a caller may pass, by name:\n")
        out.append("| Secret | Required | Meaning |")
        out.append("|---|---|---|")
        for name, raw_spec in secrets.items():
            if raw_spec is not None and not isinstance(raw_spec, dict):
                raise WikiError(f"{label}: secret '{name}' must be a mapping")
            spec = raw_spec or {}
            out.append(
                f"| `{name}` | {'yes' if spec.get('required') else 'no'} | {_cell(spec.get('description', ''))} |"
            )
        out.append("")

    outputs = _require_optional_mapping(call, "outputs", label)
    if outputs:
        out.append("**Outputs** a caller job can read:\n")
        out.append("| Output | Meaning |")
        out.append("|---|---|")
        for name, raw_spec in outputs.items():
            if raw_spec is not None and not isinstance(raw_spec, dict):
                raise WikiError(f"{label}: output '{name}' must be a mapping")
            spec = raw_spec or {}
            out.append(f"| `{name}` | {_cell(spec.get('description', ''))} |")
        out.append("")

    if not inputs:
        out.append(f"`{stem}.yml` takes no inputs.\n")
    return "\n".join(out).rstrip() + "\n"


def render_tables(stem: str) -> str:
    return _render_tables_from_call(stem, workflow_call(_workflow_path_for_stem(stem)))


# ---------------------------------------------------------------------------
# Links
# ---------------------------------------------------------------------------


def _target(target: str, src: str, pages: set[str]) -> str:
    """The wiki or GitHub form of one relative link target."""
    if EXTERNAL.match(target):
        return target
    path, sep, anchor = target.partition("#")
    if not path:
        return target
    here = posixpath.dirname(f"docs/wiki/{src}")
    repo_path = posixpath.normpath(posixpath.join(here, path))
    if repo_path.startswith(".."):
        raise WikiError(f"{src}: the link {target} leaves the repository")
    if posixpath.dirname(repo_path) == "docs/wiki" and repo_path.endswith(".md"):
        name = posixpath.basename(repo_path).removesuffix(".md")
        if name not in pages:
            raise WikiError(f"{src}: the link {target} names a wiki page that does not exist")
        return name + (sep + anchor if sep else "")
    on_disk = REPO_ROOT / repo_path
    if not on_disk.exists():
        raise WikiError(f"{src}: the link {target} points at nothing in the repository")
    kind = "tree" if on_disk.is_dir() else "blob"
    return f"{REPO_URL}/{kind}/{REF}/{repo_path}" + (sep + anchor if sep else "")


def convert(markdown: str, src: str, pages: set[str]) -> str:
    out: list[str] = []
    in_fence = False
    for line in markdown.split("\n"):
        if FENCE.match(line):
            in_fence = not in_fence
            out.append(line)
            continue
        if in_fence:
            out.append(line)
            continue
        ref = REFDEF.match(line)
        if ref:
            out.append(ref.group(1) + _target(ref.group(2), src, pages) + ref.group(3))
            continue
        out.append(INLINE.sub(lambda m: m.group(1) + _target(m.group(2), src, pages) + m.group(3), line))
    return "\n".join(out)


# ---------------------------------------------------------------------------
# The tree
# ---------------------------------------------------------------------------


def footer(commit: str) -> str:
    if re.fullmatch(r"[0-9a-f]{7,40}", commit):
        src = f"[`{commit[:12]}`]({REPO_URL}/commit/{commit})"
    else:
        src = f"`{commit}`"
    return (
        f"Generated from `docs/wiki/` at commit {src}. "
        "Do not edit this wiki: the next push to `main` replaces every page. "
        f"Corrections go to [`docs/wiki/`]({REPO_URL}/tree/{REF}/docs/wiki) by pull request.\n"
    )


def render(commit: str = "unknown") -> dict[str, str]:
    """Every wiki file, name -> content. Raises WikiError on a tree it cannot map."""
    anchored_source = _reject_symlink_ancestors(SOURCE)
    if not anchored_source.exists() or not anchored_source.is_dir():
        raise WikiError(f"docs/wiki directory does not exist: {SOURCE}")
    sources: list[Path] = []
    for entry in sorted(anchored_source.iterdir(), key=lambda p: p.name):
        if entry.suffix != ".md":
            continue
        try:
            lstat = os.lstat(entry)
        except OSError as e:
            raise WikiError(f"cannot stat wiki source {entry}: {e}") from e
        if stat.S_ISLNK(lstat.st_mode):
            raise WikiError(f"refusing symlinked wiki source: {entry}")
        if not stat.S_ISREG(lstat.st_mode):
            raise WikiError(f"refusing non-regular wiki source: {entry}")
        sources.append(SOURCE / entry.name)
    if not sources:
        raise WikiError("docs/wiki/ holds no pages")
    pages = {p.stem for p in sources}
    for required in ("Home", "_Sidebar"):
        if required not in pages:
            raise WikiError(f"docs/wiki/{required}.md is missing")
    bad = sorted(p for p in pages if p.lower() in RESERVED)
    if bad:
        raise WikiError(f"reserved wiki names written by hand: {', '.join(bad)}")
    lowered: dict[str, str] = {}
    for p in sorted(pages):
        if p.lower() in lowered:
            raise WikiError(f"{p} and {lowered[p.lower()]} differ only in case; GitHub treats them as one page")
        lowered[p.lower()] = p

    reusable_map, _ = classify_workflows()
    reusable_by_stem: dict[str, dict[str, Any]] = {}
    for name in sorted(reusable_map):
        stem = Path(name).stem
        if stem in reusable_by_stem:
            raise WikiError(f"duplicate reusable workflow stem {stem!r} (.yml and .yaml)")
        reusable_by_stem[stem] = reusable_map[name]
    for stem in reusable_by_stem:
        if f"{PAGE_PREFIX}{stem}" not in pages:
            raise WikiError(f"no page for {stem}.yml: write docs/wiki/{PAGE_PREFIX}{stem}.md")

    facts = release_facts()
    files: dict[str, str] = {}
    for path in sources:
        text = fill_placeholders(_read_regular_text(path), facts)
        if text.count(MARKER) > 1:
            raise WikiError(f"{path.name} holds the {MARKER} marker more than once")
        stem = path.stem.removeprefix(PAGE_PREFIX)
        is_workflow_page = path.stem.startswith(PAGE_PREFIX)
        if is_workflow_page:
            if stem not in reusable_by_stem:
                raise WikiError(f"{path.name} is named for {stem}.yml, which is not a reusable workflow")
            if MARKER not in text:
                raise WikiError(f"{path.name} has no {MARKER} marker; the inputs table would be missing")
            text = text.replace(MARKER, _render_tables_from_call(stem, reusable_by_stem[stem]).rstrip("\n"))
        elif MARKER in text:
            raise WikiError(f"{path.name} holds the {MARKER} marker but is not a workflow page")
        body = convert(text, path.name, pages)
        files[path.name] = body if body.endswith("\n") else body + "\n"
    files["_Footer.md"] = footer(commit)
    empty = sorted(f for f, c in files.items() if not c.strip())
    if empty:
        raise WikiError(f"empty wiki pages: {', '.join(empty)}")
    return files


# ---------------------------------------------------------------------------
# README drift checks
# ---------------------------------------------------------------------------


def number_to_words(n: int) -> str:
    """Convert an integer in 0..999 to American English words (no 'and')."""
    if isinstance(n, bool) or n < 0 or n > 999:
        raise ValueError(f"number_to_words supports 0..999, got {n!r}")
    if n < 20:
        return _ONES[n]
    if n < 100:
        tens, rem = divmod(n, 10)
        return _TENS[tens] if rem == 0 else f"{_TENS[tens]}-{_ONES[rem]}"
    hundreds, rem = divmod(n, 100)
    prefix = f"{_ONES[hundreds]} hundred"
    return prefix if rem == 0 else f"{prefix} {number_to_words(rem)}"


def expected_count_heading(workflow_count: int, action_count: int) -> str:
    """Build the expected README count line for the live reusable workflow and action counts."""
    wf_word = number_to_words(workflow_count).capitalize()
    act_word = number_to_words(action_count)
    wf_noun = "reusable workflow" if workflow_count == 1 else "reusable workflows"
    act_noun = "composite action" if action_count == 1 else "composite actions"
    return f"{wf_word} {wf_noun} and {act_word} {act_noun}:"


def _match_fence_open(line: str) -> tuple[str, int, str] | None:
    """Return (fence_char, fence_len, lang) if `line` opens a CommonMark fenced code block."""
    opened = FENCE_OPEN.match(line)
    if opened is None:
        return None
    marker, lang, rest = opened.group(1), opened.group(2), opened.group(3)
    fence_char = marker[0]
    if fence_char == "`" and "`" in rest:
        return None
    return fence_char, len(marker), lang


def _is_fence_close(line: str, fence_char: str, fence_len: int) -> bool:
    closed = FENCE_CLOSE.match(line)
    return closed is not None and closed.group(1)[0] == fence_char and len(closed.group(1)) >= fence_len


def _iter_fenced_blocks(markdown: str) -> tuple[list[tuple[int, str, str]], int | None]:
    """Return ([(start_line, lang, dedented_body), ...], unclosed_fence_start_line)."""
    blocks: list[tuple[int, str, str]] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    fence_lang = ""
    fence_start = 0
    buf: list[str] = []
    for lineno, line in enumerate(markdown.splitlines(), 1):
        if not in_fence:
            opened = _match_fence_open(line)
            if opened is not None:
                in_fence = True
                fence_char, fence_len, fence_lang = opened
                fence_start = lineno
                buf = []
        else:
            if _is_fence_close(line, fence_char, fence_len):
                blocks.append((fence_start, fence_lang, textwrap.dedent("\n".join(buf))))
                in_fence = False
            else:
                buf.append(line)
    return blocks, (fence_start if in_fence else None)


def _extract_h2_section(markdown: str, heading: str) -> list[str] | None:
    """Extract lines inside `## <heading>` until the next top-level `## ` heading (outside fences)."""
    target = f"## {heading}"
    in_fence = False
    fence_char = ""
    fence_len = 0
    capturing = False
    matches = 0
    captured: list[str] = []
    for line in markdown.splitlines():
        if not in_fence:
            opened = _match_fence_open(line)
            if opened is not None:
                in_fence = True
                fence_char, fence_len, _ = opened
                if capturing:
                    captured.append(line)
                continue
        else:
            if _is_fence_close(line, fence_char, fence_len):
                in_fence = False
            if capturing:
                captured.append(line)
            continue

        stripped = line.strip()
        if stripped == target:
            matches += 1
            capturing = True
            continue
        if capturing and line.startswith("## "):
            capturing = False
            continue
        if capturing:
            captured.append(line)
    if matches != 1:
        return None
    return captured


def _unfenced_lines(lines: list[str]) -> list[tuple[int, str]]:
    """Return [(index, line), ...] for lines outside fenced code blocks."""
    out: list[tuple[int, str]] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    for idx, line in enumerate(lines):
        if not in_fence:
            opened = _match_fence_open(line)
            if opened is not None:
                in_fence = True
                fence_char, fence_len, _ = opened
                continue
            out.append((idx, line))
        elif _is_fence_close(line, fence_char, fence_len):
            in_fence = False
    return out


def _parse_markdown_tables(lines: list[str]) -> list[tuple[int, list[str]]]:
    """Return [(start_index_in_lines, data_rows), ...] for each Markdown table outside fences."""
    tables: list[tuple[int, list[str]]] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    idx = 0
    total = len(lines)
    while idx < total:
        line = lines[idx]
        if not in_fence:
            opened = _match_fence_open(line)
            if opened is not None:
                in_fence = True
                fence_char, fence_len, _ = opened
                idx += 1
                continue
        else:
            if _is_fence_close(line, fence_char, fence_len):
                in_fence = False
            idx += 1
            continue

        if line.startswith("|") and idx + 1 < total and TABLE_SEP_RE.match(lines[idx + 1]):
            start = idx
            idx += 2
            rows: list[str] = []
            while idx < total and lines[idx].startswith("|"):
                rows.append(lines[idx])
                idx += 1
            tables.append((start, rows))
        else:
            idx += 1
    return tables


def _first_cell_backticks(row: str) -> list[str]:
    parts = row.split("|")
    if len(parts) < 3:
        return []
    return BACKTICK_RE.findall(parts[1])


def _walk_caller_uses(
    obj: Any,
    start_line: int,
    reusable: dict[str, dict[str, Any]],
    actions: dict[str, dict[str, Any]],
    errors: list[str],
) -> None:
    if isinstance(obj, list):
        for item in obj:
            _walk_caller_uses(item, start_line, reusable, actions, errors)
        return
    if not isinstance(obj, dict):
        return

    raw_uses = obj.get("uses")
    if isinstance(raw_uses, str):
        uses = raw_uses.strip()
        wf_match = GYST_WORKFLOW_USES_RE.match(uses)
        act_match = GYST_ACTION_USES_RE.match(uses)
        if wf_match is not None:
            wf_name = wf_match.group(1)
            if wf_name not in reusable:
                errors.append(
                    f"README.md:{start_line}: caller example references non-reusable or unknown workflow '{wf_name}'"
                )
            else:
                call = reusable[wf_name]
                valid_inputs = set(_require_optional_mapping(call, "inputs", f"{wf_name} workflow_call").keys())
                valid_secrets = set(_require_optional_mapping(call, "secrets", f"{wf_name} workflow_call").keys())
                with_map = obj.get("with")
                if with_map is not None:
                    if not isinstance(with_map, dict):
                        errors.append(f"README.md:{start_line}: caller example for '{wf_name}' has non-mapping 'with'")
                    else:
                        for key in sorted(str(k) for k in with_map):
                            if key not in valid_inputs:
                                errors.append(
                                    f"README.md:{start_line}: caller example for '{wf_name}' "
                                    f"passes unknown input '{key}'"
                                )
                sec_map = obj.get("secrets")
                if sec_map is not None and not isinstance(sec_map, str):
                    if not isinstance(sec_map, dict):
                        errors.append(
                            f"README.md:{start_line}: caller example for '{wf_name}' has non-mapping 'secrets'"
                        )
                    else:
                        for key in sorted(str(k) for k in sec_map):
                            if key not in valid_secrets:
                                errors.append(
                                    f"README.md:{start_line}: caller example for '{wf_name}' "
                                    f"passes unknown secret '{key}'"
                                )
        elif act_match is not None:
            act_name = act_match.group(1)
            if act_name not in actions:
                errors.append(
                    f"README.md:{start_line}: caller example references unknown composite action '{act_name}'"
                )
            else:
                act_inputs = _require_optional_mapping(actions[act_name], "inputs", f"action '{act_name}'")
                valid_inputs = set(act_inputs.keys())
                with_map = obj.get("with")
                if with_map is not None:
                    if not isinstance(with_map, dict):
                        errors.append(
                            f"README.md:{start_line}: caller example for action '{act_name}' has non-mapping 'with'"
                        )
                    else:
                        for key in sorted(str(k) for k in with_map):
                            if key not in valid_inputs:
                                errors.append(
                                    f"README.md:{start_line}: caller example for action '{act_name}' "
                                    f"passes unknown input '{key}'"
                                )
        elif GYST_REPO_PREFIX_RE.match(uses):
            errors.append(f"README.md:{start_line}: caller example has unrecognized repository target '{uses}'")

    for val in obj.values():
        _walk_caller_uses(val, start_line, reusable, actions, errors)


def readme_drift_errors(
    readme_text: str | None = None,
    *,
    workflows_dir: Path | None = None,
    actions_dir: Path | None = None,
) -> list[str]:
    """Compare README.md tables, count heading, and caller examples against live workflows and actions."""
    text = _read_regular_text(README) if readme_text is None else readme_text
    reusable, own = classify_workflows(workflows_dir)
    actions = composite_actions(actions_dir)
    errors: list[str] = []

    section_lines = _extract_h2_section(text, "What is in the repository")
    if section_lines is None:
        errors.append("README.md is missing a unique '## What is in the repository' section")
    else:
        tables = _parse_markdown_tables(section_lines)
        expected_heading = expected_count_heading(len(reusable), len(actions))

        if not tables:
            errors.append("README.md '## What is in the repository' has no workflows/actions table")
        else:
            t0_start, t0_rows = tables[0]
            preamble = [line.strip() for _, line in _unfenced_lines(section_lines[:t0_start]) if line.strip()]
            count_lines = [line for line in preamble if COUNT_HEADING_RE.match(line)]
            if not count_lines:
                errors.append(
                    f"README.md '## What is in the repository' is missing the count heading "
                    f"(expected '{expected_heading}')"
                )
            elif len(count_lines) > 1:
                errors.append("README.md '## What is in the repository' has duplicate count headings")
            elif count_lines[0] != expected_heading:
                errors.append(f"README.md count heading drift: found '{count_lines[0]}', expected '{expected_heading}'")

            seen_t0: set[str] = set()
            t0_workflows: set[str] = set()
            t0_actions: set[str] = set()
            for row in t0_rows:
                items = _first_cell_backticks(row)
                if len(items) != 1:
                    errors.append(f"README.md workflows/actions table row must name one backticked path: {row.strip()}")
                    continue
                item = items[0]
                if item in seen_t0:
                    errors.append(f"README.md workflows/actions table lists '{item}' more than once")
                    continue
                seen_t0.add(item)
                if item.startswith(".github/workflows/"):
                    t0_workflows.add(item.removeprefix(".github/workflows/"))
                elif item.startswith(".github/actions/"):
                    t0_actions.add(item.removeprefix(".github/actions/"))
                else:
                    errors.append(f"README.md workflows/actions table has unexpected entry '{item}'")

            live_reusable = set(reusable)
            missing_reusable = sorted(live_reusable - t0_workflows)
            extra_reusable = sorted(t0_workflows - live_reusable)
            if missing_reusable:
                missing_list = ", ".join(f".github/workflows/{name}" for name in missing_reusable)
                errors.append(f"README.md workflows/actions table omits reusable workflows: {missing_list}")
            if extra_reusable:
                extra_list = ", ".join(f".github/workflows/{name}" for name in extra_reusable)
                errors.append(
                    f"README.md workflows/actions table lists non-reusable or missing workflows: {extra_list}"
                )

            live_actions = set(actions)
            missing_actions = sorted(live_actions - t0_actions)
            extra_actions = sorted(t0_actions - live_actions)
            if missing_actions:
                missing_list = ", ".join(f".github/actions/{name}" for name in missing_actions)
                errors.append(f"README.md workflows/actions table omits composite actions: {missing_list}")
            if extra_actions:
                extra_list = ", ".join(f".github/actions/{name}" for name in extra_actions)
                errors.append(f"README.md workflows/actions table lists unknown composite actions: {extra_list}")

        if len(tables) < 2:
            errors.append("README.md '## What is in the repository' is missing this repository's own pipeline table")
        else:
            _, t1_rows = tables[1]
            t1_workflows: set[str] = set()
            for row in t1_rows:
                for item in _first_cell_backticks(row):
                    if not item.startswith(".github/workflows/"):
                        continue
                    wf_name = item.removeprefix(".github/workflows/")
                    if wf_name in t1_workflows:
                        errors.append(
                            f"README.md own-pipeline table lists '.github/workflows/{wf_name}' more than once"
                        )
                    t1_workflows.add(wf_name)
            live_own = set(own)
            missing_own = sorted(live_own - t1_workflows)
            extra_own = sorted(t1_workflows - live_own)
            if missing_own:
                missing_list = ", ".join(f".github/workflows/{name}" for name in missing_own)
                errors.append(f"README.md own-pipeline table omits workflows: {missing_list}")
            if extra_own:
                extra_list = ", ".join(f".github/workflows/{name}" for name in extra_own)
                errors.append(f"README.md own-pipeline table lists unknown or reusable workflows: {extra_list}")

    blocks, unclosed_line = _iter_fenced_blocks(text)
    if unclosed_line is not None:
        errors.append(f"README.md:{unclosed_line}: unclosed fenced code block")
    for start_line, lang, body in blocks:
        if lang.lower() not in ("yaml", "yml"):
            continue
        try:
            doc = _load_yaml_strict(body, f"README.md:{start_line}")
        except WikiError as e:
            errors.append(str(e))
            continue
        _walk_caller_uses(doc, start_line, reusable, actions, errors)

    return errors


def check_readme(
    readme_path: Path | None = None,
    *,
    workflows_dir: Path | None = None,
    actions_dir: Path | None = None,
) -> None:
    """Validate README.md against live workflows and actions; raise WikiError on drift."""
    path = README if readme_path is None else readme_path
    errors = readme_drift_errors(
        _read_regular_text(path),
        workflows_dir=workflows_dir,
        actions_dir=actions_dir,
    )
    if errors:
        raise WikiError("README drift detected:\n  - " + "\n  - ".join(errors))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", type=Path, help="directory to write the wiki into")
    parser.add_argument("--commit", default="unknown", help="source commit SHA for the footer")
    parser.add_argument("--check", action="store_true", help="write nothing: validate, and compare --out if it exists")
    args = parser.parse_args()
    if not args.check and args.out is None:
        parser.error("--out is required unless --check")

    try:
        files = render(args.commit)
        if args.check:
            check_readme()
    except WikiError as e:
        print(f"gen_wiki: {e}", file=sys.stderr)
        return 1

    if args.check:
        if args.out is not None:
            have: dict[str, str] | None = None
            try:
                anchored_out = _reject_symlink_ancestors(args.out)
                if anchored_out.exists():
                    if not anchored_out.is_dir():
                        raise WikiError(f"--out path is not a directory: {args.out}")
                    have = {p.name: _read_regular_text(p) for p in anchored_out.glob("*.md")}
            except WikiError as e:
                print(f"gen_wiki: {e}", file=sys.stderr)
                return 1
            if have is not None and have != files:
                diff = sorted((set(have) ^ set(files)) | {f for f in files if have.get(f) != files[f]})
                print(f"{args.out} is out of date ({', '.join(diff[:8])}); run scripts/gen_wiki.py --out {args.out}")
                return 1
        print(f"wiki and README are up to date ({len(files)} pages generate cleanly)")
        return 0

    try:
        anchored_out = _reject_symlink_ancestors(args.out)
        if anchored_out.exists() and not anchored_out.is_dir():
            raise WikiError(f"--out path is not a directory: {args.out}")
        anchored_out.mkdir(parents=True, exist_ok=True)
        for name, content in files.items():
            dest = _reject_symlink_ancestors(anchored_out / name)
            dest.write_text(content, encoding="utf-8")
    except (WikiError, OSError) as e:
        print(f"gen_wiki: {e}", file=sys.stderr)
        return 1
    print(f"wrote {len(files)} wiki pages to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
