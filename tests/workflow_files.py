"""Shared deterministic collectors for GitHub Actions workflows and composite actions (issue #414).

GitHub Actions accepts both `.yml` and `.yaml` workflow files directly under `.github/workflows/`,
and both `action.yml` and `action.yaml` manifests for composite actions (at any depth). Every test
guard imports from this module so a `.yaml` workflow or `action.yaml` manifest cannot escape a check.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
WORKFLOWS_DIR = REPO / ".github" / "workflows"
ACTIONS_DIR = REPO / ".github" / "actions"

WORKFLOW_EXTENSIONS = frozenset({".yml", ".yaml"})
ACTION_FILENAMES = frozenset({"action.yml", "action.yaml"})
SKIP_DIRS = frozenset({".git", "__pycache__", ".venv", "node_modules"})


def _is_confined_regular_file(
    path: Path,
    root_resolved: Path,
    *,
    skip_dirs: frozenset[str] = frozenset(),
) -> bool:
    """True when `path` is a non-symlink regular file confined inside `root_resolved` outside `skip_dirs`."""
    try:
        lstat = os.lstat(path)
    except OSError:
        return False
    if not stat.S_ISREG(lstat.st_mode):
        return False
    try:
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError):
        return False
    if not resolved.is_relative_to(root_resolved):
        return False
    rel_parts = resolved.relative_to(root_resolved).parts[:-1]
    if any(part in skip_dirs for part in rel_parts):
        return False
    return True


def _check_no_symlink_components(base: Path, confine_root: Path) -> None:
    """Refuse parent traversal or any symlink component from `confine_root` down to `base` (inclusive)."""
    if confine_root.is_symlink():
        raise ValueError(f"refusing symlinked directory: {confine_root}")
    try:
        rel = base.relative_to(confine_root)
    except ValueError as exc:
        raise ValueError(f"directory {base} is outside confinement root {confine_root}") from exc
    if ".." in rel.parts:
        raise ValueError(f"refusing parent traversal in directory path: {base}")
    current = confine_root
    for part in rel.parts:
        current = current / part
        if current.is_symlink():
            raise ValueError(f"refusing symlinked directory: {current}")


def _validate_root(
    directory: Path,
    *,
    missing_ok: bool,
    confine_to: Path | None = None,
) -> tuple[Path, Path] | None:
    """Validate and resolve a collector root directory, failing closed on symlinks and non-directories."""
    base = Path(directory)
    boundary = Path(confine_to) if confine_to is not None else (REPO if base.is_relative_to(REPO) else None)
    if boundary is not None:
        _check_no_symlink_components(base, boundary)
    elif ".github" in base.parts:
        idx = len(base.parts) - 1 - base.parts[::-1].index(".github")
        dot_github = Path(*base.parts[: idx + 1])
        _check_no_symlink_components(base, dot_github)
    elif base.is_symlink():
        raise ValueError(f"refusing symlinked directory: {base}")

    if not base.exists():
        if missing_ok:
            return None
        raise FileNotFoundError(base)

    root_resolved = base.resolve(strict=True)
    if boundary is not None:
        boundary_resolved = boundary.resolve(strict=True)
        if not root_resolved.is_relative_to(boundary_resolved):
            raise ValueError(f"directory {base} escapes confinement root {boundary}")
    if not root_resolved.is_dir():
        raise NotADirectoryError(base)
    return base, root_resolved


def collect_workflows(
    directory: Path = WORKFLOWS_DIR,
    *,
    missing_ok: bool = False,
    confine_to: Path | None = None,
) -> list[Path]:
    """Return every regular `.yml` and `.yaml` workflow directly inside `directory`, sorted deterministically.

    Symlinks, subdirectories, FIFOs, and other non-regular files are ignored. Fails closed if `directory`
    (or any component from `confine_to` / `.github`) is a symlink, missing (unless `missing_ok=True`),
    or not a directory.
    """
    validated = _validate_root(directory, missing_ok=missing_ok, confine_to=confine_to)
    if validated is None:
        return []
    base, root_resolved = validated
    found: list[Path] = []
    for entry in root_resolved.iterdir():
        if entry.suffix.lower() in WORKFLOW_EXTENSIONS and _is_confined_regular_file(
            entry, root_resolved, skip_dirs=frozenset()
        ):
            found.append(base / entry.name)
    return sorted(found)


def collect_actions(
    directory: Path = ACTIONS_DIR,
    *,
    missing_ok: bool = False,
    skip_dirs: frozenset[str] = frozenset(),
    confine_to: Path | None = None,
) -> list[Path]:
    """Return every regular `action.yml` and `action.yaml` manifest at any depth under `directory`, sorted.

    Does not prune directory names by default (a composite action under `.github/actions/node_modules/...`
    is still invocable by local `uses:` path). Pass `skip_dirs=SKIP_DIRS` only for repo-wide scans outside
    `.github/actions/`. Does not follow symlinked directories or symlinked files and rejects non-regular
    files. Fails closed if `directory` (or any component from `confine_to` / `.github`) is a symlink,
    missing (unless `missing_ok=True`), or not a directory.
    """
    validated = _validate_root(directory, missing_ok=missing_ok, confine_to=confine_to)
    if validated is None:
        return []
    base, root_resolved = validated
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root_resolved, followlinks=False):
        dir_p = Path(dirpath)
        dirnames[:] = sorted(d for d in dirnames if d not in skip_dirs and not (dir_p / d).is_symlink())
        for fname in filenames:
            if fname.lower() in ACTION_FILENAMES:
                candidate = dir_p / fname
                if _is_confined_regular_file(candidate, root_resolved, skip_dirs=skip_dirs):
                    found.append(base / candidate.relative_to(root_resolved))
    return sorted(found)


def collect_repo_workflows_and_actions(
    repo_root: Path = REPO,
    *,
    skip_dirs: frozenset[str] = SKIP_DIRS,
) -> list[Path]:
    """Return every workflow in `<repo_root>/.github/workflows` and every composite action under `<repo_root>`.

    Every composite action under `<repo_root>/.github/actions/` is collected regardless of directory name,
    while repo-wide traversal outside `.github/actions/` skips `skip_dirs` (`.git`, `__pycache__`, `.venv`,
    `node_modules`).
    """
    validated = _validate_root(repo_root, missing_ok=False)
    assert validated is not None
    base, _ = validated
    found: set[Path] = set()

    dot_github = base / ".github"
    if not dot_github.is_symlink() and dot_github.is_dir():
        workflows_dir = dot_github / "workflows"
        if not workflows_dir.is_symlink() and workflows_dir.is_dir():
            for wf in collect_workflows(workflows_dir, confine_to=base):
                found.add(wf)
        actions_dir = dot_github / "actions"
        if not actions_dir.is_symlink() and actions_dir.is_dir():
            for act in collect_actions(actions_dir, skip_dirs=frozenset(), confine_to=base):
                found.add(act)

    for action in collect_actions(base, skip_dirs=skip_dirs, confine_to=base):
        found.add(action)
    return sorted(found)
