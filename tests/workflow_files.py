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
    skip_dirs: frozenset[str] = SKIP_DIRS,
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


def _validate_root(directory: Path, *, missing_ok: bool) -> tuple[Path, Path] | None:
    """Validate and resolve a collector root directory, failing closed on symlinks and non-directories."""
    base = Path(directory)
    if base.is_symlink():
        raise ValueError(f"refusing symlinked directory: {base}")
    if not base.exists():
        if missing_ok:
            return None
        raise FileNotFoundError(base)
    root_resolved = base.resolve(strict=True)
    if not root_resolved.is_dir():
        raise NotADirectoryError(base)
    return base, root_resolved


def collect_workflows(directory: Path = WORKFLOWS_DIR, *, missing_ok: bool = False) -> list[Path]:
    """Return every regular `.yml` and `.yaml` workflow directly inside `directory`, sorted deterministically.

    Symlinks, subdirectories, FIFOs, and other non-regular files are ignored. Fails closed if `directory`
    is a symlink, missing (unless `missing_ok=True`), or not a directory.
    """
    validated = _validate_root(directory, missing_ok=missing_ok)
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
    skip_dirs: frozenset[str] = SKIP_DIRS,
) -> list[Path]:
    """Return every regular `action.yml` and `action.yaml` manifest at any depth under `directory`, sorted.

    Does not follow symlinked directories or symlinked files, ignores `skip_dirs`, and rejects non-regular
    files. Fails closed if `directory` is a symlink, missing (unless `missing_ok=True`), or not a directory.
    """
    validated = _validate_root(directory, missing_ok=missing_ok)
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
    """Return every workflow in `<repo_root>/.github/workflows` and every composite action under `<repo_root>`."""
    validated = _validate_root(repo_root, missing_ok=False)
    assert validated is not None
    base, root_resolved = validated
    found: set[Path] = set()

    dot_github = root_resolved / ".github"
    workflows_dir = dot_github / "workflows"
    if not dot_github.is_symlink() and not workflows_dir.is_symlink() and workflows_dir.is_dir():
        try:
            wf_resolved = workflows_dir.resolve(strict=True)
        except (OSError, RuntimeError):
            wf_resolved = None
        if wf_resolved is not None and wf_resolved.is_relative_to(root_resolved):
            for wf in collect_workflows(workflows_dir):
                found.add(base / wf.relative_to(root_resolved))

    for action in collect_actions(base, skip_dirs=skip_dirs):
        found.add(action)
    return sorted(found)
