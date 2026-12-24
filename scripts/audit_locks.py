"""Audit every pinned version in generated locks, independent of the runner's environment."""

import re
import subprocess
import sys
from pathlib import Path
from tempfile import NamedTemporaryFile, TemporaryDirectory

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

_TRAILING_HASHES = re.compile(r"(?:\s+--hash=sha256:[0-9a-fA-F]{64})+$")


def _logical_lines(lock: Path) -> list[tuple[int, str]]:
    """Join pip line continuations while skipping standalone blanks and comments."""
    lines: list[tuple[int, str]] = []
    parts: list[str] = []
    start = 0
    for number, raw in enumerate(lock.read_text(encoding="utf-8").splitlines(), 1):
        if not parts:
            stripped = raw.strip()
            if not stripped or stripped.startswith("#"):
                continue
            start = number
        elif not raw.strip():
            raise ValueError(f"line {start}: incomplete line continuation")
        if raw.endswith("\\"):
            parts.append(raw[:-1])
            continue
        parts.append(raw)
        lines.append((start, "".join(parts).strip()))
        parts.clear()
    if parts:
        raise ValueError(f"line {start}: incomplete line continuation")
    return lines


def batches(lock: Path) -> list[list[str]]:
    """Put the nth distinct version of each project in batch n."""
    versions: dict[str, set[str]] = {}
    groups: list[list[str]] = []
    for number, logical in _logical_lines(lock):
        line = _TRAILING_HASHES.sub("", logical)
        try:
            requirement = Requirement(line)
        except ValueError as exc:
            raise ValueError(f"line {number}: invalid requirement") from exc
        specs = list(requirement.specifier)
        if len(specs) != 1 or specs[0].operator != "==" or "*" in specs[0].version:
            raise ValueError(f"line {number}: expected an exact pin")

        # Extras select dependencies. The lock already lists those as separate pins.
        name = canonicalize_name(requirement.name)
        version = specs[0].version
        seen = versions.setdefault(name, set())
        if version in seen:
            continue
        index = len(seen)
        if index == len(groups):
            groups.append([])
        groups[index].append(f"{name}=={version}")
        seen.add(version)
    if not groups:
        raise ValueError("no pinned requirements")
    return groups


def main(locks: list[str]) -> int:
    if not locks:
        sys.exit("expected at least one lockfile")
    status = 0
    with TemporaryDirectory() as directory:
        for lock in locks:
            print(f"Auditing {lock}", flush=True)
            try:
                groups = batches(Path(lock))
            except (OSError, ValueError) as exc:
                print(f"{lock}: {exc}", file=sys.stderr)
                status = 1
                continue
            for pins in groups:
                with NamedTemporaryFile(mode="w", dir=directory, delete=False) as batch:
                    batch.writelines(f"{pin}\n" for pin in pins)
                result = subprocess.run(
                    ["pip-audit", "--requirement", batch.name, "--strict", "--no-deps", "--disable-pip"],
                    check=False,
                )
                if result.returncode:
                    status = 1
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
