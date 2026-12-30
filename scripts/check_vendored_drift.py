#!/usr/bin/env python3
"""Fail when a vendored file, its pin, or its generated outputs have drifted.

Generic on purpose: stdlib only, no repository-specific names. Generalized from a
design-token drift check; the workflow `vendored-drift.yml` carries a byte-identical
copy of this file (tests/test_vendored_drift.py holds the two together).

Usage:
    python3 -I check_vendored_drift.py --lock vendor/x.lock.json [--lock ...]
        [--root DIR] [--generator-command "python3 scripts/gen.py"]
        [--output FILE]

A lock file is one JSON object with these required keys:

    vendored   path of the vendored file, relative to --root
    sha256     the pinned SHA-256 of that file (64 lowercase hex characters)
    source     {"repo": "owner/name", "path": "path/upstream", "commit": "<40 hex>"}

and these optional keys (unknown keys are rejected):

    note       non-empty single-line human note (at most 2000 chars, no control chars)
    outputs    non-empty list (at most 100 entries) of objects, each with exact keys:
               {"generator": "<rel path>", "generator_sha256": "<64 hex>", "output": "<rel path>"}

For every lock the checks are, in order: the lock is well formed; the vendored file is a
regular file inside the root and its SHA-256 equals the pin; and when `outputs` is present,
each `generator` and `output` is a regular non-symlink file inside the root and each
`generator` matches its `generator_sha256`. Then, once, if every lock and generator pin
passed validation, the optional generator command runs from the root with `--check` appended
and no shell; a non-zero exit is drift. When `--output` is given, `result=success|failure`
is appended before exiting. Every problem is printed (one `FAIL` line each); exit 1 if there
is any, 2 on bad usage, else 0. Nothing is skipped silently: no lock at all is a failure.

The generator command is code the caller chose, run with the caller's own privileges.
Lock files and vendored files are data: nothing in them is executed, and values taken
from them are printed JSON-escaped so they cannot forge a log line or a workflow command.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import re
import shlex
import stat
import subprocess
import sys
import unicodedata
from pathlib import Path

SHA256 = re.compile(r"[0-9a-f]{64}")
COMMIT = re.compile(r"[0-9a-f]{40}")
REPO = re.compile(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}")
REQUIRED_LOCK_KEYS = frozenset({"vendored", "sha256", "source"})
OPTIONAL_LOCK_KEYS = frozenset({"note", "outputs"})
LOCK_KEYS = REQUIRED_LOCK_KEYS | OPTIONAL_LOCK_KEYS
SOURCE_KEYS = frozenset({"repo", "path", "commit"})
OUTPUT_KEYS = frozenset({"generator", "generator_sha256", "output"})
DISALLOWED_NOTE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
MAX_LOCK_BYTES = 1 << 20
MAX_VENDORED_BYTES = 256 << 20
MAX_NOTE_CHARS = 2000
MAX_OUTPUTS = 100
GENERATOR_TIMEOUT = 300
OUTPUT_LINES = 20
OUTPUT_COLUMNS = 200


def q(value: object) -> str:
    """A value from a lock or a process, safe to print: JSON-escaped, one line, bounded."""
    text = value if isinstance(value, str) else repr(value)
    return json.dumps(text[:200], ensure_ascii=True)


def reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out


def relative(value: object) -> str | None:
    """The path if it is a plain relative path with no `..`, no NUL and no backslash."""
    if not isinstance(value, str) or not value or len(value) > 1000:
        return None
    if "\x00" in value or "\\" in value or value.startswith("/"):
        return None
    if any(part in ("", ".", "..") for part in value.split("/")):
        return None
    return value


def inside(root: Path, value: object) -> Path | None:
    """Resolve value under root, following symlinks; None if it is not a relative path that stays inside."""
    rel = relative(value)
    if rel is None:
        return None
    try:
        path = (root / rel).resolve()
    except (OSError, RuntimeError):
        return None
    return path if path.is_relative_to(root.resolve()) else None


def hash_regular_file(path: Path, limit: int, *, compute_sha256: bool = True) -> tuple[str | None, str | None]:
    """Verify path is a regular file within limit without blocking on FIFOs; return (digest, error)."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None, "is not a regular file"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "is not a regular file"
        if st.st_size > limit:
            return None, f"is larger than {limit} bytes"
        if not compute_sha256:
            return "", None
        digest = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                return None, f"is larger than {limit} bytes"
            digest.update(chunk)
        return digest.hexdigest(), None
    except OSError as exc:
        return None, f"cannot be read ({type(exc).__name__})"
    finally:
        os.close(fd)


def open_nofollow_regular(root: Path, rel: str, limit: int, *, compute_sha256: bool) -> tuple[str | None, str | None]:
    """Walk rel under root with O_NOFOLLOW at every component; verify regular file and optional SHA-256."""
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    if not nofollow:
        return None, "cannot verify symlinks on this platform"
    parts = rel.split("/")
    cloexec = getattr(os, "O_CLOEXEC", 0)
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | cloexec
    nonblock = getattr(os, "O_NONBLOCK", 0)
    try:
        dir_fd = os.open(root, dir_flags)
    except OSError as exc:
        return None, f"cannot open root ({type(exc).__name__})"
    file_fd: int | None = None
    try:
        for component in parts[:-1]:
            try:
                next_fd = os.open(component, dir_flags | nofollow, dir_fd=dir_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    return None, "must not traverse a symbolic link"
                if exc.errno == errno.ENOTDIR:
                    try:
                        if stat.S_ISLNK(os.lstat(component, dir_fd=dir_fd).st_mode):
                            return None, "must not traverse a symbolic link"
                    except OSError:
                        pass
                return None, "is not a regular file"
            os.close(dir_fd)
            dir_fd = next_fd
        try:
            file_fd = os.open(parts[-1], os.O_RDONLY | nofollow | nonblock | cloexec, dir_fd=dir_fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                return None, "must not be a symbolic link"
            return None, "is not a regular file"
        st = os.fstat(file_fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "is not a regular file"
        if st.st_size > limit:
            return None, f"is larger than {limit} bytes"
        if not compute_sha256:
            return "", None
        digest = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(file_fd, 1 << 20)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                return None, f"is larger than {limit} bytes"
            digest.update(chunk)
        return digest.hexdigest(), None
    except OSError as exc:
        return None, f"cannot be read ({type(exc).__name__})"
    finally:
        if file_fd is not None:
            os.close(file_fd)
        os.close(dir_fd)


def read_lock(path: Path) -> object:
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("not a regular file")
        if st.st_size > MAX_LOCK_BYTES:
            raise ValueError(f"larger than {MAX_LOCK_BYTES} bytes")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_LOCK_BYTES:
                raise ValueError(f"larger than {MAX_LOCK_BYTES} bytes")
            chunks.append(chunk)
    finally:
        os.close(fd)
    return json.loads(b"".join(chunks).decode("utf-8"), object_pairs_hook=reject_duplicates)


def check_note(name: str, value: object) -> list[str]:
    if not isinstance(value, str) or not value.strip():
        return [f"{name}: note must be a non-empty string"]
    if len(value) > MAX_NOTE_CHARS:
        return [f"{name}: note is longer than {MAX_NOTE_CHARS} characters"]
    if any(unicodedata.category(ch) in DISALLOWED_NOTE_CATEGORIES for ch in value):
        return [f"{name}: note must not contain control or format characters"]
    return []


def check_outputs(root: Path, name: str, value: object) -> tuple[list[str], bool]:
    """Validate optional lock['outputs']; return (problems, block_generator)."""
    if not isinstance(value, list) or not value:
        return [f"{name}: outputs must be a non-empty list"], True
    if len(value) > MAX_OUTPUTS:
        return [f"{name}: outputs has more than {MAX_OUTPUTS} entries"], True
    problems: list[str] = []
    seen_outputs: set[str] = set()
    for idx, entry in enumerate(value):
        label = f"{name}: outputs[{idx}]"
        if not isinstance(entry, dict):
            problems.append(f"{label} must be an object with exactly {sorted(OUTPUT_KEYS)}")
            continue
        if set(entry) != OUTPUT_KEYS:
            problems.append(f"{label} keys must be exactly {sorted(OUTPUT_KEYS)}, got {q(sorted(map(str, entry)))}")
        gen_pin = entry.get("generator_sha256")
        gen_pin_ok = isinstance(gen_pin, str) and bool(SHA256.fullmatch(gen_pin))
        if not gen_pin_ok:
            problems.append(f"{label}.generator_sha256 must be 64 lowercase hex characters")

        gen_rel = relative(entry.get("generator"))
        if gen_rel is None:
            problems.append(f"{label}.generator must be a plain relative path")
        else:
            actual, err = open_nofollow_regular(root, gen_rel, MAX_VENDORED_BYTES, compute_sha256=gen_pin_ok)
            if err is not None:
                problems.append(f"{label}.generator {q(gen_rel)} {err}")
            elif gen_pin_ok and actual != gen_pin:
                problems.append(f"generator hash mismatch: {q(gen_rel)} is {actual}, {name} pins {gen_pin}; not run")

        out_rel = relative(entry.get("output"))
        if out_rel is None:
            problems.append(f"{label}.output must be a plain relative path")
        elif out_rel in seen_outputs:
            problems.append(f"{label}.output {q(out_rel)} is listed twice")
        else:
            seen_outputs.add(out_rel)
            _, err = open_nofollow_regular(root, out_rel, MAX_VENDORED_BYTES, compute_sha256=False)
            if err is not None:
                problems.append(f"{label}.output {q(out_rel)} {err}")
    return problems, bool(problems)


def check_lock(root: Path, lock_path: Path) -> tuple[list[str], bool]:
    """Validate one lock file; return (problems, block_generator)."""
    name = q(str(lock_path))
    try:
        lock = read_lock(lock_path)
    except (OSError, ValueError, UnicodeDecodeError, RecursionError) as exc:
        return [f"{name}: cannot read the lock ({type(exc).__name__}: {q(str(exc))})"], True
    if not isinstance(lock, dict):
        return [f"{name}: the lock must be a JSON object"], True

    problems: list[str] = []
    block_generator = False
    keys = set(lock)
    missing = sorted(REQUIRED_LOCK_KEYS - keys)
    extra = sorted(keys - LOCK_KEYS)
    if missing:
        problems.append(f"{name}: missing required keys {missing}")
        block_generator = True
    if extra:
        problems.append(f"{name}: unknown keys {q(extra)}; allowed keys are {sorted(LOCK_KEYS)}")
        block_generator = True

    pin = lock.get("sha256")
    pin_ok = isinstance(pin, str) and bool(SHA256.fullmatch(pin))
    if not pin_ok:
        problems.append(f"{name}: sha256 must be 64 lowercase hex characters")
        block_generator = True
    source = lock.get("source")
    if not isinstance(source, dict) or set(source) != SOURCE_KEYS:
        problems.append(f"{name}: source must be an object with exactly repo, path and commit")
        block_generator = True
    else:
        if not isinstance(source["repo"], str) or not REPO.fullmatch(source["repo"]):
            problems.append(f"{name}: source.repo must look like owner/name")
            block_generator = True
        if relative(source["path"]) is None:
            problems.append(f"{name}: source.path must be a plain relative path")
            block_generator = True
        if not isinstance(source["commit"], str) or not COMMIT.fullmatch(source["commit"]):
            problems.append(f"{name}: source.commit must be a 40-character lowercase hex commit id")
            block_generator = True

    if "note" in lock:
        note_problems = check_note(name, lock["note"])
        if note_problems:
            problems.extend(note_problems)
            block_generator = True

    if "outputs" in lock:
        out_problems, out_block = check_outputs(root, name, lock["outputs"])
        problems.extend(out_problems)
        block_generator = block_generator or out_block

    vendored = inside(root, lock.get("vendored"))
    if vendored is None:
        problems.append(f"{name}: vendored must be a relative path that stays inside the root")
        block_generator = True
    else:
        actual, err = hash_regular_file(vendored, MAX_VENDORED_BYTES, compute_sha256=pin_ok)
        if err is not None:
            problems.append(f"{name}: vendored file {q(lock.get('vendored'))} {err}")
            block_generator = True
        elif pin_ok and actual != pin:
            problems.append(f"hash mismatch: {q(lock.get('vendored'))} is {actual}, {name} pins {pin}")
    return problems, block_generator


def check_generator(root: Path, command: str) -> list[str]:
    try:
        argv = shlex.split(command)
    except ValueError as exc:
        return [f"generator command cannot be parsed ({q(str(exc))})"]
    if not argv:
        return ["generator command is empty"]
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR")}
    try:
        done = subprocess.run(
            [*argv, "--check"],
            cwd=root,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=GENERATOR_TIMEOUT,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return [f"generator --check did not finish in {GENERATOR_TIMEOUT} seconds"]
    except OSError as exc:
        return [f"generator --check could not start ({type(exc).__name__}: {q(str(exc))})"]
    if done.returncode == 0:
        return []
    lines = (done.stdout + done.stderr).splitlines()[:OUTPUT_LINES]
    # Prefixed, so no generator output line can begin with `::` and act as a workflow command.
    detail = "".join(f"\n    | {line[:OUTPUT_COLUMNS]!r}" for line in lines)
    return [f"drift: generator --check exited {done.returncode}{detail}"]


def run(root: Path, locks: list[Path], generator: str) -> list[str]:
    if not locks:
        return ["no lock file given; there is nothing to check"]
    problems: list[str] = []
    seen: set[Path] = set()
    block_generator = False
    for lock in locks:
        try:
            resolved = (root / lock).resolve()
        except (OSError, RuntimeError):
            resolved = None
        if resolved is None or not resolved.is_relative_to(root):
            problems.append(f"{q(str(lock))}: the lock must be a path that stays inside the root")
            block_generator = True
            continue
        if resolved in seen:
            problems.append(f"{q(str(lock))}: listed twice")
            block_generator = True
            continue
        seen.add(resolved)
        lock_problems, lock_blocks = check_lock(root, resolved)
        problems.extend(lock_problems)
        block_generator = block_generator or lock_blocks
    if generator:
        if block_generator:
            problems.append("generator --check skipped: lock validation or generator pin check failed")
        else:
            problems.extend(check_generator(root, generator))
    return problems


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--lock", type=Path, action="append", default=[])
    parser.add_argument("--generator-command", default="")
    parser.add_argument("--output", default="")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    if not root.is_dir():
        parser.error(f"--root {str(args.root)!r} is not a directory")
    problems = run(root, args.lock, args.generator_command)
    for problem in problems:
        print(f"FAIL {problem}")
    if args.output:
        try:
            with Path(args.output).open("a", encoding="utf-8") as handle:
                handle.write(f"result={'failure' if problems else 'success'}\n")
        except OSError as exc:
            print(f"FAIL cannot write output {q(args.output)} ({type(exc).__name__})")
            return 1
    if problems:
        return 1
    print(f"ok   {len(args.lock)} lock(s): pin{' and generator' if args.generator_command else ''} agree")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
