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
`generator` matches its `generator_sha256`. Then, once, if every lock, vendored pin, and
generator pin passed validation, the optional generator command runs from the root with
`--check` appended, no shell, and bounded output capture; a non-zero exit is drift. When any
lock declares `outputs`, `--generator-command` is required and must directly invoke the single
pinned generator script (or invoke it via an allowed interpreter resolved outside `--root` with
safe flags). When `--output` is given (must resolve to a regular non-symlink, non-hardlinked
file outside `--root`), `result=success|failure` is appended before exiting. Every problem is printed (one `FAIL` line
each); exit 1 if there is any, 2 on bad usage, else 0. Nothing is skipped silently: no lock at
all is a failure.

The generator command is code the caller chose, run with the caller's own privileges.
Lock files and vendored files are data: nothing in them is executed, and values taken
from them are printed JSON-escaped so they cannot forge a log line or a workflow command.
"""

from __future__ import annotations

import argparse
import contextlib
import errno
import hashlib
import json
import os
import re
import selectors
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import time
import unicodedata
from pathlib import Path

SHA256 = re.compile(r"[0-9a-f]{64}")
COMMIT = re.compile(r"[0-9a-f]{40}")
REPO = re.compile(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}")
PYTHON_BIN = re.compile(r"python(?:3(?:\.\d+)?)?")
SIMPLE_INTERPRETERS = frozenset({"sh", "bash", "node"})
SAFE_PYTHON_FLAGS = frozenset({"-B", "-E", "-I", "-O", "-OO", "-P", "-S", "-q", "-s", "-u"})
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
MAX_GENERATOR_OUTPUT_BYTES = 64 * 1024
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


def check_outputs(root: Path, name: str, value: object) -> tuple[list[str], bool, set[str]]:
    """Validate optional lock['outputs']; return (problems, block_generator, pinned_generators)."""
    if not isinstance(value, list) or not value:
        return [f"{name}: outputs must be a non-empty list"], True, set()
    if len(value) > MAX_OUTPUTS:
        return [f"{name}: outputs has more than {MAX_OUTPUTS} entries"], True, set()
    problems: list[str] = []
    seen_outputs: set[str] = set()
    pinned_generators: set[str] = set()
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
            elif gen_pin_ok:
                pinned_generators.add(gen_rel)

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
    return problems, bool(problems), pinned_generators


def check_lock(root: Path, lock_path: Path) -> tuple[list[str], bool, set[str], bool]:
    """Validate one lock file; return (problems, block_generator, pinned_generators, has_outputs)."""
    name = q(str(lock_path))
    try:
        lock = read_lock(lock_path)
    except (OSError, ValueError, UnicodeDecodeError, RecursionError) as exc:
        return [f"{name}: cannot read the lock ({type(exc).__name__}: {q(str(exc))})"], True, set(), False
    if not isinstance(lock, dict):
        return [f"{name}: the lock must be a JSON object"], True, set(), False

    problems: list[str] = []
    block_generator = False
    pinned_generators: set[str] = set()
    has_outputs = "outputs" in lock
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

    if has_outputs:
        out_problems, out_block, pinned_generators = check_outputs(root, name, lock["outputs"])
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
            block_generator = True
    return problems, block_generator, pinned_generators, has_outputs


def _command_relpath(token: str) -> str | None:
    stripped = token[2:] if token.startswith("./") else token
    return relative(stripped)


def bind_generator_command(
    root: Path, argv: list[str], pinned_generators: set[str], search_path: str
) -> tuple[list[str] | None, str | None]:
    """Ensure argv executes the single pinned generator script via a trusted executable; return (argv, error)."""
    if len(pinned_generators) != 1:
        return None, (
            f"outputs pin multiple distinct generators ({q(sorted(pinned_generators))}); "
            "one --generator-command cannot verify all of them"
        )
    pinned = next(iter(pinned_generators))
    exe = argv[0]
    if _command_relpath(exe) == pinned:
        return argv, None
    if "\\" in exe:
        return None, f"generator command {q(exe)} does not invoke pinned generator {q(pinned)}"
    if "/" in exe:
        if not exe.startswith("/"):
            return None, f"generator command {q(exe)} does not invoke pinned generator {q(pinned)}"
        resolved_exe = exe
    else:
        found = shutil.which(exe, path=search_path)
        if found is None:
            return None, f"generator interpreter {q(exe)} could not be resolved"
        resolved_exe = found
    try:
        resolved_path = Path(resolved_exe).resolve()
    except (OSError, RuntimeError):
        return None, f"generator interpreter {q(exe)} cannot be resolved"
    if resolved_path.is_relative_to(root):
        return None, f"generator interpreter {q(exe)} must be outside the repository root"
    exe_name = Path(exe).name
    if PYTHON_BIN.fullmatch(exe_name):
        idx = 1
        while idx < len(argv) and argv[idx] in SAFE_PYTHON_FLAGS:
            idx += 1
        if idx < len(argv) and _command_relpath(argv[idx]) == pinned:
            return [str(resolved_path), *argv[1:]], None
        return None, f"generator command must invoke pinned generator {q(pinned)} (with optional safe flags only)"
    if exe_name in SIMPLE_INTERPRETERS:
        if len(argv) >= 2 and _command_relpath(argv[1]) == pinned:
            return [str(resolved_path), *argv[1:]], None
        return None, f"generator command must directly invoke pinned generator {q(pinned)}"
    return None, f"generator command {q(exe)} does not invoke pinned generator {q(pinned)}"


def _terminate_process(proc: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        with contextlib.suppress(OSError):
            proc.kill()
    with contextlib.suppress(subprocess.TimeoutExpired):
        proc.wait(timeout=5)


def sanitize_path(root: Path, raw_path: str) -> str:
    """Keep only absolute, existing directory PATH entries whose resolved path is outside root."""
    safe: list[str] = []
    for entry in raw_path.split(os.pathsep):
        if not entry or not entry.startswith("/") or "\x00" in entry:
            continue
        try:
            resolved = Path(entry).resolve(strict=True)
        except (OSError, RuntimeError):
            continue
        if not resolved.is_dir() or resolved.is_relative_to(root):
            continue
        safe.append(str(resolved))
    return os.pathsep.join(safe)


def _generator_env(root: Path) -> tuple[dict[str, str], str]:
    """Build the scrubbed generator environment and sanitized PATH outside root."""
    env = {k: v for k, v in os.environ.items() if k in ("HOME", "LANG", "LC_ALL", "TMPDIR")}
    safe_path = sanitize_path(root, os.environ.get("PATH", ""))
    env["PATH"] = safe_path
    return env, safe_path


def _run_bounded_process(cmd: list[str], *, cwd: Path, env: dict[str, str]) -> tuple[int | None, bytes, str | None]:
    """Run cmd with bounded output capture, deadline timeout, and process-group cleanup."""
    try:
        proc = subprocess.Popen(
            cmd,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    except OSError as exc:
        return None, b"", f"generator --check could not start ({type(exc).__name__}: {q(str(exc))})"

    stdout = proc.stdout
    if stdout is None:
        _terminate_process(proc)
        return None, b"", "generator --check produced no output pipe"
    chunks: list[bytes] = []
    total = 0
    exceeded = False
    timed_out = False
    deadline = time.monotonic() + GENERATOR_TIMEOUT
    sel: selectors.BaseSelector | None = None
    try:
        sel = selectors.DefaultSelector()
        sel.register(stdout, selectors.EVENT_READ)
        fd = stdout.fileno()
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            events = sel.select(timeout=remaining)
            if not events:
                timed_out = True
                break
            data = os.read(fd, 4096)
            if not data:
                break
            total += len(data)
            if total > MAX_GENERATOR_OUTPUT_BYTES:
                exceeded = True
                break
            chunks.append(data)
        if timed_out or exceeded:
            _terminate_process(proc)
        else:
            remaining = max(0.0, deadline - time.monotonic())
            try:
                proc.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                timed_out = True
                _terminate_process(proc)
    except BaseException:
        _terminate_process(proc)
        raise
    finally:
        if sel is not None:
            sel.close()
        stdout.close()
        if proc.poll() is None:
            _terminate_process(proc)

    if timed_out:
        return None, b"", f"generator --check did not finish in {GENERATOR_TIMEOUT} seconds"
    if exceeded:
        return None, b"", f"generator --check output exceeded {MAX_GENERATOR_OUTPUT_BYTES} bytes"
    return proc.returncode, b"".join(chunks), None


def check_generator(root: Path, command: str, pinned_generators: set[str]) -> list[str]:
    try:
        argv = shlex.split(command)
    except ValueError as exc:
        return [f"generator command cannot be parsed ({q(str(exc))})"]
    if not argv:
        return ["generator command is empty"]
    env, safe_path = _generator_env(root)
    if not safe_path:
        return ["generator --check cannot run: PATH contains no directory outside the repository root"]
    if pinned_generators:
        bound_argv, bind_err = bind_generator_command(root, argv, pinned_generators, safe_path)
        if bind_err is not None or bound_argv is None:
            return [bind_err or "generator command binding failed"]
        argv = bound_argv
    returncode, output, error = _run_bounded_process([*argv, "--check"], cwd=root, env=env)
    if error is not None:
        return [error]
    if returncode == 0:
        return []
    text = output.decode("utf-8", errors="replace")
    lines = text.splitlines()[:OUTPUT_LINES]
    # Prefixed, so no generator output line can begin with `::` and act as a workflow command.
    detail = "".join(f"\n    | {line[:OUTPUT_COLUMNS]!r}" for line in lines)
    return [f"drift: generator --check exited {returncode}{detail}"]


def write_result_output(root: Path, output_path: str, result: str) -> str | None:
    """Safely append result=<value> to a regular non-symlink, non-hardlinked file outside root."""
    if "\x00" in output_path:
        return "invalid output path"
    target = Path(output_path)
    if not target.name or target.name in (".", ".."):
        return "output path must name a regular file"
    try:
        resolved_parent = target.parent.resolve()
        resolved_target = resolved_parent / target.name
    except (OSError, RuntimeError) as exc:
        return f"cannot resolve output path ({type(exc).__name__})"
    if resolved_target.is_relative_to(root):
        return "output path must be outside the repository root"
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    if not nofollow:
        return "cannot verify output symlinks on this platform"
    flags = (
        os.O_WRONLY | os.O_APPEND | os.O_CREAT | nofollow | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(resolved_target, flags, 0o600)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return "output path must not be a symbolic link"
        return f"cannot open output ({type(exc).__name__})"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return "output path is not a regular file"
        if st.st_nlink != 1:
            return "output path must not be hard-linked"
        data = f"result={result}\n".encode("ascii")
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                return "short write to output"
            view = view[written:]
        return None
    except OSError as exc:
        return f"cannot write output ({type(exc).__name__})"
    finally:
        os.close(fd)


def run(root: Path, locks: list[Path], generator: str) -> list[str]:
    if not locks:
        return ["no lock file given; there is nothing to check"]
    problems: list[str] = []
    seen: set[Path] = set()
    block_generator = False
    pinned_generators: set[str] = set()
    any_outputs = False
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
        lock_problems, lock_blocks, lock_pinned, lock_has_outputs = check_lock(root, resolved)
        problems.extend(lock_problems)
        block_generator = block_generator or lock_blocks
        pinned_generators.update(lock_pinned)
        any_outputs = any_outputs or lock_has_outputs
    if any_outputs and not generator:
        problems.append("outputs declared in lock require --generator-command to verify generated files")
    elif generator:
        if block_generator:
            problems.append("generator --check skipped: lock validation or pin check failed")
        else:
            problems.extend(check_generator(root, generator, pinned_generators))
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
        out_err = write_result_output(root, args.output, "failure" if problems else "success")
        if out_err is not None:
            print(f"FAIL {out_err} ({q(args.output)})")
            return 1
    if problems:
        return 1
    print(f"ok   {len(args.lock)} lock(s): pin{' and generator' if args.generator_command else ''} agree")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
