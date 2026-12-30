"""scripts/check_vendored_drift.py and vendored-drift.yml: a vendored file may not drift from its pin.

The script is run as a process (the way the workflow runs it) over lock files written into a temp
directory. Lock files and vendored files are data from the repository under test, so the hostile cases
here are the point: a lock that points outside the root, a symlink, a FIFO, a duplicate key, a value
that tries to forge a log line. Every negative case also has a positive twin, so a check that fails
everything cannot pass this file.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "check_vendored_drift.py"
WORKFLOW = REPO / ".github" / "workflows" / "vendored-drift.yml"
GATE_SCRIPT = REPO / "scripts" / "parallel_ci_gate.py"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
BODY = b"--brand: #123456;\n"
GEN_BODY = b"import sys\nsys.exit(0 if sys.argv[1:] == ['--check'] else 9)\n"
OUT_BODY = b"--generated: #123456;\n"


def sha(data: bytes = BODY) -> str:
    return hashlib.sha256(data).hexdigest()


def lock_doc(**over):
    doc = {
        "vendored": "vendor/tokens.css",
        "sha256": sha(),
        "source": {"repo": "example/brand", "path": "dist/tokens.css", "commit": COMMIT},
    }
    doc.update(over)
    return doc


@pytest.fixture
def tree(tmp_path):
    (tmp_path / "vendor").mkdir()
    (tmp_path / "vendor" / "tokens.css").write_bytes(BODY)
    (tmp_path / "vendor" / "tokens.lock.json").write_text(json.dumps(lock_doc()))
    return tmp_path


def run(root: Path, *args: str, locks=("vendor/tokens.lock.json",), timeout=60):
    cmd = [sys.executable, "-I", str(SCRIPT), "--root", str(root)]
    for lock in locks:
        cmd += ["--lock", lock]
    return subprocess.run(
        [*cmd, *args], capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL, check=False
    )


def write_lock(tree: Path, doc, name="vendor/tokens.lock.json"):
    text = doc if isinstance(doc, str) else json.dumps(doc)
    (tree / name).write_text(text)


def test_a_matching_pin_passes(tree):
    done = run(tree)
    assert done.returncode == 0, done.stdout + done.stderr
    assert done.stdout.startswith("ok")


def test_a_changed_vendored_file_fails_and_names_both_hashes(tree):
    (tree / "vendor" / "tokens.css").write_bytes(BODY + b"x")
    done = run(tree)
    assert done.returncode == 1
    assert "hash mismatch" in done.stdout and sha() in done.stdout and sha(BODY + b"x") in done.stdout


def test_no_lock_at_all_fails(tree):
    done = run(tree, locks=())
    assert done.returncode == 1 and "nothing to check" in done.stdout


def test_a_missing_lock_fails(tree):
    done = run(tree, locks=("vendor/nope.json",))
    assert done.returncode == 1 and "cannot read the lock" in done.stdout


def test_a_missing_vendored_file_fails(tree):
    (tree / "vendor" / "tokens.css").unlink()
    done = run(tree)
    assert done.returncode == 1 and "not a regular file" in done.stdout


def test_two_locks_are_both_checked_and_a_repeat_is_refused(tree):
    (tree / "vendor" / "b.css").write_bytes(b"b")
    write_lock(tree, lock_doc(vendored="vendor/b.css", sha256=sha(b"x")), "vendor/b.lock.json")
    done = run(tree, locks=("vendor/tokens.lock.json", "vendor/b.lock.json"))
    assert done.returncode == 1 and "vendor/b.css" in done.stdout and "tokens.css" not in done.stdout
    twice = run(tree, locks=("vendor/tokens.lock.json", "./vendor/tokens.lock.json"))
    assert twice.returncode == 1 and "listed twice" in twice.stdout


# --- hostile lock files -----------------------------------------------------------------------


BAD_LOCKS = {
    "not an object": "[]",
    "not json": "{nope",
    "empty": "",
    "duplicate key": '{"vendored": "vendor/tokens.css", "vendored": "vendor/tokens.css", '
    f'"sha256": "{sha()}", "source": {{"repo": "a/b", "path": "p", "commit": "{COMMIT}"}}}}',
    "uppercase sha": lock_doc(sha256=sha().upper()),
    "short sha": lock_doc(sha256=sha()[:63]),
    "sha with newline": lock_doc(sha256=sha() + "\n"),
    "sha not a string": lock_doc(sha256=12),
    "short commit": lock_doc(source={"repo": "a/b", "path": "p", "commit": COMMIT[:39]}),
    "branch as commit": lock_doc(source={"repo": "a/b", "path": "p", "commit": "main"}),
    "repo without owner": lock_doc(source={"repo": "brand", "path": "p", "commit": COMMIT}),
    "repo with a space": lock_doc(source={"repo": "a b/c", "path": "p", "commit": COMMIT}),
    "source path traversal": lock_doc(source={"repo": "a/b", "path": "../p", "commit": COMMIT}),
    "source missing": {"vendored": "vendor/tokens.css", "sha256": sha()},
    "source not an object": lock_doc(source="a/b"),
    "extra key (a typo for a real one)": lock_doc(sha265=sha()),
    "extra source key": lock_doc(source={"repo": "a/b", "path": "p", "commit": COMMIT, "ref": "main"}),
    "vendored absolute": lock_doc(vendored="/etc/passwd"),
    "vendored traversal": lock_doc(vendored="../outside"),
    "vendored traversal inside": lock_doc(vendored="vendor/../../outside"),
    "vendored backslash": lock_doc(vendored="vendor\\tokens.css"),
    "vendored NUL": lock_doc(vendored="vendor/tokens.css\u0000.png"),
    "vendored empty": lock_doc(vendored=""),
    "vendored a list": lock_doc(vendored=["vendor/tokens.css"]),
    "vendored a directory": lock_doc(vendored="vendor"),
}


@pytest.mark.parametrize("doc", BAD_LOCKS.values(), ids=BAD_LOCKS.keys())
def test_a_malformed_or_hostile_lock_fails_without_a_traceback(tree, doc):
    write_lock(tree, doc)
    done = run(tree)
    assert done.returncode == 1, done.stdout + done.stderr
    assert "FAIL" in done.stdout and "Traceback" not in done.stderr


def test_deeply_nested_json_fails_cleanly(tree):
    write_lock(tree, "[" * 100000 + "]" * 100000)
    done = run(tree)
    assert done.returncode == 1 and "Traceback" not in done.stderr


def test_an_oversize_lock_is_refused_unread(tree):
    write_lock(tree, '{"pad": "' + "a" * (1 << 21) + '"}')
    done = run(tree)
    assert done.returncode == 1 and "larger than" in done.stdout


def test_a_symlink_out_of_the_root_is_refused(tree, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside") / "secret.css"
    outside.write_bytes(BODY)  # the same bytes: only the containment check can fail it
    (tree / "vendor" / "tokens.css").unlink()
    os.symlink(outside, tree / "vendor" / "tokens.css")
    done = run(tree)
    assert done.returncode == 1 and "stays inside the root" in done.stdout


def test_a_symlink_that_stays_inside_the_root_is_followed(tree):
    (tree / "real.css").write_bytes(BODY)
    (tree / "vendor" / "tokens.css").unlink()
    os.symlink(tree / "real.css", tree / "vendor" / "tokens.css")
    assert run(tree).returncode == 0


def test_a_lock_symlinked_out_of_the_root_is_refused(tree, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside") / "x.lock.json"
    outside.write_text(json.dumps(lock_doc()))
    os.symlink(outside, tree / "vendor" / "evil.lock.json")
    done = run(tree, locks=("vendor/evil.lock.json",))
    assert done.returncode == 1 and "stays inside the root" in done.stdout


def test_an_absolute_lock_outside_the_root_is_refused(tree, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside") / "x.lock.json"
    outside.write_text(json.dumps(lock_doc()))
    done = run(tree, locks=(str(outside),))
    assert done.returncode == 1 and "stays inside the root" in done.stdout


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFOs here")
def test_a_fifo_as_the_vendored_file_does_not_hang(tree):
    (tree / "vendor" / "tokens.css").unlink()
    os.mkfifo(tree / "vendor" / "tokens.css")
    done = run(tree, timeout=20)
    assert done.returncode == 1 and "not a regular file" in done.stdout


def test_a_value_cannot_forge_a_log_line_or_a_workflow_command(tree):
    evil = "x\n::error::forged\nFAIL fake"
    write_lock(tree, lock_doc(vendored=evil))
    done = run(tree)
    assert done.returncode == 1
    assert all(not line.startswith("::") for line in done.stdout.splitlines())
    assert "\nFAIL fake" not in done.stdout


# --- generator --------------------------------------------------------------------------------


def make_generator(tree: Path, body: str) -> str:
    (tree / "gen.py").write_text(body)
    return f"{sys.executable} gen.py"


def test_a_generator_whose_check_passes_is_accepted_and_is_given_check(tree):
    cmd = make_generator(tree, "import sys; sys.exit(0 if sys.argv[1:] == ['--check'] else 9)")
    done = run(tree, "--generator-command", cmd)
    assert done.returncode == 0, done.stdout
    assert "generator" in done.stdout


def test_a_generator_whose_check_fails_is_drift_and_its_output_is_shown_quoted(tree):
    cmd = make_generator(
        tree, "import sys; print('::error::forged'); print('stale: out.css', file=sys.stderr); sys.exit(1)"
    )
    done = run(tree, "--generator-command", cmd)
    assert done.returncode == 1
    assert "drift: generator --check exited 1" in done.stdout and "stale: out.css" in done.stdout
    assert all(not line.startswith("::") for line in done.stdout.splitlines())


def test_a_vendored_hash_mismatch_blocks_generator_execution(tree):
    sentinel = tree / "ran.marker"
    (tree / "vendor" / "tokens.css").write_bytes(b"changed")
    cmd = make_generator(
        tree, f"from pathlib import Path; Path({str(sentinel)!r}).write_text('ran'); raise SystemExit(1)"
    )
    done = run(tree, "--generator-command", cmd)
    assert done.returncode == 1
    assert "hash mismatch" in done.stdout and "generator --check skipped" in done.stdout
    assert not sentinel.exists(), "a tampered vendored file must block generator execution"


def test_the_generator_runs_without_a_shell(tree):
    marker = tree / "pwned"
    cmd = make_generator(tree, "import sys; sys.exit(0 if sys.argv[1:] == ['--check'] else 1)") + f" ; touch {marker}"
    done = run(tree, "--generator-command", cmd)
    assert not marker.exists()
    assert done.returncode == 1  # gen.py received `;`, `touch` and the path as arguments, and said no


def test_a_missing_generator_fails(tree):
    done = run(tree, "--generator-command", "no-such-generator-binary")
    assert done.returncode == 1 and "could not start" in done.stdout


def test_an_unparsable_generator_command_fails(tree):
    done = run(tree, "--generator-command", "python3 'unterminated")
    assert done.returncode == 1 and "cannot be parsed" in done.stdout


def test_a_blank_generator_command_means_no_generator_and_whitespace_is_refused(tree):
    assert run(tree, "--generator-command", "").returncode == 0
    done = run(tree, "--generator-command", "   ")
    assert done.returncode == 1 and "empty" in done.stdout


def test_the_generator_does_not_inherit_the_environment(tree, monkeypatch):
    monkeypatch.setenv("SECRET_FOR_TEST", "hunter2")
    cmd = make_generator(tree, "import os, sys; sys.exit(1 if 'SECRET_FOR_TEST' in os.environ else 0)")
    assert run(tree, "--generator-command", cmd).returncode == 0


def test_a_bad_root_is_a_usage_error(tmp_path):
    done = subprocess.run(
        [sys.executable, "-I", str(SCRIPT), "--root", str(tmp_path / "nope"), "--lock", "x"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 2


# --- optional note and outputs ----------------------------------------------------------------


@pytest.fixture
def gen_tree(tree: Path) -> Path:
    """Tree with a regular pinned generator and regular generated output file."""
    (tree / "scripts").mkdir()
    (tree / "dist").mkdir()
    (tree / "scripts" / "gen.py").write_bytes(GEN_BODY)
    (tree / "dist" / "out.css").write_bytes(OUT_BODY)
    return tree


def output_entry(**over):
    entry = {
        "generator": "scripts/gen.py",
        "generator_sha256": sha(GEN_BODY),
        "output": "dist/out.css",
    }
    entry.update(over)
    return entry


def test_lock_with_note_only_passes(tree):
    write_lock(tree, lock_doc(note="Pin for vendored brand tokens. Refresh via scripts/gen.py."))
    done = run(tree)
    assert done.returncode == 0, done.stdout + done.stderr


def test_lock_with_max_length_note_passes(tree):
    write_lock(tree, lock_doc(note="a" * 2000))
    done = run(tree)
    assert done.returncode == 0, done.stdout + done.stderr


def test_lock_with_outputs_only_requires_generator_command_and_passes_when_bound(gen_tree):
    write_lock(gen_tree, lock_doc(outputs=[output_entry()]))
    # F-02: omitting --generator-command when outputs is declared must fail closed
    without_cmd = run(gen_tree)
    assert without_cmd.returncode == 1 and "require --generator-command" in without_cmd.stdout
    # Positive twin: passing the bound pinned generator passes
    with_cmd = run(gen_tree, "--generator-command", f"{sys.executable} -I scripts/gen.py")
    assert with_cmd.returncode == 0, with_cmd.stdout + with_cmd.stderr


def test_lock_with_outputs_direct_executable_and_dot_slash_pass(gen_tree):
    gen_path = gen_tree / "scripts" / "gen.py"
    gen_body = f"#!{sys.executable}\n".encode() + GEN_BODY
    gen_path.write_bytes(gen_body)
    gen_path.chmod(0o755)
    write_lock(gen_tree, lock_doc(outputs=[output_entry(generator_sha256=sha(gen_body))]))
    done = run(gen_tree, "--generator-command", "./scripts/gen.py")
    assert done.returncode == 0, done.stdout + done.stderr


def test_outputs_rejects_unbound_wrapper_inline_code_and_multiple_generators(gen_tree):
    sentinel = gen_tree / "wrapper_ran.marker"
    (gen_tree / "scripts" / "wrapper.py").write_text(
        f"from pathlib import Path; Path({str(sentinel)!r}).write_text('ran'); raise SystemExit(0)\n"
    )
    write_lock(gen_tree, lock_doc(outputs=[output_entry()]))

    # F-01: wrapper script not matching pinned generator
    bad_wrapper = run(gen_tree, "--generator-command", f"{sys.executable} scripts/wrapper.py")
    assert bad_wrapper.returncode == 1 and "pinned generator" in bad_wrapper.stdout
    assert not sentinel.exists()

    # F-01: inline -c code flag before pinned generator path
    bad_inline = run(gen_tree, "--generator-command", f"{sys.executable} -c 'raise SystemExit(0)' scripts/gen.py")
    assert bad_inline.returncode == 1 and "pinned generator" in bad_inline.stdout

    # F-01: -m module flag before pinned generator path
    bad_mod = run(gen_tree, "--generator-command", f"{sys.executable} -m site scripts/gen.py")
    assert bad_mod.returncode == 1 and "pinned generator" in bad_mod.stdout

    # F-01: relative fake interpreter inside repo
    fake_py = gen_tree / "python3"
    fake_py.write_text("#!/bin/sh\nexit 0\n")
    fake_py.chmod(0o755)
    bad_rel_interp = run(gen_tree, "--generator-command", "./python3 scripts/gen.py")
    assert bad_rel_interp.returncode == 1 and "pinned generator" in bad_rel_interp.stdout

    # F-01: absolute interpreter inside repo
    bad_abs_interp = run(gen_tree, "--generator-command", f"{fake_py} scripts/gen.py")
    assert bad_abs_interp.returncode == 1 and "outside the repository root" in bad_abs_interp.stdout

    # R2-01: bare interpreter name cannot select a repo-local fake binary via PATH (repo/relative entries are stripped)
    repo_bin = gen_tree / "fakebin"
    repo_bin.mkdir()
    path_fake = repo_bin / "python3"
    path_fake.write_text(f"#!/bin/sh\necho ran > {sentinel}\nexit 0\n")
    path_fake.chmod(0o755)
    # With PATH containing only repo-local and relative entries, interpreter lookup must fail closed
    env_only_repo_path = {**os.environ, "PATH": f"{repo_bin}:.:./fakebin"}
    bad_path_interp = subprocess.run(
        [
            sys.executable,
            "-I",
            str(SCRIPT),
            "--root",
            str(gen_tree),
            "--lock",
            "vendor/tokens.lock.json",
            "--generator-command",
            "python3 scripts/gen.py",
        ],
        capture_output=True,
        text=True,
        timeout=30,
        stdin=subprocess.DEVNULL,
        env=env_only_repo_path,
        check=False,
    )
    assert bad_path_interp.returncode == 1 and "outside the repository root" in bad_path_interp.stdout
    assert not sentinel.exists()

    # Multiple distinct pinned generators cannot be verified by one --generator-command
    gen2 = gen_tree / "scripts" / "gen2.py"
    gen2.write_bytes(GEN_BODY)
    (gen_tree / "dist" / "out2.css").write_bytes(OUT_BODY)
    write_lock(
        gen_tree,
        lock_doc(
            outputs=[
                output_entry(generator="scripts/gen.py", output="dist/out.css"),
                output_entry(generator="scripts/gen2.py", output="dist/out2.css"),
            ]
        ),
    )
    bad_multi = run(gen_tree, "--generator-command", f"{sys.executable} scripts/gen.py")
    assert bad_multi.returncode == 1 and "multiple distinct generators" in bad_multi.stdout


def test_direct_shebang_generator_ignores_repo_and_relative_path_entries(gen_tree, tmp_path_factory):
    # Copilot PR #605: a pinned direct executable with `#!/usr/bin/env python3` must never run a fake
    # repo-local or `.`-resolved `python3` from PATH (nor a symlink outside root pointing inside root).
    sentinel = gen_tree / "shebang_hijacked.marker"
    fake_py = gen_tree / "python3"
    fake_py.write_text(f"#!/bin/sh\necho hijacked > {sentinel}\nexit 0\n")
    fake_py.chmod(0o755)

    ext_dir = tmp_path_factory.mktemp("ext_path")
    sym_to_root = ext_dir / "sym_root"
    os.symlink(gen_tree, sym_to_root)

    # Pinned generator fails --check (drift); if the fake python3 ran instead, the check would wrongly pass.
    drift_gen_body = b"#!/usr/bin/env python3\nimport sys\nprint('stale output')\nsys.exit(1)\n"
    gen_path = gen_tree / "scripts" / "gen.py"
    gen_path.write_bytes(drift_gen_body)
    gen_path.chmod(0o755)
    write_lock(gen_tree, lock_doc(outputs=[output_entry(generator_sha256=sha(drift_gen_body))]))

    # Case 1: repo root, relative `.`, empty entry, and symlink-to-root prepended ahead of real PATH
    poisoned_path = f":{gen_tree}:.:{sym_to_root}:{os.environ.get('PATH', '')}"
    done = subprocess.run(
        [
            sys.executable,
            "-I",
            str(SCRIPT),
            "--root",
            str(gen_tree),
            "--lock",
            "vendor/tokens.lock.json",
            "--generator-command",
            "./scripts/gen.py",
        ],
        capture_output=True,
        text=True,
        timeout=30,
        stdin=subprocess.DEVNULL,
        env={**os.environ, "PATH": poisoned_path},
        check=False,
    )
    assert done.returncode == 1 and "stale output" in done.stdout
    assert not sentinel.exists(), "repo-local python3 must not be selected via PATH for #!/usr/bin/env"

    # Case 2: PATH contains ONLY repo-local / relative entries -> fails closed before Popen
    only_poisoned = f":{gen_tree}:.:{sym_to_root}"
    done_empty = subprocess.run(
        [
            sys.executable,
            "-I",
            str(SCRIPT),
            "--root",
            str(gen_tree),
            "--lock",
            "vendor/tokens.lock.json",
            "--generator-command",
            "./scripts/gen.py",
        ],
        capture_output=True,
        text=True,
        timeout=30,
        stdin=subprocess.DEVNULL,
        env={**os.environ, "PATH": only_poisoned},
        check=False,
    )
    assert done_empty.returncode == 1 and "outside the repository root" in done_empty.stdout
    assert not sentinel.exists()


def test_generator_output_exceeding_byte_cap_is_terminated_and_fails(tree):
    # F-05: runaway generator writing > 64 KiB is terminated promptly
    cmd = make_generator(tree, "import sys\nfor _ in range(500): sys.stdout.write('x' * 1024)\nsys.exit(0)\n")
    done = run(tree, "--generator-command", cmd, timeout=20)
    assert done.returncode == 1 and "exceeded" in done.stdout


def test_lock_with_note_and_multiple_outputs_and_generator_command_passes(gen_tree):
    (gen_tree / "dist" / "out2.css").write_bytes(OUT_BODY)
    write_lock(
        gen_tree,
        lock_doc(
            note="Pin for brand tokens. Refresh and re-run generator.",
            outputs=[
                output_entry(output="dist/out.css"),
                output_entry(output="dist/out2.css"),
            ],
        ),
    )
    done = run(gen_tree, "--generator-command", f"{sys.executable} scripts/gen.py")
    assert done.returncode == 0, done.stdout + done.stderr
    assert "generator" in done.stdout


BAD_NOTES = {
    "empty": "",
    "whitespace only": "   ",
    "not a string (int)": 42,
    "not a string (list)": ["note"],
    "not a string (null)": None,
    "not a string (bool)": True,
    "too long": "a" * 2001,
    "newline injection": "line1\n::error::forged",
    "carriage return": "line1\rline2",
    "tab": "a\tb",
    "NUL byte": "a\x00b",
    "ANSI escape": "a\x1b[31mb",
    "BiDi override": "a\u202eb",
    "unicode line separator": "a\u2028b",
}


@pytest.mark.parametrize("bad_note", BAD_NOTES.values(), ids=BAD_NOTES.keys())
def test_bad_note_is_refused_without_traceback(tree, bad_note):
    write_lock(tree, lock_doc(note=bad_note))
    done = run(tree)
    assert done.returncode == 1, done.stdout + done.stderr
    assert "FAIL" in done.stdout and "Traceback" not in done.stderr
    assert all(not line.startswith("::") for line in done.stdout.splitlines())


BAD_OUTPUTS = {
    "empty list": [],
    "dict instead of list": {"generator": "scripts/gen.py"},
    "string instead of list": "dist/out.css",
    "null": None,
    "entry not an object": ["dist/out.css"],
    "entry missing generator": [{"generator_sha256": sha(GEN_BODY), "output": "dist/out.css"}],
    "entry missing generator_sha256": [{"generator": "scripts/gen.py", "output": "dist/out.css"}],
    "entry missing output": [{"generator": "scripts/gen.py", "generator_sha256": sha(GEN_BODY)}],
    "entry extra key": [output_entry(extra="nope")],
    "bad generator_sha256 uppercase": [output_entry(generator_sha256=sha(GEN_BODY).upper())],
    "bad generator_sha256 short": [output_entry(generator_sha256=sha(GEN_BODY)[:63])],
    "bad generator_sha256 non-string": [output_entry(generator_sha256=123)],
    "generator traversal": [output_entry(generator="../gen.py")],
    "generator nested traversal": [output_entry(generator="scripts/../../gen.py")],
    "generator absolute": [output_entry(generator="/etc/passwd")],
    "generator backslash": [output_entry(generator="scripts\\gen.py")],
    "generator NUL": [output_entry(generator="scripts/gen.py\x00.txt")],
    "generator missing": [output_entry(generator="scripts/missing.py")],
    "generator directory": [output_entry(generator="scripts")],
    "output traversal": [output_entry(output="../out.css")],
    "output nested traversal": [output_entry(output="dist/../../out.css")],
    "output absolute": [output_entry(output="/etc/passwd")],
    "output backslash": [output_entry(output="dist\\out.css")],
    "output NUL": [output_entry(output="dist/out.css\x00.txt")],
    "output missing": [output_entry(output="dist/missing.css")],
    "output directory": [output_entry(output="dist")],
    "duplicate output path": [output_entry(), output_entry()],
    "too many outputs": [output_entry(output=f"dist/o{i}.css") for i in range(101)],
}


@pytest.mark.parametrize("bad_outputs", BAD_OUTPUTS.values(), ids=BAD_OUTPUTS.keys())
def test_bad_outputs_is_refused_without_traceback(gen_tree, bad_outputs):
    write_lock(gen_tree, lock_doc(outputs=bad_outputs))
    # Pass --generator-command so every case proves its outputs-validation error independently of F-02.
    done = run(gen_tree, "--generator-command", f"{sys.executable} scripts/gen.py")
    assert done.returncode == 1, done.stdout + done.stderr
    assert "FAIL" in done.stdout and "Traceback" not in done.stderr
    assert "require --generator-command" not in done.stdout
    assert "outputs" in done.stdout


@pytest.mark.parametrize("bad_key", ["notes", "output", "extra", "sha265"])
def test_unknown_top_level_key_still_fails(gen_tree, bad_key):
    write_lock(gen_tree, lock_doc(**{bad_key: "x"}))
    done = run(gen_tree)
    assert done.returncode == 1 and "unknown keys" in done.stdout


def test_outputs_rejects_symlinks_internal_external_and_parent_dir(gen_tree, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside")
    (outside / "ext.py").write_bytes(GEN_BODY)
    (outside / "ext.css").write_bytes(OUT_BODY)

    # Internal symlink as generator
    os.symlink(gen_tree / "scripts" / "gen.py", gen_tree / "scripts" / "link.py")
    write_lock(gen_tree, lock_doc(outputs=[output_entry(generator="scripts/link.py")]))
    done = run(gen_tree)
    assert done.returncode == 1 and "symbolic link" in done.stdout

    # External symlink as generator
    os.symlink(outside / "ext.py", gen_tree / "scripts" / "extlink.py")
    write_lock(gen_tree, lock_doc(outputs=[output_entry(generator="scripts/extlink.py")]))
    done = run(gen_tree)
    assert done.returncode == 1 and "symbolic link" in done.stdout

    # Internal symlink as output
    os.symlink(gen_tree / "dist" / "out.css", gen_tree / "dist" / "link.css")
    write_lock(gen_tree, lock_doc(outputs=[output_entry(output="dist/link.css")]))
    done = run(gen_tree)
    assert done.returncode == 1 and "symbolic link" in done.stdout

    # External symlink as output
    os.symlink(outside / "ext.css", gen_tree / "dist" / "extlink.css")
    write_lock(gen_tree, lock_doc(outputs=[output_entry(output="dist/extlink.css")]))
    done = run(gen_tree)
    assert done.returncode == 1 and "symbolic link" in done.stdout

    # Symlinked parent directory for generator and output
    os.symlink(gen_tree / "scripts", gen_tree / "scripts_link")
    write_lock(gen_tree, lock_doc(outputs=[output_entry(generator="scripts_link/gen.py")]))
    done = run(gen_tree)
    assert done.returncode == 1 and "symbolic link" in done.stdout

    os.symlink(gen_tree / "dist", gen_tree / "dist_link")
    write_lock(gen_tree, lock_doc(outputs=[output_entry(output="dist_link/out.css")]))
    done = run(gen_tree)
    assert done.returncode == 1 and "symbolic link" in done.stdout


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFOs here")
def test_fifo_in_lock_or_outputs_does_not_hang(gen_tree):
    # FIFO lock
    os.mkfifo(gen_tree / "vendor" / "fifo.lock.json")
    done = run(gen_tree, locks=("vendor/fifo.lock.json",), timeout=20)
    assert done.returncode == 1 and "not a regular file" in done.stdout

    # FIFO generator
    os.mkfifo(gen_tree / "scripts" / "fifo.py")
    write_lock(gen_tree, lock_doc(outputs=[output_entry(generator="scripts/fifo.py")]))
    done = run(gen_tree, timeout=20)
    assert done.returncode == 1 and "not a regular file" in done.stdout

    # FIFO output
    os.mkfifo(gen_tree / "dist" / "fifo.css")
    write_lock(gen_tree, lock_doc(outputs=[output_entry(output="dist/fifo.css")]))
    done = run(gen_tree, timeout=20)
    assert done.returncode == 1 and "not a regular file" in done.stdout


def test_changed_pinned_generator_fails_and_is_not_executed(gen_tree):
    sentinel = gen_tree / "ran.marker"
    (gen_tree / "scripts" / "gen.py").write_text(
        f"from pathlib import Path; Path({str(sentinel)!r}).write_text('ran'); raise SystemExit(0)\n"
    )
    # Lock still pins original GEN_BODY hash
    write_lock(gen_tree, lock_doc(outputs=[output_entry()]))
    done = run(gen_tree, "--generator-command", f"{sys.executable} scripts/gen.py")
    assert done.returncode == 1
    assert "generator hash mismatch" in done.stdout
    assert "skipped" in done.stdout
    assert not sentinel.exists(), "a tampered pinned generator must never be executed"


def test_malformed_outputs_blocks_generator_execution(gen_tree):
    sentinel = gen_tree / "ran.marker"
    (gen_tree / "scripts" / "gen.py").write_text(
        f"from pathlib import Path; Path({str(sentinel)!r}).write_text('ran'); raise SystemExit(0)\n"
    )
    write_lock(gen_tree, lock_doc(outputs=[]))
    done = run(gen_tree, "--generator-command", f"{sys.executable} scripts/gen.py")
    assert done.returncode == 1
    assert "skipped" in done.stdout
    assert not sentinel.exists()


# --- --output and workflow contract -----------------------------------------------------------


def test_output_file_records_success_and_failure(tree, tmp_path_factory):
    out_dir = tmp_path_factory.mktemp("gh_out")
    out = out_dir / "github_output"
    ok = run(tree, "--output", str(out))
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert out.read_text() == "result=success\n"

    out_fail = out_dir / "github_output_fail"
    (tree / "vendor" / "tokens.css").write_bytes(BODY + b"drift")
    bad = run(tree, "--output", str(out_fail))
    assert bad.returncode == 1
    assert out_fail.read_text() == "result=failure\n"


def test_output_refuses_paths_inside_root_symlinks_directories_and_fifos(tree, tmp_path_factory):
    out_dir = tmp_path_factory.mktemp("gh_out")
    lock_file = tree / "vendor" / "tokens.lock.json"
    orig_lock = lock_file.read_text()

    # F-04: output aliasing lock file inside root must fail without modifying the lock
    inside_res = run(tree, "--output", str(lock_file))
    assert inside_res.returncode == 1 and "outside the repository root" in inside_res.stdout
    assert lock_file.read_text() == orig_lock

    # F-04: symlink outside root pointing to lock file inside root must fail without modifying the lock
    sym_to_lock = out_dir / "sym_lock"
    os.symlink(lock_file, sym_to_lock)
    sym_res = run(tree, "--output", str(sym_to_lock))
    assert sym_res.returncode == 1 and "symbolic link" in sym_res.stdout
    assert lock_file.read_text() == orig_lock

    # R2-02: hardlink outside root pointing to lock file inside root must fail without modifying the lock
    hard_to_lock = out_dir / "hard_lock"
    os.link(lock_file, hard_to_lock)
    hard_res = run(tree, "--output", str(hard_to_lock))
    assert hard_res.returncode == 1 and "hard-linked" in hard_res.stdout
    assert lock_file.read_text() == orig_lock

    # Directory as output fails cleanly without traceback
    dir_res = run(tree, "--output", str(out_dir))
    assert dir_res.returncode == 1 and "Traceback" not in dir_res.stderr

    # F-06: FIFO as output must not hang
    if hasattr(os, "mkfifo"):
        fifo_out = out_dir / "fifo_out"
        os.mkfifo(fifo_out)
        fifo_res = run(tree, "--output", str(fifo_out), timeout=15)
        assert fifo_res.returncode == 1 and "Traceback" not in fifo_res.stderr


def _workflow() -> dict:
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))


def _inlined_script() -> str:
    text = WORKFLOW.read_text(encoding="utf-8")
    match = re.search(r"<<'PY'\n(.*?)\n\s*PY\n", text, re.S)
    assert match, "the check step has no PY heredoc"
    lines = match.group(1).split("\n")
    indent = min(len(line) - len(line.lstrip()) for line in lines if line.strip())
    return "\n".join(line[indent:] for line in lines) + "\n"


def test_the_workflow_inlines_the_script_byte_for_byte():
    assert _inlined_script() == SCRIPT.read_text(encoding="utf-8")


def test_the_workflow_exposes_result_output_and_stays_read_only():
    doc = _workflow()
    call = doc[True]["workflow_call"]
    assert call["outputs"]["result"]["value"] == "${{ jobs.drift.outputs.result }}"
    assert doc["jobs"]["drift"]["outputs"]["result"] == "${{ steps.check.outputs.result }}"
    assert doc["permissions"] == {"contents": "read"}
    text = WORKFLOW.read_text(encoding="utf-8")
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    assert "GITHUB_ENV" not in code and "GITHUB_PATH" not in code
    assert "continue-on-error" not in code
    assert "secrets." not in code
    for job in doc["jobs"].values():
        for step in job["steps"]:
            assert "${{ inputs." not in step.get("run", ""), step.get("name")


def test_ci_gate_folds_vendored_drift_result():
    ok_needs = json.dumps(
        {"ci": {"result": "success", "outputs": {}}, "drift": {"result": "success", "outputs": {"result": "success"}}}
    )
    ok = subprocess.run(
        [sys.executable, "-I", str(GATE_SCRIPT)],
        env={**os.environ, "NEEDS": ok_needs, "DELIBERATE": "[]"},
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert ok.returncode == 0, ok.stdout + ok.stderr

    fail_needs = json.dumps(
        {"ci": {"result": "success", "outputs": {}}, "drift": {"result": "failure", "outputs": {"result": "failure"}}}
    )
    bad = subprocess.run(
        [sys.executable, "-I", str(GATE_SCRIPT)],
        env={**os.environ, "NEEDS": fail_needs, "DELIBERATE": "[]"},
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert bad.returncode == 1, bad.stdout + bad.stderr
