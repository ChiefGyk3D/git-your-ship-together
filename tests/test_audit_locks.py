"""Exercise the audit helper through its CLI with a recording pip-audit."""

from pathlib import Path
from tempfile import TemporaryDirectory

import pytest
from test_workflows import run_lock_audit


def test_audit_every_marker_branch_even_after_a_finding():
    with TemporaryDirectory() as directory:
        lock = Path(directory) / "branches.txt"
        digest = "    --hash=sha256:" + "a" * 64
        lock.write_text(
            "# comment ending in backslash \\\n"
            f"pkg-a==1.0.0 ; python_full_version < '3.12' \\\n{digest} \\\n{digest}\n"
            f"pkg-a==2.0.0 ; python_full_version >= '3.12' \\\n{digest}\n"
            "Pkg_.A[extra]==3.0.0\n"
            "pkg_a==1.0.0\n"
        )
        result, calls = run_lock_audit(["python3", "scripts/audit_locks.py", str(lock)], "pkg-a==1.0.0")
        assert result.returncode == 1
        assert calls[str(lock)] == [["pkg-a==1.0.0"], ["pkg-a==2.0.0"], ["pkg-a==3.0.0"]]


@pytest.mark.parametrize(
    "content",
    [
        None,
        "",
        "# only comments\n",
        "ok==1\nbroken",
        "pkg>=1",
        "pkg==1.*",
        "pkg==1 ; bad",
        "safe==1.0 \\\nunsafe==2.0\n",
        "safe==1.0 \\\n",
        "safe==1.0 \\\n\n",
        "safe==1.0 --hash=sha256:nothex\n",
        "    --hash=sha256:" + "a" * 64 + "\n",
        "ok==1\n    --hash=sha256:" + "a" * 64 + "\n",
    ],
)
def test_invalid_lock_fails_and_later_locks_still_run(content):
    with TemporaryDirectory() as directory:
        bad = Path(directory) / "bad.txt"
        good = Path(directory) / "good.txt"
        if content is not None:
            bad.write_text(content)
        good.write_text("ok==1\n")
        result, calls = run_lock_audit(["python3", "scripts/audit_locks.py", str(bad), str(good)])
        assert result.returncode == 1
        assert str(bad) in result.stderr
        assert calls[str(good)] == [["ok==1"]]
