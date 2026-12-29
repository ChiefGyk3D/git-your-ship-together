"""Regression tests for host git configuration isolation in tests/conftest.py (issue #555)."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import conftest as gyst_conftest
import pytest

CONFTEST = Path(__file__).resolve().parent / "conftest.py"
_GIT_CONFIG_STRIP_EXACT = ("GIT_CONFIG", "GIT_CONFIG_PARAMETERS")
_GIT_CONFIG_EXPECTED_INDEXED = frozenset(
    {"GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0", "GIT_CONFIG_KEY_1", "GIT_CONFIG_VALUE_1"}
)
_GIT_CONFIG_INDEXED_PREFIXES = ("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_")


def _run_git(cwd: Path, *args: str, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        stdin=subprocess.DEVNULL,
    )


def _plant_hostile_git_home(root: Path) -> tuple[Path, Path, Path, Path]:
    """Create fake HOME and XDG_CONFIG_HOME with signing, hooks, and sentinel gitconfig keys."""
    fake_home = root / "fake-home"
    fake_xdg = root / "fake-xdg"
    hooks_dir = root / "hostile-hooks"
    hook_marker = root / "hook-ran"

    (fake_home / ".config" / "git").mkdir(parents=True)
    (fake_xdg / "git").mkdir(parents=True)
    hooks_dir.mkdir()

    pre_commit = hooks_dir / "pre-commit"
    pre_commit.write_text(f"#!/bin/sh\ntouch '{hook_marker}'\nexit 1\n")
    pre_commit.chmod(0o755)

    (fake_home / ".gitconfig").write_text(
        "[commit]\n"
        "\tgpgsign = true\n"
        "[gpg]\n"
        "\tformat = ssh\n"
        '[gpg "ssh"]\n'
        "\tprogram = /nonexistent/ssh-keygen\n"
        "[core]\n"
        f"\thooksPath = {hooks_dir}\n"
        "[gysttest]\n"
        "\tleaked = from-home\n"
    )
    (fake_xdg / "git" / "config").write_text("[gysttest]\n\tleaked = from-xdg\n")
    (fake_xdg / "git" / "ignore").write_text("sample.txt\n")
    (fake_xdg / "git" / "attributes").write_text("sample.txt filter=hostile-xdg\n")
    (fake_home / ".config" / "git" / "ignore").write_text("sample.txt\n")
    (fake_home / ".config" / "git" / "attributes").write_text("sample.txt filter=hostile-home\n")
    return fake_home, fake_xdg, fake_home / ".gitconfig", hook_marker


def _plant_hostile_template_dir(root: Path) -> tuple[Path, Path]:
    """Create a GIT_TEMPLATE_DIR with an executable pre-commit hook that marks and fails."""
    tpl_dir = root / "hostile-template"
    (tpl_dir / "hooks").mkdir(parents=True)
    tpl_marker = root / "template-hook-ran"
    hook = tpl_dir / "hooks" / "pre-commit"
    hook.write_text(f"#!/bin/sh\ntouch '{tpl_marker}'\nexit 1\n")
    hook.chmod(0o755)
    return tpl_dir, tpl_marker


def _child_pytest_env(extra: dict[str, str]) -> dict[str, str]:
    """Build a child pytest environment without parent CI sharding variables."""
    env = {k: v for k, v in os.environ.items() if k not in ("GYST_SHARD_INDEX", "GYST_SHARD_TOTAL")}
    env.update(extra)
    return env


def test_conftest_sets_git_config_isolation_env_vars():
    assert os.environ.get("GIT_CONFIG_NOSYSTEM") == "1"
    assert os.environ.get("GIT_CONFIG_GLOBAL") == os.devnull
    assert os.environ.get("GIT_CONFIG_SYSTEM") == os.devnull
    assert os.environ.get("GIT_ATTR_NOSYSTEM") == "1"
    assert os.environ.get("GIT_TEMPLATE_DIR") == ""
    assert os.environ.get("GIT_CONFIG_COUNT") == "2"
    assert os.environ.get("GIT_CONFIG_KEY_0") == "core.excludesFile"
    assert os.environ.get("GIT_CONFIG_VALUE_0") == os.devnull
    assert os.environ.get("GIT_CONFIG_KEY_1") == "core.attributesFile"
    assert os.environ.get("GIT_CONFIG_VALUE_1") == os.devnull
    for key in _GIT_CONFIG_STRIP_EXACT:
        assert key not in os.environ, f"{key} should be stripped from os.environ"
    indexed = {k for k in os.environ if k.startswith(_GIT_CONFIG_INDEXED_PREFIXES)}
    assert indexed == _GIT_CONFIG_EXPECTED_INDEXED, f"unexpected indexed git config vars: {indexed}"


def test_git_config_list_and_commit_ignore_planted_home_gitconfig(tmp_path: Path):
    fake_home, fake_xdg, _, hook_marker = _plant_hostile_git_home(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()

    isolated_env = {**os.environ, "HOME": str(fake_home), "XDG_CONFIG_HOME": str(fake_xdg)}
    init_res = _run_git(repo, "init", "-q", "-b", "main", env=isolated_env)
    assert init_res.returncode == 0, init_res.stdout + init_res.stderr

    # Negative premise: without GIT_CONFIG_GLOBAL isolation, git reads the planted HOME/.gitconfig.
    unisolated_env = {k: v for k, v in isolated_env.items() if k != "GIT_CONFIG_GLOBAL"}
    premise = _run_git(repo, "config", "--list", env=unisolated_env)
    assert premise.returncode == 0, premise.stdout + premise.stderr
    assert "commit.gpgsign=true" in premise.stdout
    assert "gysttest.leaked=from-home" in premise.stdout

    # With conftest's environment intact, git config --list ignores the planted HOME and XDG configs.
    listed = _run_git(repo, "config", "--list", env=isolated_env)
    assert listed.returncode == 0, listed.stdout + listed.stderr
    assert "commit.gpgsign" not in listed.stdout
    assert "gysttest.leaked" not in listed.stdout
    assert "core.hookspath" not in listed.stdout.lower()

    # And a commit succeeds without invoking the broken SSH signer or the hostile pre-commit hook.
    (repo / "sample.txt").write_text("hello\n")
    add_res = _run_git(repo, "add", "sample.txt", env=isolated_env)
    assert add_res.returncode == 0, add_res.stdout + add_res.stderr
    commit_res = _run_git(
        repo,
        "-c",
        "user.email=ci@example.invalid",
        "-c",
        "user.name=ci",
        "commit",
        "-q",
        "-m",
        "isolated commit",
        env=isolated_env,
    )
    assert commit_res.returncode == 0, commit_res.stdout + commit_res.stderr
    assert not hook_marker.exists(), "hostile pre-commit hook from HOME/.gitconfig ran"


def test_git_init_and_commit_ignore_inherited_git_template_dir(tmp_path: Path):
    """Inherited GIT_TEMPLATE_DIR must not copy executable hooks into repos created during tests."""
    tpl_dir, tpl_marker = _plant_hostile_template_dir(tmp_path)

    # Negative premise: when GIT_TEMPLATE_DIR points to a hostile template, git init copies its
    # pre-commit hook and git commit executes it and fails.
    premise_repo = tmp_path / "premise-repo"
    premise_repo.mkdir()
    premise_env = {**os.environ, "GIT_TEMPLATE_DIR": str(tpl_dir)}
    assert _run_git(premise_repo, "init", "-q", "-b", "main", env=premise_env).returncode == 0
    assert (premise_repo / ".git" / "hooks" / "pre-commit").exists()
    (premise_repo / "sample.txt").write_text("premise\n")
    assert _run_git(premise_repo, "add", "sample.txt", env=premise_env).returncode == 0
    premise_commit = _run_git(
        premise_repo,
        "-c",
        "user.email=ci@example.invalid",
        "-c",
        "user.name=ci",
        "commit",
        "-q",
        "-m",
        "premise commit",
        env=premise_env,
    )
    assert premise_commit.returncode != 0
    assert tpl_marker.exists(), "negative premise failed: hostile template hook did not run"
    tpl_marker.unlink()

    # Protected path: conftest's GIT_TEMPLATE_DIR="" prevents copying or executing template hooks.
    assert os.environ.get("GIT_TEMPLATE_DIR") == ""
    isolated_repo = tmp_path / "isolated-repo"
    isolated_repo.mkdir()
    assert _run_git(isolated_repo, "init", "-q", "-b", "main", env=dict(os.environ)).returncode == 0
    assert not (isolated_repo / ".git" / "hooks" / "pre-commit").exists()
    (isolated_repo / "sample.txt").write_text("isolated\n")
    assert _run_git(isolated_repo, "add", "sample.txt", env=dict(os.environ)).returncode == 0
    isolated_commit = _run_git(
        isolated_repo,
        "-c",
        "user.email=ci@example.invalid",
        "-c",
        "user.name=ci",
        "commit",
        "-q",
        "-m",
        "isolated commit",
        env=dict(os.environ),
    )
    assert isolated_commit.returncode == 0, isolated_commit.stdout + isolated_commit.stderr
    assert not tpl_marker.exists(), "template pre-commit hook ran despite GIT_TEMPLATE_DIR isolation"


@pytest.mark.parametrize("use_xdg", [True, False], ids=["xdg-config-home", "home-dot-config"])
def test_git_add_and_check_attr_ignore_global_ignore_and_attributes_files(tmp_path: Path, use_xdg: bool):
    """Default global ignore/attributes under XDG_CONFIG_HOME or HOME/.config must not affect tests."""
    fake_home, fake_xdg, _, _ = _plant_hostile_git_home(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()

    isolated_env = {**os.environ, "HOME": str(fake_home)}
    if use_xdg:
        isolated_env["XDG_CONFIG_HOME"] = str(fake_xdg)
    else:
        isolated_env.pop("XDG_CONFIG_HOME", None)

    assert _run_git(repo, "init", "-q", "-b", "main", env=isolated_env).returncode == 0
    (repo / "sample.txt").write_text("hello\n")

    # Negative premise: with GIT_CONFIG_GLOBAL=/dev/null still set but without core.excludesFile /
    # core.attributesFile overrides, Git still reads the default global ignore and attributes files.
    unisolated_env = {
        k: v
        for k, v in isolated_env.items()
        if k != "GIT_CONFIG_COUNT" and not k.startswith(_GIT_CONFIG_INDEXED_PREFIXES)
    }
    premise_add = _run_git(repo, "add", "sample.txt", env=unisolated_env)
    assert premise_add.returncode != 0, "negative premise failed: git add did not fail on global ignore file"
    premise_attr = _run_git(repo, "check-attr", "filter", "sample.txt", env=unisolated_env)
    assert premise_attr.returncode == 0
    expected_filter = "hostile-xdg" if use_xdg else "hostile-home"
    assert f"filter: {expected_filter}" in premise_attr.stdout

    # Protected path: conftest's core.excludesFile/core.attributesFile overrides isolate git add
    # and git check-attr without clobbering HOME or XDG_CONFIG_HOME.
    add_res = _run_git(repo, "add", "sample.txt", env=isolated_env)
    assert add_res.returncode == 0, add_res.stdout + add_res.stderr
    attr_res = _run_git(repo, "check-attr", "filter", "sample.txt", env=isolated_env)
    assert attr_res.returncode == 0, attr_res.stdout + attr_res.stderr
    assert "filter: unspecified" in attr_res.stdout
    commit_res = _run_git(
        repo,
        "-c",
        "user.email=ci@example.invalid",
        "-c",
        "user.name=ci",
        "commit",
        "-q",
        "-m",
        "commit sample",
        env=isolated_env,
    )
    assert commit_res.returncode == 0, commit_res.stdout + commit_res.stderr


def test_pytest_subprocess_overrides_inherited_host_git_config_env(tmp_path: Path):
    """A child pytest loading tests/conftest.py overrides hostile inherited GIT_* config env vars."""
    fake_home, fake_xdg, hostile_cfg, hook_marker = _plant_hostile_git_home(tmp_path)
    tpl_dir, tpl_marker = _plant_hostile_template_dir(tmp_path)
    suite = tmp_path / "suite"
    suite.mkdir()
    shutil.copy2(CONFTEST, suite / "conftest.py")
    (suite / "test_probe.py").write_text(
        "import os\n"
        "import subprocess\n"
        "from pathlib import Path\n\n"
        "def test_isolated(tmp_path: Path):\n"
        '    assert os.environ["GIT_CONFIG_NOSYSTEM"] == "1"\n'
        '    assert os.environ["GIT_CONFIG_GLOBAL"] == os.devnull\n'
        '    assert os.environ["GIT_CONFIG_SYSTEM"] == os.devnull\n'
        '    assert os.environ["GIT_ATTR_NOSYSTEM"] == "1"\n'
        '    assert os.environ["GIT_TEMPLATE_DIR"] == ""\n'
        '    assert os.environ["GIT_CONFIG_COUNT"] == "2"\n'
        '    assert os.environ["GIT_CONFIG_KEY_0"] == "core.excludesFile"\n'
        '    assert os.environ["GIT_CONFIG_VALUE_0"] == os.devnull\n'
        '    assert os.environ["GIT_CONFIG_KEY_1"] == "core.attributesFile"\n'
        '    assert os.environ["GIT_CONFIG_VALUE_1"] == os.devnull\n'
        '    assert "GIT_CONFIG" not in os.environ\n'
        '    assert "GIT_CONFIG_PARAMETERS" not in os.environ\n'
        '    assert "GIT_CONFIG_KEY_2" not in os.environ\n'
        '    assert "GIT_CONFIG_VALUE_2" not in os.environ\n'
        '    repo = tmp_path / "r"\n'
        "    repo.mkdir()\n"
        "    subprocess.run(\n"
        '        ["git", "init", "-q", "-b", "main"],\n'
        "        cwd=repo,\n"
        "        check=True,\n"
        "        capture_output=True,\n"
        "        text=True,\n"
        "        timeout=30,\n"
        "        stdin=subprocess.DEVNULL,\n"
        "    )\n"
        '    assert not (repo / ".git" / "hooks" / "pre-commit").exists()\n'
        "    listed = subprocess.run(\n"
        '        ["git", "config", "--list"],\n'
        "        cwd=repo,\n"
        "        check=True,\n"
        "        capture_output=True,\n"
        "        text=True,\n"
        "        timeout=30,\n"
        "        stdin=subprocess.DEVNULL,\n"
        "    )\n"
        '    assert "commit.gpgsign" not in listed.stdout\n'
        '    assert "gysttest." not in listed.stdout\n'
        '    (repo / "sample.txt").write_text("ok\\n")\n'
        "    subprocess.run(\n"
        '        ["git", "add", "sample.txt"],\n'
        "        cwd=repo,\n"
        "        check=True,\n"
        "        capture_output=True,\n"
        "        text=True,\n"
        "        timeout=30,\n"
        "        stdin=subprocess.DEVNULL,\n"
        "    )\n"
        "    attr = subprocess.run(\n"
        '        ["git", "check-attr", "filter", "sample.txt"],\n'
        "        cwd=repo,\n"
        "        check=True,\n"
        "        capture_output=True,\n"
        "        text=True,\n"
        "        timeout=30,\n"
        "        stdin=subprocess.DEVNULL,\n"
        "    )\n"
        '    assert "filter: unspecified" in attr.stdout\n'
        "    subprocess.run(\n"
        '        ["git", "-c", "user.email=ci@example.invalid", "-c", "user.name=ci", "commit", "-q", "-m", "ok"],\n'
        "        cwd=repo,\n"
        "        check=True,\n"
        "        capture_output=True,\n"
        "        text=True,\n"
        "        timeout=30,\n"
        "        stdin=subprocess.DEVNULL,\n"
        "    )\n"
    )

    hostile_env = _child_pytest_env(
        {
            "HOME": str(fake_home),
            "XDG_CONFIG_HOME": str(fake_xdg),
            "GIT_CONFIG_NOSYSTEM": "0",
            "GIT_CONFIG_GLOBAL": str(hostile_cfg),
            "GIT_CONFIG_SYSTEM": str(hostile_cfg),
            "GIT_ATTR_NOSYSTEM": "0",
            "GIT_TEMPLATE_DIR": str(tpl_dir),
            "GIT_CONFIG": str(hostile_cfg),
            "GIT_CONFIG_PARAMETERS": "'gysttest.param=leaked'",
            "GIT_CONFIG_COUNT": "3",
            "GIT_CONFIG_KEY_0": "gysttest.counted0",
            "GIT_CONFIG_VALUE_0": "leaked0",
            "GIT_CONFIG_KEY_1": "gysttest.counted1",
            "GIT_CONFIG_VALUE_1": "leaked1",
            "GIT_CONFIG_KEY_2": "gysttest.counted2",
            "GIT_CONFIG_VALUE_2": "leaked2",
        }
    )
    res = subprocess.run(
        [sys.executable, "-m", "pytest", "-o", "addopts=", "-q"],
        cwd=suite,
        env=hostile_env,
        capture_output=True,
        text=True,
        timeout=60,
        stdin=subprocess.DEVNULL,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert not hook_marker.exists(), "hostile pre-commit hook ran despite conftest.py"
    assert not tpl_marker.exists(), "hostile template pre-commit hook ran despite conftest.py"

    # Negative control: without conftest.py, the exact same probe fails under the hostile env.
    (suite / "conftest.py").unlink()
    unprotected = subprocess.run(
        [sys.executable, "-m", "pytest", "-o", "addopts=", "-q"],
        cwd=suite,
        env=hostile_env,
        capture_output=True,
        text=True,
        timeout=60,
        stdin=subprocess.DEVNULL,
    )
    assert unprotected.returncode != 0, "probe should fail when conftest.py is absent"


def test_isolate_git_config_mutates_mapping_and_preserves_unrelated_keys():
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": "/home/example",
        "XDG_CONFIG_HOME": "/home/example/.config",
        "GIT_SSL_CAINFO": "/etc/ssl/certs/ca-certificates.crt",
        "GIT_CONFIG_NOSYSTEM": "0",
        "GIT_CONFIG_GLOBAL": "/home/example/.gitconfig",
        "GIT_CONFIG_SYSTEM": "/etc/gitconfig",
        "GIT_ATTR_NOSYSTEM": "0",
        "GIT_TEMPLATE_DIR": "/tmp/evil-template",
        "GIT_CONFIG": "/home/example/.gitconfig",
        "GIT_CONFIG_PARAMETERS": "'commit.gpgsign=true'",
        "GIT_CONFIG_COUNT": "3",
        "GIT_CONFIG_KEY_0": "commit.gpgsign",
        "GIT_CONFIG_VALUE_0": "true",
        "GIT_CONFIG_KEY_1": "core.hooksPath",
        "GIT_CONFIG_VALUE_1": "/tmp/hooks",
        "GIT_CONFIG_KEY_2": "gysttest.extra",
        "GIT_CONFIG_VALUE_2": "leaked",
    }
    gyst_conftest.isolate_git_config(env)
    assert env == {
        "PATH": "/usr/bin:/bin",
        "HOME": "/home/example",
        "XDG_CONFIG_HOME": "/home/example/.config",
        "GIT_SSL_CAINFO": "/etc/ssl/certs/ca-certificates.crt",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_TEMPLATE_DIR": "",
        "GIT_CONFIG_COUNT": "2",
        "GIT_CONFIG_KEY_0": "core.excludesFile",
        "GIT_CONFIG_VALUE_0": os.devnull,
        "GIT_CONFIG_KEY_1": "core.attributesFile",
        "GIT_CONFIG_VALUE_1": os.devnull,
    }
