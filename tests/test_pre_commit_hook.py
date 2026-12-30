"""The gitleaks pre-commit hook: one source, the CI pin, and what it does at a keyboard.

`.githooks/pre-commit` is copied byte for byte into adopted repositories by
scripts/new-repo.sh, so it cannot read security.yml at run time; these tests
hold its version and sha256 equal to the `gitleaks-version` and
`gitleaks-sha256` defaults there instead. The behavior tests run the hook in
a scratch git repository with a planted AWS-shaped key. The ones that need the
pinned binary download it through the hook itself into a temporary cache;
download failures fail the test when CI is set and skip locally when offline.
Cache and report tests use a local archive and a temporary copy of the hook
pinned to that archive.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tarfile
from dataclasses import dataclass
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parent.parent
HOOK = REPO / ".githooks" / "pre-commit"
NEW_REPO = REPO / "scripts" / "new-repo.sh"
SECURITY = REPO / ".github" / "workflows" / "security.yml"

# AWS's own documentation key is allowlisted by gitleaks; this shape is not.
# Built at run time so no credential-shaped literal sits in this file for the CI scan to find.
SECRET = "AKIA" + "YVP4CIPPERUWRIOD"
PLANTED = f'key = "{SECRET}"\n'


def hook_constant(name: str) -> str:
    match = re.search(rf'^{name}="([^"]+)"$', HOOK.read_text(), re.M)
    assert match, f"{name} not found in the hook"
    return match.group(1)


def test_the_hook_pins_the_same_gitleaks_as_security_yml():
    inputs = yaml.safe_load(SECURITY.read_text())[True]["workflow_call"]["inputs"]
    assert hook_constant("GITLEAKS_VERSION") == inputs["gitleaks-version"]["default"], (
        "the hook and security.yml pin different gitleaks versions: change both"
    )
    assert hook_constant("GITLEAKS_SHA256") == inputs["gitleaks-sha256"]["default"], (
        "the hook and security.yml pin different gitleaks hashes: change both"
    )


def test_the_hook_is_executable_and_never_prints_the_finding():
    assert HOOK.stat().st_mode & stat.S_IXUSR
    text = HOOK.read_text()
    assert "--redact" in text and "--pre-commit --staged" in text
    assert "--report-format json --report-path" in text
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    for field in ("RuleID", "File", "StartLine"):
        assert field in code, f"{field} must be extracted from the JSON report"
    for forbidden in ("Secret", "Match", "Description"):
        assert forbidden not in code, f"{forbidden} must never be read or printed"


def test_header_explains_the_limits_of_redaction():
    header = HOOK.read_text().split("set -euo pipefail", 1)[0].lower()
    assert "--redact" in header
    assert re.search(r"file ?names?", header)
    assert re.search(r"custom rule ?ids?", header)
    assert "never the secret" not in header


def git(cwd: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


@pytest.fixture
def scratch(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    git(repo, "config", "user.email", "t@example.invalid")
    git(repo, "config", "user.name", "t")
    return repo


def run_hook(repo: Path, cache: Path, *, hook: Path = HOOK, **env: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(hook)],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
        env={**os.environ, "GYST_CACHE_DIR": str(cache), **env},
    )


def test_offline_with_no_binary_warns_and_allows(scratch, tmp_path):
    (scratch / "a.env").write_text(PLANTED)
    git(scratch, "add", "a.env")
    result = run_hook(scratch, tmp_path / "cache", GYST_GITLEAKS_URL="file:///nonexistent")
    assert result.returncode == 0
    assert "NOT scanned" in result.stderr


def test_a_download_that_is_not_the_pinned_release_is_refused(scratch, tmp_path):
    served = tmp_path / "served"
    served.mkdir()
    version = hook_constant("GITLEAKS_VERSION")
    (served / f"gitleaks_{version}_linux_x64.tar.gz").write_bytes(b"not gitleaks")
    git(scratch, "add", "-A")
    result = run_hook(scratch, tmp_path / "cache", GYST_GITLEAKS_URL=served.as_uri())
    assert result.returncode == 1
    assert "pinned sha256" in result.stderr
    binaries = [p for p in (tmp_path / "cache").rglob("gitleaks") if p.is_file()]
    assert not binaries, "an unverified download must not leave a binary"


@dataclass
class OfflineHook:
    repo: Path
    hook: Path
    cache: Path
    archive: Path

    def run(self, **env: str):
        return run_hook(self.repo, self.cache, hook=self.hook, GYST_GITLEAKS_URL="file:///nonexistent", **env)

    def entry(self, component):
        return {
            "base": self.cache,
            "parent": self.archive.parent.parent,
            "version": self.archive.parent,
            "archive": self.archive,
            "dangling": self.archive,
        }[component]

    def assert_refused_before_scan(self, component):
        result = self.run()
        assert result.returncode == 1, result.stderr
        message = "pinned sha256" if component in ("archive", "dangling") else "unsafe gitleaks cache directory"
        assert message in result.stderr
        assert not (self.repo / "scanned").exists()


@pytest.fixture
def offline(scratch, tmp_path):
    version = hook_constant("GITLEAKS_VERSION")
    cache = tmp_path / "cache"
    directory = cache / "gitleaks" / version
    for path in (cache, directory.parent, directory):
        path.mkdir(mode=0o700)
    archive = directory / f"gitleaks_{version}_linux_x64.tar.gz"
    scanner = tmp_path / "scanner"
    scanner.write_text(
        r"""#!/bin/sh
printf "%s" "$0" > scanned
report_path=""
while [ "$#" -gt 0 ]; do
    if [ "$1" = "--report-path" ] && [ "$#" -ge 2 ]; then
        report_path="$2"
        shift 2
        continue
    fi
    shift
done
if [ -f finding.json ]; then
    cp -- finding.json "$report_path"
    exit 1
fi
if [ -f finding ]; then
    cat <<'JSON' > "$report_path"
[{"RuleID":"custom\u001b-rule","File":"settings\u0007\u0000\t.env",
"StartLine":42,"Secret":"private-content","Match":"private-match"}]
JSON
    exit 1
fi
"""
    )
    scanner.chmod(0o700)
    with tarfile.open(archive, "w:gz") as release:
        release.add(scanner, arcname="gitleaks")
    archive.chmod(0o600)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    hook = tmp_path / "pre-commit"
    hook.write_text(HOOK.read_text().replace(hook_constant("GITLEAKS_SHA256"), digest))
    hook.chmod(0o700)
    return OfflineHook(scratch, hook, cache, archive)


def test_download_caches_only_a_private_archive_and_scans_again_offline(offline):
    served = offline.cache.rename(offline.cache.parent / "served")
    source = served / offline.archive.relative_to(offline.cache)
    result = run_hook(offline.repo, offline.cache, hook=offline.hook, GYST_GITLEAKS_URL=source.parent.as_uri())
    assert result.returncode == 0, result.stderr
    assert offline.archive.read_bytes() == source.read_bytes()
    for path in (offline.cache, offline.archive.parent.parent, offline.archive.parent, offline.archive):
        assert path.stat().st_mode & 0o077 == 0
    assert list(offline.archive.parent.iterdir()) == [offline.archive]
    assert re.fullmatch(r"/proc/self/fd/[0-9]+/gitleaks", (offline.repo / "scanned").read_text())
    (offline.repo / "scanned").unlink()
    result = offline.run()
    assert result.returncode == 0, result.stderr
    assert (offline.repo / "scanned").exists()
    assert list(offline.archive.parent.iterdir()) == [offline.archive]


def test_offline_bad_cached_hash_is_refused(offline):
    offline.archive.write_bytes(b"wrong release")
    offline.assert_refused_before_scan("archive")


@pytest.mark.parametrize("component", ["base", "parent", "version", "archive", "dangling"])
def test_cache_symlinks_are_refused(offline, component):
    path = offline.entry(component)
    target = path.rename(path.with_suffix(".original"))
    path.symlink_to(path.with_suffix(".missing") if component == "dangling" else target)
    offline.assert_refused_before_scan(component)


@pytest.mark.parametrize("mode", [0o775, 0o757, 0o777])
@pytest.mark.parametrize("component", ["base", "parent", "version", "archive"])
def test_shared_writable_cache_entries_are_refused(offline, component, mode):
    path = offline.entry(component)
    path.chmod(mode & 0o666 if component == "archive" else mode)
    offline.assert_refused_before_scan(component)


@pytest.mark.parametrize("mode", [0o775, 0o757, 0o777])
def test_nonsticky_writable_ancestor_is_refused(offline, mode):
    parent = offline.cache.parent / "shared"
    parent.mkdir()
    offline.cache = offline.cache.rename(parent / "cache")
    parent.chmod(mode)
    offline.assert_refused_before_scan("ancestor")


def test_symlinked_ancestor_is_refused(offline):
    link = offline.cache.parent / "link"
    link.symlink_to(offline.cache.parent, target_is_directory=True)
    offline.cache = link / "cache"
    offline.assert_refused_before_scan("ancestor")


def test_sticky_writable_ancestor_allows_private_cache(offline):
    parent = offline.cache.parent / "shared"
    parent.mkdir()
    offline.cache = offline.cache.rename(parent / "cache")
    parent.chmod(0o1777)
    result = offline.run()
    assert result.returncode == 0, result.stderr
    assert (offline.repo / "scanned").exists()


def test_missing_ancestors_are_created_privately(offline):
    parent = offline.cache.parent / "new" / "nested"
    result = run_hook(offline.repo, parent / "cache", hook=offline.hook, GYST_GITLEAKS_URL="file:///nonexistent")
    assert result.returncode == 0, result.stderr
    assert "NOT scanned" in result.stderr
    for path in (parent.parent, parent, parent / "cache"):
        assert path.stat().st_uid == os.getuid()
        assert stat.S_IMODE(path.stat().st_mode) == 0o700


@pytest.mark.parametrize("symlink", [False, True])
def test_only_the_verified_archive_supplies_the_executable(offline, symlink):
    cached = offline.archive.parent / "gitleaks"
    canary = offline.cache.parent / "canary" if symlink else cached
    canary.write_text("#!/bin/sh\ntouch ran-canary\n")
    canary.chmod(0o700)
    if symlink:
        cached.symlink_to(canary)
    result = offline.run()
    assert result.returncode == 0, result.stderr
    assert not (offline.repo / "ran-canary").exists()
    assert (offline.repo / "scanned").exists()


def test_report_preserves_metadata_without_ascii_controls(offline):
    (offline.repo / "finding").touch()
    result = offline.run()
    assert result.returncode == 1
    assert "RuleID=custom-rule File=settings.env Line=42" in result.stderr
    output = result.stdout + result.stderr
    assert "private-content" not in output
    assert "private-match" not in output
    assert not re.search(r"[\x00-\x09\x0b-\x1f\x7f-\x9f\u2028\u2029]", output)


def _write_newline_spoof_report(repo: Path) -> None:
    payload = [
        {
            "RuleID": "custom\nRuleID: spoofed-rule\r\nFile: evil.env\nLine: 99",
            "File": "settings.env\nRuleID: spoofed-file\nFile: other.env\nLine: 7\u2028RuleID=fake",
            "StartLine": 42,
            "Secret": "private-content",
            "Match": "private-match",
        }
    ]
    (repo / "finding.json").write_text(json.dumps(payload), encoding="utf-8")


def test_embedded_newlines_in_rule_or_filename_cannot_spoof_findings(offline):
    _write_newline_spoof_report(offline.repo)
    result = offline.run()
    assert result.returncode == 1
    finding_lines = [line for line in result.stderr.splitlines() if line.startswith("  RuleID=")]
    assert len(finding_lines) == 1, result.stderr
    assert finding_lines[0].startswith("  RuleID=custom") and finding_lines[0].endswith(" Line=42")
    assert not any(line.lstrip().startswith("RuleID: spoofed") for line in result.stderr.splitlines())
    output = result.stdout + result.stderr
    assert "private-content" not in output
    assert "private-match" not in output
    assert not re.search(r"[\x00-\x09\x0b-\x1f\x7f-\x9f\u2028\u2029]", output)


def test_malformed_json_report_fails_closed_without_leaking_body(offline):
    (offline.repo / "finding.json").write_text("{not-json private-content", encoding="utf-8")
    result = offline.run()
    assert result.returncode == 1
    assert "unreadable JSON report" in result.stderr
    assert "private-content" not in result.stdout + result.stderr


def test_empty_json_report_on_exit_one_reports_scan_failure(offline):
    (offline.repo / "finding.json").write_text("[]", encoding="utf-8")
    result = offline.run()
    assert result.returncode == 1
    assert "not scanned" in result.stderr


def _minimal_bin_dir(tmp_path: Path, name: str, *, include_jq: bool) -> Path:
    bin_dir = tmp_path / name
    bin_dir.mkdir()
    tools = [
        "bash",
        "cat",
        "chmod",
        "cp",
        "git",
        "grep",
        "gzip",
        "id",
        "mkdir",
        "mktemp",
        "rm",
        "sed",
        "sh",
        "sha256sum",
        "stat",
        "tar",
        "tr",
        "uname",
    ]
    if include_jq:
        tools.append("jq")
    for tool in tools:
        found = shutil.which(tool)
        assert found is not None, f"required tool missing: {tool}"
        (bin_dir / tool).symlink_to(found)
    return bin_dir


def test_jq_fallback_blocks_newline_spoofing_without_python3(offline, tmp_path):
    if shutil.which("jq") is None:
        message = "jq is required by tests/test_pre_commit_hook.py"
        if os.environ.get("CI"):
            pytest.fail(message)
        pytest.skip(message)
    bin_dir = _minimal_bin_dir(tmp_path, "jq-only-bin", include_jq=True)
    _write_newline_spoof_report(offline.repo)
    result = offline.run(PATH=str(bin_dir))
    assert result.returncode == 1
    finding_lines = [line for line in result.stderr.splitlines() if line.startswith("  RuleID=")]
    assert len(finding_lines) == 1, result.stderr
    assert finding_lines[0].startswith("  RuleID=custom") and finding_lines[0].endswith(" Line=42")
    assert "private-content" not in result.stdout + result.stderr
    assert not re.search(r"[\x00-\x09\x0b-\x1f\x7f-\x9f\u2028\u2029]", result.stdout + result.stderr)


def test_missing_json_parsers_still_refuse_commit_without_leaking(offline, tmp_path):
    bin_dir = _minimal_bin_dir(tmp_path, "no-parser-bin", include_jq=False)
    _write_newline_spoof_report(offline.repo)
    result = offline.run(PATH=str(bin_dir))
    assert result.returncode == 1
    assert "Commit refused." in result.stderr
    assert "install python3 or jq" in result.stderr
    assert "private-content" not in result.stdout + result.stderr


def _warm_gitleaks_cache(cache: Path, repo: Path, *, hook: Path = HOOK, **env: str) -> Path:
    """Fetch and verify the pinned gitleaks release through the hook; fail in CI or skip offline locally."""
    result = run_hook(repo, cache, hook=hook, **env)
    if "NOT scanned" in result.stderr:
        message = f"cannot download the pinned gitleaks release (offline): {result.stderr.strip()}"
        if os.environ.get("CI"):
            pytest.fail(message)
        pytest.skip("cannot download the pinned gitleaks release (offline)")
    assert result.returncode == 0, result.stderr
    return cache


@pytest.fixture(scope="module")
def warm_cache(tmp_path_factory) -> Path:
    """The pinned binary, fetched and verified by the hook itself; fail in CI, skip locally when offline."""
    cache = tmp_path_factory.mktemp("cache")
    repo = tmp_path_factory.mktemp("warm")
    git(repo, "init", "-q")
    return _warm_gitleaks_cache(cache, repo)


def test_a_planted_key_is_refused_naming_rule_and_file_but_not_the_secret(scratch, warm_cache):
    (scratch / "settings.env").write_text(PLANTED)
    git(scratch, "add", "settings.env")
    result = run_hook(scratch, warm_cache)
    assert result.returncode == 1
    assert "aws-access-token" in result.stderr and "settings.env" in result.stderr
    assert SECRET not in result.stdout + result.stderr


def test_a_clean_commit_passes(scratch, warm_cache):
    (scratch / "readme.txt").write_text("nothing to see\n")
    git(scratch, "add", "readme.txt")
    assert run_hook(scratch, warm_cache).returncode == 0


def test_the_repositorys_gitleaks_toml_is_honoured(scratch, warm_cache):
    (scratch / "settings.env").write_text(PLANTED)
    (scratch / ".gitleaks.toml").write_text('[extend]\nuseDefault = true\n[[allowlists]]\npaths = ["settings.env"]\n')
    git(scratch, "add", "-A")
    assert run_hook(scratch, warm_cache).returncode == 0


def test_a_broken_config_refuses_rather_than_skipping_the_scan(scratch, warm_cache):
    (scratch / ".gitleaks.toml").write_text("garbage = [\n")
    git(scratch, "add", "-A")
    result = run_hook(scratch, warm_cache)
    assert result.returncode == 1
    assert "not scanned" in result.stderr


def test_the_hook_blocks_a_real_commit_and_no_verify_passes_it(scratch, warm_cache):
    git(scratch, "config", "core.hooksPath", str(HOOK.parent))
    (scratch / "settings.env").write_text(PLANTED)
    git(scratch, "add", "settings.env")
    env = {**os.environ, "GYST_CACHE_DIR": str(warm_cache)}
    blocked = subprocess.run(["git", "commit", "-q", "-m", "x"], cwd=scratch, env=env, capture_output=True, text=True)
    assert blocked.returncode != 0
    passed = subprocess.run(
        ["git", "commit", "-q", "--no-verify", "-m", "x"], cwd=scratch, env=env, capture_output=True, text=True
    )
    assert passed.returncode == 0


# --- scripts/new-repo.sh writes it ----------------------------------------


def adopt(tmp_path: Path, files: dict[str, str]) -> Path:
    tree = tmp_path / "tree"
    for name, text in files.items():
        (tree / name).parent.mkdir(parents=True, exist_ok=True)
        (tree / name).write_text(text)
    out = tmp_path / "out"
    out.mkdir()
    result = subprocess.run(
        [
            str(NEW_REPO),
            "ChiefGyk3D/example",
            "--dry-run",
            "--path",
            str(tree),
            "--out",
            str(out),
            "--pin",
            "v9.9.9",
            "--sha",
            "d5d9556afeeb06f78419b91ecb5d146e789c6d51",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    return out


def test_new_repo_writes_a_byte_identical_executable_hook(tmp_path):
    out = adopt(tmp_path, {"lib/common.sh": "#!/usr/bin/env bash\n  echo hi\n"})
    written = out / ".githooks" / "pre-commit"
    assert written.read_bytes() == HOOK.read_bytes()
    assert written.stat().st_mode & stat.S_IXUSR


def test_new_repo_adds_the_hooks_path_line_to_a_developing_section_once(tmp_path):
    readme = "# T\n\n## Developing\n\nRun the tests.\n"
    out = adopt(tmp_path, {"lib/common.sh": "#!/usr/bin/env bash\n  echo hi\n", "README.md": readme})
    text = (out / "README.md").read_text()
    assert text.count("git config core.hooksPath .githooks") == 1
    assert text.index("## Developing") < text.index("core.hooksPath") < text.index("Run the tests.")


def test_new_repo_leaves_a_readme_with_the_line_or_no_section_alone(tmp_path):
    out = adopt(tmp_path, {"lib/common.sh": "#!/usr/bin/env bash\n  echo hi\n", "README.md": "# T\n\nno section\n"})
    assert not (out / "README.md").exists()
