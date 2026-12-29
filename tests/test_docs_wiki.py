"""The docs-pages and wiki-publish workflows, and the two pull-request checks.

The general rules (pinning, permissions, harden-runner, injection) are held
for every reusable workflow in test_workflows.py. This file holds what is
particular to these: where the write grants sit, what only runs on the default
branch, and, for the wiki, the generate validator and publish script themselves
run against local git repositories, because a script nobody runs is a script
nobody tested.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parent.parent
WORKFLOWS = REPO / ".github" / "workflows"
DEFAULT_BRANCH_ONLY = "github.ref == format('refs/heads/{0}', github.event.repository.default_branch)"
VALID_PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 16
VALID_JPG = b"\xff\xd8\xff\xe0" + b"\x00" * 12
VALID_GIF = b"GIF89a" + b"\x00" * 12
VALID_WEBP = b"RIFF\x10\x00\x00\x00WEBP" + b"\x00" * 8


def load(name: str) -> dict:
    return yaml.safe_load((WORKFLOWS / name).read_text())


def calls(name: str) -> dict:
    doc = load(name)
    return (doc.get("on") or doc.get(True))["workflow_call"]


def step(job: dict, name_prefix: str) -> dict:
    found = [s for s in job["steps"] if str(s.get("name", "")).startswith(name_prefix)]
    assert len(found) == 1, f"expected exactly one step starting {name_prefix!r}, found {len(found)}"
    return found[0]


# --- docs-pages -------------------------------------------------------------


def test_docs_pages_defaults_are_the_documented_ones():
    inputs = calls("docs-pages.yml")["inputs"]
    assert inputs["build-command"]["default"] == "mkdocs build --strict"
    assert inputs["install-command"]["default"] == 'pip install -e ".[docs]"'
    assert inputs["python-version"]["default"] == "3.13"
    assert inputs["deploy"]["default"] is True


def test_docs_pages_holds_the_pages_writes_on_the_deploy_job_alone():
    jobs = load("docs-pages.yml")["jobs"]
    assert jobs["deploy"]["permissions"] == {"pages": "write", "id-token": "write"}
    assert jobs["build"]["permissions"] == {"contents": "read"}, "the job that runs the caller's build holds no token"
    assert load("docs-pages.yml")["permissions"] == {"contents": "read"}


def test_docs_pages_deploys_only_from_the_default_branch_and_never_from_a_pull_request():
    jobs = load("docs-pages.yml")["jobs"]
    cond = jobs["deploy"]["if"]
    assert "inputs.deploy" in cond and "github.event_name != 'pull_request'" in cond and DEFAULT_BRANCH_ONLY in cond
    upload = step(jobs["build"], "Upload the Pages artifact")
    assert upload["if"] == cond, "the artifact is uploaded exactly when the deploy will run"
    assert jobs["deploy"]["needs"] == "build"
    assert "pull_request" in cond


def test_docs_pages_serialises_deployments_without_cancelling_one():
    deploy = load("docs-pages.yml")["jobs"]["deploy"]
    assert deploy["concurrency"] == {"group": "pages", "cancel-in-progress": False}
    assert deploy["environment"]["name"] == "github-pages"


def test_docs_pages_says_what_to_do_when_pages_is_not_configured():
    deploy = load("docs-pages.yml")["jobs"]["deploy"]
    check = step(deploy, "Check that Pages is set up")
    assert "Source to GitHub Actions" in check["run"] and "/settings/pages" in check["run"]
    assert deploy["steps"].index(check) < len(deploy["steps"]) - 1, "the check runs before deploy-pages"
    assert check["env"]["GH_TOKEN"] == "${{ github.token }}"


# --- wiki-publish -----------------------------------------------------------


def test_wiki_publish_generates_read_only_and_publishes_with_the_only_write():
    jobs = load("wiki-publish.yml")["jobs"]
    assert jobs["generate"]["permissions"] == {"contents": "read"}
    assert jobs["publish"]["permissions"] == {"contents": "write"}
    assert jobs["publish"]["needs"] == "generate"
    checkouts = [s for s in jobs["publish"]["steps"] if str(s.get("uses", "")).startswith("actions/checkout@")]
    assert [s["with"]["repository"] for s in checkouts] == ["${{ github.repository }}.wiki"], (
        "the job holding the write token checks out the wiki and nothing else, and runs none of the caller's code"
    )
    assert "inputs.generate-command" not in str(jobs["publish"])
    assert "inputs.install-command" not in str(jobs["publish"])


def test_wiki_publish_publishes_only_from_the_default_branch_and_never_cancels():
    jobs = load("wiki-publish.yml")["jobs"]
    cond = jobs["publish"]["if"]
    assert "inputs.publish" in cond and "github.event_name != 'pull_request'" in cond and DEFAULT_BRANCH_ONLY in cond
    assert "if" not in jobs["generate"], "generation runs on pull requests so a broken generator fails the review"
    assert jobs["publish"]["concurrency"] == {"group": "wiki", "cancel-in-progress": False}


def test_wiki_publish_generate_command_is_required_and_has_no_default():
    spec = calls("wiki-publish.yml")["inputs"]["generate-command"]
    assert spec["required"] is True and "default" not in spec
    assert calls("wiki-publish.yml")["inputs"]["out-dir"]["default"] == "wiki-out"
    expected_sha = calls("wiki-publish.yml")["inputs"]["expected-sha"]
    assert expected_sha["type"] == "string" and expected_sha["default"] == ""


def test_wiki_publish_uses_per_run_artifact_digest_and_env_only_expected_sha():
    jobs = load("wiki-publish.yml")["jobs"]
    gen = jobs["generate"]
    pub = jobs["publish"]
    assert gen["outputs"] == {
        "tree-digest": "${{ steps.validate.outputs.tree-digest }}",
        "file-count": "${{ steps.validate.outputs.file-count }}",
    }
    upload = step(gen, "Keep the tree for the publish job")
    download = step(pub, "Download the generated tree")
    expected_artifact = "wiki-tree-${{ github.run_id }}-${{ github.run_attempt }}"
    assert upload["with"]["name"] == expected_artifact
    assert upload["with"]["include-hidden-files"] is False
    assert upload["with"]["if-no-files-found"] == "error"
    assert download["with"]["name"] == expected_artifact

    publish_step = step(pub, "Replace the wiki")
    env = publish_step["env"]
    assert env["TREE_DIGEST"] == "${{ needs.generate.outputs.tree-digest }}"
    assert env["FILE_COUNT"] == "${{ needs.generate.outputs.file-count }}"
    assert env["EXPECTED_SHA"] == "${{ inputs.expected-sha }}"
    assert env["DEFAULT_BRANCH"] == "${{ github.event.repository.default_branch }}"
    assert env["SERVER_URL"] == "${{ github.server_url }}"
    for job in (gen, pub):
        for s in job["steps"]:
            if isinstance(s.get("run"), str):
                assert "${{" not in s["run"], f"step {s.get('name')!r} interpolates template syntax in run:"


def test_wiki_publish_hands_git_no_credential_in_a_variable_header_or_url():
    text = (WORKFLOWS / "wiki-publish.yml").read_text().lower()
    for banned in ("extraheader", "base64", "add-mask", "x-access-token", "@github.com"):
        assert banned not in text, f"wiki-publish.yml mentions {banned!r}"
    publish = load("wiki-publish.yml")["jobs"]["publish"]
    checkout = step(publish, "Check out the wiki")
    assert checkout["uses"].startswith("actions/checkout@")
    assert checkout["continue-on-error"] is True
    assert checkout["with"]["repository"] == "${{ github.repository }}.wiki"
    assert checkout["with"]["path"] == "wiki"
    assert checkout["with"]["token"] == "${{ github.token }}"
    assert checkout["with"]["persist-credentials"] is True
    assert "TOKEN" not in str([s.get("env") for s in publish["steps"]]), "no step receives the token as a variable"


# The generate validator and the two publish scripts, run for real in scratch
# workspaces: the test makes `wiki/` the way the checkout does (a clone), and
# maps `https://example.invalid/` to local bare repositories via git config so
# both `git push` and `git ls-remote` run for real with zero network access.


GIT_ISOLATED_ENV = {
    **os.environ,
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_CONFIG_SYSTEM": "/dev/null",
}


def _init_source_repo(tmp_path: Path, branch: str = "main") -> tuple[Path, Path, str]:
    remote = tmp_path / "owner" / "repo.git"
    remote.parent.mkdir(parents=True, exist_ok=True)
    seed = tmp_path / "source-seed"
    subprocess.run(["git", "init", "-q", "--bare", "-b", branch, str(remote)], env=GIT_ISOLATED_ENV, check=True)
    subprocess.run(["git", "init", "-q", "-b", branch, str(seed)], env=GIT_ISOLATED_ENV, check=True)
    (seed / "README.md").write_text("v1\n")
    git = ["git", "-C", str(seed), "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    subprocess.run([*git, "add", "-A"], env=GIT_ISOLATED_ENV, check=True)
    subprocess.run([*git, "commit", "-qm", "initial"], env=GIT_ISOLATED_ENV, check=True)
    subprocess.run([*git, "push", "-q", str(remote), branch], env=GIT_ISOLATED_ENV, check=True)
    sha = subprocess.run(
        ["git", "-C", str(seed), "rev-parse", "HEAD"],
        env=GIT_ISOLATED_ENV,
        capture_output=True,
        text=True,
        check=True,
    )
    return remote, seed, sha.stdout.strip()


def _advance_source_repo(remote: Path, seed: Path, branch: str = "main", text: str = "v2\n") -> str:
    (seed / "README.md").write_text(text)
    git = ["git", "-C", str(seed), "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    subprocess.run([*git, "add", "-A"], env=GIT_ISOLATED_ENV, check=True)
    subprocess.run([*git, "commit", "-qm", "advance"], env=GIT_ISOLATED_ENV, check=True)
    subprocess.run([*git, "push", "-q", str(remote), branch], env=GIT_ISOLATED_ENV, check=True)
    sha = subprocess.run(
        ["git", "-C", str(seed), "rev-parse", "HEAD"],
        env=GIT_ISOLATED_ENV,
        capture_output=True,
        text=True,
        check=True,
    )
    return sha.stdout.strip()


def _parse_github_output(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not path.is_file():
        return out
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
    return out


def _tree_digest(tree: Path) -> tuple[str, int]:
    entries = []
    for p in sorted(tree.rglob("*")):
        if p.is_file() and not p.is_symlink():
            rel = p.relative_to(tree).as_posix()
            entries.append((rel, hashlib.sha256(p.read_bytes()).hexdigest()))
    entries.sort(key=lambda item: item[0].encode("utf-8"))
    manifest = "".join(f"{digest}  {rel}\n" for rel, digest in entries).encode("utf-8")
    return hashlib.sha256(manifest).hexdigest(), len(entries)


@pytest.fixture
def wiki_env(tmp_path: Path):
    doc = load("wiki-publish.yml")
    gen_job = doc["jobs"]["generate"]
    pub_job = doc["jobs"]["publish"]
    gen_cmd_step = step(gen_job, "Generate the wiki pages")["run"]
    validate_script = step(gen_job, "Validate and hash the generated tree")["run"]
    guard = step(pub_job, "Check that the wiki exists")["run"]
    publish = step(pub_job, "Replace the wiki")["run"]

    remote = tmp_path / "remote.git"
    seed = tmp_path / "seed"
    subprocess.run(["git", "init", "-q", "--bare", "-b", "master", str(remote)], env=GIT_ISOLATED_ENV, check=True)
    subprocess.run(["git", "init", "-q", "-b", "master", str(seed)], env=GIT_ISOLATED_ENV, check=True)
    (seed / "Old.md").write_text("stale page\n")
    (seed / "Keep.md").write_text("old text\n")
    git = ["git", "-C", str(seed), "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    subprocess.run([*git, "add", "-A"], env=GIT_ISOLATED_ENV, check=True)
    subprocess.run([*git, "commit", "-qm", "first page"], env=GIT_ISOLATED_ENV, check=True)
    subprocess.run([*git, "push", "-q", str(remote), "master"], env=GIT_ISOLATED_ENV, check=True)

    source_remote, source_seed, source_head = _init_source_repo(tmp_path)

    gen_repo = tmp_path / "gen-repo"
    gen_repo.mkdir()
    tree = gen_repo / "wiki-out"
    tree.mkdir()
    (tree / "Keep.md").write_text("new text\n")
    (tree / "Added.md").write_text("added\n")
    workspace = tmp_path / "workspace"

    def run_generate_step(out_dir: str = "wiki-out", command: str = "true", cwd: Path | None = None):
        env = {
            **os.environ,
            "OUT_DIR": out_dir,
            "COMMAND": command,
            "SOURCE_SHA": source_head,
        }
        return subprocess.run(
            ["bash", "-c", gen_cmd_step],
            env=env,
            cwd=cwd or gen_repo,
            capture_output=True,
            text=True,
            timeout=30,
        )

    def run_validate(out_dir: str = "wiki-out", cwd: Path | None = None):
        gh_out = tmp_path / "github_output.txt"
        if gh_out.exists():
            gh_out.unlink()
        env = {
            **os.environ,
            "OUT_DIR": out_dir,
            "GITHUB_OUTPUT": str(gh_out),
        }
        res = subprocess.run(
            ["bash", "-c", validate_script],
            env=env,
            cwd=cwd or gen_repo,
            capture_output=True,
            text=True,
            timeout=30,
        )
        return res, _parse_github_output(gh_out)

    def run_publish(
        sha: str,
        *,
        exists: bool = True,
        tree_path: Path | None = None,
        tree_digest: str | None = None,
        file_count: str | None = None,
        expected_sha: str = "",
        default_branch: str = "main",
        server_url: str = "https://example.invalid",
        repo_name: str = "owner/repo",
        map_source_remote: bool = True,
        post_commit_hook: str | None = None,
    ):
        subprocess.run(["rm", "-rf", str(workspace)], check=True)
        workspace.mkdir()
        if exists:
            subprocess.run(
                ["git", "clone", "-q", str(remote), str(workspace / "wiki")], env=GIT_ISOLATED_ENV, check=True
            )
            if post_commit_hook is not None:
                hook = workspace / "wiki" / ".git" / "hooks" / "post-commit"
                hook.parent.mkdir(parents=True, exist_ok=True)
                hook.write_text(post_commit_hook, encoding="utf-8")
                hook.chmod(0o755)

        target_tree = tree_path if tree_path is not None else tree
        if tree_digest is None or file_count is None:
            computed_digest, computed_count = (
                _tree_digest(target_tree) if target_tree.is_dir() and not target_tree.is_symlink() else ("0" * 64, 1)
            )
            if tree_digest is None:
                tree_digest = computed_digest
            if file_count is None:
                file_count = str(max(computed_count, 1))

        env = {
            **os.environ,
            "REPO": repo_name,
            "SERVER_URL": server_url,
            "DEFAULT_BRANCH": default_branch,
            "SOURCE_SHA": sha,
            "EXPECTED_SHA": expected_sha,
            "TREE": str(target_tree),
            "TREE_DIGEST": tree_digest,
            "FILE_COUNT": file_count,
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_SYSTEM": "/dev/null",
        }
        if map_source_remote:
            env["GIT_CONFIG_COUNT"] = "1"
            env["GIT_CONFIG_KEY_0"] = f"url.file://{tmp_path}/.insteadOf"
            env["GIT_CONFIG_VALUE_0"] = "https://example.invalid/"

        result = subprocess.run(
            ["bash", "-c", guard], env=env, cwd=workspace, capture_output=True, text=True, timeout=30
        )
        if result.returncode != 0:
            return result
        return subprocess.run(
            ["bash", "-c", publish], env=env, cwd=workspace, capture_output=True, text=True, timeout=30
        )

    return {
        "run": run_publish,
        "run_validate": run_validate,
        "run_generate_step": run_generate_step,
        "remote": remote,
        "tree": tree,
        "gen_repo": gen_repo,
        "source_remote": source_remote,
        "source_seed": source_seed,
        "source_head": source_head,
        "tmp_path": tmp_path,
    }


def remote_files(remote: Path) -> dict[str, bytes]:
    names = subprocess.run(
        ["git", "-C", str(remote), "ls-tree", "-r", "--name-only", "master"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.splitlines()
    return {
        n: subprocess.run(["git", "-C", str(remote), "show", f"master:{n}"], capture_output=True, check=True).stdout
        for n in names
    }


def remote_modes(remote: Path) -> dict[str, str]:
    out = subprocess.run(
        ["git", "-C", str(remote), "ls-tree", "-r", "master"], capture_output=True, text=True, check=True
    ).stdout
    modes = {}
    for line in out.splitlines():
        meta, name = line.split("\t", 1)
        modes[name] = meta.split()[0]
    return modes


def remote_log(remote: Path) -> list[str]:
    out = subprocess.run(
        ["git", "-C", str(remote), "log", "--format=%an <%ae> %s"], capture_output=True, text=True, check=True
    ).stdout
    return out.strip().splitlines()


def test_publish_replaces_the_wiki_commits_as_the_bot_and_names_the_source(wiki_env):
    val, outputs = wiki_env["run_validate"]()
    assert val.returncode == 0, val.stdout + val.stderr
    result = wiki_env["run"]("abc1234", tree_digest=outputs["tree-digest"], file_count=outputs["file-count"])
    assert result.returncode == 0, result.stdout + result.stderr
    assert remote_files(wiki_env["remote"]) == {
        "Keep.md": b"new text\n",
        "Added.md": b"added\n",
    }, "the stale page must be gone"
    assert remote_modes(wiki_env["remote"]) == {"Keep.md": "100644", "Added.md": "100644"}
    head = remote_log(wiki_env["remote"])[0]
    assert head.startswith("github-actions[bot] <41898282+github-actions[bot]@users.noreply.github.com>")
    assert "abc1234" in head and "owner/repo" in head


def test_publish_pushes_nothing_when_nothing_changed(wiki_env):
    assert wiki_env["run"]("one").returncode == 0
    before = remote_log(wiki_env["remote"])
    second = wiki_env["run"]("two")
    assert second.returncode == 0 and "already current" in second.stdout
    assert remote_log(wiki_env["remote"]) == before, "an unchanged tree must not make a commit"


def test_publish_refuses_an_empty_tree_rather_than_emptying_the_wiki(wiki_env):
    tree = wiki_env["tree"]
    for f in tree.iterdir():
        f.unlink()
    val, _ = wiki_env["run_validate"]()
    assert val.returncode != 0 and "empty" in val.stdout
    before = remote_files(wiki_env["remote"])
    result = wiki_env["run"]("abc", tree_digest="a" * 64, file_count="1")
    assert result.returncode != 0 and "empty" in result.stdout
    assert remote_files(wiki_env["remote"]) == before


def test_publish_names_the_one_time_step_when_the_wiki_does_not_exist(wiki_env):
    result = wiki_env["run"]("abc", exists=False)
    assert result.returncode != 0
    expected = (
        "The wiki has no first page yet: open https://example.invalid/owner/repo/wiki, "
        "create any page once, then re-run"
    )
    assert expected in result.stdout


def test_publish_accepts_subdirectories_and_valid_wiki_images_and_strips_exec_bit(wiki_env):
    tree = wiki_env["tree"]
    (tree / "guides").mkdir()
    (tree / "guides" / "Setup.md").write_text("# Setup\n")
    (tree / "guides" / "Setup.md").chmod(0o755)
    (tree / "images").mkdir()
    (tree / "images" / "a.png").write_bytes(VALID_PNG)
    (tree / "images" / "b.jpg").write_bytes(VALID_JPG)
    (tree / "images" / "c.gif").write_bytes(VALID_GIF)
    (tree / "images" / "d.webp").write_bytes(VALID_WEBP)
    (tree / "images" / "e.svg").write_text('<svg xmlns="http://www.w3.org/2000/svg"></svg>\n')

    val, outputs = wiki_env["run_validate"]()
    assert val.returncode == 0, val.stdout + val.stderr
    res = wiki_env["run"]("abc1234", tree_digest=outputs["tree-digest"], file_count=outputs["file-count"])
    assert res.returncode == 0, res.stdout + res.stderr
    files = remote_files(wiki_env["remote"])
    assert files["guides/Setup.md"] == b"# Setup\n"
    assert files["images/a.png"] == VALID_PNG
    assert files["images/e.svg"] == b'<svg xmlns="http://www.w3.org/2000/svg"></svg>\n'
    assert all(mode == "100644" for mode in remote_modes(wiki_env["remote"]).values())


# --- issue #431: hostile tree validation ------------------------------------


@pytest.mark.parametrize(
    ("setup_kind", "needle"),
    [
        ("file_symlink", "symlink"),
        ("dir_symlink", "symlink"),
        ("git_dir", "hidden or metadata"),
        ("git_upper_dir", "hidden or metadata"),
        ("gitmodules", "hidden or metadata"),
        ("nested_git", "hidden or metadata"),
        ("hidden_file", "hidden or metadata"),
        ("shell_script", "disallowed file type"),
        ("python_script", "disallowed file type"),
        ("extensionless", "disallowed file type"),
        ("nul_in_md", "NUL byte"),
        ("bad_utf8_in_md", "non-UTF-8"),
        ("fake_png", "image header"),
        ("fake_jpg", "image header"),
        ("fake_gif", "image header"),
        ("fake_webp", "image header"),
        ("empty_subdir", "empty directory"),
        ("case_collision", "case-insensitive path collision"),
        ("fifo", "non-regular file"),
    ],
)
def test_both_generate_and_publish_refuse_hostile_tree_entries(wiki_env, setup_kind, needle):
    tree = wiki_env["tree"]
    outside = wiki_env["tmp_path"] / "outside.md"
    outside.write_text("secret\n")
    outside_dir = wiki_env["tmp_path"] / "outside_dir"
    outside_dir.mkdir()
    (outside_dir / "Leak.md").write_text("secret\n")

    if setup_kind == "file_symlink":
        (tree / "Link.md").symlink_to(outside)
    elif setup_kind == "dir_symlink":
        (tree / "sub").symlink_to(outside_dir)
    elif setup_kind == "git_dir":
        (tree / ".git").mkdir()
        (tree / ".git" / "config").write_text("[core]\n")
    elif setup_kind == "git_upper_dir":
        (tree / ".GIT").mkdir()
        (tree / ".GIT" / "config").write_text("[core]\n")
    elif setup_kind == "gitmodules":
        (tree / ".gitmodules").write_text("[submodule]\n")
    elif setup_kind == "nested_git":
        (tree / "sub" / ".git").mkdir(parents=True)
        (tree / "sub" / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    elif setup_kind == "hidden_file":
        (tree / ".env").write_text("SECRET=1\n")
    elif setup_kind == "shell_script":
        (tree / "run.sh").write_text("#!/bin/sh\nid\n")
    elif setup_kind == "python_script":
        (tree / "hook.py").write_text("print(1)\n")
    elif setup_kind == "extensionless":
        (tree / "payload").write_bytes(b"\x7fELF\x02\x01\x01\x00")
    elif setup_kind == "nul_in_md":
        (tree / "Evil.md").write_bytes(b"# Hi\x00binary")
    elif setup_kind == "bad_utf8_in_md":
        (tree / "Evil.md").write_bytes(b"\xff\xfe\x80\x81")
    elif setup_kind == "fake_png":
        (tree / "evil.png").write_bytes(b"#!/bin/sh\necho pwned\n")
    elif setup_kind == "fake_jpg":
        (tree / "evil.jpg").write_bytes(b"not a jpeg at all")
    elif setup_kind == "fake_gif":
        (tree / "evil.gif").write_bytes(b"not a gif at all")
    elif setup_kind == "fake_webp":
        (tree / "evil.webp").write_bytes(b"RIFF\x00\x00\x00\x00WAVE")
    elif setup_kind == "empty_subdir":
        (tree / "empty").mkdir()
    elif setup_kind == "case_collision":
        (tree / "home.md").write_text("a\n")
        (tree / "Home.md").write_text("b\n")
    elif setup_kind == "fifo":
        os.mkfifo(tree / "pipe.md")

    before = remote_files(wiki_env["remote"])
    val, _ = wiki_env["run_validate"]()
    assert val.returncode != 0 and needle in val.stdout, f"generate accepted {setup_kind}: {val.stdout + val.stderr}"

    pub = wiki_env["run"]("abc1234", tree_digest="a" * 64, file_count="1")
    assert pub.returncode != 0 and needle in pub.stdout, f"publish accepted {setup_kind}: {pub.stdout + pub.stderr}"
    assert remote_files(wiki_env["remote"]) == before


@pytest.mark.parametrize("bad_out_dir", ["", "/tmp/escape", "../escape", "a/../b", ".git", "sub/.git", "-bad", "a//b"])
def test_generate_refuses_unsafe_out_dir(wiki_env, bad_out_dir):
    gen_res = wiki_env["run_generate_step"](out_dir=bad_out_dir)
    assert gen_res.returncode != 0
    val_res, _ = wiki_env["run_validate"](out_dir=bad_out_dir)
    assert val_res.returncode != 0


def test_generate_and_publish_refuse_symlinked_root_directory(wiki_env):
    real_dir = wiki_env["tmp_path"] / "real-outside"
    real_dir.mkdir()
    (real_dir / "Home.md").write_text("# Home\n")
    link_dir = wiki_env["gen_repo"] / "linked-out"
    link_dir.symlink_to(real_dir)

    val, _ = wiki_env["run_validate"](out_dir="linked-out")
    assert val.returncode != 0

    before = remote_files(wiki_env["remote"])
    pub = wiki_env["run"]("abc1234", tree_path=link_dir, tree_digest="a" * 64, file_count="1")
    assert pub.returncode != 0
    assert remote_files(wiki_env["remote"]) == before


def test_publish_refuses_tampered_artifact_or_bad_digest_outputs(wiki_env):
    val, outputs = wiki_env["run_validate"]()
    assert val.returncode == 0
    digest = outputs["tree-digest"]
    count = outputs["file-count"]
    before = remote_files(wiki_env["remote"])

    # Missing or malformed TREE_DIGEST / FILE_COUNT fails closed.
    for bad_digest, bad_count in [("", count), ("not-hex", count), (digest, ""), (digest, "0"), (digest, "999999")]:
        res = wiki_env["run"]("abc1234", tree_digest=bad_digest, file_count=bad_count)
        assert res.returncode != 0
        assert remote_files(wiki_env["remote"]) == before

    # 1-byte modification after generate fails closed on digest mismatch.
    (wiki_env["tree"] / "Added.md").write_text("added!\n")
    res = wiki_env["run"]("abc1234", tree_digest=digest, file_count=count)
    assert res.returncode != 0 and "digest mismatch" in res.stdout
    assert remote_files(wiki_env["remote"]) == before

    # Restore file and add an extra valid file: count and digest mismatch fails closed.
    (wiki_env["tree"] / "Added.md").write_text("added\n")
    (wiki_env["tree"] / "Injected.md").write_text("injected\n")
    res = wiki_env["run"]("abc1234", tree_digest=digest, file_count=count)
    assert res.returncode != 0 and "digest mismatch" in res.stdout
    assert remote_files(wiki_env["remote"]) == before


# --- issue #432: optional expected-sha guard --------------------------------


def test_publish_succeeds_when_expected_sha_matches_live_default_branch_head(wiki_env):
    val, outputs = wiki_env["run_validate"]()
    assert val.returncode == 0
    res = wiki_env["run"](
        wiki_env["source_head"],
        tree_digest=outputs["tree-digest"],
        file_count=outputs["file-count"],
        expected_sha=wiki_env["source_head"],
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert remote_files(wiki_env["remote"]) == {"Keep.md": b"new text\n", "Added.md": b"added\n"}


def test_publish_fails_closed_when_default_branch_moved_past_expected_sha(wiki_env):
    val, outputs = wiki_env["run_validate"]()
    assert val.returncode == 0
    stale_sha = wiki_env["source_head"]
    newer_sha = _advance_source_repo(wiki_env["source_remote"], wiki_env["source_seed"])
    assert newer_sha != stale_sha

    before = remote_files(wiki_env["remote"])
    res = wiki_env["run"](
        stale_sha,
        tree_digest=outputs["tree-digest"],
        file_count=outputs["file-count"],
        expected_sha=stale_sha,
    )
    assert res.returncode != 0
    assert stale_sha in res.stdout and newer_sha in res.stdout and "refusing to push stale wiki" in res.stdout
    assert remote_files(wiki_env["remote"]) == before


def test_publish_rechecks_expected_sha_after_commit_and_immediately_before_push(wiki_env):
    publish_run = step(load("wiki-publish.yml")["jobs"]["publish"], "Replace the wiki")["run"]
    commit_pos = publish_run.index('"commit", "--quiet"')
    final_check_pos = publish_run.rindex("verify_expected_head(")
    push_pos = publish_run.index('"push", "--quiet"')
    assert commit_pos < final_check_pos < push_pos, "final expected-sha check must run after commit and before push"

    val, outputs = wiki_env["run_validate"]()
    assert val.returncode == 0
    stale_sha = wiki_env["source_head"]
    source_seed = wiki_env["source_seed"]
    source_remote = wiki_env["source_remote"]

    # Advance the source repository's default branch inside wiki/.git/hooks/post-commit,
    # right after `git commit` completes and right before `git push` runs.
    hook = (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR GIT_OBJECT_DIRECTORY\n"
        "export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null\n"
        f"printf 'v-race\\n' > {str(source_seed / 'README.md')!r}\n"
        f"git -C {str(source_seed)!r} -c user.name=t -c user.email=t@example.invalid add -A\n"
        f"git -C {str(source_seed)!r} -c user.name=t -c user.email=t@example.invalid commit -qm 'race advance'\n"
        f"git -C {str(source_seed)!r} push -q {str(source_remote)!r} main\n"
    )
    before = remote_files(wiki_env["remote"])
    res = wiki_env["run"](
        stale_sha,
        tree_digest=outputs["tree-digest"],
        file_count=outputs["file-count"],
        expected_sha=stale_sha,
        post_commit_hook=hook,
    )
    assert res.returncode != 0
    assert stale_sha in res.stdout and "refusing to push stale wiki" in res.stdout
    assert remote_files(wiki_env["remote"]) == before, "a branch advance between commit and push must abort push"


def test_publish_omitting_expected_sha_skips_live_head_lookup(wiki_env):
    val, outputs = wiki_env["run_validate"]()
    assert val.returncode == 0
    # Unmapped remote would fail if ls-remote ran; omitting expected-sha skips the check.
    res = wiki_env["run"](
        wiki_env["source_head"],
        tree_digest=outputs["tree-digest"],
        file_count=outputs["file-count"],
        expected_sha="",
        map_source_remote=False,
    )
    assert res.returncode == 0, res.stdout + res.stderr


@pytest.mark.parametrize(
    "bad_sha",
    [
        "abc1234",
        "A" * 40,
        "a" * 39,
        "a" * 41,
        "g" * 40,
        "main",
        " " + "a" * 40,
        "a" * 40 + "\n",
        "a" * 40 + " $(id)",
        "a" * 20 + "\n::error::injected",
    ],
)
def test_publish_refuses_malformed_expected_sha_even_when_unchanged(wiki_env, bad_sha):
    # First push so the wiki is current, then verify malformed expected-sha still fails closed.
    assert wiki_env["run"](wiki_env["source_head"]).returncode == 0
    before = remote_log(wiki_env["remote"])
    res = wiki_env["run"](wiki_env["source_head"], expected_sha=bad_sha)
    assert res.returncode != 0 and "40-character lowercase hex" in res.stdout
    assert "::error::injected" not in res.stdout
    assert remote_log(wiki_env["remote"]) == before


def test_publish_fails_closed_when_live_head_lookup_fails_or_server_url_is_unsafe(wiki_env):
    val, outputs = wiki_env["run_validate"]()
    assert val.returncode == 0
    before = remote_files(wiki_env["remote"])

    # Missing branch on remote -> git ls-remote exits non-zero -> fail closed.
    res = wiki_env["run"](
        wiki_env["source_head"],
        tree_digest=outputs["tree-digest"],
        file_count=outputs["file-count"],
        expected_sha=wiki_env["source_head"],
        default_branch="nonexistent-branch",
    )
    assert res.returncode != 0 and "failed to read live head" in res.stdout
    assert remote_files(wiki_env["remote"]) == before

    # Non-HTTPS SERVER_URL -> fail closed before invoking git ls-remote.
    for bad_url in ("http://example.invalid", "file:///tmp", "-oProxyCommand=id"):
        res = wiki_env["run"](
            wiki_env["source_head"],
            tree_digest=outputs["tree-digest"],
            file_count=outputs["file-count"],
            expected_sha=wiki_env["source_head"],
            server_url=bad_url,
        )
        assert res.returncode != 0 and "https://" in res.stdout
        assert remote_files(wiki_env["remote"]) == before


# --- the two pull-request checks -------------------------------------------


@pytest.mark.parametrize(
    ("workflow", "fragment_job", "claims_job"),
    [("python-ci.yml", "fragment-check", "commit-claims"), ("bash-ci.yml", "fragment-check", "commit-claims")],
)
def test_the_pull_request_checks_are_opt_in_pr_only_and_hold_the_whole_history(workflow, fragment_job, claims_job):
    doc = load(workflow)
    inputs = calls(workflow)["inputs"]
    for job_name, input_name, env_names in [
        (fragment_job, "fragment-check-command", {"BASE"}),
        (claims_job, "commit-claims-command", {"BASE", "HEAD"}),
    ]:
        assert inputs[input_name]["default"] == "", f"{input_name} must default to skipped"
        job = doc["jobs"][job_name]
        assert job["if"] == f"github.event_name == 'pull_request' && inputs.{input_name} != ''"
        assert job["permissions"] == {"contents": "read"}
        checkout = [s for s in job["steps"] if str(s.get("uses", "")).startswith("actions/checkout@")][0]
        assert checkout["with"]["fetch-depth"] == 0
        run_step = job["steps"][-1]
        assert set(run_step["env"]) == {"COMMAND", *env_names}
        assert run_step["env"]["BASE"] == "${{ github.base_ref }}"
        assert run_step["env"]["COMMAND"] == "${{ inputs." + input_name + " }}"
        if "HEAD" in env_names:
            assert run_step["env"]["HEAD"] == "${{ github.event.pull_request.head.sha }}"
        assert job_name in doc["jobs"]["ci-green"]["needs"]
