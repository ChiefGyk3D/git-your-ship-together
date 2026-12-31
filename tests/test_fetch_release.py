"""fetch_release: the one place a workflow downloads a release asset (issue #372).

`scripts/fetch-release.sh` is the source; its marked block is inlined, byte for byte, into every step
that downloads a release asset (a reusable workflow cannot call a file of its own commit). These tests
run the real function against a fake `curl` and a fake `sleep` put first on PATH, and read the
workflows to hold the copies identical and to keep any other step from curling a release URL.
"""

from __future__ import annotations

import http.server
import os
import re
import shutil
import ssl
import stat
import subprocess
import textwrap
import threading
import time
from pathlib import Path

import pytest
import yaml
from workflow_files import collect_actions, collect_workflows

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "fetch-release.sh"
WORKFLOW_FILES = collect_workflows(REPO / ".github" / "workflows")
ACTION_FILES = collect_actions(REPO / ".github" / "actions")
BEGIN, END = "# BEGIN fetch_release", "# END fetch_release"
GOOD = b"payload"
TOKEN = "ghs_SecretTokenValue0123456789"
URL = "https://github.com/acme/tool/releases/download/v1.0.0/tool.tar.gz"


def block_of(text: str) -> str:
    """The marked block of a script, dedented, without the trailing newline."""
    lines = textwrap.dedent(text).split("\n")
    return "\n".join(lines[lines.index(BEGIN) : lines.index(END) + 1])


def source_block() -> str:
    return block_of(SCRIPT.read_text())


def sha256(data: bytes) -> str:
    import hashlib

    return hashlib.sha256(data).hexdigest()


FAKE_CURL = """#!/usr/bin/env bash
# Fake curl: the plan file holds one outcome per call: an HTTP status ("504"), "timeout", or
# "200:<text>". It logs argv and the config read from stdin, and writes the body to -o.
dir=$FAKE_DIR
n=$(( $(cat "$dir/calls" 2>/dev/null || echo 0) + 1 ))
echo "$n" > "$dir/calls"
{ printf 'call %s:' "$n"; printf ' [%s]' "$@"; echo; } >> "$dir/argv.log"
{ echo "call $n"; cat; } >> "$dir/stdin.log"
plan=$(sed -n "${n}p" "$dir/plan"); [ -n "$plan" ] || plan=$(tail -n 1 "$dir/plan")
out=""; write=""
while [ $# -gt 0 ]; do
  case $1 in -o) out=$2; shift ;; -w) write=$2; shift ;; esac
  shift
done
case $plan in
  timeout) printf '000'; exit 28 ;;
  200:*) printf '%s' "${plan#200:}" > "$out"; printf '200'; exit 0 ;;
  *) printf '%s' "$plan"; exit 22 ;;
esac
"""
FAKE_SLEEP = """#!/usr/bin/env bash
echo "$1" >> "$FAKE_DIR/sleeps"
"""


@pytest.fixture
def box(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, body in (("curl", FAKE_CURL), ("sleep", FAKE_SLEEP)):
        p = bin_dir / name
        p.write_text(body)
        p.chmod(p.stat().st_mode | stat.S_IXUSR)
    (tmp_path / "work").mkdir()
    return tmp_path


def run(box, plan, *args, env=None, shell_flags="-eo pipefail", real_sleep=False, body=None):
    """Run the real fetch_release from the source script; return CompletedProcess."""
    (box / "plan").write_text("\n".join(plan) + "\n")
    out = box / "work" / "asset"
    call = body if body is not None else f'fetch_release "{URL}" "{out}" "{sha256(GOOD)}"'
    script = source_block() + "\n" + call + "\n"
    full_env = {
        "PATH": f"{box / 'bin'}{os.pathsep}{os.environ['PATH']}" if not real_sleep else os.environ["PATH"],
        "FAKE_DIR": str(box),
        "HOME": str(box),
        **(env or {}),
    }
    if real_sleep:
        # real sleep, fake curl only
        (box / "bin" / "sleep").unlink()
        full_env["PATH"] = f"{box / 'bin'}{os.pathsep}{os.environ['PATH']}"
    return subprocess.run(
        ["bash", *shell_flags.split(), "-c", script], env=full_env, capture_output=True, text=True, timeout=60
    )


def calls(box) -> int:
    return int((box / "calls").read_text()) if (box / "calls").exists() else 0


def sleeps(box) -> list[int]:
    p = box / "sleeps"
    return [int(x) for x in p.read_text().split()] if p.exists() else []


OK = "200:" + GOOD.decode()


def test_downloads_and_verifies_on_the_first_try(box):
    r = run(box, [OK])
    assert r.returncode == 0, r.stderr
    assert (box / "work" / "asset").read_bytes() == GOOD
    assert calls(box) == 1 and sleeps(box) == []
    assert [p.name for p in (box / "work").iterdir()] == ["asset"], "no temp file left behind"


def test_retries_a_504_then_succeeds(box):
    r = run(box, ["504", "timeout", OK])
    assert r.returncode == 0, r.stderr
    assert calls(box) == 3
    assert len(sleeps(box)) == 2


def test_gives_up_after_exactly_five_tries(box):
    r = run(box, ["504"])
    assert r.returncode != 0
    assert calls(box) == 5, "at most 5 tries"
    assert len(sleeps(box)) == 4
    assert not (box / "work" / "asset").exists()
    assert list((box / "work").iterdir()) == [], "no temp file left behind"
    assert "could not download" in r.stdout and "5 tries" in r.stdout


def test_backoff_is_exponential_with_jitter_and_bounded(box):
    for _ in range(5):  # jitter is random: sample it
        for f in ("calls", "sleeps"):
            (box / f).unlink(missing_ok=True)
        run(box, ["504"])
        got = sleeps(box)
        bases = [2, 4, 8, 16]
        assert len(got) == 4
        for pause, base in zip(got, bases, strict=True):
            assert base <= pause <= base + base // 2, (got, base)
        assert sum(got) < 170, "all the waiting fits the 3 minute budget"


def test_each_try_is_capped_and_the_budget_cannot_be_raised(box):
    run(box, ["504"], env={"FETCH_RELEASE_BUDGET": "99999"})
    caps = [int(m) for m in re.findall(r"\[--max-time\] \[(\d+)\]", (box / "argv.log").read_text())]
    assert len(caps) == 5 and all(0 < c <= 45 for c in caps), caps
    # worst case: five capped tries plus the longest waits is still under the clamp the code enforces
    assert 5 * 45 > 170 and "budget" in source_block() and '"$budget" -gt 170' in source_block()


def test_the_wall_clock_budget_stops_the_loop(box):
    started = time.monotonic()
    r = run(box, ["504"], env={"FETCH_RELEASE_BUDGET": "4", "FETCH_RELEASE_BASE_DELAY": "1"}, real_sleep=True)
    assert r.returncode != 0
    assert calls(box) < 5, "the budget ended it before the fifth try"
    assert time.monotonic() - started < 4 + 3


def test_checksum_mismatch_is_fatal_and_not_retried(box):
    r = run(box, ["200:tampered"])
    assert r.returncode != 0
    assert calls(box) == 1, "a hash mismatch is never retried"
    assert sleeps(box) == []
    assert not (box / "work" / "asset").exists(), "a file that fails the hash is not left in place"
    assert list((box / "work").iterdir()) == []
    assert "SHA-256 mismatch" in r.stdout


@pytest.mark.parametrize("bad", ["", "abc", "z" * 64, "a" * 63, "a" * 65, sha256(GOOD) + " "])
def test_the_checksum_is_mandatory(box, bad):
    out = box / "work" / "asset"
    r = run(box, [OK], body=f'fetch_release "{URL}" "{out}" "{bad}"')
    assert r.returncode != 0
    assert calls(box) == 0, "no download without a well-formed hash"
    assert not out.exists()


def test_a_missing_hash_argument_fails(box):
    r = run(box, [OK], body=f'fetch_release "{URL}" "{box / "work" / "asset"}"')
    assert r.returncode != 0 and calls(box) == 0


def test_an_uppercase_hash_is_accepted(box):
    out = box / "work" / "asset"
    r = run(box, [OK], body=f'fetch_release "{URL}" "{out}" "{sha256(GOOD).upper()}"')
    assert r.returncode == 0 and out.read_bytes() == GOOD


@pytest.mark.parametrize("url", ["http://github.com/a/b", "ftp://github.com/a", "github.com/a/b", ""])
def test_only_https_urls(box, url):
    out = box / "work" / "asset"
    r = run(box, [OK], body=f'fetch_release "{url}" "{out}" "{sha256(GOOD)}"')
    assert r.returncode != 0 and calls(box) == 0


@pytest.mark.parametrize(
    "bad_url",
    [
        "https://github.com/a/b\n::warning::forged",
        "https://github.com/a/b\r::warning::forged",
        "https://github.com/a/b ::warning::forged",
        "https://github.com/a/b\t::warning::forged",
    ],
)
def test_rejects_url_with_control_or_whitespace_without_echoing_it(box, bad_url):
    out = box / "work" / "asset"
    # Pair with a malformed hash too (reproduces Daybreak finding #1: bad hash printed raw URL).
    r = run(
        box,
        [OK],
        env={"BAD_URL": bad_url},
        body=f'fetch_release "$BAD_URL" "{out}" "not-a-hash"',
    )
    assert r.returncode == 2
    assert calls(box) == 0
    assert "::warning::forged" not in r.stdout + r.stderr
    assert "whitespace or control characters" in r.stdout


def test_the_token_goes_to_github_com_through_stdin_only(box):
    r = run(box, ["504", OK], env={"FETCH_RELEASE_TOKEN": TOKEN})
    assert r.returncode == 0
    assert f"Authorization: Bearer {TOKEN}" in (box / "stdin.log").read_text()
    assert TOKEN not in (box / "argv.log").read_text(), "the token is never an argument"
    assert TOKEN not in r.stdout + r.stderr


def test_the_token_is_not_sent_to_another_host(box):
    out = box / "work" / "asset"
    body = f'fetch_release "https://example.com/a/releases/download/v1/x" "{out}" "{sha256(GOOD)}"'
    r = run(box, [OK], env={"FETCH_RELEASE_TOKEN": TOKEN}, body=body)
    assert r.returncode == 0
    assert TOKEN not in (box / "stdin.log").read_text() + (box / "argv.log").read_text()


def test_a_look_alike_host_does_not_get_the_token(box):
    out = box / "work" / "asset"
    body = f'fetch_release "https://github.com.evil.example/a/b" "{out}" "{sha256(GOOD)}"'
    run(box, [OK], env={"FETCH_RELEASE_TOKEN": TOKEN}, body=body)
    assert TOKEN not in (box / "stdin.log").read_text()


def test_a_token_with_odd_characters_is_not_put_in_the_config(box):
    run(box, [OK], env={"FETCH_RELEASE_TOKEN": 'x"\nurl = "file:///etc/passwd'})
    assert "passwd" not in (box / "stdin.log").read_text()
    assert "Authorization" not in (box / "stdin.log").read_text()


def test_the_token_is_dropped_after_a_401(box):
    r = run(box, ["401", OK], env={"FETCH_RELEASE_TOKEN": TOKEN})
    assert r.returncode == 0
    first, second = (box / "stdin.log").read_text().split("call 2")
    assert TOKEN in first and TOKEN not in second


def test_the_token_never_appears_in_a_trace(box):
    for plan in (["504", OK], ["504"], ["200:tampered"]):
        for f in ("calls", "sleeps", "argv.log", "stdin.log"):
            (box / f).unlink(missing_ok=True)
        r = run(box, plan, env={"FETCH_RELEASE_TOKEN": TOKEN}, shell_flags="-exo pipefail")
        assert "+ fetch_release" in r.stderr or "fetch_release" in r.stderr, "the trace was on"
        assert TOKEN not in r.stdout + r.stderr, plan


def test_a_trace_is_restored_for_the_caller(box):
    r = run(
        box,
        [OK],
        env={"FETCH_RELEASE_TOKEN": TOKEN},
        shell_flags="-exo pipefail",
        body=(f'fetch_release "{URL}" "{box / "work" / "asset"}" "{sha256(GOOD)}"\necho AFTER_FETCH'),
    )
    assert "+ echo AFTER_FETCH" in r.stderr, "set -x is back on after the call"


def test_a_trace_stays_off_when_it_was_off(box):
    r = run(
        box,
        [OK],
        env={"FETCH_RELEASE_TOKEN": TOKEN},
        body=(f'fetch_release "{URL}" "{box / "work" / "asset"}" "{sha256(GOOD)}"\necho AFTER_FETCH'),
    )
    assert "+ echo" not in r.stderr


def test_curl_is_never_told_to_follow_credentials_or_use_plain_http():
    text = source_block()
    for bad in ("--location-trusted", " -u ", "--user", "--insecure", " -k ", "--proto-default http", "wget"):
        assert bad not in text, bad
    assert "--proto '=https'" in text and "--proto-redir '=https'" in text and "-K -" in text


def curl_first_options(text: str) -> list[str]:
    return re.findall(r"(?:^|[|;])\s*curl\s+(\S+)", text, re.M)


def test_every_helper_curl_starts_with_the_hardening_option():
    blocks = [(SCRIPT.name, source_block())]
    blocks += [(f"{file}:{name}", block_of(step["run"])) for file, name, step, _ in release_steps()]
    for where, block in blocks:
        assert curl_first_options(block) == ["-q"], where


def test_the_first_option_guard_bites():
    hardened = "if x=$(printf x | curl -q -sSfL https://example.invalid); then :; fi"
    assert curl_first_options(hardened) == ["-q"]
    assert curl_first_options(hardened.replace("curl -q", "curl -sS")) != ["-q"]


@pytest.fixture(scope="session")
def fetch_tls_cert(tmp_path_factory):
    if not shutil.which("openssl"):
        message = "openssl is required by tests/test_fetch_release.py"
        if os.environ.get("CI"):
            pytest.fail(message)
        pytest.skip(message)
    cert = tmp_path_factory.mktemp("fetch-tls")
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(cert / "key.pem"),
            "-out",
            str(cert / "cert.pem"),
            "-days",
            "2",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    return cert


def test_the_helper_hardening_bites_against_a_loopback_server(tmp_path, fetch_tls_cert):
    seen_headers = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            seen_headers.append(dict(self.headers))
            self.send_response(200)
            self.send_header("Content-Length", str(len(GOOD)))
            self.end_headers()
            self.wfile.write(GOOD)

    try:
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    except PermissionError:
        if os.environ.get("CI"):
            pytest.fail("CI must permit the loopback fixture")
        pytest.skip("this sandbox does not permit loopback sockets")
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(fetch_tls_cert / "cert.pem", fetch_tls_cert / "key.pem")
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        home = tmp_path / "home"
        home.mkdir()
        (home / ".curlrc").write_text('header = "X-GYST-Fixture: planted"\n')
        out = tmp_path / "asset"
        script = source_block() + (
            f'\nfetch_release "https://localhost:{server.server_address[1]}/asset" "{out}" "{sha256(GOOD)}"\n'
        )
        env = {
            **os.environ,
            "HOME": str(home),
            "RUNNER_TEMP": str(tmp_path),
            "CURL_HOME": str(home),
            "XDG_CONFIG_HOME": str(home),
            "CURL_CA_BUNDLE": str(fetch_tls_cert / "cert.pem"),
            "NO_PROXY": "localhost,127.0.0.1",
            "no_proxy": "localhost,127.0.0.1",
        }
        result = subprocess.run(
            ["bash", "-eo", "pipefail", "-c", script],
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        assert out.read_bytes() == GOOD
        assert seen_headers and all("X-GYST-Fixture" not in headers for headers in seen_headers)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


# ---------------------------------------------------------------- the workflows


def run_texts(path: Path):
    """(step name, run text) for every shell step of a workflow or composite action."""
    doc = yaml.safe_load(path.read_text())
    steps = []
    for job_name, job in (doc.get("jobs") or {}).items():
        steps += [(job_name, s) for s in job.get("steps") or []]
    steps += [("", s) for s in (doc.get("runs") or {}).get("steps") or []]
    return [(s.get("name", "(unnamed)"), s, job_name) for job_name, s in steps if "run" in s]


def release_steps(
    workflows: list[Path] = WORKFLOW_FILES,
    actions: list[Path] = ACTION_FILES,
):
    found = []
    for path in [*workflows, *actions]:
        for name, step, job_name in run_texts(path):
            if "/releases/download/" in step["run"]:
                found.append((path.name, name, step, job_name))
    return found


def without_helper(run: str) -> str:
    lines = run.split("\n")
    if not any(ln.strip() == BEGIN for ln in lines):
        return run
    b = next(i for i, ln in enumerate(lines) if ln.strip() == BEGIN)
    e = next(i for i, ln in enumerate(lines) if ln.strip() == END)
    return "\n".join(lines[:b] + lines[e + 1 :])


def violations(run: str) -> list[str]:
    """Why a step's script downloads a release asset outside the helper (empty when it does not)."""
    rest = "\n".join(ln for ln in without_helper(run).split("\n") if not ln.lstrip().startswith("#"))
    found = []
    if "/releases/download/" in rest and re.search(r"(?<![\w-])(curl|wget)\s", rest):
        found.append("curl or wget in a step that names a release URL")
    if re.search(r"(?<![\w-])(curl|wget)\s[^\n]*(releases/download|\$url\b|\$\{url\})", rest):
        found.append("curl or wget on a release URL")
    if "/releases/download/" in rest and "fetch_release " not in rest:
        found.append("a release URL with no fetch_release call")
    if re.search(r"(?<![\w-])(curl|wget)\s", rest) and "get.trivy.dev" in rest:
        found.append("an installer script piped from the network")
    return found


def test_the_guard_collected_every_release_download():
    steps = release_steps()
    assert len(steps) >= 14, [(f, n) for f, n, _, _ in steps]
    assert {f for f, _, _, _ in steps} >= {
        "arduino-ci.yml",
        "base-image-digest.yml",
        "bash-ci.yml",
        "container-release.yml",
        "link-check.yml",
        "markdown-lint.yml",
        "python-package-release.yml",
        "security.yml",
        "tofu-ci.yml",
        "verify-published.yml",
    }


def test_no_workflow_downloads_a_release_outside_the_helper():
    bad = {(f, n): v for f, n, s, _ in release_steps() if (v := violations(s["run"]))}
    assert not bad, bad


def test_the_guard_bites():
    direct = 'set -e\ncurl -sSfL -o x "https://github.com/a/b/releases/download/v1/x"\n'
    via_var = 'url="https://github.com/a/b/releases/download/v1/x"\ncurl -sSfL -o x "$url"\n'
    wgot = "wget https://github.com/a/b/releases/download/v1/x\n"
    inside = f'{BEGIN}\ncurl -sS "$url"\n{END}\n'
    assert violations(direct) and violations(via_var) and violations(wgot)
    assert not violations(inside + 'fetch_release "https://github.com/a/b/releases/download/v1/x" o "$S"\n')
    # a curl hidden inside the marked block does not excuse one outside it
    assert violations(inside + direct)


def test_every_inlined_copy_is_byte_identical_to_the_script():
    want = source_block()
    steps = release_steps()
    for f, name, step, _ in steps:
        lines = step["run"].split("\n")
        assert BEGIN in [ln.strip() for ln in lines], (f, name, "no fetch_release block")
        assert block_of(step["run"]) == want, (f, name, "the inlined copy differs from scripts/fetch-release.sh")
        assert step["run"].count(BEGIN) == 1


def test_the_copy_check_bites():
    step = "    set -e\n" + textwrap.indent(source_block(), "    ") + "\n"
    assert block_of(step) == source_block()
    assert block_of(step.replace("tries=5", "tries=9")) != source_block()


# Jobs that follow `egress-policy-secretless` run harden-runner in audit, so they must hold no token at all
# (tests/test_egress_policy.py). Only a job already kept in block may hand the job token to the helper; the
# secretless ones download anonymously, with the same retries and the same mandatory hash.
TOKEN_JOBS = {
    ("python-package-release.yml", "build"),
    ("security.yml", "snyk"),
    ("tofu-ci.yml", "plan"),
}


def test_only_download_steps_in_jobs_kept_in_block_hand_the_job_token_to_the_helper():
    from test_egress_policy import KEPT_BLOCK

    assert TOKEN_JOBS <= KEPT_BLOCK
    workflow_docs = {path.name: yaml.safe_load(path.read_text()) for path in WORKFLOW_FILES}
    for file, doc in workflow_docs.items():
        for job_name, job in (doc.get("jobs") or {}).items():
            assert "FETCH_RELEASE_TOKEN" not in (job.get("env") or {}), (file, job_name, "job-level token")
            holders = [step for step in (job.get("steps") or []) if "FETCH_RELEASE_TOKEN" in (step.get("env") or {})]
            if holders:
                assert (file, job_name) in TOKEN_JOBS and len(holders) == 1, (file, job_name, "token holder")
                assert "/releases/download/" in holders[0].get("run", ""), (file, job_name, "non-download token holder")
    for f, name, step, job in release_steps():
        token = step.get("env", {}).get("FETCH_RELEASE_TOKEN")
        if (f, job) in TOKEN_JOBS:
            assert token == "${{ github.token }}", (f, job, name)
            if f == "tofu-ci.yml":
                assert step.get("if") == "inputs.binary == 'tofu'", (f, job, "token step runs without a download")
            steps = workflow_docs[f]["jobs"][job]["steps"]
            index = steps.index(step)
            for later in steps[index + 1 :]:
                assert "FETCH_RELEASE_TOKEN" not in (later.get("env") or {}), (f, job, later.get("name"))
            downloaded_tool = {
                "python-package-release.yml": '"$syft"',
                "security.yml": "snyk code test",
                "tofu-ci.yml": '"$BINARY" version',
            }[f]
            assert downloaded_tool not in step["run"], (f, job, "downloaded tool runs in the download step")
            assert any(downloaded_tool in str(later.get("run", "")) for later in steps[index + 1 :]), (f, job)
        else:
            assert token is None, (f, job, name, "a secretless job must hold no token")
            assert (f, job) not in KEPT_BLOCK or (f, job) in TOKEN_JOBS, (f, job, "kept in block: add it to TOKEN_JOBS")
        # the token is read from the environment, never interpolated into the script text
        assert "${{" not in step["run"], (f, name)


def test_every_download_step_keeps_a_fatal_hash_check():
    for f, name, step, _ in release_steps():
        assert re.search(r"sha256sum (--status )?-c -", step["run"]), (f, name)
        assert re.search(r'fetch_release [^\n]*"\$\{\w*SHA256\}"\s*$', without_helper(step["run"]), re.M), (f, name)
        assert "|| true" not in without_helper(step["run"]), (f, name)
        assert step.get("continue-on-error") in (None, False), (f, name)


def test_the_helper_adds_no_egress_host():
    # github.com redirects to release-assets.githubusercontent.com; both were already allowed.
    hosts = set(re.findall(r"https://([a-z0-9.-]+)/", source_block()))
    assert hosts <= {"github.com"}, hosts


# ---------------------------------------------------------------- verified cache reuse


def test_reuses_verified_cached_file_without_downloading(box):
    out = box / "work" / "asset"
    out.write_bytes(GOOD)
    r = run(box, ["504"])
    assert r.returncode == 0, r.stdout + r.stderr
    assert calls(box) == 0, "a verified cached file must survive a GitHub 504 with zero downloads"
    assert out.read_bytes() == GOOD


def test_reuses_verified_cached_file_with_uppercase_hash(box):
    out = box / "work" / "asset"
    out.write_bytes(GOOD)
    r = run(box, ["504"], body=f'fetch_release "{URL}" "{out}" "{sha256(GOOD).upper()}"')
    assert r.returncode == 0, r.stdout + r.stderr
    assert calls(box) == 0


def test_rejects_tampered_cached_file_and_redownloads(box):
    out = box / "work" / "asset"
    out.write_bytes(b"tampered-cache-bytes")
    r = run(box, [OK])
    assert r.returncode == 0, r.stdout + r.stderr
    assert calls(box) == 1, "a tampered cached file must be discarded and re-downloaded"
    assert out.read_bytes() == GOOD
    assert "did not match expected SHA-256" in r.stderr


def test_tampered_cached_file_fails_closed_when_network_fails(box):
    out = box / "work" / "asset"
    out.write_bytes(b"tampered-cache-bytes")
    r = run(box, ["504"])
    assert r.returncode != 0
    assert calls(box) == 5
    assert not out.exists(), "a tampered cached file must never survive a failed download"


def test_tampered_cached_file_fails_closed_when_redownload_also_mismatches(box):
    out = box / "work" / "asset"
    out.write_bytes(b"tampered-cache-bytes")
    r = run(box, ["200:also-tampered"])
    assert r.returncode != 0
    assert calls(box) == 1
    assert not out.exists()


def test_rejects_symlink_cached_file_even_with_matching_hash(box):
    target = box / "external-target"
    target.write_bytes(GOOD)
    out = box / "work" / "asset"
    out.symlink_to(target)
    r = run(box, [OK])
    assert r.returncode == 0, r.stdout + r.stderr
    assert calls(box) == 1, "a symlink in the cache must never be trusted"
    assert not out.is_symlink() and out.is_file()
    assert out.read_bytes() == GOOD
    assert target.read_bytes() == GOOD, "removing the symlink must not touch its target"


def test_rejects_dangling_symlink_cached_file(box):
    target = box / "missing-target"
    out = box / "work" / "asset"
    out.symlink_to(target)
    r = run(box, [OK])
    assert r.returncode == 0, r.stdout + r.stderr
    assert calls(box) == 1
    assert not out.is_symlink() and out.read_bytes() == GOOD
    assert not target.exists()


def test_rejects_directory_at_cached_path(box):
    # Reproduces Copilot 5092152633: never recursively delete a directory passed as OUTFILE.
    assert "rm -rf" not in source_block()
    out = box / "work" / "asset"
    out.mkdir()
    (out / "decoy").write_bytes(b"decoy")
    r = run(box, [OK])
    assert r.returncode == 2
    assert calls(box) == 0
    assert out.is_dir() and (out / "decoy").read_bytes() == b"decoy"
    assert "output path is a directory" in r.stdout

    # Passing RUNNER_TEMP itself as OUTFILE must fail closed without touching its contents.
    runner_temp = box / "runner-temp"
    runner_temp.mkdir()
    keep = runner_temp / "keep"
    keep.write_bytes(b"important")
    r2 = run(
        box,
        [OK],
        env={"RUNNER_TEMP": str(runner_temp)},
        body=f'fetch_release "{URL}" "{runner_temp}" "{sha256(GOOD)}"',
    )
    assert r2.returncode == 2
    assert calls(box) == 0
    assert keep.read_bytes() == b"important"


def test_rejects_fifo_at_cached_path(box):
    out = box / "work" / "asset"
    os.mkfifo(out)
    r = run(box, [OK])
    assert r.returncode == 0, r.stdout + r.stderr
    assert calls(box) == 1
    assert out.is_file() and out.read_bytes() == GOOD


def test_rejects_unreadable_cached_file_and_redownloads(box):
    out = box / "work" / "asset"
    out.write_bytes(GOOD)
    out.chmod(0o000)
    try:
        r = run(box, [OK])
        assert r.returncode == 0, r.stdout + r.stderr
        assert calls(box) == 1
        assert out.read_bytes() == GOOD
    finally:
        if out.exists():
            out.chmod(0o600)


@pytest.mark.parametrize(
    "bad_out",
    [
        "",
        "/",
        ".",
        "..",
        "work/",
        "work/.",
        "work/..",
        "../asset",
        "work/../asset",
        "-asset",
        "work/asset\n::warning::forged",
        "work/asset\r::warning::forged",
    ],
)
def test_rejects_unsafe_output_paths(box, bad_out):
    r = run(box, [OK], env={"BAD_OUT": bad_out}, body=f'fetch_release "{URL}" "$BAD_OUT" "{sha256(GOOD)}"')
    assert r.returncode == 2
    assert calls(box) == 0
    assert "::warning::forged" not in r.stdout + r.stderr


def test_rejects_output_path_with_control_chars_without_echoing_it(box):
    # Reproduces Daybreak E1-1: existing parent dir + basename with newline/forged annotation.
    for sep in ("\n", "\r"):
        bad_out = f"{box / 'work'}/asset{sep}::warning::forged"
        r = run(box, [OK], env={"BAD_OUT": bad_out}, body=f'fetch_release "{URL}" "$BAD_OUT" "{sha256(GOOD)}"')
        assert r.returncode == 2
        assert calls(box) == 0
        assert "::warning::forged" not in r.stdout + r.stderr


def test_rejects_symlinked_parent_cache_directory(box):
    outside = box / "outside"
    outside.mkdir()
    outside_asset = outside / "asset"
    outside_asset.write_bytes(b"precious-outside-data")
    link_dir = box / "work" / "tool-cache-link"
    link_dir.symlink_to(outside)
    out = link_dir / "asset"
    r = run(box, [OK], body=f'fetch_release "{URL}" "{out}" "{sha256(GOOD)}"')
    assert r.returncode == 2
    assert calls(box) == 0
    assert "non-symlink directory" in r.stdout
    assert outside_asset.read_bytes() == b"precious-outside-data", (
        "must never remove or overwrite through symlink parent"
    )


def test_rejects_symlinked_intermediate_directory_under_runner_temp(box):
    runner_temp = box / "runner-temp"
    runner_temp.mkdir()
    outside = box / "outside"
    (outside / "trivy").mkdir(parents=True)
    outside_asset = outside / "trivy" / "trivy.tar.gz"
    outside_asset.write_bytes(GOOD)
    (runner_temp / "tool-cache").symlink_to(outside)
    out = runner_temp / "tool-cache" / "trivy" / "trivy.tar.gz"
    r = run(
        box,
        [OK],
        env={"RUNNER_TEMP": str(runner_temp)},
        body=f'fetch_release "{URL}" "{out}" "{sha256(GOOD)}"',
    )
    assert r.returncode == 2
    assert calls(box) == 0
    assert "must not be a symlink" in r.stdout
    assert outside_asset.read_bytes() == GOOD


def test_rejects_symlinked_intermediate_directory_outside_runner_temp(box):
    # Reproduces Daybreak F1-1: RUNNER_TEMP points elsewhere, OUTFILE traverses an intermediate symlink.
    runner_temp = box / "runner-temp"
    runner_temp.mkdir()
    outside = box / "outside"
    (outside / "sub").mkdir(parents=True)
    outside_asset = outside / "sub" / "asset"
    outside_asset.write_bytes(b"precious-outside-data")
    other = box / "other"
    other.mkdir()
    (other / "link").symlink_to(outside)
    out = other / "link" / "sub" / "asset"
    r = run(
        box,
        [OK],
        env={"RUNNER_TEMP": str(runner_temp)},
        body=f'fetch_release "{URL}" "{out}" "{sha256(GOOD)}"',
    )
    assert r.returncode == 2
    assert calls(box) == 0
    assert "must not be a symlink" in r.stdout
    assert outside_asset.read_bytes() == b"precious-outside-data"


def test_rejects_output_path_outside_runner_temp(box):
    # Reproduces Copilot 5092152607: when RUNNER_TEMP is set, any path outside it must be refused.
    runner_temp = box / "runner-temp"
    runner_temp.mkdir()
    outside = box / "outside"
    outside.mkdir()
    outside_asset = outside / "asset"
    outside_asset.write_bytes(b"precious-outside-data")
    r = run(
        box,
        [OK],
        env={"RUNNER_TEMP": str(runner_temp)},
        body=f'fetch_release "{URL}" "{outside_asset}" "{sha256(GOOD)}"',
    )
    assert r.returncode == 2
    assert calls(box) == 0
    assert "must be inside RUNNER_TEMP" in r.stdout
    assert outside_asset.read_bytes() == b"precious-outside-data"


def test_mktemp_invocation_is_bsd_macos_portable(box):
    # BSD/macOS mktemp does not accept GNU `--`; reject any option starting with `-`.
    assert "mktemp --" not in source_block()
    real_mktemp = shutil.which("mktemp")
    assert real_mktemp is not None
    fake_mktemp = box / "bin" / "mktemp"
    fake_mktemp.write_text(
        "#!/usr/bin/env bash\n"
        'for a in "$@"; do\n'
        '  case "$a" in -*) echo "mktemp: illegal option $a" >&2; exit 1 ;; esac\n'
        "done\n"
        f'exec "{real_mktemp}" "$@"\n'
    )
    fake_mktemp.chmod(0o755)
    r = run(box, [OK])
    assert r.returncode == 0, r.stdout + r.stderr
    assert (box / "work" / "asset").read_bytes() == GOOD


# Publishing builds never read the Actions cache (test_hygiene.py, test_workflows.py).
PUBLISHING_NO_CACHE = {
    ("python-package-release.yml", "build"),
}


def tool_cache_problems(cache_step: dict | None, download_step: dict, *, reusable: bool = True) -> list[str]:
    """Validate a tool-download cache step and its paired download step."""
    problems = []
    if cache_step is None:
        return ["missing actions/cache step before download"]
    uses = str(cache_step.get("uses", ""))
    if not re.fullmatch(r"actions/cache@[0-9a-f]{40}", uses):
        problems.append(f"cache action not pinned by 40-char SHA: {uses!r}")
    with_ = cache_step.get("with") or {}
    if "restore-keys" in with_:
        problems.append("restore-keys fallback is forbidden on hash-verified tool caches")
    key = str(with_.get("key", ""))
    if not key.startswith("tool-"):
        problems.append(f"cache key must start with 'tool-': {key!r}")
    env = download_step.get("env") or {}
    if reusable:
        key_checks = (
            ("version input", r"inputs\.[a-z0-9-]+-version"),
            ("sha256 input", r"inputs\.[a-z0-9-]+-sha256(?:-(?:amd64|arm64))?"),
            ("runner.os", r"runner\.os"),
            ("runner.arch", r"runner\.arch"),
        )
    else:
        version_val = str(env.get("VERSION", ""))
        sha256_val = str(env.get("SHA256", ""))
        if not re.fullmatch(r"\d+\.\d+\.\d+", version_val):
            problems.append(f"own-workflow download step needs literal X.Y.Z VERSION env: {version_val!r}")
        elif f"-{version_val}-" not in key:
            problems.append(f"cache key lacks pinned literal version {version_val!r}: {key!r}")
        if not re.fullmatch(r"[0-9a-f]{64}", sha256_val):
            problems.append(f"own-workflow download step needs literal 64-hex SHA256 env: {sha256_val!r}")
        elif f"sha256-{sha256_val}" not in key.lower():
            problems.append(f"cache key lacks pinned literal sha256 digest: {key!r}")
        key_checks = (
            ("runner.os", r"runner\.os"),
            ("runner.arch", r"runner\.arch"),
        )
    for required, pattern in key_checks:
        if not re.search(pattern, key):
            problems.append(f"cache key lacks {required}: {key!r}")
    if with_.get("path") != env.get("CACHE_DIR"):
        problems.append(f"cache path {with_.get('path')!r} != CACHE_DIR {env.get('CACHE_DIR')!r}")
    body = without_helper(download_step.get("run", ""))
    lines = body.splitlines()
    fetch_lines = [ln for ln in lines if ln.lstrip().startswith("fetch_release ")]
    check_lines = [ln for ln in lines if re.search(r"sha256sum -c -$", ln)]
    if not fetch_lines or not check_lines:
        problems.append("missing fetch_release or final sha256sum -c -")
    else:
        last = check_lines[-1]
        if "--status" in last:
            problems.append("final sha256sum must not use --status")
        if body.index(last) <= body.index(fetch_lines[0]):
            problems.append("final sha256sum must follow fetch_release")
        if (len(last) - len(last.lstrip())) > (len(fetch_lines[0]) - len(fetch_lines[0].lstrip())):
            problems.append("final sha256sum is nested deeper than fetch_release")
    return problems


def test_every_non_publishing_release_download_has_a_sha256_keyed_cache_without_restore_keys():
    workflow_docs = {path.name: yaml.safe_load(path.read_text()) for path in WORKFLOW_FILES}
    checked = 0
    for f, name, step, job in release_steps():
        doc = workflow_docs[f]
        triggers = doc.get("on") or doc.get(True) or {}
        is_reusable = isinstance(triggers, dict) and "workflow_call" in triggers
        steps = doc["jobs"][job]["steps"]
        index = steps.index(step)
        caches = [s for s in steps[:index] if str(s.get("uses", "")).startswith("actions/cache@")]
        if (f, job) in PUBLISHING_NO_CACHE:
            assert not caches, f"{f}:{job} publishes and must never restore a cache"
            continue
        checked += 1
        cache_step = caches[-1] if caches else None
        problems = tool_cache_problems(cache_step, step, reusable=is_reusable)
        assert not problems, f"{f}:{job} ({name}): {problems}"
        # Multi-arch tools must bind both architecture hashes to runner.arch in the cache key.
        env = step.get("env") or {}
        if "AMD64_SHA256" in env and "ARM64_SHA256" in env:
            key = cache_step["with"]["key"]
            assert "amd64" in key and "arm64" in key, f"{f}:{job}: multi-arch key must bind both hashes: {key!r}"
        # Conditional install steps must gate their cache restore on the exact same condition.
        if "if" in step:
            assert cache_step.get("if") == step.get("if"), f"{f}:{job}: cache condition differs from install"
    assert checked >= 15, f"expected at least 15 cached release download steps, saw {checked}"


def test_the_cache_key_guard_bites():
    good_key = "tool-trivy-${{ inputs.trivy-version }}-${{ inputs.trivy-sha256 }}-${{ runner.os }}-${{ runner.arch }}"
    good_cache = {
        "uses": "actions/cache@" + "a" * 40,
        "with": {
            "path": "${{ runner.temp }}/tool-cache/trivy",
            "key": good_key,
        },
    }
    good_step = {
        "env": {"CACHE_DIR": "${{ runner.temp }}/tool-cache/trivy"},
        "run": 'fetch_release "https://github.com/a/b/releases/download/v1/t" "$CACHE_DIR/t" "${SHA256}"\n'
        'echo "${SHA256}  $CACHE_DIR/t" | sha256sum -c -\n',
    }
    assert tool_cache_problems(good_cache, good_step) == []
    # Missing sha256 in key
    no_sha_key = "tool-trivy-${{ inputs.trivy-version }}-${{ runner.os }}-${{ runner.arch }}"
    no_sha = {**good_cache, "with": {**good_cache["with"], "key": no_sha_key}}
    assert any("sha256" in p for p in tool_cache_problems(no_sha, good_step))
    # Prefix restore-keys fallback
    with_fallback = {**good_cache, "with": {**good_cache["with"], "restore-keys": "tool-trivy-"}}
    assert any("restore-keys" in p for p in tool_cache_problems(with_fallback, good_step))
    # Missing arch
    no_arch_key = "tool-trivy-${{ inputs.trivy-version }}-${{ inputs.trivy-sha256 }}-${{ runner.os }}"
    no_arch = {**good_cache, "with": {**good_cache["with"], "key": no_arch_key}}
    assert any("runner.arch" in p for p in tool_cache_problems(no_arch, good_step))
    # Path mismatch
    wrong_path = {**good_cache, "with": {**good_cache["with"], "path": "${{ runner.temp }}/other"}}
    assert any("CACHE_DIR" in p for p in tool_cache_problems(wrong_path, good_step))
    # Own-workflow (non-reusable) literal pin checks
    digest = "b" * 64
    own_cache = {
        "uses": "actions/cache@" + "a" * 40,
        "with": {
            "path": "${{ runner.temp }}/tool-cache/lychee",
            "key": f"tool-lychee-0.24.2-sha256-{digest}-${{{{ runner.os }}}}-${{{{ runner.arch }}}}",
        },
    }
    own_step = {
        "env": {"VERSION": "0.24.2", "SHA256": digest, "CACHE_DIR": "${{ runner.temp }}/tool-cache/lychee"},
        "run": 'fetch_release "https://github.com/a/b/releases/download/v0.24.2/l" "$CACHE_DIR/l" "${SHA256}"\n'
        'echo "${SHA256}  $CACHE_DIR/l" | sha256sum -c -\n',
    }
    assert tool_cache_problems(own_cache, own_step, reusable=False) == []
    mismatched = {**own_step, "env": {**own_step["env"], "SHA256": "c" * 64}}
    assert any("sha256" in p for p in tool_cache_problems(own_cache, mismatched, reusable=False))
    wrong_ver = {**own_step, "env": {**own_step["env"], "VERSION": "0.25.0"}}
    assert any("version" in p for p in tool_cache_problems(own_cache, wrong_ver, reusable=False))


def _make_tool_tar_gz(tmp_path: Path, binary_name: str) -> bytes:
    import io
    import tarfile

    buf = io.BytesIO()
    script = f"#!/bin/sh\necho '{binary_name} 1.2.3'\n".encode()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        info = tarfile.TarInfo(name=binary_name)
        info.size = len(script)
        info.mode = 0o755
        tf.addfile(info, io.BytesIO(script))
    return buf.getvalue()


@pytest.mark.parametrize(
    ("workflow_name", "job_name", "step_name", "binary_name", "archive_name", "ver_var", "sha_var"),
    [
        ("base-image-digest.yml", "check", "Install Trivy", "trivy", "trivy.tar.gz", "TRIVY_VERSION", "TRIVY_SHA256"),
        ("verify-published.yml", "rescan", "Install Trivy", "trivy", "trivy.tar.gz", "TRIVY_VERSION", "TRIVY_SHA256"),
        (
            "security.yml",
            "gitleaks",
            "Install gitleaks at the pinned version",
            "gitleaks",
            "gitleaks.tar.gz",
            "GITLEAKS_VERSION",
            "GITLEAKS_SHA256",
        ),
    ],
)
def test_workflow_cached_archive_install_verifies_and_rejects_tampered_cache(
    tmp_path, workflow_name, job_name, step_name, binary_name, archive_name, ver_var, sha_var
):
    doc = yaml.safe_load((REPO / ".github" / "workflows" / workflow_name).read_text())
    step = next(s for s in doc["jobs"][job_name]["steps"] if s.get("name") == step_name)
    archive_bytes = _make_tool_tar_gz(tmp_path, binary_name)
    digest = sha256(archive_bytes)

    def exec_install(case_dir: Path, *, cached_bytes: bytes | None, curl_succeeds: bool):
        runner_temp = case_dir / "runner-temp"
        cache_dir = runner_temp / "tool-cache" / binary_name
        cache_dir.mkdir(parents=True)
        if cached_bytes is not None:
            (cache_dir / archive_name).write_bytes(cached_bytes)
        fake_bin = case_dir / "fake-bin"
        fake_bin.mkdir()
        calls_file = case_dir / "curl-calls"
        payload_file = case_dir / "payload.tar.gz"
        payload_file.write_bytes(archive_bytes)
        (fake_bin / "curl").write_text(
            "#!/usr/bin/env bash\n"
            'n=$(( $(cat "$CALLS_FILE" 2>/dev/null || echo 0) + 1 ))\n'
            'echo "$n" > "$CALLS_FILE"\n'
            'out=""\n'
            "while [ $# -gt 0 ]; do case $1 in -o) out=$2; shift ;; esac; shift; done\n"
            + ('cp "$PAYLOAD_FILE" "$out"; printf "200"; exit 0\n' if curl_succeeds else 'printf "504"; exit 22\n')
        )
        (fake_bin / "curl").chmod(0o755)
        (fake_bin / "sleep").write_text("#!/usr/bin/env bash\nexit 0\n")
        (fake_bin / "sleep").chmod(0o755)
        gh_path = case_dir / "github-path"
        gh_path.write_text("")
        env = {
            **os.environ,
            "PATH": f"{fake_bin}:{os.environ['PATH']}",
            "RUNNER_TEMP": str(runner_temp),
            "CACHE_DIR": str(cache_dir),
            "GITHUB_PATH": str(gh_path),
            "CALLS_FILE": str(calls_file),
            "PAYLOAD_FILE": str(payload_file),
            ver_var: "1.2.3",
            sha_var: digest,
        }
        res = subprocess.run(["bash", "-c", step["run"]], env=env, capture_output=True, text=True, timeout=30)
        curl_calls = int(calls_file.read_text()) if calls_file.exists() else 0
        return res, curl_calls, cache_dir / archive_name

    # 1. Valid cache hit: zero network calls, survives 504!
    res, n_calls, _ = exec_install(tmp_path / "hit", cached_bytes=archive_bytes, curl_succeeds=False)
    assert res.returncode == 0, res.stdout + res.stderr
    assert n_calls == 0
    assert f"{binary_name} 1.2.3" in res.stdout

    # 2. Tampered cache + good download: rejects cache, re-downloads, verifies, and installs.
    res, n_calls, cached_path = exec_install(tmp_path / "tampered-ok", cached_bytes=b"poison", curl_succeeds=True)
    assert res.returncode == 0, res.stdout + res.stderr
    assert n_calls == 1
    assert cached_path.read_bytes() == archive_bytes

    # 3. Tampered cache + network 504: rejects cache, deletes poisoned file, fails closed!
    res, n_calls, cached_path = exec_install(tmp_path / "tampered-504", cached_bytes=b"poison", curl_succeeds=False)
    assert res.returncode != 0
    assert n_calls == 5
    assert not cached_path.exists()
