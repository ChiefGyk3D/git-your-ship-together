"""Container registry mirror routing, bounded pull retries, and S3 egress removal (#428, #474).

Exercises the real shell step bodies extracted from python-ci.yml, bash-ci.yml, base-image-digest.yml,
and container-release.yml against stub `docker`, `trivy`, and `sleep` binaries:
- Docker Hub image references rewrite to `mirror.gcr.io` while preserving tags and `@sha256:...` digests;
- explicit non-Docker-Hub registries (`ghcr.io`, `mirror.gcr.io`, `quay.io`, `localhost:5000`, etc.) are untouched;
- transient transport errors (`i/o timeout`, `failed to copy`, HTTP 429/5xx, EOF) retry up to 4 attempts
  with exponential backoff (5, 10, 20 s) and fail closed on exhaustion;
- permanent/non-retryable errors fail fast on attempt 1 with zero sleeps;
- mirror misses (`manifest unknown` / `not found`) fall back to the original Docker Hub reference once;
- BuildKit steps configure `[registry."docker.io"] mirrors = ["mirror.gcr.io"]`;
- no default allow-list across `.github/workflows/` carries `docker-images-prod.s3.dualstack.us-east-1.amazonaws.com`
  or any other `amazonaws` virtual host.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
from pathlib import Path

import pytest
import yaml
from workflow_files import collect_workflows

REPO = Path(__file__).resolve().parent.parent
WORKFLOWS = REPO / ".github" / "workflows"
S3_HOST = "docker-images-prod.s3.dualstack.us-east-1.amazonaws.com:443"
D1 = "sha256:" + "a" * 64
D2 = "sha256:" + "b" * 64


def load_wf(name: str) -> dict:
    return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))


def wf_inputs(doc: dict) -> dict:
    trig = doc.get("on") if "on" in doc else doc[True]
    return trig["workflow_call"]["inputs"]


def step_by_name(wf_name: str, job_name: str, step_name: str) -> dict:
    doc = load_wf(wf_name)
    steps = doc["jobs"][job_name]["steps"]
    matches = [s for s in steps if s.get("name") == step_name]
    assert len(matches) == 1, f"{wf_name}:{job_name}: expected 1 step {step_name!r}, found {len(matches)}"
    return matches[0]


def write_exec(path: Path, body: str) -> None:
    path.write_text("#!/bin/bash\n" + body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


def run_distro_pull(
    tmp_path: Path,
    workflow: str,
    image: str,
    docker_body: str,
    *,
    backoff: str | None = None,
) -> tuple[subprocess.CompletedProcess[str], list[str], list[str], dict[str, str]]:
    step = step_by_name(workflow, "distro", "Pull the distro image")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    docker_log = tmp_path / "docker.log"
    sleep_log = tmp_path / "sleep.log"
    gh_out = tmp_path / "github_output"
    gh_out.write_text("", encoding="utf-8")
    runner_tmp = tmp_path / "runner_tmp"
    runner_tmp.mkdir(exist_ok=True)

    write_exec(bin_dir / "docker", docker_body)
    write_exec(bin_dir / "sleep", f'echo "$*" >> "{sleep_log}"\n')

    env = {
        "PATH": f"{bin_dir}:/usr/bin:/bin",
        "IMAGE": image,
        "GITHUB_OUTPUT": str(gh_out),
        "RUNNER_TEMP": str(runner_tmp),
        "DOCKER_LOG": str(docker_log),
        "STATE_DIR": str(tmp_path),
    }
    if backoff is not None:
        env["DOCKER_PULL_BACKOFF_SECONDS"] = backoff

    proc = subprocess.run(
        ["bash", "-c", step["run"]],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        stdin=subprocess.DEVNULL,
        check=False,
    )
    pulls = docker_log.read_text(encoding="utf-8").splitlines() if docker_log.exists() else []
    sleeps = sleep_log.read_text(encoding="utf-8").splitlines() if sleep_log.exists() else []
    outputs = dict(line.split("=", 1) for line in gh_out.read_text(encoding="utf-8").splitlines() if "=" in line)
    return proc, pulls, sleeps, outputs


# --- Mirror rewrite rules & hostile input handling ---------------------------


@pytest.mark.parametrize("workflow", ["python-ci.yml", "bash-ci.yml"])
@pytest.mark.parametrize(
    ("raw_image", "expected_pull"),
    [
        ("debian:13", "mirror.gcr.io/library/debian:13"),
        ("ubuntu:24.04", "mirror.gcr.io/library/ubuntu:24.04"),
        ("alpine", "mirror.gcr.io/library/alpine"),
        (f"python:3.14-slim@{D1}", f"mirror.gcr.io/library/python:3.14-slim@{D1}"),
        (f"debian@{D1}", f"mirror.gcr.io/library/debian@{D1}"),
        ("library/debian:13", "mirror.gcr.io/library/debian:13"),
        ("docker.io/debian:13", "mirror.gcr.io/library/debian:13"),
        (f"docker.io/library/python:3.14-slim@{D1}", f"mirror.gcr.io/library/python:3.14-slim@{D1}"),
        ("index.docker.io/library/alpine:3.22", "mirror.gcr.io/library/alpine:3.22"),
        ("registry-1.docker.io/debian:13", "mirror.gcr.io/library/debian:13"),
        ("DOCKER.IO/debian:13", "mirror.gcr.io/library/debian:13"),
        ("kalilinux/kali-rolling", "mirror.gcr.io/kalilinux/kali-rolling"),
        (f"parrotsec/core:latest@{D1}", f"mirror.gcr.io/parrotsec/core:latest@{D1}"),
        # Non-Docker-Hub registries stay untouched verbatim
        (f"mirror.gcr.io/library/debian:13@{D1}", f"mirror.gcr.io/library/debian:13@{D1}"),
        ("ghcr.io/chiefgyk3d/app:1.0", "ghcr.io/chiefgyk3d/app:1.0"),
        (f"ghcr.io/chiefgyk3d/app:1.0@{D1}", f"ghcr.io/chiefgyk3d/app:1.0@{D1}"),
        ("quay.io/org/tool:v2", "quay.io/org/tool:v2"),
        (f"registry.example.com:5000/team/app:v2@{D1}", f"registry.example.com:5000/team/app:v2@{D1}"),
        ("localhost:5000/myimg:dev", "localhost:5000/myimg:dev"),
        ("localhost/myimg:dev", "localhost/myimg:dev"),
        ("docker.io.evil.example/library/debian:13", "docker.io.evil.example/library/debian:13"),
    ],
)
def test_distro_pull_rewrites_docker_hub_and_preserves_digests_and_other_registries(
    tmp_path, workflow, raw_image, expected_pull
):
    docker_body = 'echo "$*" >> "$DOCKER_LOG"\nexit 0\n'
    proc, pulls, sleeps, outputs = run_distro_pull(tmp_path, workflow, raw_image, docker_body)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert pulls == [f"pull {expected_pull}"]
    assert sleeps == []
    assert outputs == {"image": expected_pull}


@pytest.mark.parametrize("workflow", ["python-ci.yml", "bash-ci.yml"])
@pytest.mark.parametrize(
    "bad_image",
    [
        "",
        "-v",
        "--platform=linux/amd64",
        "debian:13 extra",
        "debian:13\nimage=evil:latest",
        "debian:13\rfoo",
        "docker.io/",
        "/debian:13",
        f"@{D1}",
        "docker.io/library/",
        "docker.io/library//debian:13",
    ],
)
def test_distro_pull_refuses_hostile_or_malformed_image_refs(tmp_path, workflow, bad_image):
    docker_body = 'echo "$*" >> "$DOCKER_LOG"\nexit 0\n'
    proc, pulls, sleeps, outputs = run_distro_pull(tmp_path, workflow, bad_image, docker_body)
    assert proc.returncode != 0
    assert pulls == [], f"docker must not be called for malformed ref {bad_image!r}"
    assert sleeps == []
    assert outputs == {}


# --- Bounded pull retry with exponential backoff -----------------------------


@pytest.mark.parametrize("workflow", ["python-ci.yml", "bash-ci.yml"])
@pytest.mark.parametrize(
    "transient_msg",
    [
        "failed to copy: httpReadSeeker: failed open: i/o timeout",
        "Error response from daemon: Get https://mirror.gcr.io/v2/: net/http: TLS handshake timeout",
        "error pulling image configuration: download failed after attempts=6: unexpected EOF",
        "Error response from daemon: Get https://mirror.gcr.io/v2/: read tcp 10.1.0.4:52344->34.120.0.1:443: EOF",
        "received unexpected HTTP status: 503 Service Unavailable",
        "toomanyrequests: You have reached your pull rate limit (429)",
    ],
)
def test_distro_pull_retries_transient_errors_with_exponential_backoff_and_recovers(tmp_path, workflow, transient_msg):
    docker_body = f"""
echo "$*" >> "$DOCKER_LOG"
n=0
[ -f "$STATE_DIR/count" ] && n=$(cat "$STATE_DIR/count")
n=$((n + 1))
echo "$n" > "$STATE_DIR/count"
if [ "$n" -le 3 ]; then
  echo '{transient_msg}' >&2
  exit 1
fi
exit 0
"""
    proc, pulls, sleeps, outputs = run_distro_pull(tmp_path, workflow, "debian:13", docker_body)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert pulls == ["pull mirror.gcr.io/library/debian:13"] * 4
    assert sleeps == ["5", "10", "20"]
    assert outputs == {"image": "mirror.gcr.io/library/debian:13"}


@pytest.mark.parametrize("workflow", ["python-ci.yml", "bash-ci.yml"])
def test_distro_pull_fails_closed_after_retry_exhaustion(tmp_path, workflow):
    docker_body = """
echo "$*" >> "$DOCKER_LOG"
echo "failed to copy: i/o timeout" >&2
exit 1
"""
    proc, pulls, sleeps, outputs = run_distro_pull(tmp_path, workflow, "debian:13", docker_body)
    assert proc.returncode != 0
    assert pulls == ["pull mirror.gcr.io/library/debian:13"] * 4
    assert sleeps == ["5", "10", "20"]
    assert outputs == {}
    assert "i/o timeout" in proc.stderr


@pytest.mark.parametrize("workflow", ["python-ci.yml", "bash-ci.yml"])
@pytest.mark.parametrize(
    "permanent_msg",
    [
        "Error response from daemon: unauthorized: authentication required",
        "Error response from daemon: repository GEOFF/app denied",
        "Error response from daemon: invalid reference EOF_MARKER",
    ],
)
def test_distro_pull_fails_fast_on_non_retryable_error(tmp_path, workflow, permanent_msg):
    docker_body = f"""
echo "$*" >> "$DOCKER_LOG"
echo '{permanent_msg}' >&2
exit 1
"""
    proc, pulls, sleeps, outputs = run_distro_pull(tmp_path, workflow, "ghcr.io/owner/private:1.0", docker_body)
    assert proc.returncode != 0
    assert pulls == ["pull ghcr.io/owner/private:1.0"]
    assert sleeps == []
    assert outputs == {}


@pytest.mark.parametrize("workflow", ["python-ci.yml", "bash-ci.yml"])
def test_distro_pull_falls_back_to_docker_hub_on_mirror_miss_and_retries_fallback(tmp_path, workflow):
    docker_body = """
echo "$*" >> "$DOCKER_LOG"
if [[ "$2" == mirror.gcr.io/* ]]; then
  echo "Error response from daemon: manifest for $2 not found: manifest unknown" >&2
  exit 1
fi
n=0
[ -f "$STATE_DIR/fallback_count" ] && n=$(cat "$STATE_DIR/fallback_count")
n=$((n + 1))
echo "$n" > "$STATE_DIR/fallback_count"
if [ "$n" -eq 1 ]; then
  echo "failed to copy: unexpected EOF" >&2
  exit 1
fi
exit 0
"""
    img = f"kalilinux/kali-rolling@{D1}"
    proc, pulls, sleeps, outputs = run_distro_pull(tmp_path, workflow, img, docker_body)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert pulls == [
        f"pull mirror.gcr.io/{img}",
        f"pull {img}",
        f"pull {img}",
    ]
    assert sleeps == ["5"]
    assert outputs == {"image": img}
    assert "falling back to" in proc.stdout


@pytest.mark.parametrize("workflow", ["python-ci.yml", "bash-ci.yml"])
def test_distro_pull_mirror_fallback_fails_fast_when_both_missing(tmp_path, workflow):
    docker_body = """
echo "$*" >> "$DOCKER_LOG"
echo "Error response from daemon: manifest unknown" >&2
exit 1
"""
    proc, pulls, sleeps, outputs = run_distro_pull(tmp_path, workflow, "no-such-org/no-such-img:1", docker_body)
    assert proc.returncode != 0
    assert pulls == [
        "pull mirror.gcr.io/no-such-org/no-such-img:1",
        "pull no-such-org/no-such-img:1",
    ]
    assert sleeps == []
    assert outputs == {}
    assert "docker hub egress" not in proc.stdout


@pytest.mark.parametrize("workflow", ["python-ci.yml", "bash-ci.yml"])
@pytest.mark.parametrize(
    "fallback_err",
    [
        "failed to copy: i/o timeout",
        "domain not allowed: docker-images-prod.s3.dualstack.us-east-1.amazonaws.com",
    ],
)
def test_distro_pull_fallback_emits_actionable_s3_egress_diagnostic(tmp_path, workflow, fallback_err):
    docker_body = f"""
echo "$*" >> "$DOCKER_LOG"
if [[ "$2" == mirror.gcr.io/* ]]; then
  echo "Error response from daemon: manifest for $2 not found: manifest unknown" >&2
  exit 1
fi
echo '{fallback_err}' >&2
exit 1
"""
    proc, pulls, _sleeps, outputs = run_distro_pull(tmp_path, workflow, "uncached-org/legacy-s3:1", docker_body)
    assert proc.returncode != 0
    assert pulls[0] == "pull mirror.gcr.io/uncached-org/legacy-s3:1"
    assert pulls[1] == "pull uncached-org/legacy-s3:1"
    assert outputs == {}
    expected_error = (
        "::error title=docker hub egress::fallback pull of uncached-org/legacy-s3:1 failed after "
        "mirror.gcr.io miss; default block egress guarantees pulls via mirror.gcr.io or "
        "production.cloudfront.docker.com and intentionally excludes "
        "docker-images-prod.s3.dualstack.us-east-1.amazonaws.com (#474). Mirror the image to "
        "ghcr.io and add ghcr.io:443 pkg-containers.githubusercontent.com:443 to "
        "extra-allowed-endpoints (preferred), or opt in to legacy S3 via extra-allowed-endpoints."
    )
    assert any(line == expected_error for line in proc.stdout.splitlines()), proc.stdout


# --- base-image-digest.yml mirror & retry behavior ---------------------------


def run_base_image_compare(
    tmp_path: Path,
    dockerfile_text: str,
    docker_body: str,
    trivy_body: str,
) -> tuple[subprocess.CompletedProcess[str], list[str], list[str], list[str], str]:
    doc = load_wf("base-image-digest.yml")
    steps = doc["jobs"]["check"]["steps"]
    helper_step = next(s for s in steps if s.get("name") == "Write the helper")
    compare_step = next(s for s in steps if "Compare the pinned" in s.get("name", ""))
    helper_src = helper_step["run"].split("<<'PY'\n", 1)[1].rsplit("\nPY", 1)[0] + "\n"

    temp = tmp_path / "runner"
    (temp / "trivy-bin").mkdir(parents=True)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (temp / "base_image_digest.py").write_text(helper_src, encoding="utf-8")
    (tmp_path / "Dockerfile").write_text(dockerfile_text, encoding="utf-8")
    summary = tmp_path / "summary.md"

    docker_log = tmp_path / "docker.log"
    trivy_log = tmp_path / "trivy.log"
    sleep_log = tmp_path / "sleep.log"

    write_exec(bin_dir / "docker", docker_body)
    write_exec(temp / "trivy-bin" / "trivy", trivy_body)
    write_exec(bin_dir / "sleep", f'echo "$*" >> "{sleep_log}"\n')

    env = {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "RUNNER_TEMP": str(temp),
        "GITHUB_WORKSPACE": str(tmp_path),
        "GITHUB_STEP_SUMMARY": str(summary),
        "DOCKERFILE": "Dockerfile",
        "ALLOW_UNPINNED": "false",
        "PLATFORM": "linux/amd64",
        "SEVERITY": "CRITICAL,HIGH",
        "IGNORE_UNFIXED": "true",
        "TRIVYIGNORES": "",
        "EXIT_CODE": "1",
        "DOCKER_LOG": str(docker_log),
        "TRIVY_LOG": str(trivy_log),
        "STATE_DIR": str(tmp_path),
    }
    proc = subprocess.run(
        ["bash", "-c", compare_step["run"]],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        stdin=subprocess.DEVNULL,
        check=False,
    )
    dlog = docker_log.read_text(encoding="utf-8").splitlines() if docker_log.exists() else []
    tlog = trivy_log.read_text(encoding="utf-8").splitlines() if trivy_log.exists() else []
    slog = sleep_log.read_text(encoding="utf-8").splitlines() if sleep_log.exists() else []
    sum_text = summary.read_text(encoding="utf-8") if summary.exists() else ""
    return proc, dlog, tlog, slog, sum_text


def test_base_image_digest_resolves_tag_upstream_and_scans_digests_through_mirror(tmp_path):
    vuln = {
        "VulnerabilityID": "CVE-2026-9999",
        "PkgName": "openssl",
        "InstalledVersion": "1.0",
        "FixedVersion": "1.1",
        "Severity": "HIGH",
    }
    pinned_rep = json.dumps({"Results": [{"Target": "t", "Vulnerabilities": [vuln]}]})
    current_rep = json.dumps({"Results": []})

    docker_body = f"""
echo "$*" >> "$DOCKER_LOG"
n=0
[ -f "$STATE_DIR/d_n" ] && n=$(cat "$STATE_DIR/d_n")
n=$((n + 1))
echo "$n" > "$STATE_DIR/d_n"
if [ "$n" -eq 1 ]; then
  echo "i/o timeout contacting registry-1.docker.io" >&2
  exit 1
fi
echo '{{"digest": "{D2}"}}'
"""
    trivy_body = f"""
echo "$*" >> "$TRIVY_LOG"
out=""
prev=""
for a in "$@"; do [ "$prev" = "--output" ] && out="$a"; prev="$a"; done
ref="${{@: -1}}"
if [[ "$ref" == *"{D1}" ]] && [[ "$ref" == mirror.gcr.io/* ]]; then
  echo "FATAL image scan error: manifest unknown (404)" >&2
  exit 1
fi
if [[ "$ref" == *"{D2}" ]]; then
  n=0
  [ -f "$STATE_DIR/t_n" ] && n=$(cat "$STATE_DIR/t_n")
  n=$((n + 1))
  echo "$n" > "$STATE_DIR/t_n"
  if [ "$n" -eq 1 ]; then
    echo "failed to copy layer: connection reset by peer" >&2
    exit 1
  fi
  printf '%s' '{current_rep}' > "$out"
else
  printf '%s' '{pinned_rep}' > "$out"
fi
"""
    proc, dlog, tlog, slog, summary = run_base_image_compare(
        tmp_path,
        f"FROM python:3.14-slim@{D1}\n",
        docker_body,
        trivy_body,
    )
    assert proc.returncode == 1, proc.stdout + proc.stderr
    # Tag resolution MUST query authoritative upstream directly, never mirror.gcr.io (Daybreak F2)
    assert dlog == [
        "buildx imagetools inspect python:3.14-slim --format {{json .Manifest}}",
        "buildx imagetools inspect python:3.14-slim --format {{json .Manifest}}",
    ]
    assert not any(
        tok.split("=")[-1].split("/", 1)[0].partition(":")[0] == "mirror.gcr.io"
        for line in dlog
        for tok in line.split()
    )
    # Digest-pinned Trivy scans use mirror.gcr.io first, falling back to python@D1 if mirror evicted it
    assert any(line.endswith(f"mirror.gcr.io/library/python@{D1}") for line in tlog)
    assert any(line.endswith(f"python@{D1}") for line in tlog)
    assert sum(line.endswith(f"mirror.gcr.io/library/python@{D2}") for line in tlog) == 2
    assert slog == ["5", "5"]
    # Summary still suggests the caller's original repo spelling
    assert f"Change the pin to `python:3.14-slim@{D2}`." in summary


def test_base_image_digest_fails_when_upstream_yanks_tag_even_if_mirror_retains_cache(tmp_path):
    """Daybreak F2 regression guard: a yanked upstream tag must fail, never return a stale mirror digest."""
    docker_body = f"""
echo "$*" >> "$DOCKER_LOG"
if [[ "$*" == *"mirror.gcr.io"* ]]; then
  echo '{{"digest": "{D1}"}}'
  exit 0
fi
echo "ERROR: python:3.14-slim: not found: manifest unknown" >&2
exit 1
"""
    trivy_body = 'echo "$*" >> "$TRIVY_LOG"\nexit 0\n'
    proc, dlog, tlog, slog, _ = run_base_image_compare(
        tmp_path,
        f"FROM python:3.14-slim@{D1}\n",
        docker_body,
        trivy_body,
    )
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert dlog == ["buildx imagetools inspect python:3.14-slim --format {{json .Manifest}}"]
    assert tlog == []
    assert slog == []
    assert "could not resolve today's digest of python:3.14-slim" in proc.stdout


def test_base_image_digest_fallback_emits_actionable_s3_egress_diagnostic(tmp_path):
    """Daybreak F1 regression guard: blocked legacy S3 fallback scan emits actionable diagnostic."""
    docker_body = f'echo "$*" >> "$DOCKER_LOG"\necho \'{{"digest": "{D2}"}}\'\n'
    trivy_body = """
echo "$*" >> "$TRIVY_LOG"
ref="${@: -1}"
if [[ "$ref" == mirror.gcr.io/* ]]; then
  echo "FATAL image scan error: manifest unknown (404)" >&2
  exit 1
fi
echo "domain not allowed: docker-images-prod.s3.dualstack.us-east-1.amazonaws.com" >&2
exit 1
"""
    proc, _dlog, tlog, _slog, _ = run_base_image_compare(
        tmp_path,
        f"FROM uncached-org/legacy-s3:1@{D1}\n",
        docker_body,
        trivy_body,
    )
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert any(line.endswith(f"mirror.gcr.io/uncached-org/legacy-s3@{D1}") for line in tlog)
    assert any(line.endswith(f"uncached-org/legacy-s3@{D1}") for line in tlog)
    expected_error = (
        f"::error title=docker hub egress::fallback scan of uncached-org/legacy-s3@{D1} failed after "
        "mirror.gcr.io miss; default block egress guarantees pulls via mirror.gcr.io or "
        "production.cloudfront.docker.com and intentionally excludes "
        "docker-images-prod.s3.dualstack.us-east-1.amazonaws.com (#474). Mirror the image to "
        "ghcr.io (already allowed by default, preferred) or opt in to legacy S3 via extra-allowed-endpoints."
    )
    assert any(line == expected_error for line in proc.stdout.splitlines()), proc.stdout
    # Confirm base-image-digest.yml really allows GHCR by default while distro jobs do not.
    base_eps = set(wf_inputs(load_wf("base-image-digest.yml"))["allowed-endpoints"]["default"].split())
    assert {"ghcr.io:443", "pkg-containers.githubusercontent.com:443"} <= base_eps
    for distro_wf in ("python-ci.yml", "bash-ci.yml"):
        distro_eps = set(wf_inputs(load_wf(distro_wf))["distro-allowed-endpoints"]["default"].split())
        assert distro_eps.isdisjoint({"ghcr.io:443", "pkg-containers.githubusercontent.com:443"})


def test_base_image_digest_leaves_non_docker_hub_registries_untouched(tmp_path):
    docker_body = f'echo "$*" >> "$DOCKER_LOG"\necho \'{{"digest": "{D1}"}}\'\n'
    trivy_body = 'echo "$*" >> "$TRIVY_LOG"\nexit 0\n'
    proc, dlog, tlog, slog, _ = run_base_image_compare(
        tmp_path,
        f"FROM ghcr.io/chiefgyk3d/base:1.0@{D1}\n",
        docker_body,
        trivy_body,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert dlog == ["buildx imagetools inspect ghcr.io/chiefgyk3d/base:1.0 --format {{json .Manifest}}"]
    assert tlog == []
    assert slog == []


def test_base_image_digest_retries_bare_eof_error(tmp_path):
    docker_body = f"""
echo "$*" >> "$DOCKER_LOG"
n=0
[ -f "$STATE_DIR/d_n" ] && n=$(cat "$STATE_DIR/d_n")
n=$((n + 1))
echo "$n" > "$STATE_DIR/d_n"
if [ "$n" -eq 1 ]; then
  echo "read tcp 10.1.0.4:52344->34.120.0.1:443: EOF" >&2
  exit 1
fi
echo '{{"digest": "{D1}"}}'
"""
    trivy_body = 'echo "$*" >> "$TRIVY_LOG"\nexit 0\n'
    proc, dlog, tlog, slog, _ = run_base_image_compare(
        tmp_path,
        f"FROM python:3.14-slim@{D1}\n",
        docker_body,
        trivy_body,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert dlog == [
        "buildx imagetools inspect python:3.14-slim --format {{json .Manifest}}",
        "buildx imagetools inspect python:3.14-slim --format {{json .Manifest}}",
    ]
    assert tlog == []
    assert slog == ["5"]


@pytest.mark.parametrize(
    "permanent_msg",
    [
        "ERROR: repository GEOFF/python denied",
        "ERROR: invalid marker EOF_MARKER",
    ],
)
def test_base_image_digest_does_not_retry_non_standalone_eof_tokens(tmp_path, permanent_msg):
    docker_body = f"""
echo "$*" >> "$DOCKER_LOG"
echo '{permanent_msg}' >&2
exit 1
"""
    trivy_body = 'echo "$*" >> "$TRIVY_LOG"\nexit 0\n'
    proc, dlog, tlog, slog, _ = run_base_image_compare(
        tmp_path,
        f"FROM python:3.14-slim@{D1}\n",
        docker_body,
        trivy_body,
    )
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert dlog == ["buildx imagetools inspect python:3.14-slim --format {{json .Manifest}}"]
    assert tlog == []
    assert slog == []


# --- container-release.yml pull retry behavior -------------------------------


def run_container_release_pull(
    tmp_path: Path,
    docker_body: str,
) -> tuple[subprocess.CompletedProcess[str], list[str], list[str]]:
    step = step_by_name("container-release.yml", "build", "Pull and verify the pushed image")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    docker_log = tmp_path / "docker.log"
    sleep_log = tmp_path / "sleep.log"
    runner_tmp = tmp_path / "runner_tmp"
    runner_tmp.mkdir(exist_ok=True)

    write_exec(bin_dir / "docker", docker_body)
    write_exec(bin_dir / "sleep", f'echo "$*" >> "{sleep_log}"\n')

    env = {
        "PATH": f"{bin_dir}:/usr/bin:/bin",
        "DIGEST": D1,
        "PLATFORM": "linux/amd64",
        "GHCR": "ghcr.io/owner/img",
        "RUNNER_TEMP": str(runner_tmp),
        "DOCKER_LOG": str(docker_log),
        "STATE_DIR": str(tmp_path),
    }
    proc = subprocess.run(
        ["bash", "-c", step["run"]],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        stdin=subprocess.DEVNULL,
        check=False,
    )
    dlog = docker_log.read_text(encoding="utf-8").splitlines() if docker_log.exists() else []
    slog = sleep_log.read_text(encoding="utf-8").splitlines() if sleep_log.exists() else []
    return proc, dlog, slog


@pytest.mark.parametrize(
    "transient_msg",
    [
        "failed to copy: i/o timeout",
        "read tcp 10.1.0.4:52344->34.120.0.1:443: EOF",
    ],
)
def test_container_release_pull_retries_transient_failure_and_recovers(tmp_path, transient_msg):
    docker_body = f"""
echo "$*" >> "$DOCKER_LOG"
case "$1" in
  buildx)
    if [ "$4" = "--raw" ]; then
      echo '{{"config":{{}},"layers":[]}}'
    else
      echo '{{"os":"linux","architecture":"amd64"}}'
    fi
    exit 0
    ;;
  pull)
    n=0
    [ -f "$STATE_DIR/pull_n" ] && n=$(cat "$STATE_DIR/pull_n")
    n=$((n + 1))
    echo "$n" > "$STATE_DIR/pull_n"
    if [ "$n" -le 2 ]; then
      echo '{transient_msg}' >&2
      exit 1
    fi
    exit 0
    ;;
  tag)
    exit 0
    ;;
esac
exit 1
"""
    proc, dlog, slog = run_container_release_pull(tmp_path, docker_body)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert sum(line.startswith("pull --platform linux/amd64 ghcr.io/owner/img@") for line in dlog) == 3
    assert slog == ["5", "10"]
    assert f"tag ghcr.io/owner/img@{D1} release-candidate:local" in dlog


@pytest.mark.parametrize(
    "permanent_msg",
    [
        "Error response from daemon: unauthorized",
        "Error response from daemon: repository GEOFF/img denied",
        "Error response from daemon: invalid tag EOF_MARKER",
    ],
)
def test_container_release_pull_fails_fast_on_non_retryable_error(tmp_path, permanent_msg):
    docker_body = f"""
echo "$*" >> "$DOCKER_LOG"
case "$1" in
  buildx)
    if [ "$4" = "--raw" ]; then
      echo '{{"config":{{}},"layers":[]}}'
    else
      echo '{{"os":"linux","architecture":"amd64"}}'
    fi
    exit 0
    ;;
  pull)
    echo '{permanent_msg}' >&2
    exit 1
    ;;
esac
exit 1
"""
    proc, dlog, slog = run_container_release_pull(tmp_path, docker_body)
    assert proc.returncode != 0
    assert sum(line.startswith("pull ") for line in dlog) == 1
    assert slog == []


# --- Structural & egress invariants (#428, #474) -----------------------------


def test_distro_pull_step_is_identical_in_python_ci_and_bash_ci():
    py_pull = step_by_name("python-ci.yml", "distro", "Pull the distro image")
    sh_pull = step_by_name("bash-ci.yml", "distro", "Pull the distro image")
    assert py_pull == sh_pull
    assert "${{" not in py_pull["run"]
    for wf_name in ("python-ci.yml", "bash-ci.yml"):
        run_step = step_by_name(wf_name, "distro", "Run the tests in the image")
        assert run_step["env"]["IMAGE"] == "${{ steps.pull.outputs.image }}"


def _buildx_mirror_problems(steps: list[tuple[str, str, dict]]) -> list[str]:
    problems = []
    for wf_name, job_name, step in steps:
        cfg = (step.get("with") or {}).get("buildkitd-config-inline")
        if not isinstance(cfg, str) or '[registry."docker.io"]' not in cfg or 'mirrors = ["mirror.gcr.io"]' not in cfg:
            problems.append(f"{wf_name}:{job_name}: missing mirror.gcr.io buildkitd-config-inline")
    return problems


def _build_image_buildx_steps() -> list[tuple[str, str, dict]]:
    targets = [
        ("python-ci.yml", "docker"),
        ("container-release.yml", "build"),
        ("container-release.yml", "build-local"),
    ]
    out = []
    for wf_name, job_name in targets:
        doc = load_wf(wf_name)
        matches = [
            s
            for s in doc["jobs"][job_name]["steps"]
            if str(s.get("uses", "")).startswith("docker/setup-buildx-action@")
        ]
        assert len(matches) == 1, f"{wf_name}:{job_name}: expected 1 setup-buildx-action step"
        out.append((wf_name, job_name, matches[0]))
    return out


def test_buildkit_jobs_configure_docker_hub_mirror_on_mirror_gcr_io():
    steps = _build_image_buildx_steps()
    assert len(steps) == 3
    assert _buildx_mirror_problems(steps) == []


def test_buildkit_mirror_guard_bites_when_config_removed():
    steps = _build_image_buildx_steps()
    wf_name, job_name, step = steps[0]
    stripped_with = {k: v for k, v in step["with"].items() if k != "buildkitd-config-inline"}
    mutated = (wf_name, job_name, {**step, "with": stripped_with})
    expected = f"{wf_name}:{job_name}: missing mirror.gcr.io buildkitd-config-inline"
    assert _buildx_mirror_problems([mutated]) == [expected]


def _s3_egress_problems(workflow_paths: list[Path]) -> list[str]:
    problems = []
    for path in workflow_paths:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        trig = doc.get("on") if "on" in doc else doc.get(True)
        if not isinstance(trig, dict):
            continue
        inputs = (trig.get("workflow_call") or {}).get("inputs") or {}
        for key, spec in inputs.items():
            if "endpoints" in key and isinstance(spec, dict) and isinstance(spec.get("default"), str):
                if "amazonaws" in spec["default"] or S3_HOST in spec["default"]:
                    problems.append(f"{path.name}:{key}")
    return problems


def test_no_workflow_default_allow_list_contains_s3_host_and_mirror_is_allowed():
    wf_files = collect_workflows(WORKFLOWS)
    assert len(wf_files) >= 20, "collector saw too few workflows"
    assert _s3_egress_problems(wf_files) == []

    required_mirror = [
        ("python-ci.yml", "distro-allowed-endpoints"),
        ("python-ci.yml", "allowed-endpoints"),
        ("bash-ci.yml", "distro-allowed-endpoints"),
        ("base-image-digest.yml", "allowed-endpoints"),
        ("container-release.yml", "allowed-endpoints"),
    ]
    for wf_name, input_name in required_mirror:
        endpoints = wf_inputs(load_wf(wf_name))[input_name]["default"].split()
        assert any(e == "mirror.gcr.io:443" for e in endpoints), f"{wf_name}:{input_name} missing mirror.gcr.io:443"
        assert not any(e == S3_HOST for e in endpoints), f"{wf_name}:{input_name} still carries shared S3 host"
        assert not any("*" in e for e in endpoints), f"{wf_name}:{input_name} contains wildcard"


def test_s3_egress_guard_bites_if_s3_host_returns(tmp_path):
    bad = tmp_path / "bad.yml"
    bad.write_text(
        "on:\n  workflow_call:\n    inputs:\n      distro-allowed-endpoints:\n"
        f'        type: string\n        default: "mirror.gcr.io:443 {S3_HOST}"\n',
        encoding="utf-8",
    )
    assert _s3_egress_problems([bad]) == ["bad.yml:distro-allowed-endpoints"]
