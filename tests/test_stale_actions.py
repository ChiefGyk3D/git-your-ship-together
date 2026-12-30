"""scripts/stale_actions.py and stale-actions.yml: report SHA-pinned actions behind latest release.

Covers parsing, version comparison, descriptor-relative file confinement (symlink/FIFO/escape refusal),
REST API error handling, bounded retries/deadlines/size caps, redirect refusal and token-host pinning
against two real loopback HTTP servers, Markdown output escaping, exit codes, and byte-for-byte sync
between scripts/stale_actions.py and .github/workflows/stale-actions.yml.
"""

from __future__ import annotations

import http.server
import importlib.util
import json
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "stale_actions.py"
WORKFLOW = REPO / ".github" / "workflows" / "stale-actions.yml"
SHA_A = "a" * 40
SHA_B = "b" * 40

spec = importlib.util.spec_from_file_location("stale_actions", SCRIPT)
assert spec is not None and spec.loader is not None
mod = importlib.util.module_from_spec(spec)
sys.modules["stale_actions"] = mod
spec.loader.exec_module(mod)


def write(root: Path, text: str, rel: str = ".github/workflows/ci.yml") -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def uses(action: str = "actions/checkout", sha: str = SHA_A, comment: str = "# v4.1.0") -> str:
    return f"jobs:\n  build:\n    steps:\n      - uses: {action}@{sha} {comment}\n"


class FakeFetcher:
    def __init__(self, responses: dict[str, object]) -> None:
        self.responses = responses
        self.calls: list[str] = []

    def __call__(self, repo: str, remaining: float) -> mod.ReleaseResult:
        self.calls.append(repo)
        value = self.responses.get(repo)
        if isinstance(value, Exception):
            raise value
        if value is None:
            return mod.ReleaseResult(status="no-release")
        if isinstance(value, mod.ReleaseResult):
            return value
        assert isinstance(value, str)
        return mod.ReleaseResult(status="ok", tag_name=value)


# --- version parsing & comparison -------------------------------------------


@pytest.mark.parametrize(
    ("pinned", "latest", "behind"),
    [
        ("v4.1.0", "v4.2.0", True),
        ("v4.1.0", "v4.1.1", True),
        ("v4.1.0", "v4.1.0", False),
        ("v4.2.0", "v4.1.9", False),
        ("v10.0.0", "v2.0.0", False),
        ("v2.0.0", "v10.0.0", True),
        ("4.1.0", "v4.2.0", True),
        ("v4.1.0", "4.1.0", False),
        ("v4", "v5.0.0", True),
        ("v4", "v4.9.9", False),
        ("v4.2", "v4.3.0", True),
        ("v4.2", "v4.2.5", False),
        ("v1.2.3-rc.1", "v1.2.3", True),
        ("v1.2.3", "v1.2.3-rc.1", False),
        ("v1.2.3-alpha.2", "v1.2.3-alpha.10", True),
        ("v1.2.3-alpha.10", "v1.2.3-alpha.2", False),
        ("v1.2.3", "v1.2.3+build.42", False),
        ("v4-rc.1", "v4.0.0", True),
    ],
)
def test_version_comparison(pinned: str, latest: str, behind: bool) -> None:
    p = mod.parse_version(pinned)
    lat = mod.parse_version(latest)
    assert p is not None and lat is not None
    assert mod.is_behind(p, lat) is behind


@pytest.mark.parametrize("bad", ["", "latest", "codeql-bundle-v2.27.7", "v1.2.3-rc..1", "v" + "1" * 120])
def test_non_semver_tags_return_none(bad: str) -> None:
    assert mod.parse_version(bad) is None


# --- scanning & deduplication -----------------------------------------------


def test_scan_detects_behind_current_skipped_and_deduplicates(tmp_path: Path) -> None:
    write(
        tmp_path,
        "jobs:\n  a:\n    steps:\n"
        f"      - uses: actions/checkout@{SHA_A} # v4.1.0\n"
        f"      - uses: Actions/Checkout@{SHA_A} # v4.1.0\n"
        f"      - uses: actions/setup-python@{SHA_B} # v7.1.0\n"
        f"      - uses: github/codeql-action/analyze@{SHA_A} # v4.39.7\n"
        f"      - uses: tags-only/action@{SHA_A} # v1.0.0\n"
        f"      - uses: no-comment/action@{SHA_A}\n"
        "      - uses: actions/checkout@v4\n"
        "      - uses: ./local/action\n"
        "      - uses: docker://alpine:3\n"
        f"      # - uses: commented/out@{SHA_A} # v0.1.0\n",
        ".github/workflows/ci.yml",
    )
    write(
        tmp_path,
        f"jobs:\n  b:\n    steps:\n      - uses: 'actions/checkout@{SHA_A}' # v4.1.0\n",
        ".github/workflows/release.yaml",
    )
    write(
        tmp_path,
        f'runs:\n  using: composite\n  steps:\n    - uses: "actions/checkout@{SHA_A}" # v7.0.1\n',
        ".github/actions/setup/action.yaml",
    )
    fetcher = FakeFetcher(
        {
            "actions/checkout": "v7.0.1",
            "actions/setup-python": "v7.1.0",
            "github/codeql-action": "codeql-bundle-v2.27.7",
            "tags-only/action": None,
        }
    )
    report = mod.run(tmp_path, fetcher)
    assert report.errors == []
    assert report.unverified == []
    assert report.files_scanned == 3
    assert report.checked_actions == 4
    assert sorted(fetcher.calls) == [
        "actions/checkout",
        "actions/setup-python",
        "github/codeql-action",
        "tags-only/action",
    ]
    assert report.stale == [mod.StaleEntry(repo="actions/checkout", pinned="v4.1.0", latest="v7.0.1", uses=3)]
    assert report.current_count == 2  # actions/checkout@v7.0.1 and actions/setup-python@v7.1.0
    assert sorted(report.skipped) == [
        ("github/codeql-action", "non-semver release tag"),
        ("tags-only/action", "no GitHub release"),
    ]
    assert mod.exit_code(report, fail_on_stale=False) == 0
    assert mod.exit_code(report, fail_on_stale=True) == 1


def test_scan_rejects_mismatched_quotes_and_41_hex_sha() -> None:
    text = (
        f"  - uses: 'actions/checkout@{SHA_A}\" # v1.0.0\n"
        f"  - uses: actions/checkout@{SHA_A}a # v1.0.0\n"
        f"  - uses: actions/checkout@{SHA_A.upper()}A # v1.0.0\n"
        f"  - uses: ./foo@{SHA_A} # v1.0.0\n"
        f"  - uses: ../foo@{SHA_A} # v1.0.0\n"
        f"  - uses: actions/..@{SHA_A} # v1.0.0\n"
    )
    assert mod.scan_text(text) == []


def test_scan_matches_uppercase_and_mixed_case_full_sha_pins(tmp_path: Path) -> None:
    upper_sha = "A" * 40
    mixed_sha = "aB" * 20
    write(
        tmp_path,
        "jobs:\n  a:\n    steps:\n"
        f"      - uses: actions/checkout@{upper_sha} # v4.1.0\n"
        f"      - uses: actions/setup-python@{mixed_sha} # v5.0.0\n",
    )
    fetcher = FakeFetcher({"actions/checkout": "v7.0.1", "actions/setup-python": "v7.1.0"})
    report = mod.run(tmp_path, fetcher)
    assert report.errors == [] and report.unverified == []
    assert report.stale == [
        mod.StaleEntry(repo="actions/checkout", pinned="v4.1.0", latest="v7.0.1", uses=1),
        mod.StaleEntry(repo="actions/setup-python", pinned="v5.0.0", latest="v7.1.0", uses=1),
    ]
    assert mod.exit_code(report, fail_on_stale=True) == 1


def test_scan_matches_spaced_and_quoted_uses_keys(tmp_path: Path) -> None:
    write(
        tmp_path,
        "jobs:\n  a:\n    steps:\n"
        f"      - uses : acme/spaced@{SHA_A} # v1.0.0\n"
        f'      - "uses": acme/double@{SHA_A} # v1.0.0\n'
        f"      - 'uses' : acme/single@{SHA_A} # v1.0.0\n",
    )
    fetcher = FakeFetcher({"acme/spaced": "v2.0.0", "acme/double": "v2.0.0", "acme/single": "v2.0.0"})
    report = mod.run(tmp_path, fetcher)
    assert report.errors == [] and report.unverified == []
    assert [e.repo for e in report.stale] == ["acme/double", "acme/single", "acme/spaced"]
    assert mod.exit_code(report, fail_on_stale=True) == 1


def test_empty_repo_fails_closed(tmp_path: Path) -> None:
    fetcher = FakeFetcher({})
    report = mod.run(tmp_path, fetcher)
    assert len(report.errors) == 1 and "nothing to check" in report.errors[0]
    assert mod.exit_code(report, fail_on_stale=False) == 2


# --- file confinement, symlinks, FIFOs, bounds (F1, B1) ---------------------


def test_symlink_workflow_escape_is_refused(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    outside = tmp_path / "outside.yml"
    outside.write_text(uses(), encoding="utf-8")
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / ".github" / "workflows" / "escape.yml").symlink_to(outside)

    report = mod.run(repo, FakeFetcher({}))
    assert report.files_scanned == 0
    assert any("symlink" in err for err in report.errors), report.errors
    assert mod.exit_code(report, fail_on_stale=False) == 2


def test_symlink_dotgithub_and_workflows_dir_are_refused(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    (outside / "workflows").mkdir(parents=True)
    (outside / "workflows" / "ci.yml").write_text(uses(), encoding="utf-8")

    repo1 = tmp_path / "repo1"
    repo1.mkdir()
    (repo1 / ".github").symlink_to(outside, target_is_directory=True)
    rep1 = mod.run(repo1, FakeFetcher({}))
    assert any("symlink" in err for err in rep1.errors) and mod.exit_code(rep1, fail_on_stale=False) == 2

    repo2 = tmp_path / "repo2"
    (repo2 / ".github").mkdir(parents=True)
    (repo2 / ".github" / "workflows").symlink_to(outside / "workflows", target_is_directory=True)
    rep2 = mod.run(repo2, FakeFetcher({}))
    assert any("symlink" in err for err in rep2.errors) and mod.exit_code(rep2, fail_on_stale=False) == 2


def test_symlink_inside_actions_dir_is_refused(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "action.yml").write_text(uses(), encoding="utf-8")
    (repo / ".github" / "actions").mkdir(parents=True)
    (repo / ".github" / "actions" / "evil").symlink_to(outside, target_is_directory=True)

    report = mod.run(repo, FakeFetcher({}))
    assert any("symlink" in err for err in report.errors)
    assert mod.exit_code(report, fail_on_stale=False) == 2


def test_fifo_workflow_does_not_hang_and_fails_closed(tmp_path: Path) -> None:
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    os.mkfifo(wf_dir / "pipe.yml")
    report = mod.run(tmp_path, FakeFetcher({}))
    assert any("non-regular" in err for err in report.errors)
    assert mod.exit_code(report, fail_on_stale=False) == 2


def test_nul_byte_and_invalid_utf8_and_file_cap_fail_closed(tmp_path: Path) -> None:
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "nul.yml").write_bytes(b"on: push\x00\n")
    (wf_dir / "badutf8.yml").write_bytes(b"\xff\xfe\xfd")
    report = mod.run(tmp_path, FakeFetcher({}))
    assert any("NUL byte" in err for err in report.errors)
    assert any("invalid UTF-8" in err for err in report.errors)
    assert mod.exit_code(report, fail_on_stale=False) == 2

    cap_repo = tmp_path / "cap"
    for i in range(4):
        write(cap_repo, "on: push\n", f".github/workflows/w{i}.yml")
    cap_report = mod.run(cap_repo, FakeFetcher({}), max_files=2)
    assert any("maximum scanned file cap" in err for err in cap_report.errors)
    assert mod.exit_code(cap_report, fail_on_stale=False) == 2


def test_lookup_budget_and_deadline_fail_closed(tmp_path: Path) -> None:
    body = "jobs:\n  a:\n    steps:\n" + "".join(f"      - uses: org/repo{i}@{SHA_A} # v1.0.0\n" for i in range(5))
    write(tmp_path, body)
    fetcher = FakeFetcher({f"org/repo{i}": "v1.0.0" for i in range(5)})
    report = mod.run(tmp_path, fetcher, max_lookups=2)
    assert len(fetcher.calls) == 2
    assert len(report.unverified) == 3
    assert mod.exit_code(report, fail_on_stale=False) == 2

    fetcher2 = FakeFetcher({})
    report2 = mod.run(tmp_path, fetcher2, deadline=0.0)
    assert fetcher2.calls == []
    assert len(report2.unverified) == 5
    assert mod.exit_code(report2, fail_on_stale=False) == 2


def test_errors_and_unverified_take_precedence_over_fail_on_stale(tmp_path: Path) -> None:
    body = (
        "jobs:\n  a:\n    steps:\n"
        f"      - uses: org/stale@{SHA_A} # v1.0.0\n"
        f"      - uses: org/broken@{SHA_A} # v1.0.0\n"
    )
    write(tmp_path, body)
    fetcher = FakeFetcher({"org/stale": "v2.0.0", "org/broken": mod.LookupError_("HTTP 500")})
    report = mod.run(tmp_path, fetcher)
    assert mod.exit_code(report, fail_on_stale=False) == 2
    assert mod.exit_code(report, fail_on_stale=True) == 2


def test_scan_ignores_uses_lines_inside_yaml_block_scalars() -> None:
    text = (
        "jobs:\n"
        "  build:\n"
        "    steps:\n"
        "      - name: Print example\n"
        "        run: |\n"
        "          cat <<'EOF'\n"
        f"          - uses: fake/inside-pipe@{SHA_A} # v0.1.0\n"
        "\n"
        f"          uses: fake/after-blank@{SHA_A} # v0.1.0\n"
        "          EOF\n"
        "      - run: |-\n"
        f"          uses: fake/dash-run@{SHA_A} # v0.1.0\n"
        "      - name: Description folded\n"
        "        description: >2-\n"
        f"          uses: fake/folded@{SHA_A} # v0.1.0\n"
        "      - name: Anchored and tagged block scalars\n"
        "        run: &example |\n"
        f"          - uses: fake/anchored@{SHA_A} # v0.1.0\n"
        "      - name: Tagged scalar\n"
        "        run: !!str |-\n"
        f"          uses: fake/tagged@{SHA_A} # v0.1.0\n"
        "      - name: Double quoted key\n"
        '        "run": |\n'
        f"          uses: fake/double-quoted@{SHA_A} # v0.1.0\n"
        "      - name: Single quoted key\n"
        "        'run': |-\n"
        f"          uses: fake/single-quoted@{SHA_A} # v0.1.0\n"
        f"      - uses: actions/checkout@{SHA_B} # v4.1.0\n"
    )
    assert mod.scan_text(text) == [("actions/checkout", "v4.1.0")]


def test_directory_entry_cap_stops_unbounded_non_action_entries(tmp_path: Path) -> None:
    write(tmp_path, uses(), ".github/workflows/ci.yml")
    noise_dir = tmp_path / ".github" / "actions" / "noise"
    noise_dir.mkdir(parents=True)
    for i in range(10):
        (noise_dir / f"junk{i}.txt").write_text("x", encoding="utf-8")
    report = mod.run(tmp_path, FakeFetcher({"actions/checkout": "v4.1.0"}), max_entries=5)
    assert any("maximum directory entry cap" in err for err in report.errors), report.errors
    assert mod.exit_code(report, fail_on_stale=False) == 2


# --- token host pinning & summary safety (K1, X1, F1, E1) -------------------


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://api.github.com", True),
        ("https://api.github.com/", True),
        ("https://api.github.com:443", True),
        ("https://API.GITHUB.COM", True),
        ("http://api.github.com", False),
        ("https://api.github.com:8443", False),
        ("https://api.github.com/subpath", False),
        ("https://api.github.com.evil.example", False),
        ("https://api.github.com.", False),
        ("https://evil.example", False),
        ("http://127.0.0.1:8080", False),
        ("https://user:pass@api.github.com", False),
    ],
)
def test_should_send_token_pins_exact_api_github_host(url: str, expected: bool) -> None:
    assert mod.should_send_token(url) is expected


@pytest.mark.parametrize(
    "bad_url",
    [
        "ftp://api.github.com",
        "https://user:pass@api.github.com",
        "https://api.github.com?foo=bar",
        "https://api.github.com#frag",
        "https://api.github.com\r\nX-Injected: 1",
        "not-a-url",
    ],
)
def test_validate_api_base_rejects_hostile_urls(bad_url: str) -> None:
    with pytest.raises(ValueError):
        mod.validate_api_base(bad_url)


def test_token_control_characters_refused_for_github_api() -> None:
    with pytest.raises(ValueError, match="control characters"):
        mod.make_fetcher("https://api.github.com", "ghp_abc\r\nX-Evil: 1")


def test_write_summary_refuses_symlink_and_fifo(tmp_path: Path) -> None:
    target = tmp_path / "real.md"
    target.write_text("before\n", encoding="utf-8")
    link = tmp_path / "link.md"
    link.symlink_to(target)
    with pytest.raises(mod.ScanError, match="symlink"):
        mod.write_summary(link, "after\n")
    assert target.read_text(encoding="utf-8") == "before\n"

    fifo = tmp_path / "summary.fifo"
    os.mkfifo(fifo)
    with pytest.raises(mod.ScanError):
        mod.write_summary(fifo, "after\n")


def test_write_summary_enospc_returns_exit_2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import errno as errno_mod

    write(tmp_path, "on: push\n")
    summary = tmp_path / "summary.md"

    def fail_write(_fd: int, _buf: object) -> int:
        raise OSError(errno_mod.ENOSPC, "No space left on device")

    monkeypatch.setattr(mod.os, "write", fail_write)
    with pytest.raises(mod.ScanError, match="write failed"):
        mod.write_summary(summary, "hello\n")

    code = mod.main(["--root", str(tmp_path), "--summary", str(summary)])
    assert code == 2


def test_write_summary_close_eio_returns_exit_2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import errno as errno_mod

    write(tmp_path, "on: push\n")
    summary = tmp_path / "summary.md"
    real_close = os.close

    def fail_close(fd: int) -> None:
        real_close(fd)
        raise OSError(errno_mod.EIO, "Input/output error")

    monkeypatch.setattr(mod.os, "close", fail_close)
    with pytest.raises(mod.ScanError, match="write failed"):
        mod.write_summary(summary, "hello\n")

    code = mod.main(["--root", str(tmp_path), "--summary", str(summary)])
    assert code == 2


def test_read_close_eio_produces_scan_error_exit_2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import errno as errno_mod

    write(tmp_path, uses(), ".github/workflows/ci.yml")
    real_close = os.close
    calls = {"count": 0}

    def fail_first_close(fd: int) -> None:
        real_close(fd)
        calls["count"] += 1
        if calls["count"] == 1:
            raise OSError(errno_mod.EIO, "Input/output error")

    monkeypatch.setattr(mod.os, "close", fail_first_close)
    report = mod.run(tmp_path, FakeFetcher({}))
    assert any("cannot read file" in err for err in report.errors), report.errors
    assert mod.exit_code(report, fail_on_stale=False) == 2


def test_markdown_escaping_neutralizes_control_chars_pipes_and_backticks() -> None:
    report = mod.Report(
        files_scanned=1,
        checked_actions=1,
        checked_pins=1,
        current_count=0,
        stale=[mod.StaleEntry(repo="o/r", pinned="v1.0.0", latest="v2.0.0", uses=2)],
        skipped=[("o/s", "bad | `tag`\n::error::forged <script>")],
        unverified=[],
        errors=[],
    )
    rendered = mod.render_markdown(report)
    assert "| `o/r` | `v1.0.0` | `v2.0.0` | 2 |" in rendered
    assert "\n::error::" not in rendered
    assert "<script>" not in rendered
    assert "\\|" in rendered


# --- live loopback HTTP server tests (redirects, retries, size cap, token) --


def _start_server(handler_cls: type[http.server.BaseHTTPRequestHandler]):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, f"http://127.0.0.1:{server.server_address[1]}"


def _stop_server(server: http.server.ThreadingHTTPServer, thread: threading.Thread) -> None:
    server.shutdown()
    server.server_close()
    thread.join(5)


@pytest.mark.parametrize("redirect_code", [301, 302, 303, 307, 308])
def test_redirects_are_refused_and_never_reach_second_server(redirect_code: int) -> None:
    server_b_hits: list[tuple[str, dict[str, str]]] = []

    class HandlerB(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            server_b_hits.append((self.path, {k.lower(): v for k, v in self.headers.items()}))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"tag_name":"v9.9.9"}')

        def log_message(self, *args) -> None:
            pass

    server_b, thread_b, url_b = _start_server(HandlerB)
    try:

        class HandlerA(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                self.send_response(redirect_code)
                self.send_header("Location", f"{url_b}/stolen")
                self.end_headers()

            def log_message(self, *args) -> None:
                pass

        server_a, thread_a, url_a = _start_server(HandlerA)
        try:
            fetcher = mod.make_fetcher(url_a, "ghp_super_secret_token_value", sleep=lambda _: None)
            with pytest.raises(mod.LookupError_, match=f"HTTP {redirect_code} redirect refused"):
                fetcher("actions/checkout", 10.0)
            assert server_b_hits == [], f"redirect leaked to server B: {server_b_hits}"
        finally:
            _stop_server(server_a, thread_a)
    finally:
        _stop_server(server_b, thread_b)


def test_loopback_server_never_receives_token_and_retries_transient_503() -> None:
    seen_headers: list[dict[str, str]] = []
    attempts = {"count": 0}
    secret = "ghp_never_send_off_api_github_com"

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            seen_headers.append({k.lower(): v for k, v in self.headers.items()})
            attempts["count"] += 1
            if self.path == "/repos/actions/checkout/releases/latest":
                if attempts["count"] == 1:
                    self.send_response(503)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"tag_name": "v7.0.1"}).encode())
                return
            if self.path == "/repos/org/oversize/releases/latest":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b" " * (mod.MAX_BODY_BYTES + 10))
                return
            if self.path == "/repos/org/dupkeys/releases/latest":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"tag_name":"v1.0.0","tag_name":"v9.0.0"}')
                return
            if self.path == "/repos/org/ratelimit/releases/latest":
                self.send_response(429)
                self.end_headers()
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, *args) -> None:
            pass

    server, thread, url = _start_server(Handler)
    try:
        sleeps: list[float] = []
        fetcher = mod.make_fetcher(url, secret, sleep=sleeps.append)
        res = fetcher("actions/checkout", 30.0)
        assert res == mod.ReleaseResult(status="ok", tag_name="v7.0.1")
        assert attempts["count"] == 2 and sleeps == [mod.RETRY_BACKOFF[0]]
        assert all("authorization" not in h for h in seen_headers)

        assert fetcher("org/missing", 30.0) == mod.ReleaseResult(status="no-release")

        with pytest.raises(mod.LookupError_, match="larger than"):
            fetcher("org/oversize", 30.0)
        with pytest.raises(mod.LookupError_, match="malformed JSON"):
            fetcher("org/dupkeys", 30.0)
        before_429 = attempts["count"]
        with pytest.raises(mod.LookupError_, match="HTTP 429"):
            fetcher("org/ratelimit", 30.0)
        assert attempts["count"] == before_429 + 1, "429 must not be retried"
    finally:
        _stop_server(server, thread)


def test_trickle_response_aborts_at_total_deadline() -> None:
    import time as time_mod

    stop_trickle = threading.Event()

    class TrickleHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", "1000")
            self.end_headers()
            try:
                for _ in range(200):
                    if stop_trickle.is_set():
                        break
                    self.wfile.write(b" ")
                    self.wfile.flush()
                    stop_trickle.wait(0.05)
            except OSError:
                pass

        def log_message(self, *args) -> None:
            pass

    server, thread, url = _start_server(TrickleHandler)
    try:
        fetcher = mod.make_fetcher(url, None, timeout=5.0, max_retries=0)
        t0 = time_mod.monotonic()
        with pytest.raises(mod.LookupError_, match="deadline reached"):
            fetcher("org/trickle", 0.25)
        elapsed = time_mod.monotonic() - t0
        assert elapsed < 1.5, f"trickle read did not abort promptly ({elapsed:.2f}s)"
    finally:
        stop_trickle.set()
        _stop_server(server, thread)


def test_process_end_to_end_summary_and_exit_codes(tmp_path: Path) -> None:
    write(tmp_path, uses("actions/checkout", SHA_A, "# v4.1.0"))
    summary = tmp_path / "summary.md"
    secret = "ghp_end_to_end_secret_do_not_echo"

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/repos/actions/checkout/releases/latest":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"tag_name":"v7.0.1"}')
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, *args) -> None:
            pass

    server, thread, url = _start_server(Handler)
    try:
        env = {"PATH": "/usr/bin:/bin", "GITHUB_TOKEN": secret}
        advisory = subprocess.run(
            [
                sys.executable,
                "-I",
                str(SCRIPT),
                "--root",
                str(tmp_path),
                "--api-base",
                url,
                "--summary",
                str(summary),
            ],
            capture_output=True,
            text=True,
            timeout=30,
            stdin=subprocess.DEVNULL,
            env=env,
            check=False,
        )
        assert advisory.returncode == 0, advisory.stdout + advisory.stderr
        assert "| `actions/checkout` | `v4.1.0` | `v7.0.1` | 1 |" in advisory.stdout
        assert secret not in advisory.stdout and secret not in advisory.stderr
        summary_text = summary.read_text(encoding="utf-8")
        assert "| `actions/checkout` | `v4.1.0` | `v7.0.1` | 1 |" in summary_text
        assert secret not in summary_text

        strict = subprocess.run(
            [
                sys.executable,
                "-I",
                str(SCRIPT),
                "--root",
                str(tmp_path),
                "--api-base",
                url,
                "--fail-on-stale",
            ],
            capture_output=True,
            text=True,
            timeout=30,
            stdin=subprocess.DEVNULL,
            env=env,
            check=False,
        )
        assert strict.returncode == 1, strict.stdout + strict.stderr
    finally:
        _stop_server(server, thread)


# --- workflow sync & contract -----------------------------------------------


def test_the_workflow_inlines_the_script_byte_for_byte() -> None:
    text = WORKFLOW.read_text(encoding="utf-8")
    start = text.index("python3 -I - ")
    body = text[text.index("<<'PY'\n", start) + len("<<'PY'\n") :]
    body = body[: body.rindex("\n          PY")]
    inlined = "".join(line[10:] + "\n" if line.strip() else "\n" for line in body.split("\n"))
    assert inlined == SCRIPT.read_text(encoding="utf-8")


def test_workflow_structure_and_defaults() -> None:
    doc = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    assert doc["permissions"] == {}
    inputs = (doc.get("on") or doc.get(True))["workflow_call"]["inputs"]
    assert inputs["fail-on-stale"]["type"] == "boolean"
    assert inputs["fail-on-stale"]["default"] is False
    assert inputs["egress-policy"]["default"] == "block"
    job = doc["jobs"]["stale-actions"]
    assert job["permissions"] == {"contents": "read"}
    for step in job["steps"]:
        run_body = step.get("run")
        if isinstance(run_body, str):
            assert "${{" not in run_body
