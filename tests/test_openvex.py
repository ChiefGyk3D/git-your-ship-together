"""Tests for scripts/gen_openvex.py and OpenVEX workflow integration (issue #122).

Covers:
- Deterministic OpenVEX v0.2.0 JSON generation from risk-register YAML (valid active
  not_affected and under_investigation entries, aliases, PURL products and subcomponents,
  empty register, --repo/--where/--product/--check).
- Fail-closed rejection of expired advisories, invalid statuses, missing or misplaced
  justifications, repeated YAML and JSON fields, YAML anchors, aliases, merge tags,
  multi-document YAML, deep nesting, oversized files, traversal, leading '-', symlinks,
  symlinked ancestors, FIFOs, directories, invalid @id URIs, and unsafe output targets.
- Workflow wiring in container-release.yml, python-docker-release.yml, and
  verify-published.yml: opt-in default-empty inputs, byte-for-byte inlined validator
  parity, env:-only wiring (zero ${{ }} in run:), shellcheck -s bash, Trivy TRIVY_VEX
  and --vex consumption, digest-bound artifact handoff, and cosign OpenVEX attestation
  and verification before release tags move.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from workflow_files import WORKFLOWS_DIR, collect_workflows

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "gen_openvex.py"
BASH = shutil.which("bash") or "/bin/bash"
TIMEOUT = 30

BEGIN_MARKER = "# BEGIN openvex_validate"
END_MARKER = "# END openvex_validate"

_SPEC = importlib.util.spec_from_file_location("gen_openvex", SCRIPT)
assert _SPEC is not None and _SPEC.loader is not None
gen_openvex = importlib.util.module_from_spec(_SPEC)
sys.modules["gen_openvex"] = gen_openvex
_SPEC.loader.exec_module(gen_openvex)


def _load_workflow(name: str) -> dict:
    by_name = {p.name: p for p in collect_workflows(WORKFLOWS_DIR)}
    assert name in by_name, f"missing workflow {name}"
    return yaml.safe_load(by_name[name].read_text(encoding="utf-8"))


def _triggers(doc: dict) -> dict:
    return doc.get("on") if "on" in doc else doc[True]


def _step(doc: dict, job: str, name: str) -> dict:
    matches = [s for s in doc["jobs"][job]["steps"] if s.get("name") == name]
    assert len(matches) == 1, (job, name, len(matches))
    return matches[0]


def _extract_marker_block(text: str) -> str:
    start = text.index(BEGIN_MARKER)
    end = text.index(END_MARKER) + len(END_MARKER)
    lines = text[start:end].splitlines()
    return "\n".join(line.rstrip() for line in lines)


def _sample_register_yaml(
    *,
    status: str | None = "not_affected",
    justification: str | None = "inline_mitigations_already_exist",
    accepted: str = "2026-12-20",
    review_by: str = "2027-02-01",
    extra_entry: str = "",
) -> str:
    lines = [
        "entries:",
        "  - id: CVE-2026-103111",
        "    aliases: [GHSA-abcd-1234-wxyz]",
        "    package: libpcre2-8-0",
        "    versions: Debian 13 before deb13u3",
        "    repos: [ChiefGyk3D/git-your-ship-together]",
        "    where: [trivy]",
    ]
    if status is not None:
        lines.append(f"    status: {status}")
    if justification is not None:
        lines.append(f"    justification: {justification}")
    lines.extend(
        [
            "    subcomponents: [pkg:deb/debian/libpcre2-8-0]",
            "    reason: Fixture base image awaited Debian deb13u3 rebuild.",
            "    mitigation: Non-root container upgrades OS packages during build.",
            f"    accepted: {accepted}",
            f"    review_by: {review_by}",
            "    owner: ChiefGyk3D",
        ]
    )
    if extra_entry:
        lines.append(extra_entry)
    return "\n".join(lines) + "\n"


def _write_exec(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return path


# --- unit tests: scripts/gen_openvex.py --------------------------------------


def test_real_baseline_risk_register_generates_valid_openvex():
    reg = gen_openvex.load_risk_register("baseline/risk-register.yaml", root=REPO)
    doc = gen_openvex.generate_openvex(reg)
    assert doc["@context"] == "https://openvex.dev/ns/v0.2.0"
    assert doc["version"] == 1
    assert isinstance(doc["statements"], list)
    assert gen_openvex.validate_openvex_doc(doc) == doc


def test_valid_risk_register_generates_deterministic_openvex_v020(tmp_path):
    extra = (
        "  - id: CVE-2026-999999\n"
        "    package: openssl\n"
        "    versions: 3.0.x\n"
        "    repos: [ChiefGyk3D/Star-Daemon]\n"
        "    where: [trivy, pip-audit]\n"
        "    status: under_investigation\n"
        "    reason: Upstream triage in progress.\n"
        "    mitigation: Endpoint is not exposed externally.\n"
        "    accepted: 2026-12-25\n"
        "    review_by: 2027-01-15\n"
        "    owner: ChiefGyk3D\n"
    )
    reg_file = tmp_path / "risk-register.yaml"
    reg_file.write_text(_sample_register_yaml(extra_entry=extra), encoding="utf-8")

    out1 = tmp_path / "vex1.json"
    out2 = tmp_path / "vex2.json"
    for out in (out1, out2):
        rc = gen_openvex.main(
            ["--input", "risk-register.yaml", "--root", str(tmp_path), "--output", out.name, "--today", "2026-12-31"]
        )
        assert rc == 0

    raw1 = out1.read_bytes()
    raw2 = out2.read_bytes()
    assert raw1 == raw2, "OpenVEX generation must be byte-for-byte deterministic"
    assert stat.S_IMODE(out1.stat().st_mode) == 0o600, "output file must be owner-only (0600)"

    doc = json.loads(raw1.decode("utf-8"))
    assert doc["@context"] == "https://openvex.dev/ns/v0.2.0"
    assert doc["@id"].startswith("urn:openvex:sha256:")
    assert doc["author"] == "chiefgyk3d"
    assert doc["timestamp"] == "2026-12-25T00:00:00Z"
    assert doc["version"] == 1
    assert len(doc["statements"]) == 2

    s0, s1 = doc["statements"]
    assert s0["vulnerability"] == {"name": "CVE-2026-103111", "aliases": ["GHSA-abcd-1234-wxyz"]}
    assert s0["status"] == "not_affected"
    assert s0["justification"] == "inline_mitigations_already_exist"
    assert "review_by: 2027-02-01" in s0["impact_statement"]
    assert s0["products"] == [
        {
            "@id": "pkg:oci/git-your-ship-together?repository_url=ghcr.io/chiefgyk3d/git-your-ship-together",
            "subcomponents": [{"@id": "pkg:deb/debian/libpcre2-8-0"}],
        }
    ]

    assert s1["vulnerability"] == {"name": "CVE-2026-999999"}
    assert s1["status"] == "under_investigation"
    assert "justification" not in s1
    assert "review_by: 2027-01-15" in s1["status_notes"]
    assert s1["products"] == [{"@id": "pkg:oci/star-daemon?repository_url=ghcr.io/chiefgyk3d/star-daemon"}]

    # --check passes on matching file and fails when stale
    assert (
        gen_openvex.main(
            [
                "--input",
                "risk-register.yaml",
                "--root",
                str(tmp_path),
                "--output",
                out1.name,
                "--today",
                "2026-12-31",
                "--check",
            ]
        )
        == 0
    )
    out1.write_text("{}\n", encoding="utf-8")
    assert (
        gen_openvex.main(
            [
                "--input",
                "risk-register.yaml",
                "--root",
                str(tmp_path),
                "--output",
                out1.name,
                "--today",
                "2026-12-31",
                "--check",
            ]
        )
        == 1
    )


def test_repo_where_and_product_filters(tmp_path):
    reg_file = tmp_path / "risk-register.yaml"
    reg_file.write_text(_sample_register_yaml(), encoding="utf-8")
    reg = gen_openvex.load_risk_register("risk-register.yaml", root=tmp_path)

    doc_match = gen_openvex.generate_openvex(
        reg,
        repo="chiefgyk3d/git-your-ship-together",
        where="trivy",
        products=["pkg:oci/custom?repository_url=ghcr.io/chiefgyk3d/custom"],
        today=gen_openvex.dt.date(2026, 12, 31),
    )
    assert len(doc_match["statements"]) == 1
    assert doc_match["statements"][0]["products"][0]["@id"] == "pkg:oci/custom?repository_url=ghcr.io/chiefgyk3d/custom"

    doc_other_repo = gen_openvex.generate_openvex(
        reg,
        repo="ChiefGyk3D/Other-Repo",
        today=gen_openvex.dt.date(2026, 12, 31),
    )
    assert doc_other_repo["statements"] == []

    doc_other_tool = gen_openvex.generate_openvex(
        reg,
        where="pip-audit",
        today=gen_openvex.dt.date(2026, 12, 31),
    )
    assert doc_other_tool["statements"] == []


def test_where_defaults_to_trivy_and_excludes_non_trivy_entries(tmp_path):
    """Copilot 5105194275: default --where must be trivy so pip-audit/dependency-review exceptions do not leak."""
    non_trivy = (
        "  - id: PYSEC-2026-4242\n"
        "    package: urllib3\n"
        "    versions: '<2.3.0'\n"
        "    repos: [Acme/Service]\n"
        "    where: [pip-audit]\n"
        "    status: not_affected\n"
        "    justification: vulnerable_code_not_in_execute_path\n"
        "    reason: Only pip-audit exception.\n"
        "    mitigation: Unused code path.\n"
        "    accepted: 2026-12-20\n"
        "    review_by: 2027-02-01\n"
        "    owner: AcmeSec\n"
        "  - id: GHSA-1111-2222-3333\n"
        "    package: requests\n"
        "    versions: '<2.32.0'\n"
        "    repos: [Acme/Service]\n"
        "    where: [dependency-review]\n"
        "    status: not_affected\n"
        "    justification: inline_mitigations_already_exist\n"
        "    reason: Only dependency-review exception.\n"
        "    mitigation: Guarded.\n"
        "    accepted: 2026-12-20\n"
        "    review_by: 2027-02-01\n"
        "    owner: AcmeSec\n"
    )
    reg_file = tmp_path / "risk.yaml"
    reg_file.write_text(_sample_register_yaml(extra_entry=non_trivy), encoding="utf-8")

    out_default = tmp_path / "default.json"
    assert (
        gen_openvex.main(
            [
                "--input",
                "risk.yaml",
                "--root",
                str(tmp_path),
                "--output",
                out_default.name,
                "--today",
                "2026-12-31",
            ]
        )
        == 0
    )
    default_doc = json.loads(out_default.read_text(encoding="utf-8"))
    assert [s["vulnerability"]["name"] for s in default_doc["statements"]] == ["CVE-2026-103111"]

    out_all = tmp_path / "all.json"
    assert (
        gen_openvex.main(
            [
                "--input",
                "risk.yaml",
                "--root",
                str(tmp_path),
                "--where",
                "all",
                "--output",
                out_all.name,
                "--today",
                "2026-12-31",
            ]
        )
        == 0
    )
    all_doc = json.loads(out_all.read_text(encoding="utf-8"))
    assert [s["vulnerability"]["name"] for s in all_doc["statements"]] == [
        "CVE-2026-103111",
        "GHSA-1111-2222-3333",
        "PYSEC-2026-4242",
    ]

    with pytest.raises(gen_openvex.OpenVEXError, match="invalid --where"):
        gen_openvex.generate_openvex(
            gen_openvex.load_risk_register("risk.yaml", root=tmp_path),
            where="",
            today=gen_openvex.dt.date(2026, 12, 31),
        )


def test_default_document_id_derives_from_caller_repo_never_hardcodes_gyst(tmp_path):
    """Copilot 5105194323: default @id derives from caller --repo or neutral urn, never hardcoded GYST."""
    reg_file = tmp_path / "risk.yaml"
    reg_file.write_text(_sample_register_yaml(), encoding="utf-8")
    reg = gen_openvex.load_risk_register("risk.yaml", root=tmp_path)

    doc_caller = gen_openvex.generate_openvex(reg, repo="Acme/Widget", today=gen_openvex.dt.date(2026, 12, 31))
    assert doc_caller["@id"].startswith("https://github.com/acme/widget/openvex/")
    assert doc_caller["author"] == "Acme"
    assert "git-your-ship-together" not in doc_caller["@id"]

    empty_file = tmp_path / "empty.yaml"
    empty_file.write_text("entries: []\n", encoding="utf-8")
    empty_reg = gen_openvex.load_risk_register("empty.yaml", root=tmp_path)
    doc_empty = gen_openvex.generate_openvex(empty_reg, today=gen_openvex.dt.date(2026, 12, 31))
    assert doc_empty["@id"].startswith("urn:openvex:sha256:")
    assert "git-your-ship-together" not in doc_empty["@id"]

    doc_explicit = gen_openvex.generate_openvex(
        empty_reg,
        document_id="urn:example:openvex:release-1",
        today=gen_openvex.dt.date(2026, 12, 31),
    )
    assert doc_explicit["@id"] == "urn:example:openvex:release-1"


@pytest.mark.parametrize(
    "bad_id",
    [
        "not-a-uri",
        "/relative/path/vex",
        "http://insecure.example.com/vex/1",
        "https://alice@example.com/vex/1",
        "https://example.com/../escape",
        "https://example.com",
        "https://[broken/path",
        "https://example.com/%ZZ",
        "https://example.com/vex[1]",
        "https://example.com/vex?q=%2",
        "urn:invalid",
        "urn:example:%ZZ",
        "https://example.com/has space",
    ],
)
def test_document_id_must_be_strict_absolute_uri(tmp_path, bad_id):
    """Copilot 5105194297: @id and --document-id must be valid absolute https:// or urn: URIs."""
    doc = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": bad_id,
        "author": "Acme",
        "timestamp": "2026-12-31T00:00:00Z",
        "version": 1,
        "statements": [],
    }
    with pytest.raises(gen_openvex.OpenVEXError, match="@id"):
        gen_openvex.validate_openvex_doc(doc, today=gen_openvex.dt.date(2026, 12, 31))

    empty_file = tmp_path / "empty.yaml"
    empty_file.write_text("entries: []\n", encoding="utf-8")
    empty_reg = gen_openvex.load_risk_register("empty.yaml", root=tmp_path)
    with pytest.raises(gen_openvex.OpenVEXError, match="@id"):
        gen_openvex.generate_openvex(empty_reg, document_id=bad_id, today=gen_openvex.dt.date(2026, 12, 31))


def test_validate_cli_and_copy_to_work_with_outside_cwd_runner_temp(tmp_path):
    """Copilot 5105194254: src confined under repo root; copy_to written independently to outside temp dir."""
    repo = tmp_path / "repo"
    repo.mkdir()
    runner_temp = tmp_path / "runner_temp"
    runner_temp.mkdir()

    (repo / "risk.yaml").write_text(_sample_register_yaml(review_by="2027-03-01"), encoding="utf-8")
    assert (
        gen_openvex.main(
            [
                "--input",
                "risk.yaml",
                "--root",
                str(repo),
                "--output",
                "vex.json",
                "--today",
                "2026-12-31",
            ]
        )
        == 0
    )

    dest = runner_temp / "openvex.json"
    proc = subprocess.run(
        [
            sys.executable,
            "-I",
            str(SCRIPT),
            "--validate-vex",
            "vex.json",
            "--root",
            str(repo),
            "--copy-to",
            str(dest),
            "--today",
            "2026-12-31",
        ],
        cwd=repo,
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
    )
    assert proc.returncode == 0, proc.stderr
    assert dest.is_file()
    assert stat.S_IMODE(dest.stat().st_mode) == 0o600
    assert proc.stdout.strip() == hashlib.sha256(dest.read_bytes()).hexdigest()

    # _validate_cli must also accept outside-cwd destination and refuse in-repo or symlinked destinations
    old_cwd = Path.cwd()
    try:
        os.chdir(repo)
        dest2 = runner_temp / "cli.openvex.json"
        assert gen_openvex._validate_cli(["vex.json", str(dest2)]) == 0
        assert dest2.is_file() and stat.S_IMODE(dest2.stat().st_mode) == 0o600

        # Refuses destination inside repository workspace
        assert gen_openvex._validate_cli(["vex.json", str(repo / "inrepo.json")]) == 1
        assert not (repo / "inrepo.json").exists()

        # Refuses symlinked runner temp directory
        sym_temp = tmp_path / "sym_temp"
        sym_temp.symlink_to(runner_temp)
        assert gen_openvex._validate_cli(["vex.json", str(sym_temp / "out.json")]) == 1
    finally:
        os.chdir(old_cwd)


def test_expired_advisory_fails_closed_and_is_never_suppressed(tmp_path):
    reg_file = tmp_path / "risk-register.yaml"
    reg_file.write_text(_sample_register_yaml(accepted="2026-11-01", review_by="2026-12-30"), encoding="utf-8")
    reg = gen_openvex.load_risk_register("risk-register.yaml", root=tmp_path)

    # On review_by day itself, still valid
    doc = gen_openvex.generate_openvex(reg, today=gen_openvex.dt.date(2026, 12, 30))
    assert len(doc["statements"]) == 1

    # One day past review_by -> fails closed
    with pytest.raises(gen_openvex.OpenVEXError, match="has expired"):
        gen_openvex.generate_openvex(reg, today=gen_openvex.dt.date(2026, 12, 31))

    # Generated OpenVEX document itself also fails validation once its embedded review_by passes
    with pytest.raises(gen_openvex.OpenVEXError, match="has expired"):
        gen_openvex.validate_openvex_doc(doc, today=gen_openvex.dt.date(2026, 12, 31))


@pytest.mark.parametrize(
    ("label", "body", "match"),
    [
        ("invalid_status", _sample_register_yaml(status="ignored"), "status"),
        ("affected_status", _sample_register_yaml(status="affected"), "status"),
        ("missing_justification", _sample_register_yaml(status="not_affected", justification=None), "justification"),
        ("empty_justification", _sample_register_yaml(status="not_affected", justification='""'), "justification"),
        (
            "unknown_justification",
            _sample_register_yaml(status="not_affected", justification="wontfix"),
            "justification",
        ),
        (
            "justification_on_under_investigation",
            _sample_register_yaml(status="under_investigation", justification="inline_mitigations_already_exist"),
            "justification",
        ),
        (
            "duplicate_yaml_keys",
            _sample_register_yaml() + "entries: []\n",
            "duplicate YAML key",
        ),
        (
            "duplicate_entry_keys",
            _sample_register_yaml().replace("    owner: ChiefGyk3D", "    owner: ChiefGyk3D\n    owner: Other"),
            "duplicate YAML key",
        ),
        (
            "yaml_anchor_and_alias",
            "base: &a\n  x: 1\nentries:\n  - *a\n",
            "anchor",
        ),
        (
            "yaml_merge_key",
            "entries:\n  - <<: {id: CVE-2026-103111}\n",
            "merge key",
        ),
        (
            "multi_document_yaml",
            "entries: []\n---\nentries: []\n",
            "multi-document",
        ),
        (
            "unknown_top_key",
            "entries: []\nrogue: true\n",
            "unknown top-level keys",
        ),
        (
            "unknown_entry_key",
            _sample_register_yaml() + "    sneaky: true\n",
            "unknown keys",
        ),
        (
            "review_over_90_days",
            _sample_register_yaml(accepted="2026-01-01", review_by="2026-06-01"),
            "90 days",
        ),
        (
            "review_before_accepted",
            _sample_register_yaml(accepted="2026-12-20", review_by="2026-12-20"),
            "must be after",
        ),
        (
            "bad_advisory_id",
            _sample_register_yaml().replace("CVE-2026-103111", "NOT-AN-ID"),
            "invalid advisory ID",
        ),
        (
            "bad_purl",
            _sample_register_yaml().replace("pkg:deb/debian/libpcre2-8-0", "not-a-purl"),
            "invalid Package URL",
        ),
        (
            "deep_yaml_nesting",
            "[" * 40 + "]" * 40 + "\n",
            "nesting depth",
        ),
    ],
)
def test_malformed_or_hostile_risk_register_fails_closed(tmp_path, label, body, match):
    path = tmp_path / f"{label}.yaml"
    path.write_text(body, encoding="utf-8")
    with pytest.raises(gen_openvex.OpenVEXError, match=match):
        gen_openvex.load_risk_register(path.name, root=tmp_path)


def test_oversized_and_invalid_utf8_inputs_fail_closed(tmp_path):
    big = tmp_path / "big.yaml"
    big.write_bytes(b"a" * (gen_openvex.MAX_VEX_BYTES + 1))
    with pytest.raises(gen_openvex.OpenVEXError, match="byte cap"):
        gen_openvex.load_risk_register("big.yaml", root=tmp_path)

    bad_utf8 = tmp_path / "bad.yaml"
    bad_utf8.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(gen_openvex.OpenVEXError, match="UTF-8"):
        gen_openvex.load_risk_register("bad.yaml", root=tmp_path)


def test_duplicate_json_keys_and_deep_json_rejected_by_vex_validator(tmp_path):
    dup = tmp_path / "dup.json"
    dup.write_text('{"@context": "https://openvex.dev/ns/v0.2.0", "@context": "x"}\n', encoding="utf-8")
    with pytest.raises(gen_openvex.OpenVEXError, match="duplicate JSON key"):
        gen_openvex.validate_openvex_file("dup.json", root=tmp_path)

    deep = tmp_path / "deep.json"
    deep.write_text("[" * 40 + "]" * 40, encoding="utf-8")
    with pytest.raises(gen_openvex.OpenVEXError, match="nesting depth"):
        gen_openvex.validate_openvex_file("deep.json", root=tmp_path)

    # Escaped quotes followed by braces inside a string must not trip nesting depth.
    escaped = tmp_path / "escaped.json"
    escaped.write_text(
        json.dumps(
            {
                "@context": "https://openvex.dev/ns/v0.2.0",
                "@id": "urn:openvex:test:escaped-quotes",
                "author": 'Author "quoted" ' + "{" * 40,
                "timestamp": "2026-12-31T00:00:00Z",
                "version": 1,
                "statements": [],
            }
        ),
        encoding="utf-8",
    )
    digest = gen_openvex.validate_openvex_file("escaped.json", root=tmp_path)
    assert len(digest) == 64


def test_statements_without_review_by_expiry_fail_closed(tmp_path):
    """OV-01 regression: statements without review_by expiry metadata must be refused."""
    base = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://example.org/vex/1",
        "author": "ChiefGyk3D",
        "timestamp": "2026-12-31T00:00:00Z",
        "version": 1,
        "statements": [
            {
                "vulnerability": {"name": "CVE-2026-103111"},
                "products": [{"@id": "pkg:oci/app?repository_url=ghcr.io/chiefgyk3d/app"}],
                "status": "not_affected",
                "justification": "inline_mitigations_already_exist",
            }
        ],
    }
    # Missing impact_statement entirely
    with pytest.raises(gen_openvex.OpenVEXError, match="impact_statement"):
        gen_openvex.validate_openvex_doc(base, today=gen_openvex.dt.date(2026, 12, 31))

    # impact_statement present but omits review_by expiry
    base["statements"][0]["impact_statement"] = "Mitigated without an expiry date."
    with pytest.raises(gen_openvex.OpenVEXError, match="missing required 'review_by: YYYY-MM-DD'"):
        gen_openvex.validate_openvex_doc(base, today=gen_openvex.dt.date(2026, 12, 31))

    # under_investigation omitting review_by in status_notes
    ui = {
        **base,
        "statements": [
            {
                "vulnerability": {"name": "CVE-2026-103111"},
                "products": [{"@id": "pkg:oci/app?repository_url=ghcr.io/chiefgyk3d/app"}],
                "status": "under_investigation",
                "status_notes": "Investigating without expiry.",
            }
        ],
    }
    with pytest.raises(gen_openvex.OpenVEXError, match="missing required 'review_by: YYYY-MM-DD'"):
        gen_openvex.validate_openvex_doc(ui, today=gen_openvex.dt.date(2026, 12, 31))


def test_hostile_unknown_keys_escape_workflow_commands_in_errors(tmp_path):
    """OV-02 regression: unknown keys with embedded newlines must never emit raw workflow commands."""
    hostile_doc = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://example.org/vex/1",
        "author": "ChiefGyk3D",
        "timestamp": "2026-12-31T00:00:00Z",
        "version": 1,
        "statements": [],
        "\n::add-mask::injected": "x",
    }
    bad_file = tmp_path / "hostile_key.json"
    bad_file.write_text(json.dumps(hostile_doc), encoding="utf-8")
    with pytest.raises(gen_openvex.OpenVEXError) as exc_info:
        gen_openvex.validate_openvex_file("hostile_key.json", root=tmp_path)
    msg = str(exc_info.value)
    assert "\n" not in msg and "\r" not in msg
    assert "\\n::add-mask::injected" in msg

    proc = subprocess.run(
        [sys.executable, "-I", str(SCRIPT), "--validate-vex", "hostile_key.json", "--root", str(tmp_path)],
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
    )
    assert proc.returncode == 1
    assert len(proc.stderr.strip().splitlines()) == 1
    assert "\n::add-mask::" not in proc.stderr


@pytest.mark.parametrize("constant", ["NaN", "Infinity", "-Infinity"])
def test_non_standard_json_constants_are_rejected(tmp_path, constant):
    """OV-03 regression: NaN/Infinity/-Infinity must be rejected by strict JSON parsing."""
    raw = (
        '{"@context": "https://openvex.dev/ns/v0.2.0", '
        '"@id": "https://example.org/vex/1", '
        '"author": "ChiefGyk3D", '
        '"timestamp": "2026-12-31T00:00:00Z", '
        '"version": 1, '
        f'"tooling": {constant}, '
        '"statements": []}\n'
    )
    path = tmp_path / f"const_{constant}.json"
    path.write_text(raw, encoding="utf-8")
    with pytest.raises(gen_openvex.OpenVEXError, match="non-standard JSON constant"):
        gen_openvex.validate_openvex_file(path.name, root=tmp_path)


def test_path_confinement_symlinks_fifo_and_unsafe_outputs_fail_closed(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    outside = tmp_path / "outside.yaml"
    outside.write_text(_sample_register_yaml(), encoding="utf-8")

    # Traversal, absolute path, leading dash, backslash
    for bad_path in ("../outside.yaml", str(outside), "-evil.yaml", "sub\\file.yaml", "sub//file.yaml", "a\nb.yaml"):
        with pytest.raises(gen_openvex.OpenVEXError):
            gen_openvex.load_risk_register(bad_path, root=root)

    # Symlink file
    sym = root / "link.yaml"
    sym.symlink_to(outside)
    with pytest.raises(gen_openvex.OpenVEXError, match="symlink"):
        gen_openvex.load_risk_register("link.yaml", root=root)

    # Symlinked directory ancestor
    real_sub = tmp_path / "real_sub"
    real_sub.mkdir()
    (real_sub / "r.yaml").write_text(_sample_register_yaml(), encoding="utf-8")
    (root / "symdir").symlink_to(real_sub)
    with pytest.raises(gen_openvex.OpenVEXError, match="symlink"):
        gen_openvex.load_risk_register("symdir/r.yaml", root=root)

    # FIFO must fail closed without blocking
    fifo = root / "pipe.yaml"
    os.mkfifo(fifo)
    with pytest.raises(gen_openvex.OpenVEXError, match="not a regular file"):
        gen_openvex.load_risk_register("pipe.yaml", root=root)

    # Directory as input
    (root / "adir").mkdir()
    with pytest.raises(gen_openvex.OpenVEXError, match="not a regular file"):
        gen_openvex.load_risk_register("adir", root=root)

    # Unsafe output targets: symlink, symlinked parent, FIFO, directory, traversal, leading dash
    out_sym = root / "out_sym.json"
    out_sym.symlink_to(tmp_path / "victim.json")
    for bad_out in ("out_sym.json", "symdir/out.json", "pipe.yaml", "adir", "../escape.json", "-out.json"):
        with pytest.raises(gen_openvex.OpenVEXError):
            gen_openvex._write_atomic_bytes(bad_out, b"{}\n", root=root)
    assert not (tmp_path / "victim.json").exists()


# --- workflow wiring tests ---------------------------------------------------


def test_openvex_inputs_are_opt_in_default_empty_and_forwarded():
    cr = _load_workflow("container-release.yml")
    pdr = _load_workflow("python-docker-release.yml")
    vp = _load_workflow("verify-published.yml")

    cr_vex = _triggers(cr)["workflow_call"]["inputs"]["vex-file"]
    assert cr_vex["type"] == "string" and cr_vex["default"] == ""
    assert "OpenVEX" in cr_vex["description"]

    pdr_vex = _triggers(pdr)["workflow_call"]["inputs"]["vex-file"]
    assert pdr_vex == cr_vex
    assert pdr["jobs"]["release"]["with"]["vex-file"] == "${{ inputs.vex-file }}"

    vp_vex = _triggers(vp)["workflow_call"]["inputs"]["rescan-vex-file"]
    assert vp_vex["type"] == "string" and vp_vex["default"] == ""
    assert "OpenVEX" in vp_vex["description"]


def test_inlined_openvex_validator_is_byte_identical_across_workflows():
    want = _extract_marker_block(SCRIPT.read_text(encoding="utf-8"))
    cr = _load_workflow("container-release.yml")
    vp = _load_workflow("verify-published.yml")

    for job in ("build", "build-local"):
        step = _step(cr, job, "Validate and configure OpenVEX for Trivy")
        assert _extract_marker_block(step["run"]) == want, (job, "inlined OpenVEX validator drifted")
        assert step["if"] == "inputs.vex-file != ''"
        assert step.get("shell") == "bash"
        assert step["env"] == {"VEX_FILE": "${{ inputs.vex-file }}"}
        assert "${{" not in step["run"]

    vp_step = _step(vp, "rescan", "Validate OpenVEX for rescan")
    assert _extract_marker_block(vp_step["run"]) == want, "verify-published OpenVEX validator drifted"
    assert vp_step["if"] == "inputs.rescan-vex-file != ''"
    assert vp_step.get("shell") == "bash"
    assert vp_step["env"] == {"VEX_FILE": "${{ inputs.rescan-vex-file }}"}
    assert "${{" not in vp_step["run"]


def test_container_release_attaches_openvex_beside_sboms_and_keeps_merge_checkout_free():
    cr = _load_workflow("container-release.yml")

    # build uploads openvex.json artifact on matrix.idx == 0 and exports vex-sha256
    build_names = [s.get("name") for s in cr["jobs"]["build"]["steps"]]
    assert build_names.index("Validate and configure OpenVEX for Trivy") < build_names.index(
        "Scan the image with Trivy"
    )
    upload = _step(cr, "build", "Upload validated OpenVEX artifact")
    assert upload["if"] == "needs.plan.outputs.publish == 'true' && inputs.vex-file != '' && matrix.idx == 0"
    assert str(upload["uses"]).startswith("actions/upload-artifact@")
    assert upload["with"]["name"] == "openvex.json"
    assert cr["jobs"]["build"]["outputs"]["vex-sha256"] == "${{ steps.record.outputs.vex-sha256 }}"

    # merge stays checkout-free, downloads and attests OpenVEX beside SBOM before moving release tags
    merge_steps = cr["jobs"]["merge"]["steps"]
    assert not any(str(s.get("uses", "")).startswith("actions/checkout@") for s in merge_steps)
    merge_names = [s.get("name") for s in merge_steps]
    assert (
        merge_names.index("Attach the SBOM as a cosign attestation")
        < merge_names.index("Download validated OpenVEX artifact")
        < merge_names.index("Attach the OpenVEX document as a cosign attestation")
        < merge_names.index("Record build provenance")
        < merge_names.index("Verify the image before publishing the tags")
        < merge_names.index("Publish the release tags")
    )

    attest = _step(cr, "merge", "Attach the OpenVEX document as a cosign attestation")
    assert attest["if"] == "needs.plan.outputs.publish == 'true' && inputs.vex-file != ''"
    assert attest.get("shell") == "bash"
    assert attest["env"]["VEX_SHA256"] == "${{ needs.build.outputs.vex-sha256 }}"
    assert "${{" not in attest["run"]
    assert "cosign attest --yes --type openvex --predicate" in attest["run"]

    verify = _step(cr, "merge", "Verify the image before publishing the tags")
    assert verify["env"]["VEX_ENABLED"] == "${{ inputs.vex-file != '' }}"
    assert "cosign verify-attestation --type openvex" in verify["run"]
    assert "${{" not in verify["run"]


@pytest.mark.parametrize(
    ("wf_name", "job", "step_name"),
    [
        ("container-release.yml", "build", "Validate and configure OpenVEX for Trivy"),
        ("container-release.yml", "build", "Record this platform's digest"),
        ("container-release.yml", "merge", "Prepare the Rekor retry helper"),
        ("container-release.yml", "merge", "Attach the OpenVEX document as a cosign attestation"),
        ("container-release.yml", "merge", "Verify the image before publishing the tags"),
        ("verify-published.yml", "rescan", "Validate OpenVEX for rescan"),
        ("verify-published.yml", "rescan", "Rescan with Trivy"),
    ],
)
def test_openvex_workflow_steps_pass_shellcheck(wf_name, job, step_name, tmp_path):
    shellcheck = shutil.which("shellcheck")
    if shellcheck is None:
        if os.environ.get("CI"):
            pytest.fail("shellcheck not installed in CI")
        pytest.skip("shellcheck not installed locally")
    step = _step(_load_workflow(wf_name), job, step_name)
    assert "${{" not in step["run"]
    script = tmp_path / "step.sh"
    script.write_text("#!/usr/bin/env bash\n" + step["run"], encoding="utf-8")
    res = subprocess.run([shellcheck, "-s", "bash", str(script)], capture_output=True, text=True, timeout=TIMEOUT)
    assert res.returncode == 0, f"shellcheck failed for {wf_name}/{job}/{step_name}:\n{res.stdout}\n{res.stderr}"


def test_container_release_vex_step_sets_trivy_vex_and_rejects_hostile_inputs(tmp_path):
    cr = _load_workflow("container-release.yml")
    step_run = _step(cr, "build", "Validate and configure OpenVEX for Trivy")["run"]

    repo = tmp_path / "repo"
    repo.mkdir()
    reg_file = repo / "risk.yaml"
    reg_file.write_text(_sample_register_yaml(accepted="2026-12-20", review_by="2027-03-01"), encoding="utf-8")
    assert (
        gen_openvex.main(
            [
                "--input",
                "risk.yaml",
                "--root",
                str(repo),
                "--output",
                "vex.json",
                "--today",
                "2026-12-31",
            ]
        )
        == 0
    )

    runner_temp = tmp_path / "runner_temp"
    runner_temp.mkdir()
    gh_env = tmp_path / "gh_env"
    gh_out = tmp_path / "gh_out"
    gh_env.write_text("", encoding="utf-8")
    gh_out.write_text("", encoding="utf-8")

    env = {
        **os.environ,
        "RUNNER_TEMP": str(runner_temp),
        "GITHUB_ENV": str(gh_env),
        "GITHUB_OUTPUT": str(gh_out),
        "VEX_FILE": "vex.json",
    }
    ok = subprocess.run([BASH, "-c", step_run], cwd=repo, env=env, capture_output=True, text=True, timeout=TIMEOUT)
    assert ok.returncode == 0, ok.stdout + ok.stderr
    expected_dest = runner_temp / "openvex.json"
    assert expected_dest.is_file()
    expected_sha = hashlib.sha256(expected_dest.read_bytes()).hexdigest()
    assert f"TRIVY_VEX={expected_dest}" in gh_env.read_text(encoding="utf-8").splitlines()
    assert f"sha256={expected_sha}" in gh_out.read_text(encoding="utf-8").splitlines()

    # Hostile cases must fail closed without touching GITHUB_ENV / GITHUB_OUTPUT
    outside = tmp_path / "outside.json"
    outside.write_bytes(expected_dest.read_bytes())
    (repo / "link.json").symlink_to(outside)

    expired_doc = json.loads(expected_dest.read_text(encoding="utf-8"))
    expired_doc["statements"][0]["impact_statement"] = "Old (review_by: 2020-01-01, owner: ChiefGyk3D)"
    (repo / "expired.json").write_text(json.dumps(expired_doc), encoding="utf-8")

    for bad_vex in ("../outside.json", str(outside), "-flag.json", "link.json", "expired.json", "missing.json"):
        gh_env.write_text("", encoding="utf-8")
        gh_out.write_text("", encoding="utf-8")
        res = subprocess.run(
            [BASH, "-c", step_run],
            cwd=repo,
            env={**env, "VEX_FILE": bad_vex},
            capture_output=True,
            text=True,
            timeout=TIMEOUT,
        )
        assert res.returncode != 0, f"{bad_vex} must fail closed"
        assert gh_env.read_text(encoding="utf-8") == "", bad_vex
        assert gh_out.read_text(encoding="utf-8") == "", bad_vex


def test_container_release_merge_attests_and_verifies_openvex_with_digest_binding(tmp_path):
    cr = _load_workflow("container-release.yml")
    prep_run = _step(cr, "merge", "Prepare the Rekor retry helper")["run"]
    attest_run = _step(cr, "merge", "Attach the OpenVEX document as a cosign attestation")["run"]
    verify_run = _step(cr, "merge", "Verify the image before publishing the tags")["run"]

    bindir = tmp_path / "bin"
    bindir.mkdir()
    calls_log = tmp_path / "cosign.calls"
    _write_exec(bindir / "cosign", '#!/usr/bin/env bash\nprintf "%s\\n" "$*" >> "$COSIGN_LOG"\nexit 0\n')

    runner_temp = tmp_path / "runner_temp"
    vex_dir = runner_temp / "openvex"
    vex_dir.mkdir(parents=True)
    vex_file = vex_dir / "openvex.json"
    vex_bytes = b'{"@context":"https://openvex.dev/ns/v0.2.0"}\n'
    vex_file.write_bytes(vex_bytes)
    vex_sha = hashlib.sha256(vex_bytes).hexdigest()

    base_env = {
        "PATH": f"{bindir}:{os.environ['PATH']}",
        "RUNNER_TEMP": str(runner_temp),
        "COSIGN_LOG": str(calls_log),
        "GHCR": "ghcr.io/owner/img",
        "DOCKERHUB": "",
        "DIGEST": "sha256:" + "a" * 64,
        "VEX_SHA256": vex_sha,
        "SIGN": "false",
        "SBOM": "false",
        "VEX_ENABLED": "true",
        "IDENTITY_REGEXP": r"^https://github\.com/o/r/\.github/workflows/container-release\.yml@",
        "OIDC_ISSUER": "https://token.actions.githubusercontent.com",
        "SOURCE_REPOSITORY": "o/r",
        "WORKFLOW_SHA": "b" * 40,
    }
    assert (
        subprocess.run([BASH, "-c", prep_run], env=base_env, capture_output=True, text=True, timeout=TIMEOUT).returncode
        == 0
    )
    ok_attest = subprocess.run([BASH, "-c", attest_run], env=base_env, capture_output=True, text=True, timeout=TIMEOUT)
    assert ok_attest.returncode == 0, ok_attest.stdout + ok_attest.stderr
    ok_verify = subprocess.run([BASH, "-c", verify_run], env=base_env, capture_output=True, text=True, timeout=TIMEOUT)
    assert ok_verify.returncode == 0, ok_verify.stdout + ok_verify.stderr

    calls = calls_log.read_text(encoding="utf-8").splitlines()
    assert any(c.startswith("attest --yes --type openvex --predicate ") for c in calls), calls
    assert any(c.startswith("verify-attestation --type openvex ") for c in calls), calls

    # Tampered VEX artifact fails SHA-256 binding BEFORE calling cosign
    calls_log.unlink()
    vex_file.write_bytes(b'{"tampered":true}\n')
    bad_attest = subprocess.run([BASH, "-c", attest_run], env=base_env, capture_output=True, text=True, timeout=TIMEOUT)
    assert bad_attest.returncode == 1 and "SHA-256 mismatch" in bad_attest.stdout
    assert not calls_log.exists()


def test_verify_published_rescan_passes_vex_when_set_and_omits_when_empty(tmp_path):
    vp = _load_workflow("verify-published.yml")
    val_run = _step(vp, "rescan", "Validate OpenVEX for rescan")["run"]
    scan_run = _step(vp, "rescan", "Rescan with Trivy")["run"]

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "risk.yaml").write_text(
        _sample_register_yaml(accepted="2026-12-20", review_by="2027-03-01"), encoding="utf-8"
    )
    assert (
        gen_openvex.main(["--input", "risk.yaml", "--root", str(repo), "--output", "vex.json", "--today", "2026-12-31"])
        == 0
    )

    runner_temp = tmp_path / "runner_temp"
    (runner_temp / "trivy-bin").mkdir(parents=True)
    _write_exec(
        runner_temp / "trivy-bin" / "trivy",
        "#!/usr/bin/env bash\n"
        'printf "%s\\n" "$*" >> "$RUNNER_TEMP/trivy.calls"\n'
        'out=""; prev=""; for a in "$@"; do [ "$prev" = "--output" ] && out="$a"; prev="$a"; done\n'
        '[ -n "$out" ] && echo "{}" > "$out"\n'
        "exit 0\n",
    )
    (runner_temp / "rescan.trivyignore").write_text("", encoding="utf-8")

    # 1. Empty VEX_FILE: --vex is omitted
    scan_env = {
        **os.environ,
        "RUNNER_TEMP": str(runner_temp),
        "SEVERITY": "CRITICAL,HIGH",
        "EXIT_CODE": "1",
        "IGNORE_UNFIXED": "true",
        "IMAGE": "ghcr.io/o/i@sha256:" + "a" * 64,
        "IMAGE_REQUESTED": "ghcr.io/o/i:1",
        "PLATFORMS": "linux/amd64",
        "RELEASE_TAG": "",
        "SBOM_DIR": str(runner_temp / "verified-sbom"),
        "SBOM_SHA256": "",
        "VEX_FILE": "",
    }
    res_empty = subprocess.run(
        [BASH, "-c", scan_run], cwd=repo, env=scan_env, capture_output=True, text=True, timeout=TIMEOUT
    )
    assert res_empty.returncode == 0, res_empty.stdout + res_empty.stderr
    calls_empty = (runner_temp / "trivy.calls").read_text(encoding="utf-8")
    assert "--vex" not in calls_empty

    # 2. Configured VEX_FILE: validate step writes rescan.openvex.json, Trivy receives --vex on image scan (not convert)
    (runner_temp / "trivy.calls").unlink()
    val_res = subprocess.run(
        [BASH, "-c", val_run],
        cwd=repo,
        env={**os.environ, "RUNNER_TEMP": str(runner_temp), "VEX_FILE": "vex.json"},
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
    )
    assert val_res.returncode == 0, val_res.stdout + val_res.stderr
    res_vex = subprocess.run(
        [BASH, "-c", scan_run],
        cwd=repo,
        env={**scan_env, "VEX_FILE": "vex.json"},
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
    )
    assert res_vex.returncode == 0, res_vex.stdout + res_vex.stderr
    calls_vex = (runner_temp / "trivy.calls").read_text(encoding="utf-8").splitlines()
    image_calls = [c for c in calls_vex if c.startswith("image ")]
    convert_calls = [c for c in calls_vex if c.startswith("convert ")]
    assert image_calls and all(f"--vex {runner_temp}/rescan.openvex.json" in c for c in image_calls), calls_vex
    assert convert_calls and all("--vex" not in c for c in convert_calls), calls_vex

    # 3. Missing validated file fails closed before calling trivy
    (runner_temp / "trivy.calls").unlink()
    (runner_temp / "rescan.openvex.json").unlink()
    res_missing = subprocess.run(
        [BASH, "-c", scan_run],
        cwd=repo,
        env={**scan_env, "VEX_FILE": "vex.json"},
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
    )
    assert res_missing.returncode == 1 and "validated OpenVEX file is missing" in res_missing.stdout
    assert not (runner_temp / "trivy.calls").exists()
