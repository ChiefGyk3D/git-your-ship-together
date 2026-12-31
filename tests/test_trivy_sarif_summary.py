"""scripts/trivy_sarif_summary.py: what a failed Trivy image scan found, printed from its own SARIF (issue #383).

The script prints the totals by severity and one row per (rule id, file path), and a hint when every secret hit is
under site-packages. It never prints the matched text. Its marked block is inlined, byte for byte, into the
"Summarize a failed Trivy scan" step of container-release.yml (both build jobs); these tests run the script on
fixtures, hold the copies identical, and pin the step so it can never change pass or fail.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest
from test_container_release_digests import RELEASE
from test_container_release_secret_skip import REAL_PATH, SCANNED, SKIPPED
from test_workflows import jobs, load, steps_of

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "trivy_sarif_summary.py"
BEGIN, END = "# BEGIN trivy_sarif_summary", "# END trivy_sarif_summary"
STEP = "Summarize a failed Trivy scan"
HINT = (
    "All secret hits are under site-packages: set skip-secret-scan-in-site-packages: true on this call "
    "to skip secret rules there (CVE scanning stays on)."
)
# Text a real SARIF carries in `message`, `snippet` and `help`: it must never reach the output.
LEAK = "LEAK-SENTINEL-matched-secret-text"

SITE = "opt/venv/lib/python3.14/site-packages/anthropic/types/x.py"
APP = "app/settings.py"


def rule(rule_id: str, kind: str, severity: str, score: str | None = None) -> dict:
    props: dict = {"tags": [kind, "security", severity]}
    if score:
        props["security-severity"] = score
    return {"id": rule_id, "shortDescription": {"text": LEAK}, "help": {"text": LEAK}, "properties": props}


def result(rule_id: str, path: str, level: str = "error") -> dict:
    return {
        "ruleId": rule_id,
        "level": level,
        "message": {"text": f"Artifact: {path}\nMatch: {LEAK}"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": path, "uriBaseId": "ROOTPATH"},
                    "region": {"startLine": 3, "snippet": {"text": LEAK}},
                }
            }
        ],
    }


def sarif(rules: list[dict], results: list[dict]) -> dict:
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Trivy", "rules": rules}}, "results": results}]}


SECRET = rule("gcp-service-account", "secret", "HIGH", "8.0")
CVE = rule("CVE-2026-0001", "vulnerability", "CRITICAL", "9.8")


def run(
    tmp_path: Path,
    doc: object | None,
    *,
    raw: str | None = None,
    gate: str = "",
    outcome: str = "",
    limit_sarif: str | None = None,
) -> subprocess.CompletedProcess[str]:
    target = tmp_path / "trivy-results.sarif"
    if raw is not None:
        target.write_text(raw)
    elif doc is not None:
        target.write_text(json.dumps(doc))
    env = {**os.environ, "TRIVY_GATE_SEVERITY": gate, "TRIVY_SCAN_OUTCOME": outcome}
    if limit_sarif is None:
        env.pop("TRIVY_LIMIT_SEVERITIES_FOR_SARIF", None)
    else:
        env["TRIVY_LIMIT_SEVERITIES_FOR_SARIF"] = limit_sarif
    return subprocess.run(
        [sys.executable, "-I", str(SCRIPT), str(target)],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
        env=env,
    )


def test_secret_hits_under_site_packages_print_a_table_and_the_hint(tmp_path):
    doc = sarif([SECRET], [result("gcp-service-account", SITE)] * 3 + [result("gcp-service-account", SITE + "2")])
    out = run(tmp_path, doc)
    assert out.returncode == 0
    lines = out.stdout.splitlines()
    assert any("HIGH=4" in ln and "total 4" in ln for ln in lines), out.stdout
    assert any(ln.split()[:4] == ["3", "secret", "HIGH", "gcp-service-account"] and ln.endswith(SITE) for ln in lines)
    assert any(ln.split()[:1] == ["1"] and ln.endswith(SITE + "2") for ln in lines)
    assert lines[-1] == HINT


def test_secret_hits_in_app_code_get_no_hint(tmp_path):
    out = run(tmp_path, sarif([SECRET], [result("gcp-service-account", APP)]))
    assert out.returncode == 0 and APP in out.stdout
    assert "skip-secret-scan-in-site-packages" not in out.stdout


def test_one_secret_hit_outside_site_packages_withholds_the_hint(tmp_path):
    out = run(tmp_path, sarif([SECRET], [result("gcp-service-account", SITE), result("gcp-service-account", APP)]))
    assert SITE in out.stdout and APP in out.stdout
    assert "skip-secret-scan-in-site-packages" not in out.stdout


def test_cve_only_results_get_totals_and_no_hint(tmp_path):
    out = run(tmp_path, sarif([CVE], [result("CVE-2026-0001", "usr/lib/python3.12/site-packages/pkg/mod.py")]))
    assert out.returncode == 0
    assert "CRITICAL=1" in out.stdout and "CVE-2026-0001" in out.stdout and "other" in out.stdout
    assert "skip-secret-scan-in-site-packages" not in out.stdout


def test_secret_rows_come_before_other_rows(tmp_path):
    out = run(tmp_path, sarif([CVE, SECRET], [result("CVE-2026-0001", "lib/a"), result("gcp-service-account", APP)]))
    assert out.stdout.index("gcp-service-account") < out.stdout.index("CVE-2026-0001")


def test_severity_falls_back_to_the_score_then_the_level(tmp_path):
    bare = {"id": "r-score", "properties": {"security-severity": "5.5"}}
    plain = {"id": "r-level"}
    out = run(tmp_path, sarif([bare, plain], [result("r-score", "a"), result("r-level", "b", level="warning")]))
    assert "MEDIUM=2" in out.stdout


@pytest.mark.parametrize(
    ("doc", "raw", "words"),
    [
        (None, None, "no SARIF"),
        (None, "", "could not summarize"),
        (None, "{not json", "could not summarize"),
        (None, "[1, 2]", "not a SARIF object"),
        ({}, None, "No results"),
        ({"runs": []}, None, "No results"),
        ({"runs": [None, {"results": [3, {"ruleId": 7}]}]}, None, "total 1"),
        (sarif([SECRET], []), None, "No results"),
    ],
)
def test_missing_empty_or_odd_files_print_a_line_and_exit_zero(tmp_path, doc, raw, words):
    out = run(tmp_path, doc, raw=raw)
    assert out.returncode == 0, out.stderr
    assert words in out.stdout
    assert "Traceback" not in out.stdout + out.stderr


def test_no_message_snippet_or_help_text_can_appear_in_the_output(tmp_path):
    doc = sarif([SECRET, CVE], [result("gcp-service-account", SITE), result("CVE-2026-0001", APP)])
    assert LEAK in json.dumps(doc)  # the fixture does carry it, in message, snippet, description and help
    out = run(tmp_path, doc)
    assert out.returncode == 0 and "gcp-service-account" in out.stdout
    assert LEAK not in out.stdout + out.stderr
    assert "Match:" not in out.stdout and "Artifact:" not in out.stdout


def test_the_leak_check_bites(tmp_path):
    # a rule id that carries the sentinel is printed (ids are data we show), so the assertion above is not vacuous
    out = run(tmp_path, sarif([], [result(LEAK, APP)]))
    assert LEAK in out.stdout


def test_hostile_ids_and_paths_are_escaped_and_cut(tmp_path):
    evil = "x\n::error::injected\r" + chr(27) + "[31m" + "a" * 500
    out = run(tmp_path, sarif([], [result(evil, evil)]))
    assert out.returncode == 0
    assert not [ln for ln in out.stdout.splitlines() if ln.startswith("::")]
    assert chr(27) not in out.stdout and "\r" not in out.stdout
    assert "\\n::error::injected" in out.stdout and "..." in out.stdout
    assert "a" * 201 not in out.stdout


def test_the_table_is_bounded(tmp_path):
    results = [result("gcp-service-account", f"opt/venv/lib/python3.14/site-packages/p{i}.py") for i in range(120)]
    out = run(tmp_path, sarif([SECRET], results))
    assert len(out.stdout.splitlines()) < 70
    assert "and 70 more (rule, path) pairs" in out.stdout and "total 120" in out.stdout
    assert out.stdout.splitlines()[-1] == HINT  # the hint judges every hit, not only the printed rows


def test_a_directory_is_not_a_sarif(tmp_path):
    out = subprocess.run(
        [sys.executable, "-I", str(SCRIPT), str(tmp_path)], capture_output=True, text=True, check=False, timeout=60
    )
    assert out.returncode == 0 and "no SARIF" in out.stdout


# --- the inlined copies ----------------------------------------------------------------------------------------


def block_of(text: str) -> str:
    lines = textwrap.dedent(text).split("\n")
    return "\n".join(lines[lines.index(BEGIN) : lines.index(END) + 1])


def build_steps() -> list[tuple[str, dict]]:
    doc = load(RELEASE)
    return [(name, s) for name, job in jobs(doc).items() for s in steps_of(job) if s.get("name") == STEP]


def test_the_step_is_in_both_build_jobs():
    assert sorted(name for name, _ in build_steps()) == ["build", "build-local"]


def test_every_inlined_copy_is_byte_identical_to_the_script():
    want = block_of(SCRIPT.read_text())
    assert want.startswith(BEGIN) and want.endswith(END)
    for name, step in build_steps():
        assert block_of(step["run"]) == want, (name, "the inlined copy differs from scripts/trivy_sarif_summary.py")
        assert step["run"].count(BEGIN) == 1


def test_the_copy_check_bites():
    want = block_of(SCRIPT.read_text())
    assert block_of(want.replace("MAX_ROWS = 50", "MAX_ROWS = 51")) != want
    assert want.count("\n") > 50  # a real block, not an empty marker pair


def test_the_step_runs_only_after_a_failure_reads_only_the_sarif_and_cannot_change_the_verdict():
    doc = load(RELEASE)
    seen = 0
    for name, job in jobs(doc).items():
        steps = steps_of(job)
        names = [s.get("name") for s in steps]
        if STEP not in names:
            continue
        seen += 1
        step = steps[names.index(STEP)]
        scan, upload = names.index("Scan the image with Trivy"), names.index("Upload Trivy results to the Security tab")
        assert scan < names.index(STEP) < upload, name
        assert step["if"] == "inputs.trivy && failure()", name
        assert step.get("timeout-minutes") and step["timeout-minutes"] <= 5, name
        assert "continue-on-error" not in step, name  # the script exits 0 itself; no verdict is weakened
        assert step["env"] == {
            "TRIVY_GATE_SEVERITY": "${{ inputs.trivy-severity }}",
            "TRIVY_SCAN_OUTCOME": "${{ steps.trivy_scan.outcome }}",
            "TRIVY_LIMIT_SEVERITIES_FOR_SARIF": "${{ inputs.trivy-limit-severities-for-sarif }}",
        }, name
        assert steps[scan]["id"] == "trivy_scan"
        assert "with" not in step, name
        assert step["run"].split("\n", 1)[0] == "python3 -I - trivy-results.sarif <<'PY'", name
        assert step["run"].rstrip().endswith("\nPY"), name
        for banned in ("docker", "trivy ", "secrets.", "GITHUB_ENV", "exit 1", "http"):
            assert banned not in step["run"], (name, banned)
        assert steps[scan]["with"]["exit-code"] == "${{ inputs.trivy-exit-code }}", name
    assert seen == 2


def test_failed_scan_with_only_medium_explains_the_discrepancy(tmp_path):
    medium = rule("CVE-medium", "vulnerability", "MEDIUM")
    doc = sarif([medium], [result("CVE-medium", APP, level="warning")])
    out = run(tmp_path, doc, gate="CRITICAL,HIGH", outcome="failure")
    assert "CRITICAL=0 HIGH=0 MEDIUM=1 LOW=0 UNKNOWN=0" in out.stdout
    assert "No findings at or above the gate severity (CRITICAL,HIGH)" in out.stdout
    assert "vendor severity different from the SARIF level" in out.stdout
    assert "SARIF run scanning all severities" in out.stdout
    assert "trivy-limit-severities-for-sarif" in out.stdout
    assert "Findings with higher severity metadata" not in out.stdout
    assert "No findings at or above" not in run(tmp_path, doc, gate="HIGH", outcome="success").stdout
    assert "No findings matching" not in run(tmp_path, doc, gate="HIGH", outcome="success").stdout
    assert "No findings at or above" not in run(tmp_path, doc, gate="MEDIUM", outcome="failure").stdout
    assert "No findings matching" not in run(tmp_path, doc, gate="MEDIUM", outcome="failure").stdout


def test_medium_sarif_with_high_security_severity_score_identifies_trigger(tmp_path):
    cve = rule("CVE-2026-4444", "vulnerability", "MEDIUM", "7.8")
    doc = sarif([cve], [result("CVE-2026-4444", APP, level="warning")])
    out = run(tmp_path, doc, gate="CRITICAL,HIGH", outcome="failure", limit_sarif="false")
    assert out.returncode == 0
    assert "CRITICAL=0 HIGH=0 MEDIUM=1 LOW=0 UNKNOWN=0" in out.stdout
    assert "No findings at or above the gate severity (CRITICAL,HIGH)" in out.stdout
    assert "Findings with higher severity metadata in SARIF" in out.stdout
    assert "CVE-2026-4444" in out.stdout and "SARIF=MEDIUM" in out.stdout
    assert "security-severity=7.8 (HIGH)" in out.stdout
    assert LEAK not in out.stdout + out.stderr


def test_vendor_severity_metadata_identifies_source_and_sanitizes_vendor_key(tmp_path):
    cve = rule("CVE-2026-5555", "vulnerability", "MEDIUM", "5.3")
    cve["properties"]["vendorSeverity"] = {
        "redhat": "HIGH",
        "nvd": 3,
        "debian": "MEDIUM",
        "evil\n::error::injected": "CRITICAL",
    }
    doc = sarif([cve], [result("CVE-2026-5555", "usr/lib/libfoo.so", level="warning")])
    out = run(tmp_path, doc, gate="CRITICAL,HIGH", outcome="failure", limit_sarif="true")
    assert out.returncode == 0
    assert "CRITICAL=0 HIGH=0 MEDIUM=1 LOW=0 UNKNOWN=0" in out.stdout
    assert "trivy-limit-severities-for-sarif is enabled" in out.stdout
    assert "SARIF run scanning all severities" not in out.stdout
    assert "vendor:redhat (HIGH)" in out.stdout
    assert "vendor:nvd (HIGH)" in out.stdout
    assert "vendor (CRITICAL)" in out.stdout
    assert "evil" not in out.stdout and not [ln for ln in out.stdout.splitlines() if ln.startswith("::")]
    assert LEAK not in out.stdout + out.stderr


def test_disjoint_and_invalid_gate_severities(tmp_path):
    medium = rule("CVE-medium", "vulnerability", "MEDIUM")
    doc_med = sarif([medium], [result("CVE-medium", APP, level="warning")])
    out_disjoint = run(tmp_path, doc_med, gate="CRITICAL,LOW", outcome="failure")
    assert "No findings matching the gate severity (CRITICAL,LOW)" in out_disjoint.stdout

    doc_crit = sarif([CVE], [result("CVE-2026-0001", APP, level="error")])
    out_high_only = run(tmp_path, doc_crit, gate="HIGH", outcome="failure")
    assert "No findings matching the gate severity (HIGH)" in out_high_only.stdout
    assert "Findings with higher severity metadata" not in out_high_only.stdout

    out_invalid = run(tmp_path, doc_med, gate="HIGH\n::error::injected", outcome="failure")
    assert out_invalid.returncode == 0
    assert "TRIVY_GATE_SEVERITY is not a valid severity list" in out_invalid.stdout
    assert "injected" not in out_invalid.stdout
    assert not [ln for ln in out_invalid.stdout.splitlines() if ln.startswith("::")]


def test_lower_ranked_gate_match_is_not_reported_as_higher_severity_metadata(tmp_path):
    crit = rule("CVE-2026-7777", "vulnerability", "CRITICAL", "9.8")
    crit["properties"]["vendorSeverity"] = {"redhat": "HIGH"}
    doc = sarif([crit], [result("CVE-2026-7777", APP, level="error")])
    out = run(tmp_path, doc, gate="HIGH", outcome="failure")
    assert out.returncode == 0
    assert "No findings matching the gate severity (HIGH)" in out.stdout
    assert "Findings with higher severity metadata" not in out.stdout
    assert "level=error (HIGH)" not in out.stdout
    assert "vendor:redhat (HIGH)" not in out.stdout


def test_failed_scan_with_empty_sarif_points_to_scanner_log(tmp_path):
    out = run(tmp_path, sarif([], []), gate="CRITICAL,HIGH", outcome="failure")
    assert out.returncode == 0
    assert "SARIF contains no findings; check the Trivy step log" in out.stdout
    assert "No results in the SARIF." in out.stdout


def test_non_string_rule_id_and_uri_objects_are_not_stringified(tmp_path):
    doc = sarif(
        [],
        [
            {
                "ruleId": {"message": {"text": LEAK}},
                "level": "warning",
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": {"snippet": {"text": LEAK}}}}}],
            }
        ],
    )
    out = run(tmp_path, doc)
    assert out.returncode == 0
    assert "MEDIUM=1" in out.stdout
    assert "(no rule)" in out.stdout and "(no path)" in out.stdout
    assert LEAK not in out.stdout + out.stderr


def test_non_finite_scores_and_unhashable_fields_do_not_crash(tmp_path):
    rules = [
        {"id": ["bad-id"], "properties": {"tags": ["HIGH"]}},
        {"id": "r-inf", "properties": {"security-severity": "inf"}},
        {"id": "r-nan", "properties": {"security-severity": "nan"}},
        {"id": "r-bool", "properties": {"security-severity": True}},
        {"id": "r-oob", "properties": {"security-severity": "11.0"}},
        {"id": "r-huge", "properties": {"security-severity": 10**309}},
    ]
    results = [
        {"ruleId": {"bad": 1}, "level": ["error"]},
        {"ruleId": "r-inf", "level": "note"},
        {"ruleId": "r-nan", "level": "note"},
        {"ruleId": "r-bool", "level": "note"},
        {"ruleId": "r-oob", "level": "note"},
        {"ruleId": "r-huge", "level": "note"},
    ]
    out = run(tmp_path, sarif(rules, results))
    assert out.returncode == 0
    assert "CRITICAL=0 HIGH=0 MEDIUM=0 LOW=5 UNKNOWN=1 (total 6)" in out.stdout
    assert "(no rule)" in out.stdout and "(no path)" in out.stdout
    assert "Traceback" not in out.stdout + out.stderr


def test_symlink_and_fifo_sarif_are_refused(tmp_path):
    real = tmp_path / "real.sarif"
    real.write_text(json.dumps(sarif([CVE], [result("CVE-2026-0001", APP)])))
    link = tmp_path / "link.sarif"
    link.symlink_to(real)
    out_link = subprocess.run(
        [sys.executable, "-I", str(SCRIPT), str(link)], capture_output=True, text=True, check=False, timeout=10
    )
    assert out_link.returncode == 0
    assert "refusing symlink" in out_link.stdout
    assert "CVE-2026-0001" not in out_link.stdout

    fifo = tmp_path / "pipe.sarif"
    os.mkfifo(fifo)
    out_fifo = subprocess.run(
        [sys.executable, "-I", str(SCRIPT), str(fifo)], capture_output=True, text=True, check=False, timeout=10
    )
    assert out_fifo.returncode == 0
    assert "is not a regular file" in out_fifo.stdout


def test_elevated_findings_section_is_bounded(tmp_path):
    rules = [rule(f"CVE-2026-{i:04d}", "vulnerability", "MEDIUM", "7.8") for i in range(30)]
    results = [result(f"CVE-2026-{i:04d}", f"pkg/f{i}.py", level="warning") for i in range(30)]
    out = run(tmp_path, sarif(rules, results), gate="CRITICAL,HIGH", outcome="failure")
    assert out.returncode == 0
    assert "and 10 more findings with higher severity metadata" in out.stdout


def test_site_packages_regex_matches_workflow_allow_rule():
    text = SCRIPT.read_text()
    assert f'SITE_PACKAGES = re.compile(r"{REAL_PATH}")' in text


@pytest.mark.parametrize("path", SKIPPED)
def test_hint_is_emitted_for_every_eligible_site_packages_root(tmp_path, path):
    out = run(tmp_path, sarif([SECRET], [result("gcp-service-account", path)]))
    assert out.returncode == 0
    assert out.stdout.splitlines()[-1] == HINT


@pytest.mark.parametrize(
    "path",
    [
        *SCANNED,
        "site-packages/keys.py",
        "opt/venv/lib/python3.14/site-packages/../../app/secret.py",
        "opt/venv/lib/python3.14/site-packages/a\\..\\..\\app/secret.py",
        "opt/venv/lib/python\u0663.\u0661\u0662/site-packages/x.py",
    ],
)
def test_hint_is_withheld_for_ineligible_paths(tmp_path, path):
    out = run(tmp_path, sarif([SECRET], [result("gcp-service-account", path)]))
    assert out.returncode == 0
    assert "skip-secret-scan-in-site-packages" not in out.stdout


def test_hint_is_withheld_when_ineligible_secret_sits_past_max_rows(tmp_path):
    results = [result("gcp-service-account", f"opt/venv/lib/python3.14/site-packages/p{i:03d}.py") for i in range(60)]
    results.append(result("gcp-service-account", "zzz/site-packages/keys.py"))
    out = run(tmp_path, sarif([SECRET], results))
    assert out.returncode == 0
    assert "and 11 more (rule, path) pairs" in out.stdout
    assert "skip-secret-scan-in-site-packages" not in out.stdout


def test_hint_is_withheld_for_secret_hit_without_location(tmp_path):
    out = run(tmp_path, sarif([SECRET], [{"ruleId": "gcp-service-account", "level": "error"}]))
    assert out.returncode == 0
    assert "(no path)" in out.stdout
    assert "skip-secret-scan-in-site-packages" not in out.stdout


@pytest.mark.parametrize("levels", [("warning", "error"), ("error", "warning")])
def test_same_rule_and_path_with_different_severities_merges_to_one_row_with_highest_severity(tmp_path, levels):
    plain = {"id": "CVE-2026-9001"}
    results = [result("CVE-2026-9001", APP, level=lvl) for lvl in levels]
    out = run(tmp_path, sarif([plain], results))
    assert out.returncode == 0
    lines = out.stdout.splitlines()
    assert any("HIGH=1 MEDIUM=1" in ln and "total 2" in ln for ln in lines), out.stdout
    rows = [ln for ln in lines if "CVE-2026-9001" in ln and APP in ln]
    assert len(rows) == 1, rows
    assert rows[0].split()[:4] == ["2", "other", "HIGH", "CVE-2026-9001"]


@pytest.mark.parametrize("reverse_runs", [False, True])
def test_same_rule_and_path_across_multiple_runs_merges_count_secret_and_severity(tmp_path, reverse_runs):
    run_non_secret = {
        "tool": {"driver": {"name": "Trivy", "rules": [rule("shared-rule", "vulnerability", "LOW", "2.0")]}},
        "results": [result("shared-rule", APP, level="note")],
    }
    run_secret = {
        "tool": {"driver": {"name": "Trivy", "rules": [rule("shared-rule", "secret", "HIGH", "8.0"), SECRET]}},
        "results": [result("shared-rule", APP, level="error"), result("gcp-service-account", SITE, level="error")],
    }
    runs = [run_secret, run_non_secret] if reverse_runs else [run_non_secret, run_secret]
    out = run(tmp_path, {"version": "2.1.0", "runs": runs})
    assert out.returncode == 0
    lines = out.stdout.splitlines()
    assert any("HIGH=2 MEDIUM=0 LOW=1" in ln and "total 3" in ln for ln in lines), out.stdout
    rows = [ln for ln in lines if "shared-rule" in ln and APP in ln]
    assert len(rows) == 1, rows
    assert rows[0].split()[:4] == ["2", "secret", "HIGH", "shared-rule"]
    assert "skip-secret-scan-in-site-packages" not in out.stdout


def test_row_cap_counts_unique_rule_path_pairs(tmp_path):
    plain = {"id": "r-multi"}
    results = []
    for i in range(55):
        p = f"pkg/f{i:03d}.py"
        results.append(result("r-multi", p, level="warning"))
        results.append(result("r-multi", p, level="error"))
    out = run(tmp_path, sarif([plain], results))
    assert out.returncode == 0
    assert "HIGH=55 MEDIUM=55" in out.stdout and "total 110" in out.stdout
    assert "... and 5 more (rule, path) pairs" in out.stdout


def test_malformed_non_list_runs_tool_rules_and_results_are_handled(tmp_path):
    out_bad_runs = run(tmp_path, {"version": "2.1.0", "runs": "not-a-list"})
    assert out_bad_runs.returncode == 0
    assert "No results in the SARIF." in out_bad_runs.stdout
    assert "Traceback" not in out_bad_runs.stdout + out_bad_runs.stderr

    doc = {
        "version": "2.1.0",
        "runs": [
            123,
            {"tool": "bad-tool", "results": [result("r-one", APP, level="warning")]},
            {"tool": {"driver": "bad-driver"}, "results": "bad-results"},
            {"tool": {"driver": {"rules": "bad-rules"}}, "results": [result("r-two", APP, level="error")]},
        ],
    }
    out = run(tmp_path, doc)
    assert out.returncode == 0
    assert "HIGH=1 MEDIUM=1" in out.stdout and "total 2" in out.stdout
    assert "r-one" in out.stdout and "r-two" in out.stdout
    assert "Traceback" not in out.stdout + out.stderr
