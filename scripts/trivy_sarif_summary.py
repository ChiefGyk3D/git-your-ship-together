#!/usr/bin/env python3
"""Say what a failed Trivy image scan found, from the SARIF the scan already wrote (issues #383, #397, #406).

container-release.yml runs this in a step that only runs when an earlier step failed, so a red "Scan the image
with Trivy" step comes with a table of what tripped it instead of only the Security tab. It reads the SARIF file
named on the command line and prints:

- the totals by SARIF severity,
- a clear warning when the Trivy scan failed the configured gate severity yet no findings matching the gate
  appear in the SARIF counts (e.g. Trivy applied a higher vendor severity than the SARIF level, or the SARIF run
  scanned all severities),
- any findings whose SARIF rule or result metadata carries a higher severity signal (security-severity score,
  SARIF level, or vendor severity property) than its primary SARIF severity,
- one row per (rule id, file path) with its total count, highest severity, and secret flag, secret rules first,
- when every secret-rule hit is under an eligible installed Python `site-packages` root, one line naming the input
  that skips them.

It prints rule ids, file paths, and allow-listed severity metadata only. The matched text, the message, the
snippet and every code region in the SARIF are never read into the output. Rule ids and paths come from the
scanned image, so they are printed JSON-escaped and cut to 200 characters (a path cannot carry a newline or a
workflow command into the log).

It never fails the job: a missing, empty, oversized, non-regular, symlinked or malformed file prints one line
and exits 0. The scan's own step decides pass or fail.

The block between BEGIN and END below is inlined, byte for byte, into the diagnostic step of container-release.yml
(a reusable workflow cannot call a file of its own commit). tests/test_trivy_sarif_summary.py holds every copy
identical to this file and runs the function on fixtures.

    python3 -I trivy_sarif_summary.py trivy-results.sarif
"""

# BEGIN trivy_sarif_summary
import errno
import json
import math
import os
import re
import stat
import sys

MAX_BYTES = 256 * 1024 * 1024
MAX_ROWS = 50
MAX_ELEVATED = 20
MAX_VENDOR_SCAN = 64
MAX_VENDOR_ENTRIES = 20
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
SEV_RANK = {sev: i for i, sev in enumerate(SEVERITIES)}
TRIVY_SEV_INT = {4: "CRITICAL", 3: "HIGH", 2: "MEDIUM", 1: "LOW", 0: "UNKNOWN"}
LEVELS = {"error": "HIGH", "warning": "MEDIUM", "note": "LOW"}
VENDOR_KEYS = ("vendorSeverity", "vendor-severity", "VendorSeverity")
SITE_PACKAGES = re.compile(r"^(usr/(local/)?lib(64)?|opt/venv/lib)/python[0-9]+\.[0-9]+/site-packages/")
VENDOR_NAME = re.compile(r"^[A-Za-z0-9._-]{1,40}$")
HINT = (
    "All secret hits are under site-packages: set skip-secret-scan-in-site-packages: true on this call "
    "to skip secret rules there (CVE scanning stays on)."
)


def clean(value, limit=200):
    text = json.dumps(str(value))[1:-1].replace("\x7f", "\\u007f")
    return text if len(text) <= limit else text[: limit - 3] + "..."


def parse_severity(value):
    if isinstance(value, str):
        up = value.strip().upper()
        return up if up in SEV_RANK else None
    if isinstance(value, int) and not isinstance(value, bool):
        return TRIVY_SEV_INT.get(value)
    return None


def score_severity(raw):
    if isinstance(raw, bool) or raw is None:
        return None, None
    try:
        score = float(raw)
    except (TypeError, ValueError, OverflowError):
        return None, None
    if not math.isfinite(score) or score < 0.0 or score > 10.0:
        return None, None
    for sev, floor in (("CRITICAL", 9.0), ("HIGH", 7.0), ("MEDIUM", 4.0), ("LOW", 0.1)):
        if score >= floor:
            return sev, score
    return "UNKNOWN", score


def tags_of(rule):
    raw_props = rule.get("properties")
    props = raw_props if isinstance(raw_props, dict) else {}
    raw_tags = props.get("tags")
    tags = raw_tags if isinstance(raw_tags, list) else []
    return props, [t.lower() for t in tags if isinstance(t, str)]


def level_of(rule, result):
    raw = result.get("level")
    if isinstance(raw, str) and raw.lower() in LEVELS:
        return raw.lower()
    cfg = rule.get("defaultConfiguration")
    if isinstance(cfg, dict):
        dflt = cfg.get("level")
        if isinstance(dflt, str) and dflt.lower() in LEVELS:
            return dflt.lower()
    return None


def vendor_signals_of(props):
    out: list[tuple[str, str]] = []
    if not isinstance(props, dict):
        return out
    for key in VENDOR_KEYS:
        val = props.get(key)
        if isinstance(val, dict):
            count = 0
            for idx, (vendor, raw) in enumerate(val.items()):
                if idx >= MAX_VENDOR_SCAN or count >= MAX_VENDOR_ENTRIES:
                    break
                sev = parse_severity(raw)
                if sev:
                    valid_vendor = isinstance(vendor, str) and VENDOR_NAME.fullmatch(vendor)
                    label = f"vendor:{vendor}" if valid_vendor else "vendor"
                    out.append((label, sev))
                    count += 1
        else:
            sev = parse_severity(val)
            if sev:
                out.append(("vendor", sev))
    sev = parse_severity(props.get("severity"))
    if sev:
        out.append(("property:severity", sev))
    return out


def severity_signals(rule, result):
    props, tags = tags_of(rule)
    res_props = result.get("properties") if isinstance(result.get("properties"), dict) else {}
    signals = []
    tag_sev = None
    for sev in SEVERITIES:
        if sev.lower() in tags:
            tag_sev = sev
            signals.append(("tag", sev))
            break
    score_sev, score = score_severity(props.get("security-severity"))
    if score_sev is not None:
        signals.append((f"security-severity={score:.1f}", score_sev))
    res_score_sev, res_score = score_severity(res_props.get("security-severity"))
    if res_score_sev is not None and (res_score_sev != score_sev or res_score != score):
        signals.append((f"security-severity={res_score:.1f}", res_score_sev))
    lvl = level_of(rule, result)
    level_sev = LEVELS[lvl] if lvl else None
    if level_sev is not None:
        signals.append((f"level={lvl}", level_sev))
    signals.extend(vendor_signals_of(props))
    signals.extend(vendor_signals_of(res_props))
    primary = tag_sev or score_sev or res_score_sev or level_sev or "UNKNOWN"
    return primary, signals


def is_secret(rule):
    return "secret" in tags_of(rule)[1]


def is_eligible_site_packages(path):
    return bool(SITE_PACKAGES.search(path)) and "\\" not in path and ".." not in path.split("/")


def rule_id_of(result):
    raw = result.get("ruleId")
    if isinstance(raw, str) and raw:
        return raw, raw
    if isinstance(raw, int) and not isinstance(raw, bool):
        return raw, str(raw)
    return None, "(no rule)"


def location_of(result):
    try:
        uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    except (KeyError, IndexError, TypeError):
        return "(no path)"
    return uri if isinstance(uri, str) and uri else "(no path)"


def parse_gate_severity(raw):
    if not isinstance(raw, str) or not raw.strip():
        return set(), False
    parts = [part.strip().upper() for part in raw.split(",")]
    if any(not part or part not in SEV_RANK for part in parts):
        return set(), True
    return set(parts), False


def parse_bool_env(raw):
    if not isinstance(raw, str):
        return None
    low = raw.strip().lower()
    if low == "true":
        return True
    if low == "false":
        return False
    return None


def summarize(doc, gate_severity="", scan_failed=False, limit_sarif=None):
    """Return diagnostic lines for a parsed SARIF document."""
    totals = dict.fromkeys(SEVERITIES, 0)
    hits: dict[tuple[str, str], tuple[int, bool, str]] = {}
    elevated: dict[tuple[str, str, str], set[tuple[str, str]]] = {}
    selected, gate_invalid = parse_gate_severity(gate_severity)
    raw_runs = doc.get("runs")
    for run in raw_runs if isinstance(raw_runs, list) else []:
        if not isinstance(run, dict):
            continue
        tool = run.get("tool")
        driver = tool.get("driver") if isinstance(tool, dict) else None
        raw_rules = driver.get("rules") if isinstance(driver, dict) else None
        rules = {}
        for item in raw_rules if isinstance(raw_rules, list) else []:
            if isinstance(item, dict):
                rid = item.get("id")
                if isinstance(rid, (str, int)) and not isinstance(rid, bool):
                    rules[rid] = item
        raw_results = run.get("results")
        for result in raw_results if isinstance(raw_results, list) else []:
            if not isinstance(result, dict):
                continue
            rule_key, rule_label = rule_id_of(result)
            rule = rules.get(rule_key) if rule_key is not None else None
            rule = rule or {}
            sev, signals = severity_signals(rule, result)
            totals[sev] += 1
            path = location_of(result)
            secret = is_secret(rule)
            key = (rule_label, path)
            prev = hits.get(key)
            if prev is None:
                hits[key] = (1, secret, sev)
            else:
                prev_count, prev_secret, prev_sev = prev
                best_sev = sev if SEV_RANK[sev] < SEV_RANK[prev_sev] else prev_sev
                hits[key] = (prev_count + 1, prev_secret or secret, best_sev)
            higher = [(lbl, s) for lbl, s in signals if SEV_RANK[s] < SEV_RANK[sev]]
            if higher:
                ekey = (rule_label, path, sev)
                elevated.setdefault(ekey, set()).update(higher)
    lines = ["Trivy scan diagnostic (rule ids and paths only; matched text is never printed)"]
    counts = " ".join(f"{s}={totals[s]}" for s in SEVERITIES)
    lines.append(f"Results by severity: {counts} (total {sum(totals.values())})")
    if scan_failed and gate_invalid:
        lines.append(
            "WARNING: Trivy scan failed, but TRIVY_GATE_SEVERITY is not a valid severity list; "
            "cannot compare gate severity against SARIF counts."
        )
    elif scan_failed and selected:
        gate_label = ",".join(s for s in SEVERITIES if s in selected)
        if not hits:
            lines.append(
                f"WARNING: Trivy scan failed (gate {gate_label}), but the SARIF contains no findings; "
                "check the Trivy step log for a scanner, DB, or configuration error."
            )
        elif not any(totals[s] for s in selected):
            phrase = "at or above" if selected == set(SEVERITIES[: len(selected)]) else "matching"
            if limit_sarif is True:
                lines.append(
                    f"WARNING: No findings {phrase} the gate severity ({gate_label}) appear in the SARIF counts, "
                    "even though the Trivy scan failed. Trivy likely applied a vendor severity different from "
                    "the SARIF level (trivy-limit-severities-for-sarif is enabled); review the findings listed below."
                )
            else:
                lines.append(
                    f"WARNING: No findings {phrase} the gate severity ({gate_label}) appear in the SARIF counts, "
                    "even though the Trivy scan failed. The exit code can come from a vendor severity different "
                    "from the SARIF level or from the SARIF run scanning all severities; see "
                    "trivy-limit-severities-for-sarif."
                )
    if elevated:
        lines.append("Findings with higher severity metadata in SARIF (possible gate trigger):")
        elev_order = sorted(
            elevated.items(),
            key=lambda kv: (
                not any(s in selected for _, s in kv[1]),
                min(SEV_RANK[s] for _, s in kv[1]),
                kv[0][0],
                kv[0][1],
            ),
        )
        for (rule_id, path, sev), sigs in elev_order[:MAX_ELEVATED]:
            sig_text = ", ".join(f"{lbl} ({s})" for lbl, s in sorted(sigs, key=lambda x: (SEV_RANK[x[1]], x[0])))
            lines.append(f"  {clean(rule_id)}  {clean(path)}  SARIF={sev}  signals: {sig_text}")
        if len(elev_order) > MAX_ELEVATED:
            lines.append(f"  ... and {len(elev_order) - MAX_ELEVATED} more findings with higher severity metadata")
    if not hits:
        lines.append("No results in the SARIF.")
        return lines
    order = sorted(
        hits.items(),
        key=lambda kv: (not kv[1][1], SEV_RANK[kv[1][2]], -kv[1][0], kv[0][0], kv[0][1]),
    )
    lines.append(f"{'COUNT':>6}  {'KIND':<6}  {'SEVERITY':<8}  RULE  PATH")
    for (rule_id, path), (count, secret, sev) in order[:MAX_ROWS]:
        lines.append(f"{count:>6}  {'secret' if secret else 'other':<6}  {sev:<8}  {clean(rule_id)}  {clean(path)}")
    if len(order) > MAX_ROWS:
        lines.append(f"... and {len(order) - MAX_ROWS} more (rule, path) pairs")
    secret_paths = [path for (_, path), (_, secret, _) in order if secret]
    if secret_paths and all(is_eligible_site_packages(p) for p in secret_paths):
        lines.append(HINT)
    return lines


def read_sarif(path):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None, f"Trivy scan diagnostic: no SARIF at {clean(path)}; nothing to summarize."
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return None, f"Trivy scan diagnostic: refusing symlink {clean(path)}; not read."
        raise
    handle = None
    try:
        st = os.fstat(fd)
        if stat.S_ISDIR(st.st_mode):
            return None, f"Trivy scan diagnostic: no SARIF at {clean(path)}; nothing to summarize."
        if not stat.S_ISREG(st.st_mode):
            return None, f"Trivy scan diagnostic: {clean(path)} is not a regular file; not read."
        if st.st_size > MAX_BYTES:
            return None, f"Trivy scan diagnostic: {clean(path)} is larger than {MAX_BYTES} bytes; not read."
        handle = os.fdopen(fd, "rb")
    finally:
        if handle is None:
            os.close(fd)
    with handle:
        raw = handle.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        return None, f"Trivy scan diagnostic: {clean(path)} is larger than {MAX_BYTES} bytes; not read."
    doc = json.loads(raw.decode("utf-8"))
    if not isinstance(doc, dict):
        return None, f"Trivy scan diagnostic: {clean(path)} is not a SARIF object."
    return doc, None


def main(argv):
    path = argv[0] if argv else "trivy-results.sarif"
    try:
        doc, error = read_sarif(path)
        if error is not None:
            print(error)
            return 0
        print(
            "\n".join(
                summarize(
                    doc,
                    os.environ.get("TRIVY_GATE_SEVERITY", ""),
                    os.environ.get("TRIVY_SCAN_OUTCOME") == "failure",
                    parse_bool_env(os.environ.get("TRIVY_LIMIT_SEVERITIES_FOR_SARIF")),
                )
            )
        )
    except Exception as exc:  # the diagnostic must never change pass or fail
        print(f"Trivy scan diagnostic: could not summarize {clean(path)} ({type(exc).__name__}).")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
# END trivy_sarif_summary
