#!/usr/bin/env python3
"""Real-100 manual/user-style test: for each catalog APK (official F-Droid)

  1. download official URL (cached) + SHA-256 verify against catalog
  2. DynaHook preflight: dynahook.emulator.inspect_apk
  3. DynaHook Activity Tester, list-only: dynahook.apk.axml.manifest_info
     + dynahook.dynamic_workflow.exported_activities (no device, no launch)
  4. AMASA static scan: amasa.apk_scan.analyze_apk (built-in Androguard
     slot; JADX/Apktool are NOT_EVALUATED when their binaries are absent)
     + amasa.risk.compute_risk

Resume-capable: results append to manual100_results.jsonl as each APK
finishes; re-running skips packages already recorded (use --retry-failed
to redo failures). Summary: docs/REAL100_MANUAL.md (regenerated from the
JSONL at the end of every run, or alone with --summary-only).

Honesty: no emulator/KVM here, so no dynamic install/hello is claimed.
Findings are built-in-slot pattern indicators needing analyst
verification, not confirmed vulnerabilities.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import statistics
import sys
import threading
import time
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
DYNAHOOK = HERE.parents[1]
WORKSPACE = DYNAHOOK.parent
sys.path.insert(0, str(WORKSPACE / "AMASA"))
sys.path.insert(0, str(DYNAHOOK))

CATALOG = HERE / "catalog.json"
RESULTS = HERE / "manual100_results.jsonl"
CACHE = HERE / "cache"
SUMMARY = DYNAHOOK / "docs" / "REAL100_MANUAL.md"

_lock = threading.Lock()


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def download(entry: dict, timeout: int = 90, retries: int = 3) -> dict:
    """Cache-hit (SHA-verified) or download official URL + SHA verify."""
    CACHE.mkdir(parents=True, exist_ok=True)
    name = Path(entry["url"]).name
    dest = CACHE / name
    out = {"file": name, "status": None, "sha256_actual": None,
           "sha_ok": False, "bytes": None, "error": "", "seconds": 0.0}
    t0 = time.monotonic()
    if dest.exists() and dest.stat().st_size == entry["size"]:
        actual = sha256_file(dest)
        if actual == entry["sha256"]:
            out.update(status="cached", sha256_actual=actual, sha_ok=True,
                       bytes=dest.stat().st_size)
            out["seconds"] = round(time.monotonic() - t0, 2)
            return out
    last_err = ""
    for attempt in range(1, retries + 1):
        try:
            req = urllib.request.Request(
                entry["url"],
                headers={"User-Agent": "DynaHook-real100-manual-test/1.0"})
            part = dest.with_suffix(".apk.part")
            with urllib.request.urlopen(req, timeout=timeout) as resp, \
                    open(part, "wb") as fh:
                while True:
                    chunk = resp.read(1 << 20)
                    if not chunk:
                        break
                    fh.write(chunk)
            actual = sha256_file(part)
            out["sha256_actual"] = actual
            out["bytes"] = part.stat().st_size
            if actual != entry["sha256"]:
                part.unlink(missing_ok=True)
                last_err = (f"SHA-256 mismatch: got {actual}, "
                            f"catalog {entry['sha256']}")
                continue
            part.replace(dest)
            out.update(status="downloaded", sha_ok=True)
            out["seconds"] = round(time.monotonic() - t0, 2)
            return out
        except Exception as e:  # noqa: BLE001 - recorded, not raised
            last_err = f"{type(e).__name__}: {e}"
            if attempt < retries:
                time.sleep(2 * attempt)
    out.update(status="failed", error=last_err)
    out["seconds"] = round(time.monotonic() - t0, 2)
    return out


def test_one(index: int, entry: dict) -> dict:
    from amasa.apk_scan import analyze_apk
    from amasa.catalog import get_catalog
    from amasa.risk import compute_risk
    from dynahook.apk.axml import manifest_info
    from dynahook.dynamic_workflow import exported_activities
    from dynahook.emulator import inspect_apk

    t0 = time.monotonic()
    rec = {
        "index": index, "package": entry["package"], "name": entry["name"],
        "version": entry["version"], "category": entry.get("category", ""),
        "url": entry["url"], "size_bytes": entry["size"],
        "sha256_expected": entry["sha256"],
        "min_sdk": entry.get("min_sdk"), "target_sdk": entry.get("target_sdk"),
        "nativecode_catalog": entry.get("nativecode", []),
        "tested_at": utcnow(), "download": None, "preflight": None,
        "activity_tester": None, "amasa": None,
        "stages": {}, "errors": [], "pass": False,
    }

    dl = download(entry)
    rec["download"] = dl
    rec["stages"]["download_sha"] = bool(dl["sha_ok"])
    if not dl["sha_ok"]:
        rec["errors"].append(f"download/SHA: {dl['error']}")
        rec["seconds_total"] = round(time.monotonic() - t0, 2)
        return rec
    apk_path = CACHE / dl["file"]

    # --- DynaHook preflight ---
    try:
        pre = inspect_apk(str(apk_path))
        rec["preflight"] = pre
        rec["stages"]["preflight"] = bool(pre["ok"])
        if not pre["ok"]:
            rec["errors"].extend(f"preflight: {e}" for e in pre["errors"])
    except Exception as e:  # noqa: BLE001
        rec["preflight"] = {"ok": False, "errors": [f"{type(e).__name__}: {e}"],
                            "warnings": [], "abis": [], "size_mb": None}
        rec["stages"]["preflight"] = False
        rec["errors"].append(f"preflight exception: {type(e).__name__}: {e}")

    # --- Activity Tester, list-only (own AXML parser, no device) ---
    try:
        manifest = manifest_info(str(apk_path))
        exported = exported_activities(manifest)
        rec["activity_tester"] = {
            "mode": "list-only (no device launch)",
            "manifest_package": manifest.get("package", ""),
            "package_match": manifest.get("package", "") == entry["package"],
            "total_activities": len(manifest.get("activities", [])),
            "exported_count": len(exported),
            "exported_activities": exported,
            "permissions_count": len(manifest.get("permissions", [])),
            "deep_links_count": len(manifest.get("deep_links", [])),
            "error": "",
        }
        rec["stages"]["activity_list"] = True
    except Exception as e:  # noqa: BLE001
        rec["activity_tester"] = {"mode": "list-only (no device launch)",
                                  "error": f"{type(e).__name__}: {e}"}
        rec["stages"]["activity_list"] = False
        rec["errors"].append(f"activity-tester: {type(e).__name__}: {e}")

    # --- AMASA static scan (built-in slot) + Risk Engine ---
    try:
        ts = time.monotonic()
        job = analyze_apk(apk_path.read_bytes(), apk_path.name)
        scan_seconds = round(time.monotonic() - ts, 2)
        catalog = {r.rule_id: r for r in get_catalog()}
        engines = {}
        for eng in ("jadx", "apktool", "androguard"):
            counts = Counter(r.status.value for r in job.results_for(eng))
            engines[eng] = {
                "version": job.engine_versions.get(eng, ""),
                "status_counts": dict(sorted(counts.items())),
                "files_scanned": (job.artifact_coverage.get(eng, {})
                                  .get("files_scanned")),
            }
        found = [r.rule_id for r in job.results_for("androguard")
                 if r.status.value == "FOUND"]
        severities = Counter(catalog[i].severity for i in found
                             if i in catalog)
        risk = compute_risk(job)
        builtin_evaluated = engines["androguard"]["status_counts"].get(
            "FOUND", 0) + engines["androguard"]["status_counts"].get(
            "NOT_FOUND", 0) > 0
        rec["amasa"] = {
            "job_id": job.job_id, "package_detected": job.package,
            "package_match": job.package == entry["package"],
            "engines": engines,
            "builtin_slot": "androguard (built-in DEX/manifest strings)",
            "findings_count": len(found), "finding_rule_ids": found,
            "severity_counts": {s: severities.get(s, 0) for s in
                                ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")},
            "permissions_count": len(job.raw_outputs.get("permissions", [])),
            "dex_files": job.raw_outputs.get("dex_files"),
            "risk": {k: risk[k] for k in (
                "job_risk_score", "max_composite_risk",
                "mean_composite_risk", "findings_scored", "ssvc_actions",
                "max_amasa_index", "mean_amasa_index", "max_cvss")},
            "scan_seconds": scan_seconds, "error": "",
        }
        rec["stages"]["amasa_builtin"] = bool(builtin_evaluated)
        if not builtin_evaluated:
            rec["errors"].append("amasa: built-in slot evaluated no rules")
    except Exception as e:  # noqa: BLE001
        rec["amasa"] = {"error": f"{type(e).__name__}: {e}"}
        rec["stages"]["amasa_builtin"] = False
        rec["errors"].append(f"amasa: {type(e).__name__}: {e}")

    rec["pass"] = all(rec["stages"].get(s) for s in
                      ("download_sha", "preflight", "activity_list",
                       "amasa_builtin"))
    rec["seconds_total"] = round(time.monotonic() - t0, 2)
    return rec


def load_results() -> list[dict]:
    if not RESULTS.exists():
        return []
    rows = []
    for line in RESULTS.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            rows.append(json.loads(line))
    return rows


def append_result(rec: dict) -> None:
    with _lock:
        with open(RESULTS, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
            fh.flush()
            import os
            os.fsync(fh.fileno())


def _mean(xs):
    return round(statistics.mean(xs), 2) if xs else None


def _median(xs):
    return round(statistics.median(xs), 2) if xs else None


def write_summary(catalog: list[dict]) -> dict:
    rows = sorted(load_results(), key=lambda r: r["index"])
    by_pkg = {r["package"]: r for r in rows}
    done = [r for r in rows if r["package"] in
            {c["package"] for c in catalog}]
    passed = [r for r in done if r["pass"]]
    failed = [r for r in done if not r["pass"]]
    not_run = [c for c in catalog if c["package"] not in by_pkg]

    def stage_ok(stage):
        return sum(1 for r in done if r["stages"].get(stage))

    scanned = [r for r in done if r.get("amasa") and
               not r["amasa"].get("error")]
    findings = [r["amasa"]["findings_count"] for r in scanned]
    risks = [r["amasa"]["risk"]["job_risk_score"] for r in scanned]
    sev_totals = Counter()
    rule_freq = Counter()
    for r in scanned:
        sev_totals.update(r["amasa"]["severity_counts"])
        rule_freq.update(r["amasa"]["finding_rule_ids"])
    act = [r for r in done if r.get("activity_tester") and
           not r["activity_tester"].get("error")]
    exported_counts = [r["activity_tester"]["exported_count"] for r in act]
    pre_warn = [r for r in done if r.get("preflight") and
                r["preflight"].get("warnings")]
    pkg_mismatch_amasa = [r for r in scanned
                          if not r["amasa"].get("package_match")]
    pkg_mismatch_manifest = [r for r in act
                             if not r["activity_tester"].get("package_match")]
    dl_status = Counter(r["download"]["status"] for r in done
                        if r.get("download"))
    total_seconds = round(sum(r.get("seconds_total", 0) for r in done), 1)

    stats = {
        "catalog": len(catalog), "recorded": len(done),
        "pass": len(passed), "fail": len(failed), "not_run": len(not_run),
        "stage_ok": {s: stage_ok(s) for s in
                     ("download_sha", "preflight", "activity_list",
                      "amasa_builtin")},
        "findings_mean": _mean(findings), "findings_median": _median(findings),
        "findings_min": min(findings) if findings else None,
        "findings_max": max(findings) if findings else None,
        "risk_mean": _mean(risks), "risk_median": _median(risks),
        "risk_min": min(risks) if risks else None,
        "risk_max": max(risks) if risks else None,
        "severity_totals": dict(sev_totals),
        "exported_total": sum(exported_counts),
        "exported_mean": _mean(exported_counts),
        "exported_max": max(exported_counts) if exported_counts else None,
        "zero_exported": sum(1 for c in exported_counts if c == 0),
        "preflight_warnings": len(pre_warn),
        "amasa_package_mismatch": len(pkg_mismatch_amasa),
        "manifest_package_mismatch": len(pkg_mismatch_manifest),
        "download_status": dict(dl_status),
        "sum_seconds_per_apk": total_seconds,
    }

    lines = []
    lines.append("# Real-100 Manual Test (user-style, local)")
    lines.append("")
    lines.append(f"Generated {utcnow()} from "
                 f"`benchmarks/real100/manual100_results.jsonl` "
                 f"(runner: `benchmarks/real100/run_manual100.py`, "
                 f"resume-capable). Catalog: "
                 f"`benchmarks/real100/catalog.json` — 100 real APKs, "
                 f"official F-Droid URLs only.")
    lines.append("")
    lines.append("Per APK, like a user would: (1) download the official "
                 "F-Droid APK and verify SHA-256 against the catalog, "
                 "(2) DynaHook preflight `inspect_apk`, (3) DynaHook "
                 "Activity Tester **list-only** (own AXML parser, "
                 "exported activities; no device, nothing launched), "
                 "(4) AMASA static scan `analyze_apk` + Risk Engine.")
    lines.append("")
    lines.append("**Honest limits.** This VM has no KVM/emulator, so no "
                 "dynamic install/agent-hello is claimed here — that "
                 "proof is the GitHub Actions run in `docs/REAL100.md`. "
                 "JADX/Apktool binaries are not installed on this VM, "
                 "so those engines are `NOT_EVALUATED` for every APK; "
                 "only AMASA's built-in Androguard slot (DEX/manifest "
                 "string analysis, androguard package not installed) "
                 "was evaluated. Findings are pattern indicators "
                 "needing analyst verification, not confirmed "
                 "vulnerabilities — mature F-Droid apps still collect "
                 "many (known noise floor), so finding counts/risk "
                 "below measure scanner behaviour, not app insecurity.")
    lines.append("")
    lines.append("## Aggregate")
    lines.append("")
    lines.append("| Metric | Value |")
    lines.append("|---|---|")
    lines.append(f"| Catalog APKs | {stats['catalog']} |")
    lines.append(f"| Recorded in JSONL | {stats['recorded']} |")
    lines.append(f"| **Pass (all 4 stages)** | **{stats['pass']}** |")
    lines.append(f"| Fail | {stats['fail']} |")
    lines.append(f"| Not run yet | {stats['not_run']} |")
    for stage, label in (("download_sha", "Download + SHA-256 verify"),
                         ("preflight", "DynaHook preflight inspect_apk"),
                         ("activity_list", "Activity Tester list-only"),
                         ("amasa_builtin", "AMASA built-in slot scan")):
        lines.append(f"| Stage OK: {label} | "
                     f"{stats['stage_ok'][stage]}/{len(done)} |")
    lines.append(f"| Downloads (cached/downloaded/failed) | "
                 f"{dl_status.get('cached', 0)}/"
                 f"{dl_status.get('downloaded', 0)}/"
                 f"{dl_status.get('failed', 0)} |")
    lines.append(f"| Preflight warnings (non-blocking) | "
                 f"{stats['preflight_warnings']} APKs |")
    lines.append(f"| AMASA findings/APK (built-in slot) | mean "
                 f"{stats['findings_mean']}, median "
                 f"{stats['findings_median']}, min {stats['findings_min']}, "
                 f"max {stats['findings_max']} |")
    lines.append(f"| Severity totals (all findings) | " +
                 ", ".join(f"{s} {sev_totals.get(s, 0)}" for s in
                           ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")) +
                 " |")
    lines.append(f"| Job risk score /100 | mean {stats['risk_mean']}, "
                 f"median {stats['risk_median']}, min {stats['risk_min']}, "
                 f"max {stats['risk_max']} |")
    lines.append(f"| Exported activities | total "
                 f"{stats['exported_total']}, mean "
                 f"{stats['exported_mean']}/APK, max "
                 f"{stats['exported_max']}, zero-exported APKs "
                 f"{stats['zero_exported']} |")
    lines.append(f"| Package-name mismatch: AMASA heuristic vs catalog | "
                 f"{stats['amasa_package_mismatch']}/{len(scanned)} "
                 f"(known heuristic bug; manifest parser below is the "
                 f"reliable source) |")
    lines.append(f"| Package-name mismatch: DynaHook AXML manifest vs "
                 f"catalog | {stats['manifest_package_mismatch']}/"
                 f"{len(act)} |")
    lines.append(f"| Sum of per-APK wall time | {total_seconds}s "
                 f"(parallel workers, so elapsed run time is lower) |")
    lines.append("")
    if rule_freq:
        lines.append("Most frequent finding rules (built-in slot): " +
                     ", ".join(f"`{rule}` ×{n}" for rule, n in
                               rule_freq.most_common(10)) + ".")
        lines.append("")
    lines.append("Pass = download+SHA ok, preflight ok (warnings allowed), "
                 "exported-activity list produced, and AMASA built-in "
                 "slot evaluated rules. JADX/Apktool `NOT_EVALUATED` "
                 "(binaries absent locally) does not fail an APK; it is "
                 "recorded per APK in the JSONL.")
    lines.append("")
    lines.append("## Per-APK results")
    lines.append("")
    lines.append("| # | App | Package | Pass | Findings (C/H) | Risk | "
                 "Exported/Total activities | Preflight | Errors |")
    lines.append("|---|---|---|---|---|---|---|---|---|")
    for entry in catalog:
        idx = catalog.index(entry) + 1
        r = by_pkg.get(entry["package"])
        if r is None:
            lines.append(f"| {idx} | {entry['name']} | "
                         f"`{entry['package']}` | not run | – | – | – | "
                         f"– | – |")
            continue
        am = r.get("amasa") or {}
        at = r.get("activity_tester") or {}
        pre = r.get("preflight") or {}
        if am and not am.get("error"):
            sev = am["severity_counts"]
            find = (f"{am['findings_count']} "
                    f"({sev.get('CRITICAL', 0)}/{sev.get('HIGH', 0)})")
            risk = am["risk"]["job_risk_score"]
        else:
            find, risk = "–", "–"
        acts = (f"{at['exported_count']}/{at['total_activities']}"
                if at and not at.get("error") else "–")
        pre_s = ("ok" if pre.get("ok") else "FAIL") + \
            (f" +{len(pre['warnings'])} warn" if pre.get("warnings") else "")
        errs = "; ".join(r["errors"])[:160] or "–"
        name = entry["name"].replace("|", "/")
        lines.append(f"| {r['index']} | {name} | `{entry['package']}` | "
                     f"{'PASS' if r['pass'] else 'FAIL'} | {find} | {risk} "
                     f"| {acts} | {pre_s} | {errs} |")
    lines.append("")
    lines.append("## Failures")
    lines.append("")
    if not failed and not not_run:
        lines.append("None — every catalog APK passed all four stages.")
    for r in failed:
        lines.append(f"- #{r['index']} {r['name']} (`{r['package']}`): "
                     f"stages {r['stages']}; " +
                     ("; ".join(r["errors"]) or "no error text"))
    for entry in not_run:
        lines.append(f"- not run: {entry['name']} (`{entry['package']}`) "
                     f"— re-run the runner to resume.")
    lines.append("")
    if pre_warn:
        lines.append("## Preflight warnings (non-blocking)")
        lines.append("")
        for r in pre_warn:
            for w in r["preflight"]["warnings"]:
                lines.append(f"- #{r['index']} {r['name']} "
                             f"(`{r['package']}`): {w}")
        lines.append("")
    lines.append("APK cache: `benchmarks/real100/cache/` (gitignored, "
                 "SHA-verified; delete to reclaim disk — the runner "
                 "re-downloads).")
    lines.append("")
    SUMMARY.write_text("\n".join(lines), encoding="utf-8")
    return stats


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--workers", type=int, default=3)
    ap.add_argument("--limit", type=int, default=None,
                    help="only first N catalog entries (smoke test)")
    ap.add_argument("--retry-failed", action="store_true",
                    help="redo recorded failures instead of skipping them")
    ap.add_argument("--deadline-minutes", type=float, default=55.0,
                    help="stop starting new APKs after this long "
                         "(recorded results stay; re-run to resume)")
    ap.add_argument("--summary-only", action="store_true")
    args = ap.parse_args()

    catalog = json.loads(CATALOG.read_text(encoding="utf-8"))["apks"]
    if args.summary_only:
        print(json.dumps(write_summary(catalog), indent=2))
        return 0

    entries = list(enumerate(catalog, start=1))
    if args.limit:
        entries = entries[:args.limit]

    existing = load_results()
    if args.retry_failed and existing:
        keep = [r for r in existing if r["pass"]]
        RESULTS.write_text(
            "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in keep),
            encoding="utf-8")
        existing = keep
    done_pkgs = {r["package"] for r in existing}
    todo = [(i, e) for i, e in entries if e["package"] not in done_pkgs]
    print(f"catalog={len(catalog)} already_recorded={len(done_pkgs)} "
          f"todo={len(todo)} workers={args.workers}", flush=True)

    deadline = time.monotonic() + args.deadline_minutes * 60
    started = 0
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {}
        for i, e in todo:
            if time.monotonic() > deadline:
                print(f"deadline hit before starting #{i} {e['package']}; "
                      f"re-run to resume", flush=True)
                break
            futures[pool.submit(test_one, i, e)] = (i, e)
            started += 1
        for fut in as_completed(futures):
            i, e = futures[fut]
            try:
                rec = fut.result()
            except Exception as exc:  # noqa: BLE001 - last-resort record
                rec = {"index": i, "package": e["package"],
                       "name": e["name"], "version": e["version"],
                       "category": e.get("category", ""), "url": e["url"],
                       "size_bytes": e["size"],
                       "sha256_expected": e["sha256"],
                       "tested_at": utcnow(), "download": None,
                       "preflight": None, "activity_tester": None,
                       "amasa": None, "stages": {},
                       "errors": [f"runner: {type(exc).__name__}: {exc}"],
                       "pass": False, "seconds_total": 0}
            append_result(rec)
            am = rec.get("amasa") or {}
            at = rec.get("activity_tester") or {}
            print(f"[{rec['index']:3d}] {'PASS' if rec['pass'] else 'FAIL'} "
                  f"{rec['package']} findings="
                  f"{am.get('findings_count', '-')} risk="
                  f"{(am.get('risk') or {}).get('job_risk_score', '-')} "
                  f"exported={at.get('exported_count', '-')} "
                  f"{rec['seconds_total']}s"
                  + (f" errors={rec['errors']}" if rec["errors"] else ""),
                  flush=True)

    # Keep JSONL in catalog order once everything is recorded.
    rows = load_results()
    if len({r["package"] for r in rows}) >= len(catalog):
        rows.sort(key=lambda r: r["index"])
        RESULTS.write_text(
            "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows),
            encoding="utf-8")
    stats = write_summary(catalog)
    print("STATS " + json.dumps(stats), flush=True)
    print(f"summary -> {SUMMARY}", flush=True)
    return 0 if stats["fail"] == 0 and stats["not_run"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
