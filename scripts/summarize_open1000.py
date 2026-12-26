#!/usr/bin/env python3
"""Aggregate open1000 results -> summary JSON + docs/OPEN1000_RESULTS.md"""
import json, pathlib, collections, statistics, gzip

HOME = pathlib.Path.home()
BASE = HOME / "workspace/DynaHook/benchmarks/open1000"
rows = [json.loads(l) for l in open(BASE / "results.jsonl")]
# dedupe by package, keep last
by_pkg = {r["package"]: r for r in rows}
rows = list(by_pkg.values())
ok = [r for r in rows if r["status"] == "ok"]
err = [r for r in rows if r["status"] != "ok"]
findings = [r["findings"] for r in ok]
risk = [r["risk"] for r in ok]
index = [r["index_max"] for r in ok]
rule_counts = collections.Counter()
for r in ok:
    rule_counts.update(r["rules_found"])
sev_tot = collections.Counter()
for r in ok:
    sev_tot.update(r["severity_counts"])
noise = [(rid, c, round(100 * c / len(ok), 1)) for rid, c in
         rule_counts.most_common() if ok and c / len(ok) > 0.9]
summary = {
    "catalog_count": 1000, "attempted": len(rows), "ok": len(ok),
    "errors": len(err),
    "error_samples": [{"package": r["package"], "error": r["error"]}
                      for r in err[:20]],
    "sha_verified": sum(1 for r in ok if r["sha_verified"]),
    "total_bytes_scanned": sum(r["size"] for r in ok),
    "mean_findings": round(statistics.mean(findings), 2) if findings else None,
    "median_findings": statistics.median(findings) if findings else None,
    "min_findings": min(findings) if findings else None,
    "max_findings": max(findings) if findings else None,
    "mean_risk": round(statistics.mean(risk), 2) if risk else None,
    "mean_index_max": round(statistics.mean(index), 2) if index else None,
    "severity_totals": dict(sev_tot),
    "findings_distribution": dict(sorted(collections.Counter(findings).items())),
    "top_rules": [{"rule": rid, "count": c,
                   "pct": round(100 * c / len(ok), 1)}
                  for rid, c in rule_counts.most_common(20)],
    "noise_floor_rules_gt90pct": [{"rule": rid, "count": c, "pct": p}
                                  for rid, c, p in noise],
    "categories": len({r["category"] for r in ok}),
    "engine_note": "AMASA built-in (Androguard slot) only locally; "
                   "JADX/Apktool NOT_EVALUATED. Pattern findings are "
                   "indicators, not confirmed vulnerabilities.",
}
(BASE / "summary.json").write_text(json.dumps(summary, indent=1))
# compressed results for push
with gzip.open(BASE / "results.jsonl.gz", "wt") as f:
    for r in rows:
        f.write(json.dumps(r) + "\n")

md = f"""# Open1000 Results — 1000 Open-Source APKs Static Testing

Source: F-Droid official index-v2 (5,169 packages). Selected 1,000 smallest
diverse APKs (round-robin 107 categories, all <3 MB, minSdk<=30,
nativecode empty or x86_64). Official F-Droid URLs, SHA-256 verified.

Engine honesty: AMASA built-in engine slot only on this machine;
JADX/Apktool NOT_EVALUATED locally (binaries absent). Three-engine numbers
require Kali/Railway. Pattern findings are indicators, not confirmed
vulnerabilities; mature apps also fire absence/pattern rules (noise floor).

## Counts
- Catalog: 1,000 APKs, {summary['total_bytes_scanned']/1e6:.0f} MB scanned
- Completed OK: **{len(ok)}**, errors: {len(err)}, SHA verified: {summary['sha_verified']}
- Categories covered: {summary['categories']}

## Aggregate
- Mean findings/APK: {summary['mean_findings']} (median {summary['median_findings']},
  min {summary['min_findings']}, max {summary['max_findings']})
- Mean job risk: {summary['mean_risk']}, mean max AMASA Index: {summary['mean_index_max']}
- Severity totals: {summary['severity_totals']}

## Noise floor (rules firing on >90% of APKs)
"""
for rid, c, p in noise:
    md += f"- {rid}: {c}/{len(ok)} ({p}%)\n"
md += "\n## Top 20 rules\n\n| Rule | Count | % APKs |\n|---|---:|---:|\n"
for t in summary["top_rules"]:
    md += f"| {t['rule']} | {t['count']} | {t['pct']} |\n"
md += """
## Dynamic
Dynamic testing for all 1,000 is NOT claimed. A 50-APK sample workflow
(`.github/workflows/open1000-dynamic.yml`, batches 1-5 x 10) is prepared
for GitHub Actions Android 11 emulator (agent hello + monkey auto-explore);
parent runs it via browser. Previous dynamic evidence: 100 F-Droid APKs
96 full pipeline / 4 device-offline.

## Files
- `benchmarks/open1000/catalog.json` — 1,000 entries with URL/SHA/size
- `benchmarks/open1000/results.jsonl` (+ .gz) — per-APK results
- `benchmarks/open1000/summary.json` — aggregates
- `scripts/build_open1000_catalog.py`, `scripts/run_open1000.py`,
  `scripts/summarize_open1000.py` — reproducible pipeline (resume-capable)
"""
(HOME / "workspace/DynaHook/docs/OPEN1000_RESULTS.md").write_text(md)
print(json.dumps({k: summary[k] for k in
      ("attempted", "ok", "errors", "mean_findings", "mean_risk",
       "noise_floor_rules_gt90pct")}, indent=1))
