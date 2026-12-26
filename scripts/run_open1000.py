#!/usr/bin/env python3
"""Download + static-scan open1000 catalog. Resume-capable JSONL.
AMASA built-in engine slot only locally; JADX/Apktool NOT_EVALUATED.
"""
import json, hashlib, pathlib, sys, time, urllib.request, collections
from concurrent.futures import ProcessPoolExecutor, as_completed

HOME = pathlib.Path.home()
CATALOG = HOME / "workspace/DynaHook/benchmarks/open1000/catalog.json"
RESULTS = HOME / "workspace/DynaHook/benchmarks/open1000/results.jsonl"
sys.path.insert(0, str(HOME / "workspace/AMASA"))


def process(entry):
    rec = {k: entry[k] for k in ("package", "name", "version", "size",
                                  "category", "url", "sha256")}
    rec.update({"status": "error", "error": None, "findings": None,
                "severity_counts": None, "risk": None, "index_max": None,
                "rules_found": [], "sha_verified": False})
    try:
        req = urllib.request.Request(entry["url"],
                                     headers={"User-Agent": "AMASA-open1000/1.0"})
        with urllib.request.urlopen(req, timeout=60) as r:
            data = r.read()
        if len(data) != entry["size"]:
            rec["error"] = f"size mismatch {len(data)}!={entry['size']}"
            return rec
        digest = hashlib.sha256(data).hexdigest()
        rec["sha_verified"] = (digest == entry["sha256"])
        if entry["sha256"] and not rec["sha_verified"]:
            rec["error"] = "sha256 mismatch"
            return rec
        from amasa.apk_scan import analyze_apk
        from amasa.risk import compute_risk
        from amasa.catalog import get_catalog
        sev = {r.rule_id: r.severity for r in get_catalog()}
        job = analyze_apk(data, entry["package"] + ".apk")
        found = sorted({r.rule_id for r in job.results
                        if r.status.value == "FOUND"})
        counts = collections.Counter(sev.get(rid, "INFO") for rid in found)
        risk = compute_risk(job)
        rec.update({
            "status": "ok", "findings": len(found),
            "severity_counts": {s: counts.get(s, 0) for s in
                                ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")},
            "risk": risk["job_risk_score"],
            "index_max": risk["max_amasa_index"],
            "rules_found": found,
            "engines": {e: job.raw_outputs.get(e, {}).get("status", "unknown")
                        if isinstance(job.raw_outputs.get(e), dict) else "unknown"
                        for e in ("jadx", "apktool")},
        })
    except Exception as e:  # noqa: BLE001
        rec["error"] = f"{type(e).__name__}: {e}"[:300]
    return rec


def main():
    catalog = json.load(open(CATALOG))
    done = set()
    if RESULTS.exists():
        for line in open(RESULTS):
            try:
                done.add(json.loads(line)["package"])
            except Exception:
                pass
    todo = [a for a in catalog["apks"] if a["package"] not in done]
    print(f"total {len(catalog['apks'])} done {len(done)} todo {len(todo)}",
          flush=True)
    t0 = time.time()
    n = 0
    with open(RESULTS, "a") as out, ProcessPoolExecutor(max_workers=4) as ex:
        futs = {ex.submit(process, a): a["package"] for a in todo}
        for fut in as_completed(futs):
            rec = fut.result()
            out.write(json.dumps(rec) + "\n"); out.flush()
            n += 1
            if n % 50 == 0:
                print(f"{n}/{len(todo)} elapsed {time.time()-t0:.0f}s",
                      flush=True)
    print(f"finished {n} in {time.time()-t0:.0f}s")


if __name__ == "__main__":
    main()
