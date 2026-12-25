"""Stability across runs (G8): union evidence, per-finding x/N."""
def merge_runs(run_results):
    """run_results: list of findings_dynamic lists."""
    merged = {}
    n = len(run_results)
    for run in run_results:
        for f in run:
            m = merged.setdefault(f["finding_id"], {
                "finding_id": f["finding_id"], "evidence_level": "L0",
                "evidence_event_ids": [], "explanation": f["explanation"],
                "trigger_status": f["trigger_status"], "owasp": f.get("owasp",""),
                "_hits": 0})
            if f["evidence_level"] != "L0":
                m["_hits"] += 1
            if f["evidence_level"] > m["evidence_level"]:
                m["evidence_level"] = f["evidence_level"]
                m["explanation"] = f["explanation"]
            m["evidence_event_ids"] = sorted(set(m["evidence_event_ids"]) | set(f["evidence_event_ids"]))
    for m in merged.values():
        hits = m.pop("_hits")
        m["stability"] = f"{hits}/{n}"
        m["flaky"] = 0 < hits < n
    return list(merged.values())
