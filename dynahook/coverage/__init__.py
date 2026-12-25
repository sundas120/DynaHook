"""Honest coverage metrics (G5). No line-coverage claims."""
def coverage(manifest, events, findings_dynamic, dex_class_count=None):
    declared = set(manifest.get("activities", []))
    visited = set()
    for e in events:
        if e.api in ("Activity.onCreate", "Activity.onResume"):
            visited.add(str(e.args.get("activity", "")))
    visited &= declared if declared else visited
    loaded = {str(e.args.get("class","")) for e in events if e.api == "Class.forName"}
    reached = sum(1 for f in findings_dynamic if f["evidence_level"] != "L0")
    return {
        "activities_declared": len(declared),
        "activities_visited": len(visited),
        "activity_coverage_pct": round(100*len(visited)/len(declared),1) if declared else None,
        "classes_loaded_observed": len(loaded),
        "classes_in_dex": dex_class_count,
        "findings_total": len(findings_dynamic),
        "findings_reached_l1_plus": reached,
        "findings_reached_pct": round(100*reached/len(findings_dynamic),1) if findings_dynamic else None,
    }
