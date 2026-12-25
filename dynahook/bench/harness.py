"""Benchmark harness (G11): expected.yml vs findings_dynamic."""
from __future__ import annotations
import pathlib

def parse_expected(text):
    apps, current = {}, None
    for raw in text.splitlines():
        if not raw.strip() or raw.strip().startswith("#"):
            continue
        if not raw.startswith(" ") and raw.rstrip().endswith(":"):
            current = raw.rstrip()[:-1]; apps[current] = {}
        elif current and ":" in raw:
            k,v = raw.split(":",1); apps[current][k.strip()] = v.strip()
    return apps

def score(expected, findings_dynamic):
    """expected: {finding_id: level}. Precision/recall on L1+ detection."""
    got = {f["finding_id"]: f["evidence_level"] for f in findings_dynamic}
    tp = sum(1 for fid,lvl in expected.items() if got.get(fid,"L0") >= lvl and lvl != "L0")
    fn = sum(1 for fid,lvl in expected.items() if lvl != "L0" and got.get(fid,"L0") < lvl)
    fp = sum(1 for fid,lvl in got.items() if lvl != "L0" and fid not in expected)
    return {"tp":tp,"fn":fn,"fp":fp,
            "precision": round(tp/(tp+fp),3) if tp+fp else None,
            "recall": round(tp/(tp+fn),3) if tp+fn else None}
