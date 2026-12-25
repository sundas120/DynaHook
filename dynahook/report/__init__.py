"""JSON + HTML reports (section 11). Sensitive values masked in HTML."""
from __future__ import annotations
import html, json, pathlib

def write_reports(session_dir, session, findings_dynamic, events):
    from ..risk import compute_risk
    risk = session.get("risk_engine") or compute_risk(findings_dynamic)
    session["risk_engine"] = risk
    d = pathlib.Path(session_dir); d.mkdir(parents=True, exist_ok=True)
    (d / "session.json").write_text(json.dumps(session, indent=2))
    (d / "findings_dynamic.json").write_text(json.dumps(findings_dynamic, indent=2))
    with open(d / "events.jsonl", "w") as fh:
        for e in events:
            fh.write(json.dumps(e.to_dict()) + "\n")
    rows = "".join(
        f"<tr><td>{html.escape(f['finding_id'])}</td>"
        f"<td><b>{html.escape(f['evidence_level'])}</b></td>"
        f"<td>{html.escape(f['trigger_status'])}</td>"
        f"<td>{html.escape(f['explanation'])}</td></tr>"
        for f in findings_dynamic)
    risk_rows = "".join(
        f"<tr><td>{html.escape(f['finding_id'])}</td>"
        f"<td>{html.escape(f['evidence_level'])}</td>"
        f"<td>{f['cvss_score']}</td><td>{f['epss_estimate']}</td>"
        f"<td>{f['lev_estimate']}</td><td>{f['dread']['average']}</td>"
        f"<td>{html.escape(f['ssvc']['action'])}</td>"
        f"<td><b>{f['composite_risk']}</b></td></tr>"
        for f in risk["findings"][:10])
    ev_rows = "".join(
        f"<tr><td>{e.seq}</td><td>{html.escape(e.module)}</td>"
        f"<td>{html.escape(e.api)}</td>"
        f"<td>{'[masked]' if e.sensitive else html.escape(str(e.args)[:160])}</td></tr>"
        for e in events[:500])
    page = f"""<!doctype html><html><head><meta charset=utf-8>
<title>DynaHook Report</title><style>
body{{font-family:system-ui;margin:0;display:grid;grid-template-columns:210px 1fr}}
aside{{background:#0a1626;color:#dbe7f5;padding:18px;min-height:100vh}}
main{{padding:20px;background:#fff}}table{{border-collapse:collapse;width:100%}}
td,th{{border:1px solid #dbe4ee;padding:7px;text-align:left;font-size:13px}}
</style></head><body><aside><h2>DynaHook</h2><p>Dynamic Analyzer</p>
<p>Status: {html.escape(str(session.get('analysis_status')))}</p></aside>
<main><h1>Session {html.escape(str(session.get('session_id','')))}</h1>
<h2>Findings evidence</h2><table><tr><th>Finding</th><th>Level</th>
<th>Trigger</th><th>Explanation</th></tr>{rows}</table>
<h2>Risk Engine (same scoring as AMASA static)</h2>
<p>Session risk score: <b>{risk['session_risk_score']}/100</b> |
max composite {risk['max_composite_risk']} | mean {risk['mean_composite_risk']} |
SSVC Act {risk['ssvc_actions']['Act']} / Attend {risk['ssvc_actions']['Attend']} /
Track {risk['ssvc_actions']['Track']} | max CVSS {risk['max_cvss']} |
max EPSS est. {risk['max_epss_estimate']}</p>
<p>CVSS + EPSS/LEV estimates + DREAD + SSVC, identical formulas to
AMASA static; confidence from evidence level L0=0.40 L1=0.65 L2=0.85
L3=0.98. EPSS/LEV are deterministic local estimates, not official scores.</p>
<table><tr><th>Finding</th><th>Level</th><th>CVSS</th><th>EPSS est.</th>
<th>LEV est.</th><th>DREAD</th><th>SSVC</th><th>Composite</th></tr>{risk_rows}</table>
<h2>Events (first 500)</h2><table><tr><th>Seq</th><th>Module</th>
<th>API</th><th>Args</th></tr>{ev_rows}</table></main></body></html>"""
    (d / "report.html").write_text(page)
    return d
