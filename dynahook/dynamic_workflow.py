"""MobSF-style dynamic workflow, DynaHook's own tools (no Frida).

MobSF dynamic = connect device -> install APK -> instrument (Frida) ->
Activity Tester -> API Monitor -> explore -> screenshots -> report.
DynaHook does the same workflow with its own stack: Android Emulator
(own console/stream), own agent injected via wrap.<pkg>/LD_PRELOAD,
own AXML parser for the Activity Tester, adb-observed + agent events
for the API Monitor.

Honesty: agent hello is proven on-device (P1). Native GOT/SSL hooks
(P2) and Java ART hooks (P3) are NOT yet proven on-device, so events
are source-tagged: "agent-hook" only for real agent messages,
"adb-observed" / "user" / "trigger" / "activity-tester" otherwise.
Never claim Frida parity.
"""
from __future__ import annotations

import html
import json
import time

WORKFLOW_STEPS = [
    ("connect", "1 · Connect", "Emulator connect karo"),
    ("install", "2 · Install", "APK install karo"),
    ("instrument", "3 · Instrument", "Apna agent inject karo (Frida nahi)"),
    ("activity_test", "4 · Activity Tester", "Exported activities launch karo"),
    ("api_monitor", "5 · API Monitor", "Live events dekho"),
    ("explore", "6 · Explore", "Auto + manual exploration"),
    ("report", "7 · Report", "Session report export karo"),
]

# API Monitor modules (MobSF-like grouping). Agent hook specs exist for
# these in hooks/*.yml; until P2/P3 on-device proof, matching events in
# the console are adb-observed/user/trigger, labelled as such.
API_MODULES = ["crypto", "network", "storage", "webview", "ui",
               "activity", "instrument", "system"]

_MODULE_KEYWORDS = [
    ("crypto", ("cipher", "crypto", "keystore", "messagedigest", "ssl", "tls")),
    ("network", ("http", "socket", "connect", "url", "network", "dns")),
    ("storage", ("file", "open", "storage", "sqlite", "sharedpref")),
    ("webview", ("webview", "javascript", "loadurl")),
    ("activity", ("activity", "am start", "launch")),
    ("instrument", ("inject", "hello", "agent", "wrap.")),
    ("ui", ("tap", "swipe", "key", "text", "monkey", "auto-explore")),
]


def classify_module(text: str) -> str:
    low = (text or "").lower()
    for module, words in _MODULE_KEYWORDS:
        if any(w in low for w in words):
            return module
    return "system"


def exported_activities(manifest: dict) -> list[str]:
    """Activities launchable from outside: exported=true, or with a
    MAIN/LAUNCHER intent-filter (implicitly exported pre-API31)."""
    out = []
    components = manifest.get("components", {}) or {}
    for name in manifest.get("activities", []) or []:
        comp = components.get(name, {}) or {}
        actions = comp.get("actions", []) or []
        if comp.get("exported") is True or \
                "android.intent.action.MAIN" in actions:
            out.append(name)
    return out


def activity_start_command(pkg: str, activity: str) -> list[str]:
    component = activity if "/" in activity else f"{pkg}/{activity}"
    return ["shell", "am", "start", "-W", "-n", component]


def parse_am_start(rc: int, out: str) -> dict:
    """`am start -W` output -> honest started/error verdict."""
    text = out or ""
    if "Error:" in text or "Exception" in text or rc != 0:
        detail = ""
        for line in text.splitlines():
            if "Error" in line or "Exception" in line:
                detail = line.strip()
                break
        return {"started": False, "error": detail or text.strip()[-200:]}
    if "Status: ok" in text or "Complete" in text or "Activity:" in text:
        return {"started": True, "error": ""}
    return {"started": rc == 0, "error": "" if rc == 0 else text.strip()[-200:]}


def run_activity_tester(pkg, activities, adb_fn, screenshot_fn=None,
                        sleep_fn=time.sleep, delay=1.2, limit=30,
                        on_event=None):
    """Launch each exported activity, screenshot each, log results.

    adb_fn(*args) -> (rc, out); screenshot_fn(activity) -> screenshot id
    or None. Pure orchestration so it is unit-testable with fakes."""
    results = []
    for activity in list(activities)[:limit]:
        rc, out = adb_fn(*activity_start_command(pkg, activity), timeout=30)
        verdict = parse_am_start(rc, out)
        sleep_fn(delay)
        shot = None
        if screenshot_fn is not None:
            try:
                shot = screenshot_fn(activity)
            except Exception:
                shot = None
        row = {"activity": activity, "started": verdict["started"],
               "error": verdict["error"], "screenshot": shot,
               "source": "activity-tester"}
        results.append(row)
        if on_event is not None:
            on_event(row)
    return {"pkg": pkg, "total": len(results),
            "started": sum(1 for r in results if r["started"]),
            "failed": sum(1 for r in results if not r["started"]),
            "results": results}


def workflow_status(*, device_online=False, installed=False, hello=False,
                    activity_test_done=False, activity_test_running=False,
                    event_count=0, explored=False, report_exported=False):
    done = {"connect": bool(device_online), "install": bool(installed),
            "instrument": bool(hello),
            "activity_test": bool(activity_test_done),
            "api_monitor": event_count > 0, "explore": bool(explored),
            "report": bool(report_exported)}
    steps = []
    for key, label, hint in WORKFLOW_STEPS:
        state = "done" if done[key] else "pending"
        if key == "activity_test" and activity_test_running and not done[key]:
            state = "running"
        steps.append({"key": key, "label": label, "hint": hint,
                      "state": state})
    return steps


def build_report(session: dict) -> dict:
    """Exportable session report (JSON). Honest limits included."""
    return {
        "tool": "DynaHook (self-built, no Frida, no ML)",
        "workflow": "MobSF-style: connect>install>instrument>"
                    "activity-tester>api-monitor>explore>report",
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "device": session.get("device"), "android": session.get("android"),
        "pkg": session.get("pkg"), "pid": session.get("pid"),
        "hello": session.get("hello"),
        "workflow_steps": session.get("workflow_steps", []),
        "activity_test": session.get("activity_test"),
        "events": session.get("events", []),
        "screenshots": session.get("screenshots", []),
        "evidence_level": "L1" if session.get("hello") else "L0",
        "honest_limits": [
            "Agent hello proven on-device (P1).",
            "Native GOT/SSL hooks (P2) and Java ART hooks (P3) not yet "
            "proven on-device; no Frida parity claimed.",
            "Events are source-tagged: agent-hook vs adb-observed/user/"
            "trigger/activity-tester.",
            "AMASA Index N/A until findings are scored; never zero.",
        ],
    }


def report_html(report: dict) -> str:
    esc = lambda v: html.escape(str(v if v is not None else ""))
    steps = "".join(
        f"<li>{esc(s['label'])} — <b>{esc(s['state'])}</b></li>"
        for s in report.get("workflow_steps", []))
    events = "".join(
        f"<tr><td>{esc(e.get('ts'))}</td><td>{esc(e.get('module'))}</td>"
        f"<td>{esc(e.get('source'))}</td><td>{esc(e.get('detail'))}</td></tr>"
        for e in report.get("events", []))
    acts = ""
    at = report.get("activity_test") or {}
    for r in at.get("results", []) if isinstance(at, dict) else []:
        acts += (f"<tr><td>{esc(r.get('activity'))}</td>"
                 f"<td>{'started' if r.get('started') else 'failed'}</td>"
                 f"<td>{esc(r.get('error'))}</td></tr>")
    limits = "".join(f"<li>{esc(x)}</li>" for x in report["honest_limits"])
    return f"""<!doctype html><html><head><meta charset=utf-8>
<title>DynaHook Dynamic Report — {esc(report.get('pkg'))}</title>
<style>body{{font-family:system-ui,sans-serif;margin:32px;color:#10233b}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #dbe4ee;
padding:6px 8px;font-size:13px;text-align:left}}</style></head><body>
<h1>DynaHook Dynamic Analysis Report</h1>
<p>{esc(report['tool'])}<br>{esc(report['workflow'])}<br>
Generated: {esc(report['generated_at'])} · Device: {esc(report.get('device'))}
· {esc(report.get('android'))} · Package: {esc(report.get('pkg'))}
· PID: {esc(report.get('pid'))} · Evidence: {esc(report['evidence_level'])}</p>
<h2>Workflow</h2><ol>{steps}</ol>
<h2>Activity Tester</h2><table><tr><th>Activity</th><th>Result</th>
<th>Error</th></tr>{acts or '<tr><td colspan=3>not run</td></tr>'}</table>
<h2>API Monitor events</h2><table><tr><th>Time</th><th>Module</th>
<th>Source</th><th>Detail</th></tr>{events}</table>
<h2>Honest limits</h2><ul>{limits}</ul>
</body></html>"""
