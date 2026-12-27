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
import re
import time
import xml.etree.ElementTree as ET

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
                        on_event=None, should_stop=None, wait_if_paused=None):
    """Launch each exported activity, screenshot each, log results.

    adb_fn(*args) -> (rc, out); screenshot_fn(activity) -> screenshot id
    or None. Pure orchestration so it is unit-testable with fakes."""
    results = []
    for activity in list(activities)[:limit]:
        if wait_if_paused is not None:
            wait_if_paused()
        if should_stop is not None and should_stop():
            break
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
        "run_all": session.get("run_all"),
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
    shots = ""
    for sh in report.get("screenshots", []) or []:
        ex = sh.get("explanation") or {}
        shots += (f"<div style='margin:12px 0'><img src='{esc(sh.get('url'))}' "
                  f"style='max-width:270px;border:1px solid #dbe4ee'>"
                  f"<p><b>{esc(sh.get('label'))}</b> · {esc(sh.get('ts'))}<br>"
                  f"{esc(ex.get('caption') or 'explanation nahi hai')}<br>"
                  f"<small>Activity: {esc(ex.get('activity'))} · Step: "
                  f"{esc(ex.get('step'))} · Evidence: "
                  f"{esc(ex.get('evidence_level'))} · Next: "
                  f"{esc('; '.join(ex.get('next_checks') or []))}</small></p></div>")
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
<h2>Screenshots — auto explanation</h2>{shots or '<p>koi screenshot nahi</p>'}<h2>Honest limits</h2><ul>{limits}</ul>
</body></html>"""


# ---- Screenshot explanation: screenshot khud explain hoga ---------------
# Deterministic rule-based captions (no LLM/ML in product): activity +
# step + uiautomator UI elements + evidence + related rule hints +
# next check for the tester. Roman Urdu + English.
_RULE_HINTS = [
    (("login", "password", "otp", "sign in", "username"),
     "AUTH", "login/auth screen — credentials storage aur session check karo"),
    (("webview", "http://", "https://", "url"),
     "NETWORK/WEBVIEW", "WebView/URL — cleartext, SSL error handling check karo"),
    (("ssl", "certificate", "tls", "pinning"),
     "NETWORK", "TLS screen — certificate validation/pinning check karo"),
    (("storage", "file", "database", "sqlite", "shared"),
     "STORAGE", "storage screen — sensitive data kahan save hota hai check karo"),
    (("crypto", "encrypt", "cipher", "key"),
     "CRYPTO", "crypto screen — algorithm/key/IV check karo"),
    (("root", "frida", "debug", "tamper"),
     "RESILIENCE", "root/debug detection — bypass resistance check karo"),
    (("permission", "camera", "location", "microphone", "contacts"),
     "PRIVACY", "permission screen — data kyun manga ja raha hai check karo"),
]
_STEP_UR = {"activity-tester": "Activity Tester ne ye activity kholi",
            "auto": "Auto Explore ke doran ye screen aayi",
            "run-all": "Run All Tests ke aakhir ki screen hai",
            "manual": "Tester ne manual screenshot liya"}


def parse_ui_dump(xml_text: str, limit: int = 12) -> dict:
    """uiautomator dump XML -> visible texts/buttons/inputs. Pure."""
    texts, buttons, inputs = [], [], []
    if not xml_text:
        return {"texts": [], "buttons": [], "inputs": [], "elements": 0}
    try:
        root = ET.fromstring(xml_text)
    except Exception:
        # dump may have log lines before XML; retry from first '<'
        i = xml_text.find("<")
        if i < 0:
            return {"texts": [], "buttons": [], "inputs": [], "elements": 0}
        try:
            root = ET.fromstring(xml_text[i:])
        except Exception:
            return {"texts": [], "buttons": [], "inputs": [], "elements": 0}
    count = 0
    for node in root.iter("node"):
        count += 1
        text = (node.get("text") or "").strip()
        desc = (node.get("content-desc") or "").strip()
        cls = node.get("class") or ""
        label = text or desc
        if not label:
            continue
        if "EditText" in cls:
            if label not in inputs: inputs.append(label[:60])
        elif "Button" in cls or node.get("clickable") == "true":
            if label not in buttons: buttons.append(label[:60])
        elif label not in texts:
            texts.append(label[:60])
    return {"texts": texts[:limit], "buttons": buttons[:limit],
            "inputs": inputs[:limit], "elements": count}


def parse_current_activity(dumpsys_text: str) -> str:
    """dumpsys window/activity output -> pkg/Activity or ''. Pure."""
    m = re.search(r"mCurrentFocus=Window\{[^}]*? ([\w.]+)/([\w.$]+)",
                  dumpsys_text or "")
    if not m:
        m = re.search(r"topResumedActivity=ActivityRecord\{[^}]*? "
                      r"([\w.]+)/([\w.$]+)", dumpsys_text or "")
    return f"{m.group(1)}/{m.group(2)}" if m else ""


def explain_screenshot(*, label="manual", step="manual", activity="",
                       pkg="", ts="", ui=None, evidence_level="L0",
                       findings=None) -> dict:
    """Deterministic caption for one screenshot. No LLM/ML: rules over
    activity name + visible UI text only. Never invents a finding —
    related_rules are check-hints, labelled as such."""
    ui = ui or {"texts": [], "buttons": [], "inputs": [], "elements": 0}
    visible = ui.get("texts", []) + ui.get("buttons", []) + ui.get("inputs", [])
    hay = " ".join([label, activity] + visible).lower()
    hints, next_checks = [], []
    for words, rule, check in _RULE_HINTS:
        if any(w in hay for w in words):
            hints.append(rule)
            if check not in next_checks: next_checks.append(check)
    if ui.get("inputs"):
        next_checks.append("input fields hain — test data daal kar submit "
                           "karo, phir storage/network events dekho")
    if not next_checks:
        next_checks.append("screen par tap karke aage barho, API Monitor "
                           "events aur evidence level dekho")
    related = [f for f in (findings or [])
               if any(h.split("/")[0].lower() in str(f).lower()
                      for h in hints)][:5]
    act_short = (activity or label).rsplit("/", 1)[-1].rsplit(".", 1)[-1]
    step_ur = _STEP_UR.get(step, _STEP_UR["manual"])
    caption = (f"{step_ur}: {act_short} screen hai"
               + (f" ({pkg})" if pkg else "")
               + (f", {ts} par li gayi" if ts else "") + ".")
    if visible:
        caption += " Screen par dikh raha hai: " + ", ".join(
            f'"{v}"' for v in visible[:6]) + "."
    else:
        caption += (" UI elements dump se nahi mile — sirf activity/step "
                    "ki bunyaad par explanation hai.")
    caption += f" Evidence level {evidence_level} hai."
    if hints:
        caption += (" Related rule hints (confirmed finding nahi): "
                    + ", ".join(hints) + ".")
    caption += " Next check: " + next_checks[0] + "."
    return {"caption": caption, "activity": activity, "step": step,
            "package": pkg, "timestamp": ts, "ui": ui,
            "visible_texts": visible[:12],
            "evidence_level": evidence_level,
            "related_rule_hints": hints,
            "related_findings": related,
            "next_checks": next_checks,
            "explained_by": "DynaHook deterministic rules (no LLM/ML)"}


# ---- Run All: saaray tests auto, aik aik dabana nahi -------------------
RUN_ALL_STEPS = [
    ("connect", "Connect check", True),
    ("install", "Install APK", True),
    ("inject", "Inject Agent + Hello", False),
    ("activity_test", "Activity Tester (exported)", False),
    ("explore", "Auto Explore", False),
    ("api_monitor", "API Monitor collect", False),
    ("screenshot", "Screenshot", False),
    ("report", "Report export", False),
]


def summarize_events(events):
    """API Monitor collect: counts by module + honest source."""
    by_module, by_source = {}, {}
    for e in events or []:
        by_module[e.get("module", "system")] = by_module.get(e.get("module", "system"), 0) + 1
        by_source[e.get("source", "adb-observed")] = by_source.get(e.get("source", "adb-observed"), 0) + 1
    return {"total": len(events or []), "by_module": by_module,
            "by_source": by_source}


def run_all_sequence(callbacks, should_stop=None, wait_if_paused=None,
                     on_step=None):
    """Run every dynamic test in order, automatically.

    callbacks: {step_key: fn() -> {"ok": bool, "detail": str, ...}}.
    Critical steps (connect/install) failing abort the rest as
    "skipped" with reason; other failures are recorded and the run
    continues. Stop/pause are honoured between steps (and callbacks
    may poll them inside long steps). Pure orchestration: unit-testable
    with fakes, no device needed."""
    steps = []
    aborted = ""
    for key, label, critical in RUN_ALL_STEPS:
        row = {"key": key, "label": label, "state": "pending",
               "detail": "", "source": "trigger"}
        steps.append(row)
        if aborted:
            row.update(state="skipped", detail=aborted)
            if on_step: on_step(list(steps))
            continue
        if wait_if_paused is not None:
            wait_if_paused()
        if should_stop is not None and should_stop():
            row.update(state="stopped", detail="user ne Stop dabaya")
            aborted = "run stopped by user"
            if on_step: on_step(list(steps))
            continue
        row["state"] = "running"
        if on_step: on_step(list(steps))
        fn = callbacks.get(key)
        try:
            result = fn() if fn else {"ok": False, "detail": "no callback"}
            if isinstance(result, bool):
                result = {"ok": result}
            result = result or {}
        except Exception as e:  # a step failing never crashes the run
            result = {"ok": False, "detail": f"error: {e}"}
        row["detail"] = str(result.get("detail") or result.get("error")
                            or result.get("msg") or "")
        if result.get("stopped"):
            row["state"] = "stopped"
            aborted = "run stopped by user"
        elif result.get("ok"):
            row["state"] = "done"
        else:
            row["state"] = "failed"
            if critical:
                aborted = f"{label} fail hua, baqi steps skip"
        for extra in ("hello", "activity_test", "events_summary",
                      "screenshot", "report"):
            if extra in result:
                row[extra] = result[extra]
        if on_step: on_step(list(steps))
    done = sum(1 for r in steps if r["state"] == "done")
    failed = sum(1 for r in steps if r["state"] == "failed")
    stopped = any(r["state"] == "stopped" for r in steps)
    hello = next((r.get("hello") for r in steps if r.get("hello")), None)
    return {"steps": steps, "done": done, "failed": failed,
            "total": len(steps), "stopped": stopped,
            "evidence_level": "L1" if hello else "L0",
            "amasa_index": None,
            "scoring_note": "AMASA Index N/A — findings score nahi huay, "
                            "zero nahi. Evidence L1 sirf agent hello par.",
            "summary": (f"{done}/{len(steps)} steps done"
                        + (f", {failed} failed" if failed else "")
                        + (", stopped by user" if stopped else ""))}
