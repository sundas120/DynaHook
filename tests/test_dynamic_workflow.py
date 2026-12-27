"""MobSF-style dynamic workflow (own tools, no Frida) tests."""
import importlib.util
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))
from dynahook.dynamic_workflow import (
    build_report, classify_module, exported_activities, parse_am_start,
    report_html, run_activity_tester, workflow_status)

ROOT = pathlib.Path(__file__).parent.parent


def _manifest():
    return {"package": "com.example.app",
            "activities": ["com.example.app.Main", "com.example.app.Open",
                           "com.example.app.Hidden"],
            "components": {
                "com.example.app.Main": {"kind": "activity",
                                         "exported": None,
                                         "actions": ["android.intent.action.MAIN"]},
                "com.example.app.Open": {"kind": "activity",
                                         "exported": True, "actions": []},
                "com.example.app.Hidden": {"kind": "activity",
                                           "exported": False, "actions": []}}}


def test_exported_activities_only():
    assert exported_activities(_manifest()) == [
        "com.example.app.Main", "com.example.app.Open"]


def test_parse_am_start():
    assert parse_am_start(0, "Status: ok\nComplete")["started"]
    bad = parse_am_start(0, "Error: Activity class does not exist")
    assert not bad["started"] and "Error" in bad["error"]


def test_activity_tester_with_fake_adb():
    calls = []

    def fake_adb(*args, timeout=30):
        calls.append(args)
        if "Hidden" in str(args):
            return 0, "Error: not exported"
        return 0, "Status: ok"

    result = run_activity_tester(
        "com.example.app",
        ["com.example.app.Main", "com.example.app.Hidden"], fake_adb,
        screenshot_fn=lambda act: 7, sleep_fn=lambda s: None)
    assert result["total"] == 2 and result["started"] == 1
    assert result["results"][0]["screenshot"] == 7
    assert all("am" in c for c in calls)


def test_classify_and_workflow_steps():
    assert classify_module("Cipher.getInstance") == "crypto"
    assert classify_module("user tap 10,20") == "ui"
    steps = workflow_status(device_online=True, installed=True, hello=True,
                            event_count=3)
    states = {s["key"]: s["state"] for s in steps}
    assert states["connect"] == states["instrument"] == "done"
    assert states["api_monitor"] == "done"
    assert states["activity_test"] == "pending"
    assert len(steps) == 7


def test_report_honest_limits():
    session = {"device": "Pixel 5", "android": "Android 11",
               "pkg": "owasp.sat.agoat", "pid": "123", "hello": {"pid": 123},
               "workflow_steps": workflow_status(device_online=True),
               "events": [{"ts": "10:00", "module": "instrument",
                           "source": "agent-hook", "detail": "hello"}],
               "activity_test": {"results": [
                   {"activity": "a.Main", "started": True, "error": ""}]},
               "screenshots": []}
    report = build_report(session)
    assert report["evidence_level"] == "L1"
    assert any("no Frida parity" in x for x in report["honest_limits"])
    html = report_html(report)
    assert "Activity Tester" in html and "agent-hook" in html
    json.dumps(report)  # serializable


def _server():
    spec = importlib.util.spec_from_file_location(
        "device_session_server", ROOT / "scripts/device_session_server.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_server_workflow_surface():
    srv = _server()
    page = srv.PAGE
    for needle in ("Activity Tester", "API Monitor", "Screenshots gallery",
                   "Export Report HTML", "MobSF-style, apne tools (no Frida)",
                   "evfilter"):
        assert needle in page, needle
    info = srv.session_info()
    assert len(info["workflow_steps"]) == 7
    assert "events" in info and "screenshots" in info
    ev = srv.record_event("crypto", "adb-observed", "Cipher observed")
    assert ev["source"] == "adb-observed"  # never faked as agent-hook
    assert srv.session_info()["events"][-1]["module"] == "crypto"


def test_run_all_sequence_all_auto():
    from dynahook.dynamic_workflow import run_all_sequence, summarize_events
    order = []
    callbacks = {k: (lambda k=k: order.append(k) or {"ok": True,
                 "detail": k, **({"hello": {"pid": 1}} if k == "inject" else {})})
                 for k in ("connect", "install", "inject", "activity_test",
                           "explore", "api_monitor", "screenshot", "report")}
    seen = []
    summary = run_all_sequence(callbacks, on_step=lambda s: seen.append(
        [r["state"] for r in s]))
    assert order == ["connect", "install", "inject", "activity_test",
                     "explore", "api_monitor", "screenshot", "report"]
    assert summary["done"] == 8 and summary["evidence_level"] == "L1"
    assert summary["amasa_index"] is None  # N/A, never zero
    assert any("running" in states for states in seen)  # live ticks
    ev = summarize_events([{"module": "instrument", "source": "agent-hook"},
                           {"module": "ui", "source": "user"}])
    assert ev["by_source"] == {"agent-hook": 1, "user": 1}


def test_run_all_critical_failure_skips_rest_and_stop():
    from dynahook.dynamic_workflow import run_all_sequence
    summary = run_all_sequence({
        "connect": lambda: {"ok": False, "detail": "offline"}})
    states = {r["key"]: r["state"] for r in summary["steps"]}
    assert states["connect"] == "failed"
    assert states["install"] == states["report"] == "skipped"
    assert summary["evidence_level"] == "L0"
    stopped = run_all_sequence(
        {"connect": lambda: {"ok": True}},
        should_stop=lambda: True)
    assert stopped["stopped"] and stopped["done"] == 0


def test_server_run_all_surface_and_manual_takeover():
    srv = _server()
    for needle in ("Run All Tests", "/run-all", "runAllStop",
                   "Resume Auto", "manual tap/key karoge to auto"):
        assert needle in srv.PAGE, needle
    info = srv.session_info()
    assert info["run_all"]["running"] is False
    # manual takeover pauses a running Run All (no device needed)
    srv._state["run_all"] = {"running": True, "paused": False,
                             "steps": [], "summary": None}
    srv._run_all_stop.clear(); srv._run_all_pause.clear()
    srv._manual_takeover("tap")
    assert srv._state["run_all"]["paused"] is True
    assert srv._run_all_pause.is_set()
    assert srv.session_info()["events"][-1]["source"] == "user"
    assert srv.do_run_all_resume()["ok"]
    assert srv._state["run_all"]["paused"] is False
    srv._state["run_all"]["running"] = False


def test_screenshot_explanation_deterministic():
    from dynahook.dynamic_workflow import (explain_screenshot,
                                           parse_current_activity,
                                           parse_ui_dump)
    xml = ('<hierarchy>'
           '<node class="android.widget.TextView" text="Login"/>'
           '<node class="android.widget.EditText" text="Password"/>'
           '<node class="android.widget.Button" text="Sign in" '
           'clickable="true"/></hierarchy>')
    ui = parse_ui_dump(xml)
    assert ui["texts"] == ["Login"] and ui["buttons"] == ["Sign in"]
    assert ui["inputs"] == ["Password"]
    ex = explain_screenshot(
        label="activity: LoginActivity", step="activity-tester",
        activity="owasp.sat.agoat/.LoginActivity", pkg="owasp.sat.agoat",
        ts="13:10:00", ui=ui, evidence_level="L1")
    assert "Activity Tester" in ex["caption"]
    assert "LoginActivity" in ex["caption"] and '"Sign in"' in ex["caption"]
    assert "Evidence level L1" in ex["caption"]
    assert ex["related_rule_hints"] == ["AUTH"]
    assert "confirmed finding nahi" in ex["caption"]
    assert ex["next_checks"] and "no LLM/ML" in ex["explained_by"]
    # no UI dump -> honest, still explained
    ex2 = explain_screenshot(label="manual", step="manual")
    assert "UI elements dump se nahi mile" in ex2["caption"]
    assert parse_current_activity(
        "mCurrentFocus=Window{abc u0 com.x/com.x.MainActivity}"
    ) == "com.x/com.x.MainActivity"
    assert parse_ui_dump("garbage")["elements"] == 0


def test_report_includes_screenshot_explanations():
    from dynahook.dynamic_workflow import explain_screenshot
    ex = explain_screenshot(label="run-all final", step="run-all",
                            activity="com.x/.Main", pkg="com.x",
                            ts="13:11:00", evidence_level="L0")
    session = {"device": "Pixel 5", "android": "Android 11",
               "pkg": "com.x", "pid": "", "hello": None,
               "workflow_steps": [], "events": [],
               "activity_test": None,
               "screenshots": [{"id": 1, "label": "run-all final",
                                "ts": "13:11:00", "url": "/screenshot/1.png",
                                "explanation": ex}]}
    report = build_report(session)
    assert report["screenshots"][0]["explanation"]["caption"] == ex["caption"]
    page = report_html(report)
    assert "Screenshots — auto explanation" in page
    assert ex["caption"] in page and "/screenshot/1.png" in page


def test_rule_match_only_strong_signals_and_redaction():
    from dynahook.dynamic_workflow import match_event_to_rules
    hits = match_event_to_rules(
        {"detail": "Cipher.getInstance DES/ECB/PKCS5Padding",
         "source": "agent-hook", "module": "crypto"})
    assert [h["rule_id"] for h in hits] == ["AM-002", "AM-003"]
    assert hits[0]["status"] == "runtime-observed"
    # generic / ui / screenshot events never match (no self-retrigger)
    assert match_event_to_rules(
        {"detail": "Cipher.getInstance AES/GCM", "module": "crypto"}) == []
    assert match_event_to_rules(
        {"detail": "user tap 10,20", "module": "ui"}) == []
    assert match_event_to_rules(
        {"detail": "screenshot 3 [rule-match]: AM-003 ECB",
         "module": "ui"}) == []
    # cleartext + token in URL, secret value redacted
    hits = match_event_to_rules(
        {"detail": "GET http://x.test/?token=supersecret123",
         "source": "adb-observed", "module": "network"})
    ids = [h["rule_id"] for h in hits]
    assert "AM-019" in ids and "AM-028" in ids
    assert "supersecret123" not in hits[0]["matched_detail"]
    assert "candidate" in hits[0]["status"]  # not confirmed vuln
    # explicit rule id + evidence rise supplied by event
    hits = match_event_to_rules(
        {"detail": "AM-065 observed", "module": "webview",
         "evidence_level": "L3"})
    assert hits[0]["rule_id"] == "AM-065"
    assert hits[0]["evidence_level"] == "L3"


def test_rule_match_cooldown_gate():
    from dynahook.dynamic_workflow import RuleMatchScreenshotGate
    gate = RuleMatchScreenshotGate(cooldown_seconds=60)
    assert gate.check_and_mark("AM-003", "com.x/.Main", now=1000)
    assert not gate.check_and_mark("AM-003", "com.x/.Main", now=1030)
    assert gate.check_and_mark("AM-003", "com.x/.Other", now=1030)
    assert gate.check_and_mark("AM-002", "com.x/.Main", now=1030)
    assert gate.check_and_mark("AM-003", "com.x/.Main", now=1061)


def test_server_rule_match_screenshot_attached_to_finding(monkeypatch=None):
    srv = _server()
    # fake frame + ui so no device needed
    srv.get_frame = lambda: {"png": b"\x89PNG\r\n\x1a\nfake",
                             "data": b"\x89PNG\r\n\x1a\nfake",
                             "format": "png"}
    srv._ui_snapshot = lambda: ("com.x/com.x.LoginActivity",
                                {"texts": ["Login"], "buttons": [],
                                 "inputs": [], "elements": 1})
    srv._state.update(findings=[], finding_seq=0, screenshots=[],
                      shot_data={}, shot_seq=0, events=[], hello=None,
                      evidence_level="L0")
    # non-matching event: no finding, no screenshot
    srv.record_event("ui", "user", "tap 10,20")
    assert srv._state["findings"] == [] and srv._state["screenshots"] == []
    # rule match -> finding + screenshot attached, sync for determinism
    ev = {"ts": "13:20:00", "module": "crypto", "source": "agent-hook",
          "detail": "Cipher.getInstance DES/ECB",
          "activity": "com.x/com.x.LoginActivity"}
    created = srv.maybe_capture_rule_match(ev, sync=True)
    assert [f["rule_id"] for f in created] == ["AM-002", "AM-003"]
    shots = [s for s in srv._state["screenshots"]
             if s["kind"] == "rule-match"]
    assert len(shots) == 2
    for f in created:
        assert f["screenshot_id"] is not None
        shot = next(s for s in shots if s["id"] == f["screenshot_id"])
        assert shot["rule_id"] == f["rule_id"]
        assert "Rule match howa" in shot["explanation"]["caption"]
        assert f["rule_id"] in shot["explanation"]["caption"]
    # duplicate same rule+activity within cooldown: finding recorded,
    # but NO new screenshot
    again = srv.maybe_capture_rule_match(ev, sync=True)
    assert all(f["screenshot_id"] is None for f in again)
    assert all("cooldown" in f["screenshot_note"] for f in again)
    assert len([s for s in srv._state["screenshots"]
                if s["kind"] == "rule-match"]) == 2
    # activity tester screenshot stays separate + labelled
    r = srv.take_screenshot("activity: Main", step="activity-tester",
                            activity="com.x/.Main")
    assert r["screenshot"]["kind"] == "activity-tester"
    info = srv.session_info()
    assert len(info["rule_match_screenshots"]) == 2
    assert info["findings"] and info["findings"][0]["rule_id"] == "AM-002"
    for needle in ("Rule-match screenshots", "galfilter",
                   "sirf tab liya jata hai jab vulnerability/rule"):
        assert needle in srv.PAGE, needle


def test_report_findings_with_rule_match_screenshot():
    session = {"device": "Pixel 5", "android": "Android 11",
               "pkg": "com.x", "pid": "1", "hello": {"pid": 1},
               "workflow_steps": [], "events": [],
               "activity_test": None,
               "findings": [{"id": 1, "rule_id": "AM-003",
                             "title": "ECB mode for sensitive data",
                             "category": "Cryptography",
                             "evidence_level": "L2",
                             "source": "agent-hook",
                             "status": "runtime-observed",
                             "matched_detail": "Cipher DES/ECB",
                             "ts": "13:20:00",
                             "activity": "com.x/.Login",
                             "screenshot_id": 9,
                             "screenshot_url": "/screenshot/9.png"}],
               "screenshots": [
                   {"id": 9, "label": "rule-match AM-003",
                    "kind": "rule-match", "rule_id": "AM-003",
                    "step": "rule-match", "ts": "13:20:00",
                    "url": "/screenshot/9.png",
                    "explanation": {"caption": "Rule match howa: AM-003",
                                    "activity": "com.x/.Login",
                                    "step": "rule-match",
                                    "evidence_level": "L2",
                                    "next_checks": ["check"]}},
                   {"id": 10, "label": "activity: Main",
                    "kind": "activity-tester",
                    "step": "activity-tester", "ts": "13:21:00",
                    "url": "/screenshot/10.png",
                    "explanation": {"caption": "Activity Tester",
                                    "activity": "com.x/.Main",
                                    "step": "activity-tester",
                                    "evidence_level": "L1",
                                    "next_checks": []}}]}
    report = build_report(session)
    assert report["findings"][0]["screenshot_id"] == 9
    assert [s["id"] for s in report["rule_match_screenshots"]] == [9]
    assert [s["id"] for s in
            report["activity_tester_screenshots"]] == [10]
    page = report_html(report)
    assert "Findings — rule-match screenshot evidence" in page
    assert "AM-003" in page and "/screenshot/9.png" in page
    assert "[activity-tester]" in page and "[rule-match]" in page
    json.dumps(report)


def test_report_html_embeds_screenshots_standalone():
    png = b"\x89PNG\r\n\x1a\nfake-png"
    report = build_report({
        "pkg": "x.y", "hello": True,
        "screenshots": [{"id": 7, "kind": "rule-match", "label": "AM-003",
                         "step": "rule-match", "url": "/screenshot/7.png",
                         "explanation": {"caption": "Rule match howa"}}],
        "findings": [{"rule_id": "AM-003", "title": "ECB",
                      "screenshot_id": 7}]})
    page = report_html(report, {7: png})
    assert "data:image/png;base64," in page
    assert "/screenshot/7.png" not in page  # works offline / sent on
