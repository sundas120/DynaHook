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
