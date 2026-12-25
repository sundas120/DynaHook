import json, pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from dynahook.bench.harness import parse_expected, score
from dynahook.collector.session import Collector
from dynahook.coverage.visibility import visibility_map
from dynahook.device.inject import early_injection_plan, env_control, late_attach_plan
from dynahook.evidence import evaluate
from dynahook.evidence.stability import merge_runs
from dynahook.events import Event
from dynahook.findings import Finding
from dynahook.guard.mitigation import ladder, random_name
from dynahook.hookspec import load_specs
from dynahook.hookspec.compiler import compile_specs, decompile
from dynahook.ingest import ingest_event
from dynahook.store import Store
from dynahook.trigger.explorer import Explorer, input_for, parse_scenario, parse_ui_dump
from dynahook.web import render_dashboard

def ev(seq, api, args=None, module="network", sensitive=False, ret=None):
    return Event(session_id="s", seq=seq, module=module, api=api,
                 args=args or {}, sensitive=sensitive, ret=ret)

def test_injection_plans():
    p = early_injection_plan("com.example", "libdynahook.so", ".Main")
    cmds = [" ".join(c) for c in p["commands"]]
    assert any("wrap.com.example" in c for c in cmds)
    assert "LD_PRELOAD" in p["wrap_script"]
    late = late_attach_plan(123, "a.so", "inj")
    assert late["commands"][-1][-2:] == ["123", "/data/local/tmp/libdynahook.so"]

def test_env_control():
    assert env_control("airplane_on")[-1] == "enable"
    try:
        env_control("nope"); assert False
    except ValueError: pass

def test_collector_rate_limit_and_flows():
    c = Collector("s1", rate_per_sec=3)
    c.handle({"type":"hello","agent_version":"0.1","abi":"x86_64","self_tests":{}})
    batch = {"type":"event_batch","events":[
        {"seq":i,"module":"network","api":"SSL_write",
         "args":{"host":"api.example.com","direction":"out","bytes":10,"data":"GET /"}}
        for i in range(10)]}
    ack = c.handle(batch)
    assert ack["accepted"] == 3 and c.dropped["SSL_write"] == 7
    flows = c.flows()
    assert flows[0]["dest"] == "api.example.com" and flows[0]["bytes_out"] == 30

def test_hookspec_compiler_roundtrip():
    specs = load_specs(pathlib.Path(__file__).parent.parent / "hooks")
    hooks = decompile(compile_specs(specs))
    assert len(hooks) >= 20
    assert any(h["name"] == "SSL_write" for h in hooks)
    assert any(h["target"] == "javax.crypto.Cipher" for h in hooks)

def test_explorer_and_scenario():
    xml = """<hierarchy><node text="Login" resource-id="com.x:id/login"
      class="android.widget.Button" clickable="true" bounds="[0,0][100,50]" package="com.x"/>
      <node text="" resource-id="com.x:id/email" class="android.widget.EditText"
      clickable="false" bounds="[0,60][100,110]" package="com.x"/></hierarchy>"""
    nodes = parse_ui_dump(xml)
    plan = Explorer().observe(nodes)
    assert any(a["action"] == "tap" for a in plan)
    assert any(a["value"] == "tester@example.com" for a in plan if a["action"]=="input")
    assert input_for({"resource_id":"id/password","text":""}) == "Test1234!"
    steps = parse_scenario("steps:\n  - action: input\n    value: ${DH_USER}\n",
                           env={"DH_USER":"secret-user"})
    assert steps[0]["value"] == "secret-user" and steps[0]["value_redacted"]

def test_evidence_more_types():
    f = Finding(id="F", type="cleartext_http")
    assert evaluate(f, [ev(1,"send",{"data":"http://x Authorization: Bearer t"})])[0] == 3
    f = Finding(id="F", type="insecure_storage")
    assert evaluate(f, [ev(1,"SharedPreferences.putString",{"k":"pw"},module="storage",sensitive=True)])[0] == 2
    assert evaluate(f, [], storage_diff={"plaintext_sensitive":True})[0] == 3
    f = Finding(id="F", type="webview_misconfig")
    assert evaluate(f, [ev(1,"WebView.loadUrl",{},module="webview"),
                        ev(2,"WebSettings.setJavaScriptEnabled",{},module="webview")])[0] == 2
    f = Finding(id="F", type="hardcoded_secret", string_values=["AKIA123"])
    assert evaluate(f, [ev(1,"SecretKeySpec",{"key":"AKIA123"},module="crypto")])[0] == 2

def test_stability_visibility_guard():
    run = [{"finding_id":"F1","evidence_level":"L2","evidence_event_ids":[1],
            "explanation":"x","trigger_status":"triggered","owasp":"M10"}]
    merged = merge_runs([run, [{**run[0], "evidence_level":"L0"}]])
    assert merged[0]["stability"] == "1/2" and merged[0]["flaky"]
    v = visibility_map("flutter", {"self_tests":{"art_layout":"pass"}})
    assert v["java"] == "full" and v["flutter_dart"] == "none"
    assert random_name().endswith(".so")
    assert ladder("root_detected")[-1].startswith("report_blocked")

def test_store_ingest_dashboard_bench(tmp_path):
    st = Store(tmp_path / "dh.db")
    e = ev(1, "SSL_write", {"host":"h"})
    st.save_session({"session_id":"s1","analysis_status":"complete"}, [e])
    assert st.sessions()[0]["session_id"] == "s1"
    assert st.events("s1")[0]["api"] == "SSL_write"
    ok = ingest_event({"session_id":"s","seq":1,"module":"network","api":"flow",
                       "source":"device_apk"})
    assert ok.source == "device_apk"
    html = render_dashboard([{"session_id":"s1","analysis_status":"complete","pkg":"com.x"}])
    assert "DynaHook" in html and "#0a1626" in html
    exp = parse_expected("App:\n  F1: L2\n")
    assert score(exp["App"], [{"finding_id":"F1","evidence_level":"L2"}])["recall"] == 1.0

def test_axml_on_real_apk_if_present():
    apk = pathlib.Path("/tmp/AndroGoat.apk")
    if not apk.exists():
        return
    from dynahook.apk.axml import manifest_info
    info = manifest_info(str(apk))
    assert info["package"] == "owasp.sat.agoat"
    assert info["activities"], info
    assert any(p.startswith("android.permission.") for p in info["permissions"])

def test_manual_state_machine_and_commands():
    from dynahook.manual import (SessionControl, State, InvalidTransition,
        tap_command, swipe_command, text_command, key_command,
        screenshot_command, dump_commands, detect_blocked)
    c = SessionControl("s1", "com.x")
    assert c.state is State.AUTO and not c.manual_allowed
    try:
        c.log_action("manual.tap", {"x": 1, "y": 2}); assert False
    except InvalidTransition:
        pass
    # Secure app blocks auto -> manual required -> user takes control
    assert detect_blocked(ui_text="Please sign in to continue") == "login_wall"
    assert detect_blocked(logcat_text="root check failed /system/bin/su") == "root_detected"
    assert detect_blocked(no_progress=True) == "no_progress"
    assert detect_blocked(ui_text="Welcome") is None
    c.blocked("login_wall")
    assert c.state is State.BLOCKED_MANUAL_REQUIRED and c.manual_allowed
    c.take_control(); assert c.state is State.MANUAL
    e = c.log_action("manual.tap", {"x": 10, "y": 20})
    assert e.source == "user" and e.module == "manual"
    # Resume auto, then auto finishes -> manual still available
    c.resume_auto(); assert c.state is State.AUTO
    c.auto_done(); assert c.state is State.AUTO_DONE_MANUAL and c.manual_allowed
    c.log_action("manual.key", {"key": "back"})
    c.end(); assert c.state is State.ENDED
    try:
        c.resume_auto(); assert False
    except InvalidTransition:
        pass
    # Command building (no device)
    assert tap_command(3, 4) == ["shell", "input", "tap", "3", "4"]
    assert swipe_command(1, 2, 3, 4)[2] == "swipe"
    assert text_command("a b")[-1] == "a%sb"
    assert key_command("back")[-1] == "KEYCODE_BACK"
    assert key_command("home")[-1] == "KEYCODE_HOME"
    assert screenshot_command() == ["exec-out", "screencap", "-p"]
    assert dump_commands()[0][1] == "uiautomator"

def test_explorer_pause_resume_blocked_callback():
    from dynahook.manual import SessionControl, State
    from dynahook.trigger.explorer import Explorer
    seen = []
    c = SessionControl("s2", "com.x")
    ex = Explorer(control=c, on_blocked=seen.append)
    nodes = [{"text": "Login", "resource_id": "id/login", "class": "Button",
              "clickable": True, "bounds": "[0,0][100,50]", "package": "com.x"}]
    assert ex.observe(nodes)
    assert ex.check_blocked(ui_text="sign in required") == "login_wall"
    assert ex.paused and seen == ["login_wall"]
    assert c.state is State.BLOCKED_MANUAL_REQUIRED
    assert ex.observe(nodes) == []          # auto yields while paused
    c.take_control(); ex.resume()
    assert not ex.paused and c.state is State.AUTO

def test_real100_catalog():
    import json, pathlib
    cat = json.loads(pathlib.Path("benchmarks/real100/catalog.json").read_text())["apks"]
    assert len(cat) == 100
    assert len({c["package"] for c in cat}) == 100
    for c in cat:
        assert c["url"].startswith("https://f-droid.org/repo/")
        assert c["size"] < 30 * 1024 * 1024
        assert c["min_sdk"] <= 30
        assert not c["nativecode"] or "x86_64" in c["nativecode"]
        assert len(c["sha256"]) == 64

def test_device_session_scaling_and_logic():
    import importlib.util, pathlib
    spec = importlib.util.spec_from_file_location(
        "device_session_server",
        pathlib.Path(__file__).parent.parent / "scripts" / "device_session_server.py")
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    assert m.parse_wm_size("Physical size: 1080x2340") == (1080, 2340)
    assert m.parse_wm_size("garbage") is None
    assert m.scale_tap(0.5, 0.5, 1080, 2340) == (539, 1169)
    assert m.scale_tap(0, 0, 1080, 2340) == (0, 0)
    assert m.scale_tap(1.5, -1, 1080, 2340) == (1079, 0)  # clamped
    assert m.do_key("nope")["ok"] is False
    assert m.do_swipe("diagonal")["ok"] is False
    assert "Pixel 5" in m.PAGE and "temporary" in m.PAGE

def test_risk_same_formula_as_amasa_static():
    # Expected values computed with AMASA static formulas/constants:
    # NETWORK base .55, CRITICAL sev_w 1.0, confidence L3=.98
    import math
    from dynahook.risk import finding_risk, compute_risk
    r = finding_risk("F1", category="NETWORK", severity="CRITICAL",
                     finding_type="ssl_validation_disabled",
                     evidence_level="L3")
    cvss = round(9.3 + (0.55 - 0.4) * 1.2, 1)
    epss = round(1 / (1 + math.exp(-(-2.6 + 2.4 + 1.8 * 0.55 + 0.9 * 0.98))), 4)
    lev = round(1 - (1 - epss) ** 3, 4)
    dread_avg = round((10.0 + round(3 + 6 * 0.98, 1) + round(2 + 8 * 0.55, 1)
                       + 9.0 + round(4 + 5 * 0.55, 1)) / 5, 2)
    composite = round(100 * (0.35 * cvss / 10 + 0.25 * epss + 0.15 * lev
                             + 0.15 * dread_avg / 10 + 0.10 * 1.0), 1)
    assert (r["cvss_score"], r["epss_estimate"], r["lev_estimate"]) == (cvss, epss, lev)
    assert r["dread"]["average"] == dread_avg
    assert r["composite_risk"] == composite == 91.6
    assert r["ssvc"]["action"] == "Act"
    # Evidence raises score: L3 > L2 > L1 > L0
    scores = [finding_risk("F1", category="NETWORK", severity="CRITICAL",
                           finding_type="ssl_validation_disabled",
                           evidence_level=lv)["composite_risk"]
              for lv in ("L0", "L1", "L2", "L3")]
    assert scores == sorted(scores) and scores[-1] > scores[0]
    # SSVC exploitation upgrade by observed evidence (low EPSS case)
    low0 = finding_risk("F2", category="RESILIENCE", severity="INFO",
                        finding_type="other", evidence_level="L0")
    low3 = finding_risk("F2", category="RESILIENCE", severity="INFO",
                        finding_type="other", evidence_level="L3")
    low2 = finding_risk("F2", category="RESILIENCE", severity="INFO",
                        finding_type="other", evidence_level="L2")
    assert low0["ssvc"]["exploitation"] == "none"
    assert low2["ssvc"]["exploitation"] in ("poc", "active")
    assert low3["ssvc"]["exploitation"] == "active"
    # Type defaults when severity/category missing + session summary
    dyn = [{"finding_id": "A", "evidence_level": "L3",
            "type": "ssl_validation_disabled"},
           {"finding_id": "B", "evidence_level": "L0",
            "type": "sensitive_logging"}]
    s = compute_risk(dyn)
    assert dyn[0]["risk"]["category"] == "NETWORK"
    assert dyn[0]["risk"]["severity"] == "CRITICAL"
    assert s["findings_scored"] == 2
    assert s["session_risk_score"] == s["job_risk_score"]
    assert s["session_risk_score"] == round(
        0.6 * s["max_composite_risk"] + 0.4 * s["mean_composite_risk"], 1)
    assert sum(s["ssvc_actions"].values()) == 2
    from dynahook.core import compute_risk as core_risk
    assert core_risk is compute_risk
