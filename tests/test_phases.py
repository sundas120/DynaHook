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
