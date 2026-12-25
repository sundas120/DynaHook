import json, pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from dynahook.collector import Decoder, encode, validate_hello
from dynahook.coverage import coverage
from dynahook.events import Event
from dynahook.evidence import evaluate
from dynahook.findings import Finding
from dynahook.guard import classify
from dynahook.hookspec import load_specs, parse_spec
from dynahook.trigger import plan_for

def ev(seq, api, args=None, sensitive=False, stack=None, ret=None):
    return Event(session_id="s", seq=seq, module="crypto", api=api,
                 args=args or {}, sensitive=sensitive, stack=stack or [], ret=ret)

def test_event_truncation_and_validation():
    e = ev(1, "Cipher.doFinal", {"data": "x" * 2000})
    d = e.to_dict(); assert d["truncated"] and "sha256:" in d["args"]["data"]
    try:
        Event.from_dict({"session_id":"s","seq":1,"module":"m","api":"a","bogus":1})
        assert False
    except ValueError: pass

def test_protocol_roundtrip():
    dec = Decoder()
    msgs = dec.feed(encode({"type":"hello","agent_version":"0.1","abi":"x86_64","self_tests":{}}))
    assert validate_hello(msgs[0])["abi"] == "x86_64"

def test_evidence_levels():
    f = Finding(id="F1", type="weak_crypto", string_values=["DES"])
    assert evaluate(f, [])[0] == 0
    assert evaluate(f, [ev(1,"Cipher.getInstance",{"alg":"DES/ECB"})])[0] == 1
    assert evaluate(f, [ev(1,"Cipher.getInstance",{"alg":"DES"}),
                        ev(2,"Cipher.doFinal",{})])[0] == 2
    f2 = Finding(id="F2", type="ssl_validation_disabled")
    assert evaluate(f2, [ev(1,"trust_probe",{},ret="accepted")])[0] == 3

def test_trigger_plans_benign():
    f = Finding(id="F3", type="exported_component", component_name=".Main")
    plan = plan_for(f, "com.example", {"components":{".Main":{"kind":"activity"}}})
    assert plan == [["shell","am","start","-n","com.example/.Main"]]

def test_guard_and_coverage():
    g = classify(30, 2, "su binary check failed", [])
    assert g == {"analysis_status":"blocked","reason":"root_detected"}
    c = coverage({"activities":["A","B"]},
                 [ev(1,"Activity.onCreate",{"activity":"A"})],
                 [{"evidence_level":"L2"},{"evidence_level":"L0"}])
    assert c["activity_coverage_pct"] == 50.0 and c["findings_reached_pct"] == 50.0

def test_hookspecs_load():
    specs = load_specs(pathlib.Path(__file__).parent.parent / "hooks")
    assert len(specs) >= 7
    assert all(s["hooks"] for s in specs)
