"""Parameterized grid expansion toward 10,000 combined AMASA+DynaHook cases.

Honesty note: each parametrized case is an individual pytest test case
(that is how the count is reached), and every case asserts real behaviour
(catalog fields vs the raw JSON, exact scoring formulas recomputed here,
evidence-level rules, hookspec compile/decompile round-trips, trigger
plans, exhaustive manual state-machine sequences, correlation classes).
No ``assert True`` filler.

Note: this file inserts the repo root on sys.path like test_dynahook.py /
test_phases.py do; test_dual_catalog_v2.py does not, so running the full
suite without PYTHONPATH=. previously failed at collection. Because this
file sorts first, the full suite now collects either way.
"""
from __future__ import annotations

import itertools
import json
import math
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

import pytest

from dynahook.correlation import correlate
from dynahook.coverage.visibility import visibility_map
from dynahook.dual_catalog import (all_rules, get_rule, normalize_rule_id)
from dynahook.events import Event
from dynahook.evidence import evaluate
from dynahook.findings import Finding
from dynahook.guard import SIGNALS, classify
from dynahook.hookspec import parse_spec
from dynahook.hookspec.compiler import compile_specs, decompile
from dynahook.manual import (LOGIN_WALL_NEEDLES, InvalidTransition,
                             SessionControl, State, detect_blocked,
                             key_command, swipe_command, tap_command,
                             text_command)
from dynahook.risk import amasa_index, finding_risk
from dynahook.trigger import plan_for
from dynahook.trigger.explorer import input_for, state_hash
from dynahook.trigger.explorer import tap_command as ui_tap_command

RULES = all_rules()
RAW = {r["id"]: r for r in json.loads(
    (pathlib.Path(__file__).resolve().parent.parent / "dynahook" / "data"
     / "dual_catalog_v2.json").read_text(encoding="utf-8"))["rules"]}
FIELDS = ("id", "title", "cwe", "priority", "capabilities", "category",
          "static_evidence", "dynamic_validation", "fp_guard_remediation")


def ev(seq, api, args=None, sensitive=False, ret=None, stack=None):
    return Event(session_id="grid", seq=seq, module="grid", api=api,
                 args=args or {}, sensitive=sensitive, ret=ret,
                 stack=stack or [])


# ------------------------------------------------------- dual rule x field
@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize("rule", RULES, ids=lambda r: r["id"])
def test_dual_rule_field_matches_raw_json(rule, field):
    assert rule[field] == RAW[rule["id"]][field]
    if field == "id":
        assert re.fullmatch(r"AM-\d{3}", rule[field])
        assert 1 <= int(rule[field][3:]) <= 110
    elif field == "cwe":
        assert re.fullmatch(r"CWE-\d+", rule[field])
    elif field == "priority":
        assert rule[field] in ("P1", "P2", "P3")
    elif field == "capabilities":
        assert rule[field] and set(rule[field]) <= {"H", "A", "N", "F", "V", "X"}
        assert len(set(rule[field])) == len(rule[field])
    else:
        assert isinstance(rule[field], str) and len(rule[field].strip()) >= 3
    assert set(rule) >= set(FIELDS)


# ---------------------------------------------- normalize / get_rule variants
def _id_forms(rule):
    n = int(rule["id"][3:])
    return [n, rule["id"], f"am{n}", f"AM{n:03d}", f"  am-{n:03d}  "]


@pytest.mark.parametrize("form_index", range(5))
@pytest.mark.parametrize("rule", RULES, ids=lambda r: r["id"])
def test_normalize_and_get_rule_forms(rule, form_index):
    form = _id_forms(rule)[form_index]
    assert normalize_rule_id(form) == rule["id"]
    found = get_rule(form)
    assert found is not None and found["id"] == rule["id"]
    assert found["priority"] == rule["priority"]
    assert found["category"] == rule["category"]


def test_normalize_v1_id_not_invented_mapping():
    assert normalize_rule_id("AMASA-CRYPTO-001") == "AMASA-CRYPTO-001"
    assert get_rule("AM-999") is None


# ------------------------------------------------------------ AMASA Index grid
@pytest.mark.parametrize("b", [i / 20 for i in range(21)],
                         ids=lambda b: f"B{b:.2f}")
@pytest.mark.parametrize("cvss", [i / 2 for i in range(21)],
                         ids=lambda c: f"cvss{c:.1f}")
def test_amasa_index_exact_formula_and_bounds(cvss, b):
    value = amasa_index(cvss, b)
    assert value == round(70 * (cvss / 10) + 30 * b, 1)
    assert 0.0 <= value <= 100.0
    if cvss < 10:
        assert amasa_index(cvss + 0.5, b) >= value
    if b < 1:
        assert amasa_index(cvss, round(b + 0.05, 2)) >= value


@pytest.mark.parametrize("cvss,b", [(None, 0.5), (5.0, None), ("unknown", 0.5),
                                    (5.0, "N/A"), (11, 0.5), (5.0, 1.5),
                                    (-1, 0.5), ("junk", 0.5)])
def test_amasa_index_unknown_or_out_of_range_is_na(cvss, b):
    assert amasa_index(cvss, b) is None  # N/A, never clamped/fabricated


# ------------------------------------------- finding risk type x sev x level
TYPE_DEFAULTS = {
    "weak_crypto": ("CRYPTO", "HIGH"), "hardcoded_secret": ("CRYPTO", "HIGH"),
    "cleartext_http": ("NETWORK", "HIGH"),
    "insecure_storage": ("STORAGE", "MEDIUM"),
    "exported_component": ("PLATFORM", "MEDIUM"),
    "webview_misconfig": ("PLATFORM", "MEDIUM"),
    "ssl_validation_disabled": ("NETWORK", "CRITICAL"),
    "sensitive_logging": ("PRIVACY", "MEDIUM"), "other": ("CODE", "MEDIUM"),
}
CATEGORY_BASE = {"NETWORK": 0.55, "AUTH": 0.50, "CODE": 0.48, "PLATFORM": 0.45,
                 "CRYPTO": 0.38, "STORAGE": 0.34, "PRIVACY": 0.30,
                 "RESILIENCE": 0.26}
SEVERITY_WEIGHT = {"CRITICAL": 1.0, "HIGH": 0.8, "MEDIUM": 0.55, "LOW": 0.3,
                   "INFO": 0.12}
CVSS_ANCHOR = {"CRITICAL": 9.3, "HIGH": 7.8, "MEDIUM": 5.6, "LOW": 3.1,
               "INFO": 0.5}
BUSINESS_BASE = {"AUTH": 0.85, "NETWORK": 0.80, "STORAGE": 0.75,
                 "CRYPTO": 0.75, "CODE": 0.70, "PLATFORM": 0.65,
                 "PRIVACY": 0.70, "RESILIENCE": 0.45}
BUSINESS_ADJ = {"CRITICAL": 0.10, "HIGH": 0.05, "MEDIUM": 0.0, "LOW": -0.10,
                "INFO": -0.20}
EVIDENCE_CONFIDENCE = {"L0": 0.40, "L1": 0.65, "L2": 0.85, "L3": 0.98}


@pytest.mark.parametrize("level", ["L0", "L1", "L2", "L3"])
@pytest.mark.parametrize("severity", list(SEVERITY_WEIGHT))
@pytest.mark.parametrize("ftype", list(TYPE_DEFAULTS))
def test_finding_risk_exact_formulas(ftype, severity, level):
    r = finding_risk("AM-001", severity=severity, finding_type=ftype,
                     evidence_level=level)
    category = TYPE_DEFAULTS[ftype][0]
    assert r["category"] == category and r["severity"] == severity
    confidence = EVIDENCE_CONFIDENCE[level]
    assert r["confidence"] == confidence and r["evidence_level"] == level
    sev_w, base = SEVERITY_WEIGHT[severity], CATEGORY_BASE[category]
    cvss = round(max(0.0, min(10.0, CVSS_ANCHOR[severity]
                              + (base - 0.4) * 1.2)), 1)
    assert r["cvss_score"] == cvss
    z = -2.6 + 2.4 * sev_w + 1.8 * base + 0.9 * confidence
    epss = round(1 / (1 + math.exp(-z)), 4)
    lev = round(1 - (1 - epss) ** (1 + 2 * sev_w), 4)
    assert r["epss_estimate"] == epss and 0.0 < epss < 1.0
    assert r["lev_estimate"] == lev and lev >= epss
    dread = {"damage": round(2 + 8 * sev_w, 1),
             "reproducibility": round(3 + 6 * confidence, 1),
             "exploitability": round(2 + 8 * base, 1),
             "affected_users": round(3 + 6 * sev_w, 1),
             "discoverability": round(4 + 5 * base, 1)}
    dread["average"] = round(sum(dread.values()) / 5, 2)
    assert r["dread"] == dread
    exploitation = "active" if epss >= 0.5 else "poc" if epss >= 0.2 else "none"
    if level == "L3":
        exploitation = "active"  # observed exploitation beats the estimate
    elif level == "L2" and exploitation == "none":
        exploitation = "poc"
    exposure = "open" if category in ("NETWORK", "AUTH", "PRIVACY") \
        else "controlled"
    impact = "total" if severity in ("CRITICAL", "HIGH") else "partial"
    if exploitation == "active" and impact == "total":
        action = "Act"
    elif exploitation in ("active", "poc") and exposure == "open":
        action = "Act" if impact == "total" else "Attend"
    elif exploitation == "poc" or (exposure == "open" and impact == "total"):
        action = "Attend"
    else:
        action = "Track"
    assert r["ssvc"] == {"exploitation": exploitation, "exposure": exposure,
                         "automatable": "yes" if base >= 0.45 else "no",
                         "technical_impact": impact, "action": action}
    composite = round(100 * max(0.0, min(1.0,
                      0.35 * (cvss / 10) + 0.25 * epss + 0.15 * lev
                      + 0.15 * (dread["average"] / 10)
                      + 0.10 * {"Act": 1.0, "Attend": 0.6,
                                "Track": 0.25}[action])), 1)
    assert r["composite_risk"] == composite and 0.0 <= composite <= 100.0
    b = round(max(0.05, min(1.0, BUSINESS_BASE[category]
                            + BUSINESS_ADJ[severity])), 2)
    assert r["business_criticality"] == b
    assert r["amasa_index"] == round(70 * (cvss / 10) + 30 * b, 1)
    assert r["epss_official"] is None and r["lev_official"] is None
    assert r["kev"] is None and r["cve_id"] is None


# ------------------------------------------------------- evidence L0-L3 rules
def _evidence_cases():
    cases = []  # (id, finding, events, trigger_status, storage_diff, level)
    # weak_crypto: Cipher.getInstance (L1) + doFinal (L2)
    for algo in ("DES", "RC4", "MD5", "SHA-1", "ECB"):
        for cipher in (True, False):
            for dofinal in (True, False):
                events = []
                if cipher:
                    events.append(ev(1, "Cipher.getInstance",
                                     {"algorithm": algo}))
                if dofinal:
                    events.append(ev(2, "Cipher.doFinal", {"data": "x"}))
                cases.append((f"crypto-{algo}-{cipher}-{dofinal}",
                              Finding(id="F", type="weak_crypto",
                                      string_values=[algo]),
                              events, "not_triggered", None,
                              2 if cipher and dofinal else 1 if cipher else 0))
    # hardcoded_secret: used as key/header/sent (L2) vs merely passed (L1)
    secret = "s3cr3t-value-123"
    for api in ("SecretKeySpec.<init>", "Authorization", "SSL_write",
                "Socket.send", "Header.add", "String.valueOf", "Log.d"):
        for present in (True, False):
            events = [ev(1, api, {"value": secret if present else "other"})]
            strong = api in ("SecretKeySpec.<init>", "Authorization",
                             "SSL_write", "Socket.send", "Header.add")
            cases.append((f"secret-{api}-{present}",
                          Finding(id="F", type="hardcoded_secret",
                                  string_values=[secret]),
                          events, "not_triggered", None,
                          2 if present and strong else 1 if present else 0))
    # cleartext_http: creds in plain flow L3, plain L2, flow only L1
    for api in ("Socket.connect", "Socket.send", "SSL_write",
                "HttpURLConnection.connect"):
        for url in ("http://example.com/a", "https://example.com/a"):
            for cred in ("authorization", "token", "password", "cookie", ""):
                args = {"url": url + ("?" + cred + "=x" if cred else "")}
                level = 3 if url.startswith("http://") and cred else \
                    2 if url.startswith("http://") else 1
                cases.append((f"http-{api}-{url[:5]}-{cred or 'nocred'}",
                              Finding(id="F", type="cleartext_http"),
                              [ev(1, api, args)], "not_triggered", None, level))
    cases.append(("http-noflow", Finding(id="F", type="cleartext_http"),
                  [ev(1, "Log.d", {"m": "hi"})], "not_triggered", None, 0))
    # insecure_storage: plaintext diff L3, sensitive write L2, write L1
    for api in ("SharedPreferences.Editor.putString", "SQLiteDatabase.insert",
                "FileOutputStream.write", "Context.openFileOutput",
                "SQLiteDatabase.execSQL", "ContentResolver.insert"):
        for sensitive in (True, False):
            for diff in ({"plaintext_sensitive": True},
                         {"plaintext_sensitive": False}, None):
                level = 3 if diff and diff["plaintext_sensitive"] else \
                    2 if sensitive else 1
                cases.append((f"storage-{api}-{sensitive}-{bool(diff and diff['plaintext_sensitive'])}",
                              Finding(id="F", type="insecure_storage"),
                              [ev(1, api, {"v": "x"}, sensitive=sensitive)],
                              "not_triggered", diff, level))
    # exported_component: triggered+extras L2, triggered L1, else L0
    for trigger in ("triggered", "not_triggered", "failed"):
        for api in ("Intent.getStringExtra", "Intent.getExtras", "Log.d"):
            level = 2 if trigger == "triggered" and "Log" not in api else \
                1 if trigger == "triggered" else 0
            cases.append((f"exported-{trigger}-{api}",
                          Finding(id="F", type="exported_component"),
                          [ev(1, api, {})], trigger, None, level))
    # ssl_validation_disabled: accepted probe L3, permissive seen L1
    for probe_ret in ("accepted", "rejected", None):
        for seen_api in ("TrustManager.checkServerTrusted",
                         "HostnameVerifier.verify", "CertificatePinner.check",
                         "Log.d"):
            events = [ev(1, seen_api, {})]
            if probe_ret is not None:
                events.append(ev(2, "trust_probe", {}, ret=probe_ret))
            level = 3 if probe_ret == "accepted" else \
                1 if "Log" not in seen_api else 0
            cases.append((f"ssl-{probe_ret}-{seen_api}",
                          Finding(id="F", type="ssl_validation_disabled"),
                          events, "not_triggered", None, level))
    # webview_misconfig: setting+load L2, setting L1, load alone L0
    for setting in ("WebView.setJavaScriptEnabled",
                    "WebView.addJavascriptInterface",
                    "WebView.setAllowFileAccess",
                    "WebView.setAllowUniversalAccessFromFileURLs"):
        for load in (True, False):
            events = [ev(1, setting, {})]
            if load:
                events.append(ev(2, "WebView.loadUrl", {"url": "https://x"}))
            cases.append((f"webview-{setting}-{load}",
                          Finding(id="F", type="webview_misconfig"),
                          events, "not_triggered", None, 2 if load else 1))
    cases.append(("webview-load-only", Finding(id="F", type="webview_misconfig"),
                  [ev(1, "WebView.loadUrl", {"url": "https://x"})],
                  "not_triggered", None, 0))
    # sensitive_logging: sensitive Log.* L2, otherwise L0
    for api in ("Log.d", "Log.i", "Log.e", "Log.w", "System.out.println"):
        for sensitive in (True, False):
            level = 2 if api.startswith("Log.") and sensitive else 0
            cases.append((f"logging-{api}-{sensitive}",
                          Finding(id="F", type="sensitive_logging"),
                          [ev(1, api, {"m": "x"}, sensitive=sensitive)],
                          "not_triggered", None, level))
    # other: class in stack caps at L1
    for class_name in ("com.example.A", "com.example.B", ""):
        for stack in (["com.example.A.run"], ["com.example.C.run"], []):
            level = 1 if class_name and any(class_name in f for f in stack) \
                else 0
            cases.append((f"other-{class_name or 'none'}-{len(stack)}-{stack[:1]}",
                          Finding(id="F", type="other", class_name=class_name),
                          [ev(1, "Some.api", {}, stack=stack)],
                          "not_triggered", None, level))
    return cases


_EVIDENCE_CASES = _evidence_cases()


@pytest.mark.parametrize(
    "case", _EVIDENCE_CASES, ids=lambda c: c[0])
def test_evidence_level_rules(case):
    _cid, finding, events, trigger, diff, expected = case
    level, event_ids, explanation = evaluate(finding, events, trigger, diff)
    assert level == expected
    assert 0 <= level <= 3
    assert explanation and isinstance(explanation, str)
    if expected == 0:
        assert event_ids == []
        assert "Static only" in explanation
    elif not (finding.type == "exported_component" and expected == 1):
        # Every positive level (except launched-without-extras) cites events.
        assert event_ids and set(event_ids) <= {e.seq for e in events}


# ------------------------------------------------------------- hookspec grid
@pytest.mark.parametrize("capture", ["args", "args,return",
                                     "args,return,stack"])
@pytest.mark.parametrize("method", ["getInstance", "doFinal", "<init>",
                                    "loadUrl", "execSQL"])
@pytest.mark.parametrize("cls", ["javax.crypto.Cipher", "android.util.Log",
                                 "java.net.URL", "android.webkit.WebView",
                                 "android.database.sqlite.SQLiteDatabase"])
@pytest.mark.parametrize("module", ["crypto", "network", "storage", "webview"])
def test_hookspec_parse_compile_roundtrip(module, cls, method, capture):
    text = (f"module: {module}\nhooks:\n  - class: {cls}\n"
            f"    method: {method}\n    capture: {capture}\n")
    spec = parse_spec(text)
    assert spec["module"] == module and len(spec["hooks"]) == 1
    assert spec["hooks"][0] == {"class": cls, "method": method,
                                "capture": capture}
    blob = compile_specs([spec])
    assert blob[:4] == b"DHK1"
    hooks = decompile(blob)
    assert hooks == [{"module": module, "target": cls, "name": method,
                      "capture": capture, "handler": "log"}]
    # Deterministic: compiling again yields identical bytes.
    assert compile_specs([spec]) == blob


@pytest.mark.parametrize("symbol", ["open", "SSL_write", "connect"])
@pytest.mark.parametrize("library", ["libc.so", "libssl.so", "libcrypto.so"])
def test_hookspec_native_library_specs(library, symbol):
    text = (f"module: native\nhooks:\n  - library: {library}\n"
            f"    symbol: {symbol}\n    capture: args,return\n")
    spec = parse_spec(text)
    hooks = decompile(compile_specs([spec]))
    assert hooks[0]["target"] == library and hooks[0]["name"] == symbol


@pytest.mark.parametrize("text", [
    "hooks:\n  - class: a.B\n    method: m\n",          # missing module
    "module: x\nhooks:\n  - method: m\n",               # hook w/o class/lib
    "",                                                  # empty
])
def test_hookspec_invalid_specs_raise(text):
    with pytest.raises(ValueError):
        parse_spec(text)


# ------------------------------------------------------------ trigger plans
@pytest.mark.parametrize("comp", [".MainActivity", ".SettingsActivity",
                                  "com.example.DeepLink", ".AdminPanel",
                                  ".Exported"])
@pytest.mark.parametrize("pkg", ["com.example.app", "org.test.bank",
                                 "io.sample.chat"])
@pytest.mark.parametrize("kind,verb", [("activity", "start"),
                                       ("service", "start-foreground-service")])
def test_trigger_exported_activity_service(pkg, comp, kind, verb):
    finding = Finding(id="F", type="exported_component", component_name=comp)
    manifest = {"components": {comp: {"kind": kind}}}
    assert plan_for(finding, pkg, manifest) == [
        ["shell", "am", verb, "-n", f"{pkg}/{comp}"]]


@pytest.mark.parametrize("n_actions", [1, 2, 3, 4])
@pytest.mark.parametrize("pkg", ["com.example.app", "org.test.bank"])
def test_trigger_exported_receiver_actions(pkg, n_actions):
    actions = [f"com.example.ACTION_{i}" for i in range(n_actions)]
    finding = Finding(id="F", type="exported_component",
                      component_name=".BootReceiver")
    manifest = {"components": {".BootReceiver": {"kind": "receiver",
                                                 "actions": actions}}}
    plan = plan_for(finding, pkg, manifest)
    assert plan == [["shell", "am", "broadcast", "-n",
                     f"{pkg}/.BootReceiver", "-a", a] for a in actions]


@pytest.mark.parametrize("authority", ["com.example.provider",
                                       "org.test.files", "io.sample.data"])
def test_trigger_exported_provider_probes(authority):
    finding = Finding(id="F", type="exported_component",
                      component_name=".DataProvider")
    manifest = {"components": {".DataProvider": {"kind": "provider",
                                                 "authority": authority}}}
    plan = plan_for(finding, "com.example.app", manifest)
    assert plan == [["shell", "content", "query", "--uri",
                     f"content://{authority}/"],
                    ["shell", "content", "query", "--uri",
                     f"content://{authority}/'"],
                    ["shell", "content", "query", "--uri",
                     f"content://{authority}/../"]]


@pytest.mark.parametrize("n_links", [1, 2, 3])
@pytest.mark.parametrize("ftype", ["weak_crypto", "cleartext_http",
                                   "insecure_storage", "other"])
def test_trigger_deep_links(ftype, n_links):
    links = [f"https://example.com/path{i}" for i in range(n_links)]
    finding = Finding(id="F", type=ftype, class_name="com.example.A")
    plan = plan_for(finding, "com.example.app", {"deep_links": links})
    assert plan == [["shell", "am", "start", "-a",
                     "android.intent.action.VIEW", "-d", u] for u in links]


@pytest.mark.parametrize("class_name", ["com.example.A", "com.example.B", ""])
@pytest.mark.parametrize("ftype", list(TYPE_DEFAULTS))
def test_trigger_ui_explore_fallback(ftype, class_name):
    finding = Finding(id="F", type=ftype, class_name=class_name)
    assert plan_for(finding, "com.example.app", {}) == [
        ["ui-explore", "--bias-class", class_name or "com.example.app"]]


# ------------------------------------------ manual state machine (exhaustive)
_TRANSITIONS = {
    (State.AUTO, "blocked"): State.BLOCKED_MANUAL_REQUIRED,
    (State.AUTO, "take_control"): State.MANUAL,
    (State.AUTO, "auto_done"): State.AUTO_DONE_MANUAL,
    (State.BLOCKED_MANUAL_REQUIRED, "take_control"): State.MANUAL,
    (State.BLOCKED_MANUAL_REQUIRED, "resume"): State.AUTO,
    (State.MANUAL, "resume"): State.AUTO,
    (State.MANUAL, "auto_done"): State.AUTO_DONE_MANUAL,
    (State.AUTO_DONE_MANUAL, "take_control"): State.AUTO_DONE_MANUAL,
}
_ACTIONS = ["blocked", "take_control", "resume", "auto_done", "end"]


@pytest.mark.parametrize(
    "sequence", list(itertools.product(_ACTIONS, repeat=3)),
    ids=lambda s: ">".join(s))
def test_manual_state_machine_sequences(sequence):
    control = SessionControl(session_id="grid", pkg="com.example.app")
    state, successes = State.AUTO, 0
    for action in sequence:
        if action == "end" and state is not State.ENDED:
            expected_next, valid = State.ENDED, True
        elif (state, action) in _TRANSITIONS:
            expected_next, valid = _TRANSITIONS[(state, action)], True
        else:
            expected_next, valid = state, False
        if valid:
            assert control.transition(action, reason="grid") is expected_next
            successes += 1
        else:
            with pytest.raises(InvalidTransition):
                control.transition(action, reason="grid")
            assert control.state is state  # failed transition changes nothing
        state = expected_next
    assert control.state is state
    assert len(control.events) == successes
    assert all(e.source == "user" for e in control.events)
    # Manual actions are allowed exactly in the manual-capable states.
    allowed = state in (State.MANUAL, State.AUTO_DONE_MANUAL,
                        State.BLOCKED_MANUAL_REQUIRED)
    assert control.manual_allowed is allowed
    if allowed:
        event = control.log_action("manual.tap", {"x": 1, "y": 2})
        assert event.source == "user" and event.api == "manual.tap"
    else:
        with pytest.raises(InvalidTransition):
            control.log_action("manual.tap", {"x": 1, "y": 2})


# --------------------------------------------------------- detect_blocked grid
_NEEDLE_REASONS = [(needle, reason) for reason, needles in SIGNALS
                   for needle in needles] + \
                  [(needle, "login_wall") for needle in LOGIN_WALL_NEEDLES]


@pytest.mark.parametrize("channel", ["logcat", "ui"])
@pytest.mark.parametrize("upper", [False, True])
@pytest.mark.parametrize("needle,reason", _NEEDLE_REASONS,
                         ids=lambda v: str(v)[:28])
def test_detect_blocked_needles(needle, reason, upper, channel):
    text = needle.upper() if upper else needle
    kwargs = {"logcat_text": text} if channel == "logcat" \
        else {"ui_text": text}
    assert detect_blocked(**kwargs) == reason


@pytest.mark.parametrize("died,no_progress,expected", [
    (False, False, None), (True, False, "app_died_early"),
    (False, True, "no_progress"), (True, True, "app_died_early"),
])
def test_detect_blocked_flag_precedence(died, no_progress, expected):
    assert detect_blocked("", "", died_early=died,
                          no_progress=no_progress) == expected
    # A concrete signal beats both flags.
    assert detect_blocked("frida detected", "", died_early=died,
                          no_progress=no_progress) == "injection_detected"


# ------------------------------------------------------ manual command builders
@pytest.mark.parametrize("y", [0, 100, 960, 1920])
@pytest.mark.parametrize("x", [0, 50, 540, 1080])
def test_manual_tap_command(x, y):
    assert tap_command(x, y) == ["shell", "input", "tap", str(x), str(y)]


@pytest.mark.parametrize("duration", [100, 300, 1000])
def test_manual_swipe_and_text_and_key(duration):
    assert swipe_command(1, 2, 3, 4, duration) == [
        "shell", "input", "swipe", "1", "2", "3", "4", str(duration)]
    assert text_command("hello world again") == [
        "shell", "input", "text", "hello%sworld%sagain"]
    assert key_command("back") == ["shell", "input", "keyevent",
                                   "KEYCODE_BACK"]
    assert key_command("KEYCODE_HOME") == ["shell", "input", "keyevent",
                                           "KEYCODE_HOME"]


# ------------------------------------------------- correlation rule x scenario
@pytest.mark.parametrize("scenario", ["static_only", "dynamic_only",
                                      "runtime_validated", "informational",
                                      "static_plus_l0_dynamic"])
@pytest.mark.parametrize("rule", RULES, ids=lambda r: r["id"])
def test_correlation_scenarios(rule, scenario):
    static_item = {"rule_id": rule["id"], "component": "compA"}
    if scenario == "static_only":
        out = correlate([static_item], [])
        expected, level = "static_only", "L0"
    elif scenario == "dynamic_only":
        out = correlate([], [{**static_item, "evidence_level": "L2"}])
        expected, level = "dynamic_only", "L2"
    elif scenario == "runtime_validated":
        out = correlate([static_item],
                        [{**static_item, "evidence_level": "L3"}])
        expected, level = "runtime_validated", "L3"
    elif scenario == "informational":
        out = correlate([{**static_item, "signal": "permission_only"}], [])
        expected, level = "informational", "L0"
    else:
        # Dynamic side that never rose above L0 does not validate.
        out = correlate([static_item],
                        [{**static_item, "evidence_level": "L0"}])
        expected, level = "static_only", "L0"
    assert out["summary"]["total_groups"] == 1
    assert out["summary"][expected] == 1
    bucket = out["informational"] if expected == "informational" \
        else out["findings"]
    assert len(bucket) == 1
    entry = bucket[0]
    assert entry["classification"] == expected
    assert entry["evidence_level"] == level
    assert entry["scored"] is (expected != "informational")
    assert rule["id"] in entry["rule_ids"]
    if expected == "informational":
        assert entry["exclusion_reasons"]


# ------------------------------------------------------------ event truncation
@pytest.mark.parametrize("source", ["agent", "adb", "trigger", "device_apk",
                                    "user"])
@pytest.mark.parametrize("length", [0, 100, 511, 512, 513, 1000, 5000])
def test_event_truncation(length, source):
    value = "x" * length
    event = Event(session_id="grid", seq=1, module="m", api="a",
                  source=source, args={"data": value}, ret=value,
                  stack=[f"frame{i}" for i in range(30)]).validate()
    d = event.to_dict()
    assert len(d["stack"]) == 20  # stack capped
    if length > 512:
        assert d["truncated"] is True
        import hashlib
        digest = hashlib.sha256(value.encode()).hexdigest()[:16]
        assert d["args"]["data"] == "x" * 512 + f"...[sha256:{digest}]"
        assert d["ret"] == d["args"]["data"]
    else:
        assert d["args"]["data"] == value and d["ret"] == value


@pytest.mark.parametrize("source", ["bogus", "", "AGENT", "root"])
def test_event_bad_source_rejected(source):
    with pytest.raises(ValueError):
        Event(session_id="grid", seq=1, module="m", api="a",
              source=source).validate()


# ---------------------------------------------------------------- guard classify
@pytest.mark.parametrize("signal_text,reason", [
    ("su binary found", "root_detected"),
    ("goldfish detected", "emulator_detected"),
    ("frida present", "injection_detected"),
    ("isDebuggerConnected true", "debugger_detected"),
    ("tamper detected", "tamper_detected"),
    ("normal startup", None),
])
@pytest.mark.parametrize("instrumented", [0.5, 1.0, 3.0, 9.0, 10.0, 12.0])
@pytest.mark.parametrize("baseline", [2.0, 10.0, 30.0])
def test_guard_classify(baseline, instrumented, signal_text, reason):
    result = classify(baseline, instrumented, signal_text, [])
    died_early = instrumented < max(2.0, 0.5 * baseline)
    if died_early and reason:
        assert result == {"analysis_status": "blocked", "reason": reason}
    elif died_early:
        assert result == {"analysis_status": "blocked",
                          "reason": "unknown_crash"}
    elif instrumented < baseline:
        assert result == {"analysis_status": "partial", "reason": None}
    else:
        assert result == {"analysis_status": "complete", "reason": None}


# ------------------------------------------------------------- visibility map
@pytest.mark.parametrize("ssl_api", ["SSL_read", "SSL_write", "Log.d"])
@pytest.mark.parametrize("self_test", ["pass", "fail", "unknown", None])
@pytest.mark.parametrize("framework", ["native", "flutter", "react_native",
                                       "cordova"])
def test_visibility_map(framework, self_test, ssl_api):
    hello = None if self_test is None else {"self_tests": {"art_layout": self_test}}
    result = visibility_map(framework, hello, [ev(1, ssl_api, {})])
    assert result["framework"] == framework
    if self_test == "pass":
        assert result["java"] == "full"
    elif self_test is None:
        assert result["java"] == "none"
    else:
        assert result["java"] == "partial" and self_test in result["java_reason"]
    assert result["native_ssl"] == ("full" if ssl_api.startswith("SSL_")
                                    else "partial")
    assert result["flutter_dart"] == ("none" if framework == "flutter"
                                      else "n/a")
    assert result["react_native_js"] == ("partial"
                                         if framework == "react_native"
                                         else "n/a")


# ------------------------------------------------------------ explorer helpers
@pytest.mark.parametrize("resource_id,text,expected", [
    ("com.example:id/email", "", "tester@example.com"),
    ("com.example:id/password", "", "Test1234!"),
    ("com.example:id/phone", "", "03001234567"),
    ("com.example:id/mobile", "", "03001234567"),
    ("com.example:id/zip", "", "54000"),
    ("com.example:id/age", "", "1234"),
    ("com.example:id/otp_code", "", "1234"),
    ("com.example:id/full_name", "", "Test User"),
    ("com.example:id/url", "", "https://example.com"),
    ("com.example:id/search", "", "test"),
    ("", "Email address", "tester@example.com"),
    ("", "Password", "Test1234!"),
])
def test_explorer_input_for(resource_id, text, expected):
    node = {"resource_id": resource_id, "text": text, "class": "EditText",
            "clickable": False, "bounds": "", "package": "com.example"}
    assert input_for(node) == expected


@pytest.mark.parametrize("y2", [100, 200, 400])
@pytest.mark.parametrize("x2", [100, 300, 600])
def test_explorer_tap_command_center(x2, y2):
    node = {"resource_id": "", "text": "OK", "class": "Button",
            "clickable": True, "bounds": f"[0,0][{x2},{y2}]",
            "package": "com.example"}
    assert ui_tap_command(node) == ["shell", "input", "tap",
                                    str(x2 // 2), str(y2 // 2)]
    assert ui_tap_command({**node, "bounds": "junk"}) is None


@pytest.mark.parametrize("n_nodes", [1, 2, 5, 10])
def test_explorer_state_hash_order_invariant(n_nodes):
    nodes = [{"resource_id": f"id{i}", "text": f"t{i}", "class": "View",
              "clickable": False, "bounds": "", "package": "p"}
             for i in range(n_nodes)]
    assert state_hash(nodes) == state_hash(list(reversed(nodes)))
    changed = [dict(n) for n in nodes]
    changed[0]["text"] = "different"
    assert state_hash(changed) != state_hash(nodes)
    assert len(state_hash(nodes)) == 16
