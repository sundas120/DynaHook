"""Evidence levels L0-L3 per finding (G3), explainable, deterministic."""
from __future__ import annotations

def _has(events, *needles):
    return [e for e in events if any(n.lower() in (e.api + " " + str(e.args)).lower() for n in needles)]

def evaluate(finding, events, trigger_status="not_triggered", storage_diff=None):
    """Return (level:int, event_ids:list, explanation:str)."""
    ev = list(events)
    t = finding.type
    if t == "weak_crypto":
        algos = [s for s in finding.string_values] or ["DES","RC4","MD5","SHA-1","ECB"]
        l1 = _has(ev, "Cipher.getInstance")
        l1 = [e for e in l1 if any(a.lower() in str(e.args).lower() for a in algos)] or l1
        l2 = _has(ev, "doFinal")
        if l1 and l2:
            return 2, [e.seq for e in l1+l2], "Flagged algorithm reached Cipher and doFinal processed data."
        if l1:
            return 1, [e.seq for e in l1], "Cipher.getInstance called with flagged algorithm."
    elif t == "hardcoded_secret":
        secrets = finding.string_values
        hits = [e for e in ev if any(s and s in str(e.args) for s in secrets)]
        strong = [e for e in hits if any(k in e.api for k in
                  ("SecretKeySpec","Authorization","SSL_write","send","Header"))]
        if strong:
            return 2, [e.seq for e in strong], "Hardcoded secret used as key/header or sent over network."
        if hits:
            return 1, [e.seq for e in hits], "Hardcoded string passed to a runtime API."
    elif t == "cleartext_http":
        flows = _has(ev, "connect", "send", "SSL_write", "HttpURLConnection")
        plain = [e for e in flows if "http://" in str(e.args)]
        cred = [e for e in plain if any(k in str(e.args).lower()
                for k in ("authorization","token","password","cookie"))]
        if cred:
            return 3, [e.seq for e in cred], "Credentials/tokens visible in cleartext HTTP flow."
        if plain:
            return 2, [e.seq for e in plain], "Plain HTTP request captured in flow events."
        if flows:
            return 1, [e.seq for e in flows], "Network connection activity observed."
    elif t == "insecure_storage":
        writes = _has(ev, "SharedPreferences","SQLiteDatabase","FileOutputStream",
                      "openFileOutput","execSQL","insert")
        if storage_diff and storage_diff.get("plaintext_sensitive"):
            return 3, [e.seq for e in writes], "Sensitive value found in plaintext in app files (root diff)."
        sens = [e for e in writes if e.sensitive]
        if sens:
            return 2, [e.seq for e in sens], "Sensitive value seen in storage write call."
        if writes:
            return 1, [e.seq for e in writes], "Storage write API executed."
    elif t == "exported_component":
        if trigger_status == "triggered":
            reads = _has(ev, "getStringExtra","getExtras","Intent")
            if reads:
                return 2, [e.seq for e in reads], "Exported component launched and read attacker-supplied extras."
            return 1, [], "Exported component launched without permission."
    elif t == "ssl_validation_disabled":
        probe = [e for e in ev if e.api == "trust_probe" and e.ret == "accepted"]
        if probe:
            return 3, [e.seq for e in probe], "App TrustManager accepted self-signed test certificate."
        seen = _has(ev, "TrustManager","HostnameVerifier","CertificatePinner")
        if seen:
            return 1, [e.seq for e in seen], "Permissive trust manager/verifier observed."
    elif t == "webview_misconfig":
        settings = _has(ev, "setJavaScriptEnabled","addJavascriptInterface",
                        "setAllowFileAccess","setAllowUniversalAccessFromFileURLs")
        loads = _has(ev, "loadUrl")
        if settings and loads:
            return 2, [e.seq for e in settings+loads], "WebView misconfiguration applied and content loaded."
        if settings:
            return 1, [e.seq for e in settings], "WebView risky setting applied."
    elif t == "sensitive_logging":
        logs = [e for e in ev if e.api.startswith("Log.") and e.sensitive]
        if logs:
            return 2, [e.seq for e in logs], "Sensitive pattern in Log call."
    else:
        hits = [e for e in ev if finding.class_name and
                any(finding.class_name in fr for fr in e.stack)]
        if hits:
            return 1, [e.seq for e in hits], "Finding class present in runtime call stack (max L1 for other)."
    return 0, [], "Static only: no runtime evidence observed."

def evaluate_all(findings, events, trigger_results=None, storage_diff=None):
    trigger_results = trigger_results or {}
    out = []
    for f in findings:
        level, ids, why = evaluate(f, events, trigger_results.get(f.id, "not_triggered"), storage_diff)
        out.append({"finding_id": f.id, "evidence_level": f"L{level}",
                    "evidence_event_ids": ids, "explanation": why,
                    "trigger_status": trigger_results.get(f.id, "not_triggered"),
                    "owasp": f.owasp, "type": f.type,
                    "severity": getattr(f, "severity", ""),
                    "category": getattr(f, "category", ""),
                    "title": getattr(f, "title", ""),
                    "cwe": getattr(f, "cwe", "")})
    return out
