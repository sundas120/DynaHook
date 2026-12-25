"""Visibility map (G7): say what cannot be seen, with reasons."""
def visibility_map(framework, agent_hello=None, events=()):
    java = "none"; reason = "agent not connected"
    if agent_hello:
        tests = agent_hello.get("self_tests", {})
        if tests.get("art_layout") == "pass":
            java, reason = "full", ""
        else:
            java, reason = "partial", f"ART self-test: {tests.get('art_layout','unknown')}"
    ssl_seen = any(e.api in ("SSL_read","SSL_write") for e in events)
    return {
        "framework": framework,
        "java": java, "java_reason": reason,
        "native_ssl": "full" if ssl_seen else "partial",
        "native_ssl_reason": "" if ssl_seen else "SSL symbols not yet observed in this run",
        "flutter_dart": "none" if framework == "flutter" else "n/a",
        "flutter_reason": "Dart AOT; TLS statically linked in libflutter.so, inline-hook best effort" if framework=="flutter" else "",
        "react_native_js": "partial" if framework == "react_native" else "n/a",
    }
