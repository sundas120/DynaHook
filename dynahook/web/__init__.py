"""Dashboard + ingest API (section 12). Stdlib HTTP server so the
product has no web-framework dependency; light theme, dark navy
sidebar (matching AMASA). Pages: sessions, findings, events, flows.
Ingest: POST /ingest/events with source=device_apk (reserved, Method B).
"""
from __future__ import annotations
import html, json
from http.server import BaseHTTPRequestHandler, HTTPServer
from ..ingest import ingest_event

def render_dashboard(sessions, findings=None, events=None, flows=None):
    rows = "".join(f"<tr><td>{html.escape(str(s.get('session_id')))}</td>"
                   f"<td>{html.escape(str(s.get('analysis_status')))}</td>"
                   f"<td>{html.escape(str(s.get('pkg','')))}</td></tr>" for s in sessions)
    frows = "".join(f"<tr><td>{html.escape(f['finding_id'])}</td>"
                    f"<td><b>{html.escape(f['evidence_level'])}</b></td>"
                    f"<td>{html.escape(f['explanation'])}</td></tr>" for f in (findings or []))
    return f"""<!doctype html><html><head><meta charset=utf-8><title>DynaHook</title>
<style>body{{font-family:system-ui;margin:0;display:grid;grid-template-columns:215px 1fr;background:#f3f6fa}}
aside{{background:#0a1626;color:#dbe7f5;padding:18px;min-height:100vh}}
main{{padding:20px}}table{{border-collapse:collapse;width:100%;background:#fff}}
td,th{{border:1px solid #dbe4ee;padding:7px;text-align:left;font-size:13px}}</style></head>
<body><aside><h2>DynaHook</h2><p>Dynamic Analyzer</p><p>Sessions<br>Live events<br>
Findings<br>Coverage<br>Network flows<br>Hook log</p></aside>
<main><h1>Sessions</h1><table><tr><th>Session</th><th>Status</th><th>Package</th></tr>{rows}</table>
<h2>Findings evidence</h2><table><tr><th>Finding</th><th>Level</th><th>Explanation</th></tr>{frows}</table>
</main></body></html>"""

def make_handler(store=None):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            sessions = store.sessions() if store else []
            body = render_dashboard(sessions).encode()
            self.send_response(200); self.send_header("Content-Type","text/html")
            self.send_header("Content-Length",str(len(body))); self.end_headers()
            self.wfile.write(body)
        def do_POST(self):
            n = int(self.headers.get("Content-Length", 0))
            payload = json.loads(self.rfile.read(n) or b"{}")
            if self.path == "/ingest/events":
                try:
                    ev = ingest_event(payload)
                    out, code = {"accepted": True, "seq": ev.seq}, 201
                except ValueError as e:
                    out, code = {"error": str(e)}, 400
            else:
                out, code = {"error": "not found"}, 404
            body = json.dumps(out).encode()
            self.send_response(code); self.send_header("Content-Type","application/json")
            self.send_header("Content-Length",str(len(body))); self.end_headers()
            self.wfile.write(body)
    return H

def serve(host="127.0.0.1", port=8765, store=None):
    HTTPServer((host, port), make_handler(store)).serve_forever()
