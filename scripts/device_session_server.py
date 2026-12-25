"""DynaHook device session server: real Android 11 emulator, streamed to browser.

MobSF-style dynamic session page served from the GitHub Actions runner where
the real KVM emulator (Google Pixel 5 profile, Android 11/API 30, x86_64)
is running. The phone screen is real: PNG frames from `adb exec-out
screencap -p`, manual tap/swipe/text/key go back through adb input.
Stdlib only. Session ends when the workflow ends; tunnel URL is temporary.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("DYNAHOOK_SESSION_PORT", "8765"))
DEVICE_NAME = "Google Pixel 5"
ANDROID = "Android 11 (API 30, x86_64)"

_state = {
    "pkg": os.environ.get("DYNAHOOK_PKG", "owasp.sat.agoat"),
    "apk_url": os.environ.get(
        "DYNAHOOK_APK_URL",
        "https://github.com/satishpatnayak/MyTest/raw/master/AndroGoat.apk"),
    "hello": None,
    "log": [],
    "auto_running": False,
}
_lock = threading.Lock()
_screen_cache = {"ts": 0.0, "png": b""}
_size_cache = {"ts": 0.0, "size": (1080, 2340)}  # Pixel 5 default


def log_event(msg: str) -> None:
    with _lock:
        _state["log"].append({"ts": time.strftime("%H:%M:%S"), "msg": msg})
        _state["log"] = _state["log"][-200:]


def adb(*args: str, timeout: int = 60) -> tuple[int, str]:
    try:
        p = subprocess.run(["adb", *args], capture_output=True, text=True,
                           timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).strip()
    except Exception as e:  # device offline etc: honest error, never crash
        return 1, str(e)


def parse_wm_size(text: str) -> tuple[int, int] | None:
    m = re.search(r"(\d+)x(\d+)", text or "")
    if not m:
        return None
    return int(m.group(1)), int(m.group(2))


def device_size() -> tuple[int, int]:
    now = time.time()
    if now - _size_cache["ts"] > 30:
        rc, out = adb("shell", "wm", "size", timeout=15)
        size = parse_wm_size(out)
        if rc == 0 and size:
            _size_cache.update(ts=now, size=size)
    return _size_cache["size"]


def scale_tap(x_frac: float, y_frac: float,
              width: int, height: int) -> tuple[int, int]:
    """Browser click fraction (0..1) -> device pixel coordinates, clamped."""
    x = int(min(max(x_frac, 0.0), 1.0) * (width - 1))
    y = int(min(max(y_frac, 0.0), 1.0) * (height - 1))
    return x, y


def screen_png() -> bytes:
    now = time.time()
    if now - _screen_cache["ts"] < 0.4 and _screen_cache["png"]:
        return _screen_cache["png"]
    try:
        p = subprocess.run(["adb", "exec-out", "screencap", "-p"],
                           capture_output=True, timeout=20)
        if p.returncode == 0 and p.stdout[:4] == b"\x89PNG":
            _screen_cache.update(ts=now, png=p.stdout)
    except Exception:
        pass
    return _screen_cache["png"]


def do_tap(x_frac: float, y_frac: float) -> dict:
    w, h = device_size()
    x, y = scale_tap(x_frac, y_frac, w, h)
    rc, out = adb("shell", "input", "tap", str(x), str(y), timeout=15)
    log_event(f"user tap {x},{y} rc={rc}")
    return {"ok": rc == 0, "x": x, "y": y, "out": out[-200:]}


KEYS = {"back": "4", "home": "3", "recents": "187", "enter": "66",
        "menu": "82", "power": "26"}


def do_key(name: str) -> dict:
    code = KEYS.get(name)
    if not code:
        return {"ok": False, "error": f"unknown key {name}"}
    rc, out = adb("shell", "input", "keyevent", code, timeout=15)
    log_event(f"user key {name} rc={rc}")
    return {"ok": rc == 0, "out": out[-200:]}


def do_swipe(direction: str) -> dict:
    w, h = device_size()
    cx, cy = w // 2, h // 2
    pts = {"up": (cx, int(h * 0.75), cx, int(h * 0.25)),
           "down": (cx, int(h * 0.25), cx, int(h * 0.75)),
           "left": (int(w * 0.8), cy, int(w * 0.2), cy),
           "right": (int(w * 0.2), cy, int(w * 0.8), cy)}
    if direction not in pts:
        return {"ok": False, "error": f"unknown swipe {direction}"}
    x1, y1, x2, y2 = pts[direction]
    rc, out = adb("shell", "input", "swipe", str(x1), str(y1), str(x2),
                  str(y2), "300", timeout=15)
    log_event(f"user swipe {direction} rc={rc}")
    return {"ok": rc == 0, "out": out[-200:]}


def do_text(text: str) -> dict:
    safe = text.replace(" ", "%s")
    rc, out = adb("shell", "input", "text", safe, timeout=15)
    log_event(f"user text ({len(text)} chars) rc={rc}")
    return {"ok": rc == 0, "out": out[-200:]}


def _auto_explore(pkg: str) -> None:
    log_event(f"auto-explore started for {pkg} (monkey seed 42, 200 events)")
    rc, out = adb("shell", "monkey", "-p", pkg, "--seed", "42",
                  "--throttle", "200", "-v", "200", timeout=300)
    log_event(f"auto-explore finished rc={rc}; manual control open")
    with _lock:
        _state["auto_running"] = False


def do_auto() -> dict:
    with _lock:
        if _state["auto_running"]:
            return {"ok": False, "error": "auto-explore already running"}
        _state["auto_running"] = True
        pkg = _state["pkg"]
    threading.Thread(target=_auto_explore, args=(pkg,), daemon=True).start()
    return {"ok": True, "msg": "auto-explore running; manual control stays open"}


def do_install(apk_url: str, pkg: str) -> dict:
    log_event(f"install requested: {apk_url}")
    try:
        urllib.request.urlretrieve(apk_url, "/tmp/session.apk")
    except Exception as e:
        return {"ok": False, "error": f"download failed: {e}"}
    rc, out = adb("install", "-r", "/tmp/session.apk", timeout=300)
    if rc == 0:
        with _lock:
            _state.update(pkg=pkg, apk_url=apk_url, hello=None)
        log_event(f"installed {pkg}")
    return {"ok": rc == 0, "out": out[-300:]}


def do_inject() -> dict:
    """Push agent, wrap.<pkg> early injection, launch, read hello."""
    pkg = _state["pkg"]
    steps = [
        ("push", "dist/x86_64/libdynahook.so", "/data/local/tmp/libdynahook.so"),
        ("shell", "chmod", "755", "/data/local/tmp/libdynahook.so"),
        ("shell", "chcon", "u:object_r:system_file:s0",
         "/data/local/tmp/libdynahook.so"),
        ("shell", "setprop", f"wrap.{pkg}", "/data/local/tmp/dynahook_wrap.sh"),
        ("forward", "tcp:27183", "localabstract:dynahook_agent"),
        ("shell", "am", "force-stop", pkg),
        ("shell", "monkey", "-p", pkg, "-c",
         "android.intent.category.LAUNCHER", "1"),
    ]
    wrap = "#!/system/bin/sh\nexport LD_PRELOAD=/data/local/tmp/libdynahook.so\nexec \"$@\"\n"
    with open("/tmp/dynahook_wrap.sh", "w") as f:
        f.write(wrap)
    adb("push", "/tmp/dynahook_wrap.sh", "/data/local/tmp/dynahook_wrap.sh")
    adb("shell", "chmod", "755", "/data/local/tmp/dynahook_wrap.sh")
    adb("shell", "chcon", "u:object_r:system_file:s0",
        "/data/local/tmp/dynahook_wrap.sh")
    for s in steps:
        adb(*s, timeout=120)
    time.sleep(5)
    rc, out = adb("shell", "pidof", pkg, timeout=15)
    hello = None
    try:
        p = subprocess.run(["python3", "scripts/hello_client.py"],
                           capture_output=True, text=True, timeout=90)
        for line in p.stdout.splitlines():
            if line.startswith("DYNAHOOK_HELLO "):
                hello = json.loads(line[len("DYNAHOOK_HELLO "):])
    except Exception as e:
        log_event(f"hello check error: {e}")
    with _lock:
        _state["hello"] = hello
    log_event(f"inject done pkg={pkg} pid={out.strip()} hello={bool(hello)}")
    return {"ok": hello is not None, "pid": out.strip(), "hello": hello}


def session_info() -> dict:
    rc, pid = adb("shell", "pidof", _state["pkg"], timeout=10)
    w, h = device_size()
    with _lock:
        return {"device": DEVICE_NAME, "android": ANDROID,
                "resolution": f"{w}x{h}", "pkg": _state["pkg"],
                "apk_url": _state["apk_url"], "pid": pid.strip(),
                "hello": _state["hello"],
                "auto_running": _state["auto_running"],
                "log": list(_state["log"][-50:])}


PAGE = """<!doctype html><html><head><meta charset=utf-8>
<title>DynaHook Device Session — Pixel 5 Android 11</title>
<style>
body{font-family:system-ui;background:#f3f6fa;color:#10233b;margin:0}
header{background:#0a1626;color:#fff;padding:14px 20px}
.wrap{display:flex;gap:20px;padding:20px;flex-wrap:wrap}
.phone{background:#111;border-radius:36px;padding:12px;width:340px}
.phone img{width:100%;border-radius:26px;display:block;cursor:pointer;background:#000}
.panel{background:#fff;border:1px solid #dbe4ee;border-radius:12px;padding:16px;min-width:300px;flex:1}
button{background:#33566e;color:#fff;border:0;border-radius:8px;padding:9px 14px;margin:3px;cursor:pointer}
input,select{padding:8px;border:1px solid #dbe4ee;border-radius:8px;width:95%}
#log{font-family:monospace;font-size:12px;white-space:pre-wrap;max-height:260px;overflow:auto}
.note{color:#63788f;font-size:13px}
</style></head><body>
<header><h2 style=margin:0>DynaHook Device Session</h2>
<div>Real emulator streamed live — Google Pixel 5 · Android 11 (API 30, x86_64).
Session ends when the workflow ends; this URL is temporary.</div></header>
<div class=wrap>
<div class=phone><img id=screen src=/screen.png alt="live device screen"></div>
<div class=panel>
<h3>Manual control (tap the phone screen)</h3>
<button onclick="key('back')">Back</button><button onclick="key('home')">Home</button>
<button onclick="key('recents')">Recents</button><button onclick="key('enter')">Enter</button><br>
<button onclick="swipe('up')">Swipe Up</button><button onclick="swipe('down')">Swipe Down</button>
<button onclick="swipe('left')">Swipe Left</button><button onclick="swipe('right')">Swipe Right</button>
<p><input id=text placeholder="type text then Send">
<button onclick=sendText()>Send Text</button></p>
<h3>Dynamic testing (MobSF-style)</h3>
<select id=target>
<option value="https://github.com/satishpatnayak/MyTest/raw/master/AndroGoat.apk|owasp.sat.agoat">AndroGoat</option>
<option value="https://github.com/t0thkr1s/allsafe-android/releases/download/v.1.6/allsafe.apk|infosecadventures.allsafe">allsafe v1.6</option>
</select>
<button onclick=install()>Install APK</button>
<button onclick=inject()>Inject Agent + Hello</button>
<button onclick=auto()>Auto Explore</button>
<p class=note>Auto-explore ke baad bhi manual control open rehta hai.
Secure app block kare to khud tap/type karke aage barho.</p>
<h3>Session</h3><div id=info>loading…</div>
<h3>Event log</h3><div id=log></div>
</div></div>
<script>
const img=document.getElementById('screen');
setInterval(()=>{img.src='/screen.png?t='+Date.now()},700);
img.onclick=e=>{const r=img.getBoundingClientRect();
 fetch('/tap',{method:'POST',headers:{'Content-Type':'application/json'},
 body:JSON.stringify({x:(e.clientX-r.left)/r.width,y:(e.clientY-r.top)/r.height})})};
const post=(u,b={})=>fetch(u,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b)});
const key=k=>post('/key',{key:k}), swipe=d=>post('/swipe',{direction:d});
const sendText=()=>post('/text',{text:document.getElementById('text').value});
const install=()=>{const[url,pkg]=document.getElementById('target').value.split('|');post('/install',{apk_url:url,pkg:pkg})};
const inject=()=>post('/inject'), auto=()=>post('/auto');
setInterval(async()=>{const s=await(await fetch('/session')).json();
 document.getElementById('info').textContent=
  s.device+' · '+s.android+' · '+s.resolution+' · pkg '+s.pkg+' · pid '+(s.pid||'-')+
  ' · hello '+(s.hello?JSON.stringify(s.hello):'not yet')+
  (s.auto_running?' · AUTO-EXPLORE RUNNING':'');
 document.getElementById('log').textContent=s.log.map(l=>l.ts+' '+l.msg).join('\\n');
},1500);
</script></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # keep runner logs clean
        pass

    def _send(self, code, body, ctype="application/json"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith("/screen.png"):
            png = screen_png()
            self._send(200 if png else 503, png or b"no frame", "image/png")
        elif self.path.startswith("/session"):
            self._send(200, session_info())
        elif self.path in ("/", "/index.html"):
            self._send(200, PAGE, "text/html; charset=utf-8")
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        try:
            n = int(self.headers.get("Content-Length", 0))
            data = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            data = {}
        routes = {
            "/tap": lambda: do_tap(float(data.get("x", 0)), float(data.get("y", 0))),
            "/key": lambda: do_key(str(data.get("key", ""))),
            "/swipe": lambda: do_swipe(str(data.get("direction", ""))),
            "/text": lambda: do_text(str(data.get("text", ""))),
            "/auto": do_auto,
            "/install": lambda: do_install(str(data.get("apk_url", "")),
                                           str(data.get("pkg", ""))),
            "/inject": do_inject,
        }
        fn = routes.get(self.path)
        if not fn:
            self._send(404, {"error": "not found"})
            return
        try:
            self._send(200, fn())
        except Exception as e:
            self._send(500, {"ok": False, "error": str(e)})


def main():
    log_event(f"session server starting on :{PORT} ({DEVICE_NAME}, {ANDROID})")
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
