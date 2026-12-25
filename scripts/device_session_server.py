"""DynaHook device session server: real Android 11 emulator, streamed to browser.

MobSF-style dynamic session page served from the GitHub Actions runner where
the real KVM emulator (Google Pixel 5 profile, Android 11/API 30, x86_64)
is running. The phone screen is real: PNG frames from `adb exec-out
screencap -p`, manual tap/swipe/text/key go back through adb input.
Stdlib only. Session ends when the workflow ends; tunnel URL is temporary.

Robustness (2026-12-25): 55-minute default session, on-page expiry
countdown, explicit "session expired - ask Muse for a new link" state when
polling fails repeatedly, stale-frame indicator, tap marker + status line
confirming every tap/key/swipe, device-offline banner, reconnect button,
500 ms screen poll with 300 ms server frame cache.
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
SCREEN_CACHE_SECONDS = 0.3
DEFAULT_SESSION_MINUTES = 55


def _session_minutes() -> int:
    try:
        return max(1, min(55, int(os.environ.get(
            "DYNAHOOK_SESSION_MINUTES", str(DEFAULT_SESSION_MINUTES)))))
    except ValueError:
        return DEFAULT_SESSION_MINUTES


SESSION_MINUTES = _session_minutes()
try:
    SESSION_STARTED_AT = float(os.environ.get("DYNAHOOK_SESSION_STARTED_AT", ""))
except ValueError:
    SESSION_STARTED_AT = 0.0
if not SESSION_STARTED_AT:
    SESSION_STARTED_AT = time.time()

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
_device_cache = {"ts": 0.0, "online": False, "state": "unknown", "error": ""}


def session_timing(now: float | None = None,
                   started_at: float | None = None,
                   minutes: int | None = None) -> dict:
    """Expiry math for the countdown; pure so it is unit-testable."""
    now = time.time() if now is None else now
    started_at = SESSION_STARTED_AT if started_at is None else started_at
    minutes = SESSION_MINUTES if minutes is None else minutes
    expires_at = started_at + minutes * 60
    remaining = int(round(expires_at - now))
    return {"session_minutes": minutes,
            "started_at": int(started_at),
            "expires_at": int(expires_at),
            "remaining_seconds": max(0, remaining),
            "expired": remaining <= 0}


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


def parse_device_state(rc: int, out: str) -> tuple[bool, str]:
    """`adb get-state` output -> (online, state). Pure / unit-testable."""
    state = (out or "").strip().splitlines()[0].strip() if (out or "").strip() else ""
    if rc == 0 and state == "device":
        return True, "device"
    if state in ("offline", "unauthorized", "bootloader", "recovery"):
        return False, state
    for known in ("offline", "unauthorized"):
        if known in (out or ""):
            return False, known
    if "no devices" in (out or ""):
        return False, "no-device"
    if state and " " not in state and len(state) <= 20:
        return False, state
    return False, "unknown"


def device_status() -> dict:
    """Cached (2 s) device-online check so /session stays fast."""
    now = time.time()
    if now - _device_cache["ts"] < 2.0:
        return {k: _device_cache[k] for k in ("online", "state", "error")}
    rc, out = adb("get-state", timeout=8)
    online, state = parse_device_state(rc, out)
    _device_cache.update(ts=now, online=online, state=state,
                         error="" if online else (out[-200:] or state))
    return {"online": online, "state": state,
            "error": _device_cache["error"]}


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
    if now - _screen_cache["ts"] < SCREEN_CACHE_SECONDS and _screen_cache["png"]:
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
    return {"ok": rc == 0, "key": name, "out": out[-200:]}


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
    return {"ok": rc == 0, "direction": direction, "out": out[-200:]}


def do_text(text: str) -> dict:
    safe = text.replace(" ", "%s")
    rc, out = adb("shell", "input", "text", safe, timeout=15)
    log_event(f"user text ({len(text)} chars) rc={rc}")
    return {"ok": rc == 0, "chars": len(text), "out": out[-200:]}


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
    dev = device_status()
    pid = ""
    if dev["online"]:
        rc, pid = adb("shell", "pidof", _state["pkg"], timeout=10)
    w, h = device_size() if dev["online"] else _size_cache["size"]
    frame_age = (round(time.time() - _screen_cache["ts"], 1)
                 if _screen_cache["png"] else None)
    with _lock:
        info = {"device": DEVICE_NAME, "android": ANDROID,
                "resolution": f"{w}x{h}", "pkg": _state["pkg"],
                "apk_url": _state["apk_url"], "pid": pid.strip(),
                "hello": _state["hello"],
                "auto_running": _state["auto_running"],
                "device_online": dev["online"],
                "device_state": dev["state"],
                "device_error": dev["error"],
                "frame_available": bool(_screen_cache["png"]),
                "frame_age_seconds": frame_age,
                "log": list(_state["log"][-50:])}
    info.update(session_timing())
    return info


PAGE = """<!doctype html><html><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>DynaHook Device Session — Pixel 5 Android 11</title>
<style>
body{font-family:system-ui;background:#f3f6fa;color:#10233b;margin:0}
header{background:#0a1626;color:#fff;padding:14px 20px}
.wrap{display:flex;gap:20px;padding:20px;flex-wrap:wrap}
.phone{background:#111;border-radius:36px;padding:12px;width:340px;max-width:92vw;position:relative}
.phone img{width:100%;border-radius:26px;display:block;cursor:pointer;background:#000;min-height:300px}
.panel{background:#fff;border:1px solid #dbe4ee;border-radius:12px;padding:16px;min-width:300px;flex:1}
button{background:#33566e;color:#fff;border:0;border-radius:8px;padding:9px 14px;margin:3px;cursor:pointer}
input,select{padding:8px;border:1px solid #dbe4ee;border-radius:8px;width:95%}
#log{font-family:monospace;font-size:12px;white-space:pre-wrap;max-height:260px;overflow:auto}
.note{color:#63788f;font-size:13px}
#expiry{font-weight:700;font-size:17px}
#expiry.warn{color:#b45309}#expiry.dead{color:#b91c1c}
#status{background:#eef4fb;border:1px solid #c9d9ea;border-radius:8px;padding:8px 10px;min-height:20px;font-size:14px}
.banner{display:none;border-radius:10px;padding:12px 14px;margin:14px 20px 0;font-weight:600}
#deviceBanner{background:#fef3c7;border:1px solid #f59e0b;color:#78350f}
#staleBanner{background:#e0e7ff;border:1px solid #6366f1;color:#312e81}
#expiredOverlay{display:none;position:fixed;inset:0;background:rgba(10,22,38,.92);color:#fff;
 z-index:50;padding:40px 24px;text-align:center}
#expiredOverlay h2{font-size:28px}
#tapMarker{position:absolute;width:34px;height:34px;border:3px solid #22c55e;border-radius:50%;
 pointer-events:none;display:none;transform:translate(-50%,-50%);z-index:5;
 box-shadow:0 0 0 2px rgba(0,0,0,.35)}
</style></head><body>
<div id=expiredOverlay>
<h2>Session expired — link khatam ho gaya</h2>
<p>Yeh temporary link ab kaam nahi karega. Ghabrana nahi, mobile kharab nahi hai.</p>
<p><b>Muse ko bolo: "naya session link do"</b> — naya fresh link mil jayega (55 minute ke liye).</p>
<p class=note style=color:#cbd5e1>Session expired. Ask Muse for a new link.</p>
<button onclick=reconnect()>Reconnect try karo</button>
</div>
<header><h2 style=margin:0>DynaHook Device Session</h2>
<div>Real emulator streamed live — Google Pixel 5 · Android 11 (API 30, x86_64).</div>
<div id=expiry>Session time loading…</div>
<div id=conn class=note style=color:#cbd5e1>connecting…</div></header>
<div id=deviceBanner class=banner></div>
<div id=staleBanner class=banner></div>
<div class=wrap>
<div class=phone id=phone><img id=screen alt="live device screen"><div id=tapMarker></div></div>
<div class=panel>
<h3>Kaise use karein / How to use</h3>
<ol class=note style=font-size:14px;color:#10233b>
<li><b>Phone screen par tap karo</b> — wahi tap real mobile par jayega. Green circle + neeche status line confirm karegi ke tap gaya.</li>
<li><b>Auto Explore</b> dabao to app khud chalega (200 events). Uske baad bhi manual tap/type open rehta hai.</li>
<li>App login/secure screen par ruk jaye to <b>manual</b> tap + text type karke aage barho.</li>
<li>Yeh link <b>temporary hai (55 minute)</b> aur jiske paas link hai wo mobile control kar sakta hai — <b>link kisi ko share mat karo</b>.</li>
<li>Screen ruk jaye to <b>Reconnect</b> dabao. Phir bhi na chale to Muse se naya link mango.</li>
</ol>
<button onclick=reconnect()>Reconnect</button>
<h3>Manual control (tap the phone screen)</h3>
<div id=status>Status: ready — screen par tap karo.</div>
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
const img=document.getElementById('screen'), statusEl=document.getElementById('status'),
 expiryEl=document.getElementById('expiry'), connEl=document.getElementById('conn');
let remaining=null, sessionFails=0, screenFails=0, lastFrameAt=0, frameUrl=null, expired=false;
const nowT=()=>new Date().toLocaleTimeString();
function setStatus(m){statusEl.textContent='Status: '+m+' ('+nowT()+')'}
function fmt(s){s=Math.max(0,s);return Math.floor(s/60)+'m '+String(s%60).padStart(2,'0')+'s'}
setInterval(()=>{ if(remaining===null) return; remaining=Math.max(0,remaining-1);
 expiryEl.textContent = remaining>0 ? 'Session baaki: '+fmt(remaining)+' — phir link expire ho jayega'
                                     : 'Session expired — Muse se naya link mango';
 expiryEl.className = remaining===0?'dead':(remaining<300?'warn':'');
 // Overlay only on repeated poll failure (below), not countdown alone:
 // server clock starts slightly before the tunnel/sleep, so 0 can precede
 // the real end by a few seconds.
},1000);
function showExpired(){ if(!expired){expired=true;
 document.getElementById('expiredOverlay').style.display='block';} }
function hideExpired(){ expired=false;
 document.getElementById('expiredOverlay').style.display='none'; }
async function pollScreen(){
 try{
  const r=await fetch('/screen.png?t='+Date.now(),{cache:'no-store'});
  if(r.ok){ const b=await r.blob(); const u=URL.createObjectURL(b);
   img.src=u; if(frameUrl) URL.revokeObjectURL(frameUrl); frameUrl=u;
   lastFrameAt=Date.now(); screenFails=0;
   document.getElementById('staleBanner').style.display='none';
  } else { screenFails++; markStale('screen frame nahi mila (HTTP '+r.status+'), retry ho raha hai…'); }
 }catch(e){ screenFails++; markStale('screen connection fail, retry ho raha hai… ('+screenFails+')'); }
}
function markStale(m){ const b=document.getElementById('staleBanner');
 const age=lastFrameAt?Math.round((Date.now()-lastFrameAt)/1000):null;
 b.textContent='Screen purani/stale hai'+(age!==null?' — last frame '+age+'s pehle':'')+'. '+m;
 b.style.display='block'; }
setInterval(pollScreen,500); pollScreen();
async function pollSession(){
 try{
  const r=await fetch('/session?t='+Date.now(),{cache:'no-store'});
  if(!r.ok) throw new Error('HTTP '+r.status);
  const s=await r.json(); sessionFails=0; hideExpired();
  remaining=s.remaining_seconds;
  connEl.textContent='connected · live screen har 0.5s refresh';
  const db=document.getElementById('deviceBanner');
  if(!s.device_online){ db.textContent='Device offline hai ('+(s.device_state||'unknown')+')'
    +(s.device_error?': '+s.device_error:'')+' — thoda wait karo ya Reconnect dabao.';
    db.style.display='block';
  } else db.style.display='none';
  document.getElementById('info').textContent=
   s.device+' · '+s.android+' · '+s.resolution+' · pkg '+s.pkg+' · pid '+(s.pid||'-')+
   ' · device '+(s.device_online?'online':'OFFLINE ('+s.device_state+')')+
   ' · hello '+(s.hello?JSON.stringify(s.hello):'not yet')+
   (s.auto_running?' · AUTO-EXPLORE RUNNING':'');
  document.getElementById('log').textContent=s.log.map(l=>l.ts+' '+l.msg).join('\\n');
 }catch(e){ sessionFails++;
  connEl.textContent='connection fail ('+sessionFails+') — retry ho raha hai…';
  if(sessionFails>=5) showExpired();
 }
}
setInterval(pollSession,1000); pollSession();
function reconnect(){ sessionFails=0; screenFails=0; hideExpired();
 setStatus('Reconnect try ho raha hai…'); pollScreen(); pollSession(); }
async function post(u,b,label){
 setStatus(label+' bheja ja raha hai…');
 try{ const r=await fetch(u,{method:'POST',headers:{'Content-Type':'application/json'},
   body:JSON.stringify(b||{})});
  const d=await r.json().catch(()=>({}));
  if(r.ok && d.ok!==false){ setStatus(label+' ✓ ho gaya'+
    (d.x!==undefined?' — device coordinates '+d.x+','+d.y:'')+
    (d.msg?' — '+d.msg:'')); setTimeout(pollScreen,250); }
  else setStatus(label+' ✗ fail: '+(d.error||d.out||('HTTP '+r.status)));
  return d;
 }catch(e){ setStatus(label+' ✗ fail — connection nahi hai, session expire ho sakta hai. Reconnect dabao ya Muse se naya link mango.');
  sessionFails++; if(sessionFails>=5) showExpired(); }
}
img.onclick=e=>{const r=img.getBoundingClientRect();
 const fx=(e.clientX-r.left)/r.width, fy=(e.clientY-r.top)/r.height;
 const phone=document.getElementById('phone'), pr=phone.getBoundingClientRect(),
       m=document.getElementById('tapMarker');
 m.style.left=(e.clientX-pr.left)+'px'; m.style.top=(e.clientY-pr.top)+'px';
 m.style.display='block'; setTimeout(()=>m.style.display='none',900);
 post('/tap',{x:fx,y:fy},'Tap');};
const key=k=>post('/key',{key:k},'Key '+k), swipe=d=>post('/swipe',{direction:d},'Swipe '+d);
const sendText=()=>post('/text',{text:document.getElementById('text').value},'Text');
const install=()=>{const[url,pkg]=document.getElementById('target').value.split('|');
 post('/install',{apk_url:url,pkg:pkg},'Install '+pkg)};
const inject=()=>post('/inject',{},'Inject Agent + Hello');
const auto=()=>post('/auto',{},'Auto Explore');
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
        elif self.path.startswith("/health"):
            dev = device_status()
            self._send(200, {"ok": True, "device_online": dev["online"],
                             "device_state": dev["state"],
                             **session_timing()})
        elif self.path in ("/", "/index.html") or self.path.startswith("/?"):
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
    log_event(f"session server starting on :{PORT} ({DEVICE_NAME}, {ANDROID}, "
              f"{SESSION_MINUTES} min session)")
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
