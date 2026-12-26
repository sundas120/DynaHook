"""DynaHook device session server: real Android 11 emulator, streamed to browser.

MobSF-style dynamic session page served from the GitHub Actions runner where
the real KVM emulator (Google Pixel 5 profile, Android 11/API 30, x86_64)
is running. The phone screen is real: frames from `adb exec-out
screencap -p`, manual tap/swipe/text/key go back through adb input.
Session ends when the workflow ends; tunnel URL is temporary.

Robustness (2026-12-25): 55-minute default session, on-page expiry
countdown, explicit "session expired - ask Muse for a new link" state when
polling fails repeatedly, stale-frame indicator, tap marker + status line
confirming every tap/key/swipe, device-offline banner, reconnect button,
500 ms screen poll with 300 ms server frame cache.

Screen-stream fix (2026-12-26): a full 1080x2340 PNG every 500 ms through
the tunnel, with no Content-Length on HTTP/1.0, left the page black /
"connecting…". Frames are now validated (PNG signature + IHDR), downscaled
to max width 540 and re-encoded as JPEG quality 70 when Pillow is
importable (`/screen.jpg`), with the original PNG as fallback
(`/screen.png`). Capture is single-flight behind a lock with a short cache,
responses are HTTP/1.1 keep-alive with Content-Length always set, and
`/health` + `/session` report frame bytes/format/age/error/count.
`DYNAHOOK_LOCAL=1` runs a local session with no expiry countdown/overlay;
the cloud default stays 55 minutes.
"""
from __future__ import annotations

import io
import json
import os
import re
import struct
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
MAX_FRAME_WIDTH = 540
JPEG_QUALITY = 70
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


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

def is_local_mode() -> bool:
    """Local (Kali) run: DYNAHOOK_LOCAL=1 -> no expiry at all.

    Read dynamically so the env var is honoured whenever it is set before
    the server starts (and so it is unit-testable). Cloud default: off.
    """
    return os.environ.get("DYNAHOOK_LOCAL", "").strip().lower() in (
        "1", "true", "yes", "on")


_state = {
    "pkg": os.environ.get("DYNAHOOK_PKG", "owasp.sat.agoat"),
    "apk_url": os.environ.get(
        "DYNAHOOK_APK_URL",
        "https://github.com/satishpatnayak/MyTest/raw/master/AndroGoat.apk"),
    "hello": None,
    "log": [],
    "auto_running": False,
    # Last captured screen frame (see get_frame/screen_info).
    "last_frame_bytes": 0,
    "last_frame_at": None,
    "last_frame_error": "",
    "frame_count": 0,
}
_lock = threading.Lock()


class _FrameCache(dict):
    """Cached frame: bytes + ts + format + source_bytes (+ source PNG).

    ``data``/``bytes`` hold the preferred frame bytes (JPEG when Pillow is
    available, else PNG); ``png`` keeps the original screencap PNG for the
    /screen.png fallback and for older callers/tests that reset the cache
    via ``_screen_cache.update(ts=0.0, png=b"")`` -- clearing ``png`` that
    way clears the whole frame so the next poll really re-captures.
    """

    def update(self, *args, **kw):  # noqa: D102 - see class docstring
        incoming = dict(*args, **kw)
        if incoming.get("png") == b"" and not incoming.get("data") \
                and not incoming.get("bytes"):
            incoming.setdefault("data", b"")
            incoming.setdefault("bytes", b"")
            incoming.setdefault("format", None)
            incoming.setdefault("source_bytes", 0)
            incoming.setdefault("attempt_ts", 0.0)
            _state.update(last_frame_bytes=0, last_frame_at=None,
                          last_frame_error="", frame_count=0)
        elif incoming.get("png") and not incoming.get("data") \
                and not incoming.get("bytes"):
            incoming["data"] = incoming["png"]
            incoming.setdefault("format", "png")
            incoming.setdefault("source_bytes", len(incoming["png"]))
        if "data" in incoming and "bytes" not in incoming:
            incoming["bytes"] = incoming["data"]
        if "bytes" in incoming and "data" not in incoming:
            incoming["data"] = incoming["bytes"]
        super().update(incoming)

    def __setitem__(self, key, value):
        self.update({key: value})


_screen_cache = _FrameCache(ts=0.0, attempt_ts=0.0, data=b"", bytes=b"",
                            png=b"", format=None, source_bytes=0)
_screen_lock = threading.Lock()  # single-flight screencap
_size_cache = {"ts": 0.0, "size": (1080, 2340)}  # Pixel 5 default
_device_cache = {"ts": 0.0, "online": False, "state": "unknown", "error": ""}


def session_timing(now: float | None = None,
                   started_at: float | None = None,
                   minutes: int | None = None,
                   local: bool | None = None) -> dict:
    """Expiry math for the countdown; pure so it is unit-testable.

    Local mode (DYNAHOOK_LOCAL=1): no expiry -- remaining/expires are None
    and expired is always False, however long the session runs. Cloud
    default is unchanged: 55 minutes from start.
    """
    now = time.time() if now is None else now
    started_at = SESSION_STARTED_AT if started_at is None else started_at
    minutes = SESSION_MINUTES if minutes is None else minutes
    local = is_local_mode() if local is None else local
    if local:
        return {"session_minutes": minutes,
                "started_at": int(started_at),
                "expires_at": None,
                "remaining_seconds": None,
                "expired": False,
                "local": True}
    expires_at = started_at + minutes * 60
    remaining = int(round(expires_at - now))
    return {"session_minutes": minutes,
            "started_at": int(started_at),
            "expires_at": int(expires_at),
            "remaining_seconds": max(0, remaining),
            "expired": remaining <= 0,
            "local": False}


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


def validate_png(data: bytes) -> tuple[int, int] | None:
    """(width, height) if `data` is a PNG with a sane IHDR, else None.

    Checks the 8-byte signature and the first chunk: length 13, type IHDR,
    positive dimensions. A truncated/garbage screencap (device going
    offline mid-frame) must never be served to the browser as an image.
    """
    if not data or len(data) < 33 or data[:8] != PNG_SIGNATURE:
        return None
    ihdr_len = struct.unpack(">I", data[8:12])[0]
    if ihdr_len != 13 or data[12:16] != b"IHDR":
        return None
    width, height = struct.unpack(">II", data[16:24])
    if not (0 < width <= 16384 and 0 < height <= 16384):
        return None
    return width, height


def _load_pil_image():
    """Pillow's Image module, or None when Pillow is not importable."""
    try:
        from PIL import Image
        return Image
    except Exception:
        return None


def _convert_frame_to_jpeg(png: bytes) -> bytes | None:
    """Downscale to max width 540 + JPEG q70. None if Pillow unavailable.

    Raises on a Pillow decode/encode failure; the caller then falls back
    to serving the original PNG rather than no frame at all.
    """
    image_mod = _load_pil_image()
    if image_mod is None:
        return None
    img = image_mod.open(io.BytesIO(png))
    img.load()
    if img.width > MAX_FRAME_WIDTH:
        height = max(1, round(img.height * MAX_FRAME_WIDTH / img.width))
        resample = getattr(image_mod, "LANCZOS", None)
        if resample is None:  # very old Pillow
            resample = image_mod.Resampling.LANCZOS
        img = img.resize((MAX_FRAME_WIDTH, height), resample)
    if img.mode != "RGB":
        img = img.convert("RGB")
    out = io.BytesIO()
    img.save(out, format="JPEG", quality=JPEG_QUALITY)
    jpeg = out.getvalue()
    if jpeg[:2] != b"\xff\xd8":  # JPEG SOI marker; never serve junk
        raise ValueError("JPEG encode produced invalid bytes")
    return jpeg


def _frame_snapshot() -> dict:
    return {"data": _screen_cache.get("data") or b"",
            "png": _screen_cache.get("png") or b"",
            "format": _screen_cache.get("format"),
            "ts": _screen_cache.get("ts") or 0.0,
            "source_bytes": _screen_cache.get("source_bytes") or 0}


def screen_info(now: float | None = None) -> dict:
    """Frame status for /health and /session; never triggers a capture."""
    now = time.time() if now is None else now
    snap = _frame_snapshot()
    with _lock:
        error = _state["last_frame_error"]
        count = _state["frame_count"]
    return {"bytes": len(snap["data"]),
            "format": snap["format"],
            "age_seconds": (round(now - snap["ts"], 1)
                            if snap["data"] and snap["ts"] else None),
            "error": error,
            "count": count,
            "source_bytes": snap["source_bytes"]}


def _record_frame_error(msg: str) -> None:
    with _lock:
        _state["last_frame_error"] = msg


def _capture_frame() -> dict:
    """One screencap -> validated, downscaled frame. Caller holds the lock."""
    now = time.time()
    _screen_cache.update(attempt_ts=now)
    try:
        p = subprocess.run(["adb", "exec-out", "screencap", "-p"],
                           capture_output=True, timeout=20)
    except Exception as e:  # adb missing / timeout: honest error, no crash
        _record_frame_error(f"screencap failed: {e}")
        return _frame_snapshot()
    if p.returncode != 0:
        detail = (p.stderr or b"").decode("utf-8", "replace").strip()
        _record_frame_error(
            f"screencap rc={p.returncode}" + (f": {detail[-200:]}" if detail else ""))
        return _frame_snapshot()
    png = p.stdout or b""
    if validate_png(png) is None:
        _record_frame_error(f"invalid PNG frame ({len(png)} bytes)")
        return _frame_snapshot()
    data, fmt = png, "png"
    try:
        jpeg = _convert_frame_to_jpeg(png)
    except Exception:
        jpeg = None  # Pillow present but failed: PNG fallback still works
    if jpeg:
        data, fmt = jpeg, "jpeg"
    ts = time.time()
    _screen_cache.update(ts=ts, attempt_ts=now, data=data, png=png,
                         format=fmt, source_bytes=len(png))
    with _lock:
        _state.update(last_frame_bytes=len(data), last_frame_at=ts,
                      last_frame_error="",
                      frame_count=_state["frame_count"] + 1)
    return _frame_snapshot()


def get_frame() -> dict:
    """Current frame snapshot, capturing at most once per cache window.

    Single-flight: concurrent polls queue on _screen_lock and then reuse
    the fresh cache instead of each spawning its own screencap. A failed
    capture is also throttled to the same window so an offline device is
    not hammered by every queued poll; the last good frame (if any) is
    returned stale, with the error recorded in state/screen_info.
    """
    now = time.time()
    if _screen_cache.get("data") \
            and now - (_screen_cache.get("ts") or 0.0) < SCREEN_CACHE_SECONDS:
        return _frame_snapshot()
    with _screen_lock:
        now = time.time()
        if _screen_cache.get("data") \
                and now - (_screen_cache.get("ts") or 0.0) < SCREEN_CACHE_SECONDS:
            return _frame_snapshot()
        if now - (_screen_cache.get("attempt_ts") or 0.0) < SCREEN_CACHE_SECONDS \
                and (_screen_cache.get("attempt_ts") or 0.0):
            return _frame_snapshot()  # just tried; don't stampede adb
        return _capture_frame()


def screen_png() -> bytes:
    """Original PNG frame bytes (fallback endpoint / legacy callers)."""
    frame = get_frame()
    if frame["png"]:
        return frame["png"]
    return frame["data"] if frame["format"] == "png" else b""


def screen_jpeg() -> bytes:
    """Downscaled JPEG frame bytes, or b"" when only PNG is available."""
    frame = get_frame()
    return frame["data"] if frame["format"] == "jpeg" else b""


def _reset_screen_cache() -> None:
    """Clear cached frame + frame state (tests / fresh session)."""
    _screen_cache.update(ts=0.0, attempt_ts=0.0, data=b"", bytes=b"",
                         png=b"", format=None, source_bytes=0)
    with _lock:
        _state.update(last_frame_bytes=0, last_frame_at=None,
                      last_frame_error="", frame_count=0)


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
    screen = screen_info()
    with _lock:
        info = {"device": DEVICE_NAME, "android": ANDROID,
                "resolution": f"{w}x{h}", "pkg": _state["pkg"],
                "apk_url": _state["apk_url"], "pid": pid.strip(),
                "hello": _state["hello"],
                "auto_running": _state["auto_running"],
                "device_online": dev["online"],
                "device_state": dev["state"],
                "device_error": dev["error"],
                "screen": screen,
                "last_frame_bytes": _state["last_frame_bytes"],
                "last_frame_at": _state["last_frame_at"],
                "last_frame_error": _state["last_frame_error"],
                "frame_count": _state["frame_count"],
                "frame_available": bool(screen["bytes"]),
                "frame_age_seconds": screen["age_seconds"],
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
button:disabled{background:#8fa6ba;cursor:default;opacity:.85}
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
<li id=expiryNote>Yeh link <b>temporary hai (55 minute)</b> aur jiske paas link hai wo mobile control kar sakta hai — <b>link kisi ko share mat karo</b>.</li>
<li>Screen ruk jaye to <b>Reconnect</b> dabao. Phir bhi na chale to Muse se naya link mango.</li>
</ol>
<button id=emulatorBtn disabled>Emulator status loading…</button>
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
let localMode=false, lastFrameBytes=0, lastFrameFormat='';
const nowT=()=>new Date().toLocaleTimeString();
function setStatus(m){statusEl.textContent='Status: '+m+' ('+nowT()+')'}
function fmt(s){s=Math.max(0,s);return Math.floor(s/60)+'m '+String(s%60).padStart(2,'0')+'s'}
function fmtBytes(n){return n>=1024?Math.round(n/1024)+' KB':n+' B'}
setInterval(()=>{ if(localMode){ expiryEl.textContent='Local mode — koi expiry nahi';
   expiryEl.className=''; return; }
 if(remaining===null) return; remaining=Math.max(0,remaining-1);
 expiryEl.textContent = remaining>0 ? 'Session baaki: '+fmt(remaining)+' — phir link expire ho jayega'
                                     : 'Session expired — Muse se naya link mango';
 expiryEl.className = remaining===0?'dead':(remaining<300?'warn':'');
 // Overlay only on repeated poll failure (below), not countdown alone:
 // server clock starts slightly before the tunnel/sleep, so 0 can precede
 // the real end by a few seconds.
},1000);
function showExpired(){ if(localMode) return; // local: overlay kabhi nahi
 if(!expired){expired=true;
 document.getElementById('expiredOverlay').style.display='block';} }
function hideExpired(){ expired=false;
 document.getElementById('expiredOverlay').style.display='none'; }
function showFrame(b,format){
 const u=URL.createObjectURL(b);
 img.src=u; if(frameUrl) URL.revokeObjectURL(frameUrl); frameUrl=u;
 lastFrameAt=Date.now(); lastFrameBytes=b.size; lastFrameFormat=format;
 screenFails=0;
 document.getElementById('staleBanner').style.display='none';
 connEl.textContent='connected · live screen har 0.5s refresh · frame '
  +fmtBytes(b.size)+' '+format+' · age 0s';
}
async function pollScreen(){
 try{
  // Halka downscaled JPEG pehle; server par JPEG na ho (Pillow nahi /
  // frame nahi) to 404/503 par PNG fallback.
  let r=await fetch('/screen.jpg?t='+Date.now(),{cache:'no-store'});
  let format='jpeg';
  if(r.status===404||r.status===503){
   r=await fetch('/screen.png?t='+Date.now(),{cache:'no-store'});
   format='png';
  }
  if(r.ok){ const b=await r.blob();
   if(b.size>0) showFrame(b,format);
   else { screenFails++; markStale('screen frame khaali mila, retry ho raha hai…'); }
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
  localMode=!!s.local;
  if(localMode){ remaining=null;
   expiryEl.textContent='Local mode — koi expiry nahi'; expiryEl.className='';
   document.getElementById('expiryNote').innerHTML=
    '<b>Local mode — koi expiry nahi.</b> Yeh page tumhari apni machine par hai; phir bhi link kisi ko share mat karo.';
  } else remaining=s.remaining_seconds;
  const scr=s.screen||{};
  const frameBytes=scr.bytes||lastFrameBytes, frameFormat=scr.format||lastFrameFormat;
  connEl.textContent='connected · live screen har 0.5s refresh'
   +(frameBytes?' · frame '+fmtBytes(frameBytes)+(frameFormat?' '+frameFormat:'')
     +' · age '+(scr.age_seconds!==null&&scr.age_seconds!==undefined?scr.age_seconds+'s':'?'):'')
   +(scr.error?' · frame error: '+scr.error:'');
  const eb=document.getElementById('emulatorBtn');
  eb.disabled=true;
  eb.textContent=s.device_online?'Emulator chal raha hai'
                                 :'Emulator offline — dynahook emulator chalao';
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
    # HTTP/1.1 + Content-Length on every response: keep-alive actually
    # works through the tunnel instead of a fresh HTTP/1.0 connection
    # (with an unframed body) for every 500 ms frame poll.
    protocol_version = "HTTP/1.1"
    timeout = 60  # idle keep-alive threads eventually release

    def log_message(self, *a):  # keep runner logs clean
        pass

    def handle(self):
        try:
            super().handle()
        except (TimeoutError, ConnectionResetError, BrokenPipeError):
            self.close_connection = True  # idle keep-alive / tunnel dropped

    def _send(self, code, body, ctype="application/json",
              extra_headers=None, head_only=False):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        elif isinstance(body, str):
            body = body.encode()
        elif body is None:
            body = b""
        try:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection",
                             "close" if self.close_connection else "keep-alive")
            for name, value in (extra_headers or {}).items():
                self.send_header(name, str(value))
            self.end_headers()
            if body and not head_only:
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True  # browser/tunnel went away mid-frame

    def _send_frame(self, wanted: str, head_only=False):
        """wanted: 'jpeg' or 'png'. 503 = no frame; 404 = format unavailable
        (JPEG requested but Pillow missing, so the page falls back to PNG)."""
        frame = get_frame()
        info = screen_info()
        headers = {"X-DynaHook-Frame-Format": frame["format"] or "none",
                   "X-DynaHook-Frame-Bytes": info["bytes"],
                   "X-DynaHook-Frame-Source-Bytes": info["source_bytes"],
                   "X-DynaHook-Frame-Age-Seconds":
                       "" if info["age_seconds"] is None else info["age_seconds"]}
        if not frame["data"]:
            self._send(503, {"ok": False, "error": info["error"] or "no frame",
                             "screen": info},
                       extra_headers=headers, head_only=head_only)
        elif wanted == "jpeg" and frame["format"] != "jpeg":
            self._send(404, {"ok": False,
                             "error": "jpeg frame unavailable; use /screen.png",
                             "screen": info},
                       extra_headers=headers, head_only=head_only)
        elif wanted == "jpeg":
            self._send(200, frame["data"], "image/jpeg",
                       extra_headers=headers, head_only=head_only)
        else:
            png = frame["png"] or (frame["data"]
                                   if frame["format"] == "png" else b"")
            if png:
                self._send(200, png, "image/png",
                           extra_headers=headers, head_only=head_only)
            else:
                self._send(404, {"ok": False,
                                 "error": "png frame unavailable; use /screen.jpg",
                                 "screen": info},
                           extra_headers=headers, head_only=head_only)

    def _handle_get(self, head_only=False):
        path = self.path.split("?", 1)[0]
        if path == "/screen.jpg":
            self._send_frame("jpeg", head_only=head_only)
        elif path == "/screen.png":
            self._send_frame("png", head_only=head_only)
        elif path == "/session":
            self._send(200, session_info(), head_only=head_only)
        elif path == "/health":
            dev = device_status()
            self._send(200, {"ok": True, "device_online": dev["online"],
                             "device_state": dev["state"],
                             "device_error": dev["error"],
                             "screen": screen_info(),
                             **session_timing()}, head_only=head_only)
        elif path in ("/", "/index.html"):
            self._send(200, PAGE, "text/html; charset=utf-8",
                       head_only=head_only)
        else:
            self._send(404, {"error": "not found"}, head_only=head_only)

    def do_GET(self):
        self._handle_get()

    def do_HEAD(self):
        self._handle_get(head_only=True)

    def do_POST(self):
        # Always consume the request body exactly, or the next request on
        # this keep-alive connection would be parsed from leftover bytes.
        try:
            n = int(self.headers.get("Content-Length", 0) or 0)
        except (TypeError, ValueError):
            n = 0
        raw = self.rfile.read(n) if n > 0 else b""
        try:
            data = json.loads(raw or b"{}")
            if not isinstance(data, dict):
                data = {}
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
        fn = routes.get(self.path.split("?", 1)[0])
        if not fn:
            self._send(404, {"error": "not found"})
            return
        try:
            self._send(200, fn())
        except Exception as e:
            self._send(500, {"ok": False, "error": str(e)})


def main():
    mode = "local mode, no expiry" if is_local_mode() \
        else f"{SESSION_MINUTES} min session"
    log_event(f"session server starting on :{PORT} ({DEVICE_NAME}, {ANDROID}, "
              f"{mode})")
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    server.daemon_threads = True
    server.serve_forever()


if __name__ == "__main__":
    main()
