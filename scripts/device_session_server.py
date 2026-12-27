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
import shutil
import struct
import subprocess
import threading
import time
import urllib.request
import zlib
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
try:
    from dynahook.dynamic_workflow import (
        API_MODULES, RuleMatchScreenshotGate, build_report,
        classify_module, explain_screenshot, exported_activities,
        match_event_to_rules, parse_current_activity, parse_ui_dump,
        report_html, rule_match_caption, run_activity_tester,
        run_all_sequence, summarize_events, workflow_status)
except Exception:  # server still runs standalone; workflow extras off
    API_MODULES = ["crypto", "network", "storage", "webview", "ui",
                   "activity", "instrument", "system"]
    build_report = report_html = run_activity_tester = None
    run_all_sequence = summarize_events = None
    match_event_to_rules = rule_match_caption = None
    RuleMatchScreenshotGate = None
    exported_activities = lambda m: list(m.get("activities", []))
    explain_screenshot = parse_ui_dump = parse_current_activity = None
    classify_module = lambda t: "system"
    workflow_status = lambda **kw: []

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
    # MobSF-style workflow state (own tools, no Frida)
    "installed": False, "explored": False, "report_exported": False,
    "events": [], "screenshots": [], "shot_data": {}, "shot_seq": 0,
    # Rule-match findings: screenshot sirf tab jab rule match ho
    "findings": [], "finding_seq": 0, "evidence_level": "L0",
    "activity_test": None, "activity_test_running": False,
    # Run All: saaray tests auto sequence mein
    "run_all": {"running": False, "paused": False, "steps": [],
                "summary": None},
}
_rule_gate = RuleMatchScreenshotGate(
    cooldown_seconds=float(os.environ.get(
        "DYNAHOOK_RULE_SHOT_COOLDOWN", "60") or 60)) \
    if RuleMatchScreenshotGate else None
_capturing_rule_shot = threading.Event()
_run_all_stop = threading.Event()
_run_all_pause = threading.Event()  # set = paused (manual takeover)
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


def record_event(module: str, source: str, detail: str,
                 evidence_level: str = "", activity: str = "",
                 _capture: bool = True) -> dict:
    """API Monitor event, source-tagged honestly: agent-hook only for
    real agent messages; adb-observed/user/trigger/activity-tester
    otherwise (P2/P3 hooks not yet proven on-device).

    Rule-match screenshot evidence: jab event kisi rule (AM-xxx /
    category) se match kare ya evidence level barhe, tabhi screenshot
    khud liya jata hai aur finding ke sath attach hota hai — har event
    par nahi. Same rule+activity cooldown mein duplicate nahi."""
    if match_event_to_rules is not None:
        from dynahook.dynamic_workflow import _redact_detail
        detail = _redact_detail(detail, limit=500)
    ev = {"ts": time.strftime("%H:%M:%S"), "module": module,
          "source": source, "detail": detail}
    if evidence_level:
        ev["evidence_level"] = evidence_level
    if activity:
        ev["activity"] = activity
    with _lock:
        _state["events"].append(ev)
        _state["events"] = _state["events"][-500:]
        prev_level = _state.get("evidence_level", "L0")
        if evidence_level in ("L1", "L2", "L3") and \
                evidence_level > prev_level:
            _state["evidence_level"] = evidence_level
            ev["evidence_rose"] = f"{prev_level}->{evidence_level}"
    if _capture and not _capturing_rule_shot.is_set():
        try:
            maybe_capture_rule_match(ev)
        except Exception:
            pass  # evidence capture kabhi event pipeline na tore
    return ev


def maybe_capture_rule_match(ev: dict, sync: bool = False) -> list:
    """Event -> rule-match findings + screenshot (cooldown-gated).

    Returns findings created/updated. Capture runs in a thread so a
    chatty hook never blocks the API Monitor; sync=True for tests."""
    if match_event_to_rules is None:
        return []
    matches = match_event_to_rules(ev)
    if not matches and ev.get("evidence_rose"):
        matches = [{"rule_id": None,
                    "title": f"Evidence level barha "
                             f"({ev['evidence_rose']})",
                    "category": ev.get("module") or "system",
                    "evidence_level": ev.get("evidence_level", "L1"),
                    "source": ev.get("source", "adb-observed"),
                    "status": "candidate — analyst verification needed",
                    "matched_detail": str(ev.get("detail", ""))[:240],
                    "module": ev.get("module") or "system",
                    "ts": ev.get("ts", ""),
                    "activity": ev.get("activity", "")}]
    created = []
    for match in matches:
        with _lock:
            _state["finding_seq"] += 1
            finding = {"id": _state["finding_seq"], **match,
                       "screenshot_id": None, "screenshot_url": None}
            _state["findings"].append(finding)
            _state["findings"] = _state["findings"][-200:]
        created.append(finding)
        gate_key = match.get("rule_id") or f"evidence-{match['category']}"
        allowed = (_rule_gate.check_and_mark(
            gate_key, match.get("activity", ""))
            if _rule_gate else True)
        if not allowed:
            finding["screenshot_note"] = (
                "duplicate rule+activity cooldown mein hai — "
                "pehla screenshot hi evidence hai")
            continue

        def _capture(finding=finding):
            _capturing_rule_shot.set()
            try:
                label = (f"rule-match {finding.get('rule_id') or ''} "
                         f"{finding.get('title', '')}").strip()
                r = take_screenshot(label, step="rule-match",
                                    activity=finding.get("activity", ""),
                                    kind="rule-match", finding=finding)
                if r.get("ok"):
                    shot = r["screenshot"]
                    with _lock:
                        finding["screenshot_id"] = shot["id"]
                        finding["screenshot_url"] = shot["url"]
                        if shot.get("activity"):
                            finding["activity"] = shot["activity"]
                else:
                    finding["screenshot_note"] = r.get(
                        "error", "screenshot fail")
            finally:
                _capturing_rule_shot.clear()

        if sync:
            _capture()
        else:
            threading.Thread(target=_capture, daemon=True).start()
    return created


def log_event(msg: str, source: str = "adb-observed") -> None:
    with _lock:
        _state["log"].append({"ts": time.strftime("%H:%M:%S"), "msg": msg})
        _state["log"] = _state["log"][-200:]
    record_event(classify_module(msg), source, msg)


def _adb_candidate_paths(env=None, home=None):
    env = os.environ if env is None else env
    home = Path.home() if home is None else Path(home)
    roots = []
    for var in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        if env.get(var):
            roots.append(Path(env[var]).expanduser())
    roots += [home / "Android" / "Sdk", Path("/opt/android-sdk"),
              Path(__file__).resolve().parent.parent / "android-sdk",
              home / "workspace" / "android-sdk"]
    seen, out = set(), []
    for r in roots:
        c = r / "platform-tools" / "adb"
        if str(c) not in seen:
            seen.add(str(c)); out.append(c)
    return out


def resolve_adb(env=None, home=None, which=None, exists=None):
    """Find adb even when the server subprocess PATH lacks platform-tools.

    Order: $DYNAHOOK_ADB, PATH, $ANDROID_HOME/$ANDROID_SDK_ROOT,
    ~/Android/Sdk, /opt/android-sdk, <repo>/android-sdk,
    ~/workspace/android-sdk. Returns str path or None (never a guess)."""
    env = os.environ if env is None else env
    which = shutil.which if which is None else which
    exists = os.path.exists if exists is None else exists
    explicit = env.get("DYNAHOOK_ADB")
    if explicit and exists(str(Path(explicit).expanduser())):
        return str(Path(explicit).expanduser())
    found = which("adb")
    if found:
        return found
    for cand in _adb_candidate_paths(env, home):
        if exists(str(cand)):
            return str(cand)
    return None


_adb_cache = {"path": None, "ts": 0.0}


def adb_path(refresh: bool = False):
    now = time.time()
    if refresh or now - _adb_cache["ts"] > 10:
        _adb_cache.update(path=resolve_adb(), ts=now)
    return _adb_cache["path"]


ADB_NOT_FOUND = ("adb not found (PATH, $ANDROID_HOME, ~/Android/Sdk, "
                 "/opt/android-sdk checked) — fix: ./install.sh "
                 "--with-emulator, phir dynahook emulator --doctor chalao")


def adb(*args: str, timeout: int = 60) -> tuple[int, str]:
    path = adb_path()
    if not path:
        return 1, ADB_NOT_FOUND
    try:
        p = subprocess.run([path, *args], capture_output=True, text=True,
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
    path = adb_path()
    if not path:
        _record_frame_error(ADB_NOT_FOUND)
        return _frame_snapshot()
    try:
        p = subprocess.run([path, "exec-out", "screencap", "-p"],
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


_placeholder_cache = b""


def offline_placeholder_png() -> bytes:
    """Stdlib PNG shown when emulator offline: phone never black/broken.

    Pillow (if present) draws the text; otherwise a navy panel with light
    bars is generated with zlib/struct only. Text: Emulator offline -
    doctor chalao."""
    global _placeholder_cache
    if _placeholder_cache:
        return _placeholder_cache
    w, h = 540, 1170
    image_mod = _load_pil_image()
    if image_mod is not None:
        try:
            from PIL import ImageDraw
            img = image_mod.new("RGB", (w, h), (10, 22, 38))
            d = ImageDraw.Draw(img)
            lines = ["Emulator offline", "", "Mobile screen load",
                     "nahi ho rahi.", "", "Fix:", "dynahook emulator",
                     "--doctor chalao,", "phir dynahook emulator",
                     "--apk app.apk", "", "VMware: VT-x tick +",
                     "Memory min 4 GB",
                     "(8 GB recommended)"]
            y = 180
            for line in lines:
                d.text((40, y), line, fill=(219, 231, 243))
                y += 42
            out = io.BytesIO(); img.save(out, format="PNG")
            _placeholder_cache = out.getvalue()
            return _placeholder_cache
        except Exception:
            pass
    def chunk(kind, data):
        return (struct.pack(">I", len(data)) + kind + data
                + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF))
    rows = []
    for y in range(h):
        # navy bg, teal header band, light "text" bars in middle
        if y < 140:
            px = b"\x2f\x6b\x4f"
        elif 300 < y < 900 and (y // 42) % 2 == 0 and 60 < (y % 400) < 380:
            px = b"\xdb\xe7\xf3"
        else:
            px = b"\x0a\x16\x26"
        rows.append(b"\x00" + px * w)
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    _placeholder_cache = (PNG_SIGNATURE + chunk(b"IHDR", ihdr)
                          + chunk(b"IDAT", zlib.compress(b"".join(rows)))
                          + chunk(b"IEND", b""))
    return _placeholder_cache


def _reset_screen_cache() -> None:
    """Clear cached frame + frame state (tests / fresh session)."""
    _screen_cache.update(ts=0.0, attempt_ts=0.0, data=b"", bytes=b"",
                         png=b"", format=None, source_bytes=0)
    with _lock:
        _state.update(last_frame_bytes=0, last_frame_at=None,
                      last_frame_error="", frame_count=0)


def _manual_takeover(action: str) -> None:
    """Manual control kabhi band nahi: Run All chal raha ho to user ke
    tap/key/swipe/text par auto pause ho jata hai, Resume se aage."""
    with _lock:
        running = _state["run_all"]["running"]
        paused = _state["run_all"]["paused"]
        if running and not paused:
            _state["run_all"]["paused"] = True
            _run_all_pause.set()
    if running and not paused:
        log_event(f"manual takeover ({action}) — Run All pause ho gaya, "
                  "Resume dabao to auto aage chalega", source="user")


def do_tap(x_frac: float, y_frac: float) -> dict:
    _manual_takeover("tap")
    _state["explored"] = True
    w, h = device_size()
    x, y = scale_tap(x_frac, y_frac, w, h)
    rc, out = adb("shell", "input", "tap", str(x), str(y), timeout=15)
    log_event(f"user tap {x},{y} rc={rc}", source="user")
    return {"ok": rc == 0, "x": x, "y": y, "out": out[-200:]}


KEYS = {"back": "4", "home": "3", "recents": "187", "enter": "66",
        "menu": "82", "power": "26"}


def do_key(name: str) -> dict:
    _manual_takeover("key")
    code = KEYS.get(name)
    if not code:
        return {"ok": False, "error": f"unknown key {name}"}
    rc, out = adb("shell", "input", "keyevent", code, timeout=15)
    log_event(f"user key {name} rc={rc}", source="user")
    return {"ok": rc == 0, "key": name, "out": out[-200:]}


def do_swipe(direction: str) -> dict:
    _manual_takeover("swipe")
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
    log_event(f"user swipe {direction} rc={rc}", source="user")
    return {"ok": rc == 0, "direction": direction, "out": out[-200:]}


def do_text(text: str) -> dict:
    _manual_takeover("text")
    safe = text.replace(" ", "%s")
    rc, out = adb("shell", "input", "text", safe, timeout=15)
    log_event(f"user text ({len(text)} chars) rc={rc}", source="user")
    return {"ok": rc == 0, "chars": len(text), "out": out[-200:]}


def _wait_if_paused() -> None:
    while _run_all_pause.is_set() and not _run_all_stop.is_set():
        time.sleep(0.3)


def _auto_explore_sync(pkg: str) -> dict:
    """Monkey auto-explore, Stop par process kill, pause par wait."""
    log_event(f"auto-explore started for {pkg} (monkey seed 42, 200 events)", source="trigger")
    path = adb_path()
    if not path:
        return {"ok": False, "detail": ADB_NOT_FOUND}
    try:
        proc = subprocess.Popen(
            [path, "shell", "monkey", "-p", pkg, "--seed", "42",
             "--throttle", "200", "-v", "200"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    except Exception as e:
        return {"ok": False, "detail": f"monkey start fail: {e}"}
    deadline = time.time() + 300
    while proc.poll() is None:
        if _run_all_stop.is_set():
            proc.kill()
            log_event("auto-explore stopped by user", source="user")
            return {"ok": False, "stopped": True,
                    "detail": "user ne Stop dabaya"}
        if time.time() > deadline:
            proc.kill()
            return {"ok": False, "detail": "auto-explore timeout 300s"}
        time.sleep(0.5)
    rc = proc.returncode
    log_event(f"auto-explore finished rc={rc}; manual control open", source="trigger")
    return {"ok": rc == 0, "detail": f"monkey 200 events rc={rc}"}


def _auto_explore(pkg: str) -> None:
    _auto_explore_sync(pkg)
    with _lock:
        _state["auto_running"] = False


def do_auto() -> dict:
    with _lock:
        if _state["auto_running"]:
            return {"ok": False, "error": "auto-explore already running"}
        _state["auto_running"] = True
        pkg = _state["pkg"]
    _state["explored"] = True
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
            _state.update(pkg=pkg, apk_url=apk_url, hello=None,
                          installed=True)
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
        if hello:
            _state["installed"] = True
    if hello:
        record_event("instrument", "agent-hook",
                     f"DYNAHOOK_HELLO pid={hello.get('pid')} "
                     f"agent={hello.get('agent_version')} "
                     f"self_tests={hello.get('self_tests')}")
    log_event(f"inject done pkg={pkg} pid={out.strip()} hello={bool(hello)}")
    return {"ok": hello is not None, "pid": out.strip(), "hello": hello}


def _ui_snapshot() -> tuple[str, dict]:
    """(current activity, parsed UI) via uiautomator dump. Fail-soft:
    explanation phir bhi banti hai, sirf UI texts kam hote hain."""
    activity, ui = "", {"texts": [], "buttons": [], "inputs": [],
                        "elements": 0}
    try:
        rc, out = adb("shell", "dumpsys", "window", "windows", timeout=15)
        if parse_current_activity:
            activity = parse_current_activity(out)
        adb("shell", "uiautomator", "dump",
            "/sdcard/dynahook_window_dump.xml", timeout=20)
        rc, xml = adb("shell", "cat", "/sdcard/dynahook_window_dump.xml",
                      timeout=15)
        if rc == 0 and parse_ui_dump:
            ui = parse_ui_dump(xml)
    except Exception:
        pass
    return activity, ui


def take_screenshot(label: str = "manual", step: str = "manual",
                    activity: str = "", kind: str = "",
                    finding: dict | None = None) -> dict:
    """Capture frame into gallery + auto explanation (deterministic,
    no LLM/ML): activity, step, visible UI, evidence, next check."""
    frame = get_frame()
    png = frame.get("png") or (frame.get("data")
                               if frame.get("format") == "png" else b"")
    if not png:
        return {"ok": False, "error": "no frame yet — emulator online hai?"}
    cur_activity, ui = _ui_snapshot()
    activity = activity or cur_activity
    ts = time.strftime("%H:%M:%S")
    with _lock:
        _state["shot_seq"] += 1
        sid = _state["shot_seq"]
        _state["shot_data"][sid] = png
        evidence = "L1" if _state["hello"] else "L0"
        pkg = _state["pkg"]
        findings = _state.get("findings") or []
    if finding:
        evidence = finding.get("evidence_level") or evidence
    explanation = (explain_screenshot(
        label=label, step=step, activity=activity, pkg=pkg, ts=ts, ui=ui,
        evidence_level=evidence, findings=findings)
        if explain_screenshot else {"caption": label})
    kind = kind or ("activity-tester" if step == "activity-tester"
                    else "manual" if step == "manual" else step)
    if finding and rule_match_caption:
        explanation["caption"] = rule_match_caption(
            finding, activity=activity, ts=ts) + " " + \
            explanation.get("caption", "")
        explanation["rule_id"] = finding.get("rule_id")
        explanation["finding_id"] = finding.get("id")
    meta = {"id": sid, "label": label, "step": step, "kind": kind,
            "rule_id": (finding or {}).get("rule_id"),
            "finding_id": (finding or {}).get("id"),
            "activity": activity, "ts": ts, "bytes": len(png),
            "url": f"/screenshot/{sid}.png", "explanation": explanation}
    with _lock:
        _state["screenshots"].append(meta)
        shots = _state["screenshots"]
        if len(shots) > 60:
            # Rule-match screenshots are finding evidence: never let
            # Activity Tester/manual shots evict them from the report.
            evidence = [sh for sh in shots if sh.get("kind") == "rule-match"]
            others = [sh for sh in shots if sh.get("kind") != "rule-match"]
            keep = (evidence[-60:] + others[-(60 - min(len(evidence), 60)):]) if len(evidence) < 60 else evidence[-60:]
            keep_ids = {sh["id"] for sh in keep}
            _state["screenshots"] = [sh for sh in shots if sh["id"] in keep_ids]
            _state["shot_data"] = {i: d for i, d in _state["shot_data"].items()
                                   if i in keep_ids}
    record_event("ui", "adb-observed",
                 f"screenshot {sid} [{kind}]: "
                 f"{explanation.get('caption', label)}", _capture=False)
    return {"ok": True, "screenshot": meta}


def _run_activity_tester_sync(pkg: str) -> dict:
    try:
        apk = "/tmp/session.apk"
        if not os.path.exists(apk):
            urllib.request.urlretrieve(_state["apk_url"], apk)
        from dynahook.apk.axml import manifest_info
        manifest = manifest_info(apk)
        pkg = pkg or manifest.get("package") or _state["pkg"]
        activities = exported_activities(manifest)
        log_event(f"activity tester: {len(activities)} exported "
                  f"activities in {pkg}", source="activity-tester")
        if run_activity_tester is None:
            raise RuntimeError("dynamic_workflow module unavailable")
        result = run_activity_tester(
            pkg, activities, adb,
            should_stop=_run_all_stop.is_set,
            wait_if_paused=_wait_if_paused,
            screenshot_fn=lambda act: (take_screenshot(
                f"activity: {act.rsplit('.', 1)[-1]}",
                step="activity-tester", activity=act)
                .get("screenshot") or {}).get("id"),
            on_event=lambda row: record_event(
                "activity", "activity-tester",
                f"{row['activity']} -> "
                f"{'started' if row['started'] else 'FAILED: ' + row['error']}"))
        with _lock:
            _state["activity_test"] = result
        log_event(f"activity tester done: {result['started']}/"
                  f"{result['total']} started", source="activity-tester")
        return {"ok": True, "activity_test": result,
                "detail": f"{result['started']}/{result['total']} "
                          "exported activities started"}
    except Exception as e:
        with _lock:
            _state["activity_test"] = {"pkg": pkg, "total": 0,
                                       "started": 0, "failed": 0,
                                       "results": [], "error": str(e)}
        log_event(f"activity tester error: {e}", source="activity-tester")
        return {"ok": False, "detail": f"activity tester error: {e}"}


def _activity_tester_thread(pkg: str) -> None:
    try:
        _run_activity_tester_sync(pkg)
    finally:
        with _lock:
            _state["activity_test_running"] = False


def do_activity_test(pkg: str = "") -> dict:
    dev = device_status()
    if not dev["online"]:
        return {"ok": False, "error": "emulator offline hai — pehle "
                "dynahook emulator chalao, phir Activity Tester "
                f"({dev.get('state', 'unknown')}: {dev.get('error', '')})"}
    with _lock:
        if _state["activity_test_running"]:
            return {"ok": False, "error": "activity tester already running"}
        _state["activity_test_running"] = True
    threading.Thread(target=_activity_tester_thread,
                     args=(pkg or _state["pkg"],), daemon=True).start()
    return {"ok": True, "msg": "activity tester chal raha hai — "
                               "exported activities launch + screenshot"}


def _run_all_thread(apk_url: str, pkg: str) -> None:
    def on_step(steps):
        with _lock:
            _state["run_all"]["steps"] = steps

    def cb_connect():
        dev = device_status()
        return {"ok": dev["online"],
                "detail": ("emulator online" if dev["online"] else
                           f"emulator offline ({dev['state']}): "
                           f"{dev['error']} — dynahook emulator chalao")}

    def cb_install():
        if apk_url:
            r = do_install(apk_url, pkg)
            return {"ok": r.get("ok", False),
                    "detail": f"installed {pkg}" if r.get("ok")
                    else f"install fail: {r.get('error') or r.get('out', '')}"}
        rc, out = adb("shell", "pm", "path", pkg, timeout=15)
        ok = rc == 0 and "package:" in out
        if ok:
            with _lock:
                _state["installed"] = True
        return {"ok": ok, "detail": f"{pkg} pehle se installed hai"
                if ok else f"{pkg} installed nahi aur APK URL bhi nahi diya"}

    def cb_inject():
        r = do_inject()
        return {"ok": r.get("ok", False), "hello": r.get("hello"),
                "detail": f"DYNAHOOK_HELLO pid={r.get('pid')}"
                if r.get("ok") else "hello nahi aaya — agent inject "
                "check karo (P1 hello proven hai, app crash ho sakta hai)"}

    def cb_activity():
        with _lock:
            if _state["activity_test_running"]:
                return {"ok": False, "detail": "activity tester pehle se chal raha hai"}
            _state["activity_test_running"] = True
        try:
            return _run_activity_tester_sync(pkg)
        finally:
            with _lock:
                _state["activity_test_running"] = False

    def cb_explore():
        _state["explored"] = True
        with _lock:
            _state["auto_running"] = True
        try:
            return _auto_explore_sync(pkg)
        finally:
            with _lock:
                _state["auto_running"] = False

    def cb_api():
        with _lock:
            events = list(_state["events"])
        summary = summarize_events(events) if summarize_events else {}
        log_event(f"API monitor collect: {summary.get('total', 0)} events "
                  f"by_source={summary.get('by_source', {})}",
                  source="trigger")
        return {"ok": True, "events_summary": summary,
                "detail": f"{summary.get('total', 0)} events collect "
                          "(source-tagged, agent-hook sirf asal hello)"}

    def cb_shot():
        r = take_screenshot("run-all final", step="run-all")
        return {"ok": r.get("ok", False), "screenshot": r.get("screenshot"),
                "detail": "screenshot gallery mein save" if r.get("ok")
                else r.get("error", "screenshot fail")}

    def cb_report():
        report = build_report(session_info()) if build_report else {}
        with _lock:
            _state["report_exported"] = True
        return {"ok": bool(report), "report": {
                    "evidence_level": report.get("evidence_level"),
                    "events": len(report.get("events", []))},
                "detail": "report tayyar — Export Report HTML/JSON dabao"}

    callbacks = {"connect": cb_connect, "install": cb_install,
                 "inject": cb_inject, "activity_test": cb_activity,
                 "explore": cb_explore, "api_monitor": cb_api,
                 "screenshot": cb_shot, "report": cb_report}
    try:
        if run_all_sequence is None:
            raise RuntimeError("dynamic_workflow module unavailable")
        summary = run_all_sequence(
            callbacks, should_stop=_run_all_stop.is_set,
            wait_if_paused=_wait_if_paused, on_step=on_step)
        with _lock:
            _state["run_all"]["summary"] = summary
            _state["run_all"]["steps"] = summary["steps"]
        log_event(f"Run All khatam: {summary['summary']}, evidence "
                  f"{summary['evidence_level']}, AMASA Index N/A",
                  source="trigger")
    except Exception as e:
        log_event(f"Run All error: {e}", source="trigger")
        with _lock:
            _state["run_all"]["summary"] = {"summary": f"error: {e}",
                                            "steps": _state["run_all"]["steps"]}
    finally:
        with _lock:
            _state["run_all"]["running"] = False
            _state["run_all"]["paused"] = False
        _run_all_pause.clear()


def do_run_all(apk_url: str = "", pkg: str = "") -> dict:
    """Aik button: saaray tests auto sequence mein, aik aik nahi."""
    with _lock:
        if _state["run_all"]["running"]:
            return {"ok": False, "error": "Run All pehle se chal raha hai"}
        _run_all_stop.clear(); _run_all_pause.clear()
        _state["run_all"] = {"running": True, "paused": False,
                             "steps": [], "summary": None}
        pkg = pkg or _state["pkg"]
        apk_url = apk_url or _state["apk_url"]
        _state["pkg"] = pkg
    log_event(f"Run All start: {pkg} — connect>install>inject>activity>"
              "explore>api-monitor>screenshot>report", source="trigger")
    threading.Thread(target=_run_all_thread, args=(apk_url, pkg),
                     daemon=True).start()
    return {"ok": True, "msg": "Run All chal gaya — saaray tests auto "
            "sequence mein honge, manual control kabhi bhi le sakte ho "
            "(auto pause ho jayega), Stop bhi hai"}


def do_run_all_stop() -> dict:
    _run_all_stop.set(); _run_all_pause.clear()
    log_event("Run All stop requested by user", source="user")
    return {"ok": True, "msg": "Stop bhej diya — current step ruk jayega"}


def do_run_all_resume() -> dict:
    with _lock:
        _state["run_all"]["paused"] = False
    _run_all_pause.clear()
    log_event("Run All resume — auto testing aage chalegi", source="user")
    return {"ok": True, "msg": "Resume ho gaya — auto testing aage chalegi"}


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
                "device_error": dev["error"], "adb_path": adb_path(),
                "adb_found": bool(adb_path()),
                "boot_error": os.environ.get("DYNAHOOK_BOOT_ERROR", ""),
                "emulator_ram_mb": int(os.environ.get(
                    "DYNAHOOK_EMULATOR_RAM_MB", "3072") or 3072),
                "emulator_cores": int(os.environ.get(
                    "DYNAHOOK_EMULATOR_CORES", "2") or 2),
                "screen": screen,
                "last_frame_bytes": _state["last_frame_bytes"],
                "last_frame_at": _state["last_frame_at"],
                "last_frame_error": _state["last_frame_error"],
                "frame_count": _state["frame_count"],
                "frame_available": bool(screen["bytes"]),
                "frame_age_seconds": screen["age_seconds"],
                "log": list(_state["log"][-50:]),
                "events": list(_state["events"][-200:]),
                "api_modules": API_MODULES,
                "screenshots": list(_state["screenshots"]),
                "findings": list(_state["findings"]),
                "rule_match_screenshots": [
                    sh for sh in _state["screenshots"]
                    if sh.get("kind") == "rule-match"],
                "evidence_level": _state.get("evidence_level", "L0"),
                "activity_test": _state["activity_test"],
                "activity_test_running": _state["activity_test_running"],
                "run_all": {"running": _state["run_all"]["running"],
                            "paused": _state["run_all"]["paused"],
                            "steps": list(_state["run_all"]["steps"]),
                            "summary": _state["run_all"]["summary"]},
                "workflow_steps": workflow_status(
                    device_online=dev["online"],
                    installed=_state["installed"],
                    hello=bool(_state["hello"]),
                    activity_test_done=bool(_state["activity_test"]),
                    activity_test_running=_state["activity_test_running"],
                    event_count=len(_state["events"]),
                    explored=_state["explored"],
                    report_exported=_state["report_exported"])}
    info.update(session_timing())
    return info


PAGE = """<!doctype html><html lang=en><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>DynaHook Device Session — Dynamic Console — Pixel 5 Android 11</title>
<style>
*{box-sizing:border-box}body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;background:#f3f6fa;color:#10233b;margin:0}
a{color:#33566e}.layout{display:flex;min-height:100vh}
aside{width:232px;flex:0 0 232px;background:#0a1626;color:#dbe7f3;padding:20px 16px;display:flex;flex-direction:column;gap:6px}
.logo{font-size:21px;font-weight:800;color:#fff;letter-spacing:.2px}.logo span{color:#7fa3a1}
.tag{font-size:12px;color:#93a9bf;margin:2px 0 18px;line-height:1.5}
.nav{padding:9px 11px;border-radius:8px;font-size:14px;color:#c7d6e6}
.nav.on{background:#16283f;color:#fff;font-weight:700}
.sidefoot{margin-top:auto;font-size:12px;color:#93a9bf;line-height:1.6;border-top:1px solid #1d324d;padding-top:12px}
main{flex:1;min-width:0}
header{background:#fff;border-bottom:1px solid #dbe4ee;padding:14px 22px;display:flex;flex-wrap:wrap;gap:10px 22px;align-items:center;justify-content:space-between}
h1{font-size:20px;margin:0}.sub{color:#63788f;font-size:13px;margin-top:2px}
#expiry{font-weight:800;font-size:16px}#expiry.warn{color:#b45309}#expiry.dead{color:#b91c1c}
#conn{color:#63788f;font-size:13px}
.grid{display:grid;grid-template-columns:380px 1fr;gap:20px;padding:20px;align-items:start}
@media(max-width:980px){.grid{grid-template-columns:1fr}aside{display:none}}
.card{background:#fff;border:1px solid #dbe4ee;border-radius:14px;padding:16px;margin-bottom:16px}
.card h3{margin:0 0 10px;font-size:15px}.note{color:#63788f;font-size:13px;line-height:1.55}
.phone{background:#0b1220;border-radius:40px;padding:12px;width:356px;max-width:94vw;margin:0 auto;position:relative;box-shadow:0 12px 32px rgba(10,22,38,.22)}
.phone:before{content:"";display:block;width:110px;height:5px;border-radius:3px;background:#26384f;margin:2px auto 10px}
.phone img{width:100%;border-radius:28px;display:block;cursor:pointer;background:#000;min-height:560px;object-fit:cover}
.phonecap{text-align:center;color:#93a9bf;font-size:12px;padding:9px 0 3px}
button{background:#33566e;color:#fff;border:0;border-radius:8px;padding:9px 14px;margin:3px;cursor:pointer;font-size:14px}
button:hover{background:#28465c}button.alt{background:#e8eff6;color:#10233b}button.go{background:#5f8f7b}
button:disabled{background:#8fa6ba;cursor:default;opacity:.9}
input,select{padding:9px;border:1px solid #dbe4ee;border-radius:8px;width:100%;margin:3px 0;font-size:14px;background:#fff}
.row{display:flex;flex-wrap:wrap;gap:2px;align-items:center}.row input{flex:1;width:auto}
#status{background:#eef4fb;border:1px solid #c9d9ea;border-radius:8px;padding:9px 11px;min-height:20px;font-size:14px;margin-bottom:8px}
#log{font-family:ui-monospace,monospace;font-size:12px;white-space:pre-wrap;max-height:240px;overflow:auto;background:#0a1626;color:#c7e3d4;border-radius:10px;padding:11px}
.kv{display:grid;grid-template-columns:130px 1fr;gap:5px 10px;font-size:13px}.kv b{color:#63788f;font-weight:600}
.pill{display:inline-block;padding:2px 9px;border-radius:99px;font-size:12px;font-weight:700;background:#e8eff6;color:#33566e}
.pill.ok{background:#e3f0e8;color:#2f6b4f}.pill.bad{background:#fbe7e7;color:#9b2c2c}.pill.warn{background:#fdf0d8;color:#92580a}
.ev{display:grid;grid-template-columns:repeat(4,1fr);gap:8px}
.ev div{border:1px solid #dbe4ee;border-radius:10px;padding:10px;text-align:center;color:#93a9bf;background:#f8fafc}
.ev div b{display:block;font-size:17px}.ev div small{font-size:11px;line-height:1.35;display:block}
.ev div.lit{border-color:#5f8f7b;background:#eef6f1;color:#2f6b4f}
.score{font-size:34px;font-weight:800;color:#33566e}.score small{font-size:14px;color:#63788f}
.banner{display:none;border-radius:10px;padding:12px 14px;margin:14px 20px 0;font-weight:600}
#deviceBanner{background:#fef3c7;border:1px solid #f59e0b;color:#78350f}
#staleBanner{background:#e0e7ff;border:1px solid #6366f1;color:#312e81}
#expiredOverlay{display:none;position:fixed;inset:0;background:rgba(10,22,38,.94);color:#fff;z-index:50;padding:60px 24px;text-align:center}
#expiredOverlay h2{font-size:29px}
#tapMarker{position:absolute;width:36px;height:36px;border:3px solid #22c55e;border-radius:50%;pointer-events:none;display:none;transform:translate(-50%,-50%);z-index:5;box-shadow:0 0 0 2px rgba(0,0,0,.35)}
ol{margin:6px 0;padding-left:20px;line-height:1.65;font-size:14px}
.steps{display:flex;flex-wrap:wrap;gap:6px}.step{border:1px solid #dbe4ee;border-radius:99px;padding:5px 11px;font-size:12px;color:#63788f;background:#f8fafc}
.step.done{background:#e3f0e8;color:#2f6b4f;border-color:#5f8f7b;font-weight:700}
.step.running{background:#fdf0d8;color:#92580a;border-color:#f59e0b;font-weight:700}
.step.failed{background:#fbe7e7;color:#9b2c2c;border-color:#e5a3a3;font-weight:700}
.step.skipped,.step.stopped{background:#eef2f7;color:#63788f}
button.stop{background:#b91c1c}button.big{font-size:16px;padding:12px 20px;font-weight:800}
table.evtab{border-collapse:collapse;width:100%;font-size:12px}
table.evtab td,table.evtab th{border-bottom:1px solid #e8eff6;padding:5px 6px;text-align:left;vertical-align:top}
.gal{display:flex;flex-wrap:wrap;gap:8px}.gal figure{margin:0;width:104px}
.gal img{width:104px;border-radius:10px;border:1px solid #dbe4ee}
.gal figcaption{font-size:11px;color:#63788f;word-break:break-word}
</style></head><body>
<div id=expiredOverlay>
<h2>Session expired — link khatam ho gaya</h2>
<p>Yeh temporary link ab kaam nahi karega. Ghabrana nahi, mobile kharab nahi hai.</p>
<p><b>Muse ko bolo: "naya session link do"</b> — naya fresh link mil jayega (55 minute ke liye).</p>
<p style=color:#cbd5e1>Session expired. Ask Muse for a new link.</p>
<button onclick=reconnect()>Reconnect try karo</button>
</div>
<div class=layout>
<aside>
<div class=logo>Dyna<span>Hook</span></div>
<div class=tag>Dynamic Analysis Console<br>Self-built · no Frida · no ML</div>
<div class="nav on">Dynamic Analysis</div>
<div class=nav>Live Device — Pixel 5</div>
<div class=nav>Hook Events</div>
<div class=nav>Evidence L0–L3</div>
<div class=nav>Risk / AMASA Index</div>
<div class=nav>Session Report</div>
<div class=sidefoot>Real Android 11 emulator<br>API 30 · x86_64<br>Authorized lab apps only.<br>Link share mat karo — jiske paas link hai wo mobile control kar sakta hai.</div>
</aside>
<main>
<header>
<div><h1>Dynamic Analysis — Live Device</h1>
<div class=sub>Real emulator streamed live · Google Pixel 5 · Android 11 (API 30, x86_64) · MobSF-style session</div></div>
<div style=text-align:right><div id=expiry>Session time loading…</div><div id=conn>connecting…</div></div>
</header>
<div id=deviceBanner class=banner></div>
<div id=staleBanner class=banner></div>
<div class=grid>
<section>
<div class=phone id=phone><img id=screen alt="live device screen"><div id=tapMarker></div>
<div class=phonecap>Google Pixel 5 · Android 11 · tap screen = asal tap</div></div>
<div class=card style=margin-top:16px><h3>Manual control</h3>
<div id=status>Status: ready — screen par tap karo.</div>
<div class=row>
<button class=alt onclick="key('back')">‹ Back</button>
<button class=alt onclick="key('home')">Home</button>
<button class=alt onclick="key('recents')">Recents</button>
<button class=alt onclick="key('enter')">Enter</button></div>
<div class=row>
<button class=alt onclick="swipe('up')">Swipe Up</button>
<button class=alt onclick="swipe('down')">Swipe Down</button>
<button class=alt onclick="swipe('left')">Swipe Left</button>
<button class=alt onclick="swipe('right')">Swipe Right</button></div>
<div class=row><input id=text placeholder="text type karo, phir Send">
<button onclick=sendText()>Send Text</button></div>
<div class=row><button id=emulatorBtn disabled>Emulator status loading…</button>
<button class=alt onclick=reconnect()>Reconnect</button></div>
</div>
</section>
<section>
<div class=card><h3>Dynamic workflow — MobSF-style, apne tools (no Frida)</h3>
<div class=steps id=steps>steps loading…</div>
<p class=note>MobSF Frida + Genymotion/Android Studio use karta hai; DynaHook same workflow
apne emulator console + apne agent se karta hai. Agent hello proven hai (P1);
native GOT/SSL (P2) aur Java ART hooks (P3) abhi on-device proven nahi — events
source-tagged hain, Frida parity claim nahi.</p></div>
<div class=card><h3>1 · Target APK</h3>
<select id=target>
<option value="https://github.com/satishpatnayak/MyTest/raw/master/AndroGoat.apk|owasp.sat.agoat">AndroGoat (lab training app)</option>
<option value="https://github.com/t0thkr1s/allsafe-android/releases/download/v.1.6/allsafe.apk|infosecadventures.allsafe">allsafe v1.6 (lab training app)</option>
<option value="custom">Custom APK URL…</option>
</select>
<input id=customUrl placeholder="Custom APK URL (https://…/app.apk)" style=display:none>
<input id=customPkg placeholder="Package name (com.example.app)" style=display:none>
<div class=row>
<button class="go big" id=runAllBtn onclick=runAll()>▶ Run All Tests — saaray auto</button>
<button class=stop id=runAllStopBtn onclick=runAllStop() style=display:none>■ Stop</button>
<button class=alt id=runAllResumeBtn onclick=runAllResume() style=display:none>Resume Auto</button></div>
<p class=note><b>Aik button, saaray tests auto:</b> Connect → Install → Inject Agent + Hello →
Activity Tester → Auto Explore → API Monitor → Screenshot → Report. Aik aik dabana nahi parega.
Beech mein manual tap/key karoge to auto <b>pause</b> ho jayega, Resume se aage chalega. Stop kabhi bhi.</p>
<div id=runall class=note>Run All abhi nahi chalaya.</div>
<div class=row>
<button onclick=install()>Install APK</button>
<button onclick=inject()>Inject Agent + Hello</button>
<button class=go onclick=auto()>Auto Explore</button>
<button onclick=activityTest()>Activity Tester</button>
<button class=alt onclick=shot()>Screenshot</button></div>
<div class=row><a href=/report.html><button class=alt>Export Report HTML</button></a>
<a href=/report.json><button class=alt>Export Report JSON</button></a></div>
<div id=actresult class=note>Activity Tester: exported activities aik aik karke launch + screenshot (MobSF jaisa).</div>
<p class=note>Auto-explore (monkey seed 42, 200 events) ke baad bhi manual control open rehta hai.
Secure app auto ko block kare to khud tap/type karke aage barho — manual exploration hamesha available hai.</p>
</div>
<div class=card><h3>2 · Session status</h3><div class=kv id=info>loading…</div>
<p class=note id=framestats>frame stats loading…</p></div>
<div class=card><h3>3 · Evidence level (L0–L3)</h3>
<div class=ev>
<div id=ev0><b>L0</b><small>static only</small></div>
<div id=ev1><b>L1</b><small>code / agent reached app</small></div>
<div id=ev2><b>L2</b><small>sensitive data observed</small></div>
<div id=ev3><b>L3</b><small>leak / exploit confirmed</small></div>
</div>
<p class=note id=evnote>Abhi L0 hai. Agent hello aane par L1 hoga; L2/L3 sirf asal runtime evidence par — kabhi guess nahi.</p></div>
<div class=card><h3>4 · Scoring — AMASA Index</h3>
<div class=score id=score>N/A <small>/ 100</small></div>
<p class=note>AMASA Index = 70 × (CVSS/10) + 30 × Business Criticality — static aur dynamic dono mein aik hi system.
Findings score honay tak Index <b>N/A</b> rahega, zero nahi. EPSS/LEV deterministic local estimates hain, official scores nahi.</p></div>
<div class=card><h3>5 · API Monitor — live events</h3>
<div class=row><select id=evfilter onchange=renderEvents()>
<option value="">All modules</option><option>crypto</option><option>network</option>
<option>storage</option><option>webview</option><option>ui</option>
<option>activity</option><option>instrument</option><option>system</option></select></div>
<div style="max-height:280px;overflow:auto"><table class=evtab>
<thead><tr><th>Time</th><th>Module</th><th>Source</th><th>Detail</th></tr></thead>
<tbody id=evbody><tr><td colspan=4>events loading…</td></tr></tbody></table></div>
<p class=note>Source sach batata hai: <b>agent-hook</b> = asal agent message,
<b>adb-observed/user/trigger/activity-tester</b> = bahar se dekha gaya.
Crypto/network/storage/webview hook specs tayyar hain, on-device proof P2/P3 pending hai.</p>
<div id=log>events loading…</div></div>
<div class=card><h3>6 · Screenshots gallery — auto explanation</h3>
<p class=note><b>Rule-match screenshot sirf tab liya jata hai jab vulnerability/rule
match ho</b> — har event par nahi. Activity Tester screenshots alag labelled hain.
Same rule+activity par cooldown mein duplicate screenshot nahi banta.</p>
<div class=row><select id=galfilter onchange=renderGallery(window._shots||[])>
<option value="">All screenshots</option>
<option value="rule-match">Rule-match screenshots</option>
<option value="activity-tester">Activity Tester screenshots</option>
<option value="manual">Manual / Run All</option></select></div>
<div id=findings class=note>Findings: abhi koi rule match nahi howa.</div>
<div class=gal id=gallery>
<p class=note>Abhi koi screenshot nahi — Screenshot ya Activity Tester dabao.</p></div></div>
<div class=card><h3>Kaise use karein / How to use</h3>
<ol>
<li><b>Phone screen par tap karo</b> — wahi tap real mobile par jayega. Green circle + status line confirm karegi.</li>
<li><b>▶ Run All Tests</b> dabao — saaray tests auto sequence mein chalenge. Ya aik aik test khud choose karke bhi chala sakte ho.</li>
<li>Login/secure screen par ruk jaye to manual tap + text se aage barho.</li>
<li id=expiryNote>Yeh link <b>temporary hai (55 minute)</b> — <b>link kisi ko share mat karo</b>.</li>
<li>Screen ruk jaye to <b>Reconnect</b> dabao; phir bhi na chale to Muse se naya link mango.</li>
</ol></div>
</section>
</div>
</main></div>
<script>
const img=document.getElementById('screen'), statusEl=document.getElementById('status'),
 expiryEl=document.getElementById('expiry'), connEl=document.getElementById('conn');
let remaining=null, sessionFails=0, screenFails=0, lastFrameAt=0, frameUrl=null, expired=false;
let localMode=false, lastFrameBytes=0, lastFrameFormat='', lastReason='', screenDelay=500, sessionDelay=1000;
const nowT=()=>new Date().toLocaleTimeString();
function setStatus(m){statusEl.textContent='Status: '+m+' ('+nowT()+')'}
function fmt(s){s=Math.max(0,s);return Math.floor(s/60)+'m '+String(s%60).padStart(2,'0')+'s'}
function fmtBytes(n){return n>=1024?Math.round(n/1024)+' KB':n+' B'}
function esc(s){return String(s==null?'':s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]))}
function reasonText(s){
 if(!s) return '';
 if(s.adb_found===false) return 'adb nahi mila — fix: ./install.sh --with-emulator, phir dynahook emulator --doctor chalao. (adb not found in PATH/SDK)';
 if(s.boot_error) return 'Emulator boot nahi hua: '+s.boot_error+' — VMware VT-x tick + Memory min 4 GB (8 GB recommended) check karo, doctor chalao.';
 const scr=s.screen||{};
 if(!s.device_online) return 'Emulator offline hai ('+(s.device_state||'unknown')+')'
   +(s.device_error?': '+s.device_error:'')
   +' — fix: dynahook emulator --doctor, phir dynahook emulator --apk app.apk. VMware mein VT-x tick lazmi hai.';
 if(scr.error) return 'Screen frame error: '+scr.error+' — emulator boot honay do, Reconnect dabao.';
 return '';
}
function showReason(s){
 const r=reasonText(s); lastReason=r;
 const db=document.getElementById('deviceBanner');
 if(r){ db.textContent='⚠ '+r; db.style.display='block'; }
 else if(s&&s.device_online) db.style.display='none';
 return r;
}
setInterval(()=>{ if(localMode){ expiryEl.textContent='Local mode — koi expiry nahi';
   expiryEl.className=''; return; }
 if(remaining===null) return; remaining=Math.max(0,remaining-1);
 expiryEl.textContent = remaining>0 ? 'Session baaki: '+fmt(remaining)+' — phir link expire ho jayega'
                                     : 'Session expired — Muse se naya link mango';
 expiryEl.className = remaining===0?'dead':(remaining<300?'warn':'');
},1000);
function showExpired(){ if(localMode) return;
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
  let r=await fetch('/screen.jpg?t='+Date.now(),{cache:'no-store'});
  let format='jpeg';
  if(r.status===404){
   r=await fetch('/screen.png?t='+Date.now(),{cache:'no-store'});
   format='png';
  }
  if(r.ok){ const b=await r.blob();
   const offline=r.headers.get('X-DynaHook-Offline')==='1';
   if(b.size>0) showFrame(b,offline?'offline-placeholder':format);
   if(offline){
    const reason=r.headers.get('X-DynaHook-Offline-Reason')||lastReason||'emulator offline';
    markStale('Live mobile screen load nahi ho rahi — '+reason);
    screenDelay=Math.min(5000,screenDelay*2||1000);
   } else screenDelay=500;
  } else { screenFails++; screenDelay=Math.min(5000,screenDelay*2||1000);
   markStale('screen frame nahi mila (HTTP '+r.status+') — '+(lastReason||'session status check karo')+', retry '+Math.round(screenDelay/1000)+'s mein…'); }
 }catch(e){ screenFails++; screenDelay=Math.min(5000,screenDelay*2||1000);
  markStale('screen connection fail ('+screenFails+') — server band ho sakta hai; dynahook emulator dobara chalao, retry '+Math.round(screenDelay/1000)+'s mein…'); }
 setTimeout(pollScreen,screenDelay);
}
function markStale(m){ const b=document.getElementById('staleBanner');
 const age=lastFrameAt?Math.round((Date.now()-lastFrameAt)/1000):null;
 b.textContent='Screen purani/stale hai'+(age!==null?' — last frame '+age+'s pehle':'')+'. '+m;
 b.style.display='block'; }
pollScreen(); // 500ms, errors par backoff 5s tak
function setEvidence(level,note){
 for(let i=0;i<4;i++) document.getElementById('ev'+i).className=i<=level?'lit':'';
 if(note) document.getElementById('evnote').textContent=note;
}
async function pollSession(){
 try{
  const r=await fetch('/session?t='+Date.now(),{cache:'no-store'});
  if(!r.ok) throw new Error('HTTP '+r.status);
  const s=await r.json(); sessionFails=0; sessionDelay=1000; hideExpired(); showReason(s);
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
  document.getElementById('framestats').textContent=
   'Frame: '+(frameBytes?fmtBytes(frameBytes):'—')+' '+(frameFormat||'')+
   ' · age '+(scr.age_seconds!==null&&scr.age_seconds!==undefined?scr.age_seconds+'s':'—')+
   ' · frames '+(scr.count||0)+(scr.error?' · error: '+scr.error:'');
  const eb=document.getElementById('emulatorBtn');
  eb.disabled=true;
  eb.textContent=s.device_online?'Emulator chal raha hai'
                                 :'Emulator offline — dynahook emulator chalao';
  showReason(s);
  document.getElementById('info').innerHTML=
   '<b>Device</b><span>'+esc(s.device)+' · '+esc(s.android)+'</span>'+
   '<b>Resolution</b><span>'+esc(s.resolution)+'</span>'+
   '<b>Emulator RAM / cores</b><span>'+esc(s.emulator_ram_mb||3072)+' MB ('+
     ((s.emulator_ram_mb||3072)/1024).toFixed(1)+' GB) · '+
     esc(s.emulator_cores||2)+' cores — minimum 2 GB / 1 core (slow), recommended 3 GB / 2 cores, max tumhari marzi (badalna ho: dynahook emulator --setup)</span>'+
   '<b>Package</b><span>'+esc(s.pkg)+'</span>'+
   '<b>PID</b><span>'+esc(s.pid||'-')+'</span>'+
   '<b>Device state</b><span><span class="pill '+(s.device_online?'ok':'bad')+'">'+
     (s.device_online?'online':'OFFLINE ('+esc(s.device_state)+')')+'</span></span>'+
   '<b>Agent hello</b><span>'+(s.hello?esc(JSON.stringify(s.hello)):'not yet — Inject dabao')+'</span>'+
    '<b>adb</b><span>'+esc(s.adb_path||'NOT FOUND — install.sh --with-emulator chalao')+'</span>'+
   '<b>Mode</b><span>'+(localMode?'local (Kali), no expiry':'cloud session, temporary')+
     (s.auto_running?' · <span class="pill warn">AUTO-EXPLORE RUNNING</span>':'')+'</span>';
  if(s.hello) setEvidence(1,'L1 — agent app process ke andar hai (hello mila). L2/L3 ke liye asal runtime evidence chahiye.');
  else setEvidence(0,'Abhi L0 hai. Agent hello aane par L1 hoga; L2/L3 sirf asal runtime evidence par — kabhi guess nahi.');
  const idx=(s.risk&&s.risk.amasa_index_max)||s.amasa_index_max;
  document.getElementById('score').innerHTML=
   (idx!==null&&idx!==undefined?esc(idx):'N/A')+' <small>/ 100</small>';
  window._events=s.events||[]; window._shots=s.screenshots||[];
  renderEvents(); renderGallery(window._shots);
  const finds=s.findings||[];
  document.getElementById('findings').innerHTML=finds.length
   ? '<b>Findings (rule match): '+finds.length+'</b><br>'+finds.slice().reverse().map(f=>
     esc(f.rule_id||'evidence')+' — '+esc(f.title)+' · '+esc(f.evidence_level)
     +' · '+esc(f.source)+(f.screenshot_url?' · screenshot ✓':' · screenshot: '
     +esc(f.screenshot_note||'pending'))).join('<br>')
   : 'Findings: abhi koi rule match nahi howa — rule match hote hi screenshot khud finding ke sath add ho jayega.';
  document.getElementById('log').textContent=s.log.map(l=>l.ts+' '+l.msg).join('
');
 }catch(e){ sessionFails++;
  sessionDelay=Math.min(5000,sessionDelay*2||2000);
  connEl.textContent='Session status load nahi ho raha ('+sessionFails+') — server se connection fail, retry '+Math.round(sessionDelay/1000)+'s mein…';
  document.getElementById('info').innerHTML=
   '<b>Device state</b><span><span class="pill bad">STATUS LOAD FAIL</span></span>'+
   '<b>Wajah</b><span>server /session jawab nahi de raha — dynahook emulator chal raha hai? Terminal check karo, phir page refresh karo.</span>'+
   '<b>Last reason</b><span>'+esc(lastReason||'-')+'</span>';
  const db=document.getElementById('deviceBanner');
  db.textContent='⚠ Session status load nahi ho raha — server band ya busy hai. Terminal mein dynahook emulator chalao, phir Reconnect dabao.';
  db.style.display='block';
  if(sessionFails>=5 && !localMode) showExpired();
 }
 setTimeout(pollSession,sessionDelay);
}
pollSession();
function reconnect(){ sessionFails=0; screenFails=0; screenDelay=500; sessionDelay=1000; hideExpired();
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
  pollSession(); return d;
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
const targetEl=document.getElementById('target');
targetEl.onchange=()=>{const c=targetEl.value==='custom';
 document.getElementById('customUrl').style.display=c?'block':'none';
 document.getElementById('customPkg').style.display=c?'block':'none';};
const install=()=>{
 if(targetEl.value==='custom'){
  const url=document.getElementById('customUrl').value.trim(),
        pkg=document.getElementById('customPkg').value.trim();
  if(!url||!pkg){setStatus('Install ✗ — custom APK URL aur package dono do');return;}
  post('/install',{apk_url:url,pkg:pkg},'Install '+pkg); return;
 }
 const[url,pkg]=targetEl.value.split('|');
 post('/install',{apk_url:url,pkg:pkg},'Install '+pkg)};
const inject=()=>post('/inject',{},'Inject Agent + Hello');
const auto=()=>post('/auto',{},'Auto Explore');
const activityTest=()=>post('/activity-test',{},'Activity Tester');
const shot=()=>post('/screenshot',{label:'manual'},'Screenshot');
const runAll=()=>{
 if(targetEl.value==='custom'){
  const url=document.getElementById('customUrl').value.trim(),
        pkg=document.getElementById('customPkg').value.trim();
  if(!url||!pkg){setStatus('Run All ✗ — custom APK URL aur package dono do');return;}
  post('/run-all',{apk_url:url,pkg:pkg},'Run All Tests'); return;
 }
 const[url,pkg]=targetEl.value.split('|');
 post('/run-all',{apk_url:url,pkg:pkg},'Run All Tests')};
const runAllStop=()=>post('/run-all/stop',{},'Run All Stop');
const runAllResume=()=>post('/run-all/resume',{},'Run All Resume');
function renderGallery(shots){
 const g=document.getElementById('gallery');
 const f=(document.getElementById('galfilter')||{}).value||'';
 const kindOf=sh=>sh.kind||(sh.step==='activity-tester'?'activity-tester':sh.step==='manual'?'manual':sh.step);
 let list=(shots||[]).filter(sh=>!f||kindOf(sh)===f
   ||(f==='manual'&&kindOf(sh)==='run-all'));
 if(!list.length){g.innerHTML='<p class=note>'+(f==='rule-match'
  ?'Abhi koi rule-match screenshot nahi — jab rule match hoga tabhi screenshot khud liya jayega aur yahan finding ke sath aayega.'
  :'Is filter mein abhi koi screenshot nahi.')+'</p>';return;}
 g.innerHTML=list.slice().reverse().map(sh=>{const ex=sh.explanation||{};
  return '<figure style="margin:0 0 14px"><img src="'+esc(sh.url)+'" style="max-width:220px;border:1px solid #dbe4ee;border-radius:8px">'
  +'<figcaption class=note><b>['+esc(kindOf(sh))+(sh.rule_id?' · '+esc(sh.rule_id):'')+'] '
  +esc(sh.label)+'</b> · '+esc(sh.ts)+'<br>'
  +esc(ex.caption||'explanation nahi hai')
  +'<br><small>Activity: '+esc(ex.activity||sh.activity||'-')+' · Step: '+esc(ex.step||sh.step||'-')
  +' · Evidence: '+esc(ex.evidence_level||'-')
  +(ex.next_checks&&ex.next_checks.length?'<br>Next check: '+esc(ex.next_checks.join('; ')):'')
  +'</small></figcaption></figure>'}).join('');}
function renderEvents(){const f=document.getElementById('evfilter').value;
 const evs=(window._events||[]).filter(e=>!f||e.module===f).slice(-80).reverse();
 document.getElementById('evbody').innerHTML=evs.length?evs.map(e=>
  '<tr><td>'+esc(e.ts)+'</td><td>'+esc(e.module)+'</td><td>'+esc(e.source)
  +'</td><td>'+esc(e.detail)+'</td></tr>').join('')
  :'<tr><td colspan=4>Is module mein abhi koi event nahi.</td></tr>';}
</script></body></html>
"""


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
            # Offline placeholder (200 image) so phone frame is never
            # black/broken; exact reason travels in headers + /health.
            dev = device_status()
            reason = (info["error"] or dev["error"] or dev["state"]
                      or "emulator offline")
            headers.update({"X-DynaHook-Offline": "1",
                            "X-DynaHook-Frame-Format": "placeholder-png",
                            "X-DynaHook-Offline-Reason": reason[:200]})
            self._send(200, offline_placeholder_png(), "image/png",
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
                             "device_error": dev["error"], "adb_path": adb_path(),
                "adb_found": bool(adb_path()),
                "boot_error": os.environ.get("DYNAHOOK_BOOT_ERROR", ""),
                             "screen": screen_info(),
                             **session_timing()}, head_only=head_only)
        elif path in ("/report.json", "/report.html"):
            _state["report_exported"] = True
            report = build_report(session_info()) if build_report else {}
            if path.endswith(".json"):
                self._send(200, report, extra_headers={
                    "Content-Disposition":
                    "attachment; filename=dynahook-dynamic-report.json"},
                    head_only=head_only)
            else:
                self._send(200, report_html(report, dict(_state["shot_data"])) if report_html else "",
                           "text/html; charset=utf-8", extra_headers={
                    "Content-Disposition":
                    "attachment; filename=dynahook-dynamic-report.html"},
                    head_only=head_only)
        elif path.startswith("/screenshot/") and path.endswith(".png"):
            try:
                sid = int(path.split("/")[2].split(".")[0])
            except (IndexError, ValueError):
                sid = -1
            data = _state["shot_data"].get(sid)
            if data:
                self._send(200, data, "image/png", head_only=head_only)
            else:
                self._send(404, {"error": "no such screenshot"},
                           head_only=head_only)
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
            "/activity-test": lambda: do_activity_test(
                str(data.get("pkg", ""))),
            "/screenshot": lambda: take_screenshot(
                str(data.get("label", "manual"))),
            "/run-all": lambda: do_run_all(
                str(data.get("apk_url", "")), str(data.get("pkg", ""))),
            "/run-all/stop": do_run_all_stop,
            "/run-all/resume": do_run_all_resume,
            "/api/event": lambda: {"ok": True, "event": record_event(
                str(data.get("module") or
                    classify_module(str(data.get("detail", "")))),
                str(data.get("source") or "adb-observed")
                if str(data.get("source") or "") in
                ("agent-hook", "adb-observed", "user", "trigger",
                 "activity-tester") else "adb-observed",
                str(data.get("detail", "")),
                evidence_level=str(data.get("evidence_level", "")),
                activity=str(data.get("activity", ""))),
                "findings": list(_state["findings"][-5:])},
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
              f"{mode}, adb={adb_path() or 'NOT FOUND'})")
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    server.daemon_threads = True
    server.serve_forever()


if __name__ == "__main__":
    main()
