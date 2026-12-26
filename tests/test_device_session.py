"""Device session server: expiry, offline state, page robustness, HTTP smoke."""
import importlib.util
import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

_spec = importlib.util.spec_from_file_location(
    "device_session_server",
    Path(__file__).parent.parent / "scripts" / "device_session_server.py")
srv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(srv)


def test_default_session_is_55_minutes():
    assert srv.DEFAULT_SESSION_MINUTES == 55
    assert 1 <= srv.SESSION_MINUTES <= 55
    assert srv.SCREEN_CACHE_SECONDS == 0.3


def test_session_timing_countdown_and_expiry():
    t = srv.session_timing(now=1000, started_at=1000, minutes=55)
    assert t["remaining_seconds"] == 55 * 60
    assert t["expires_at"] == 1000 + 3300
    assert t["expired"] is False
    t = srv.session_timing(now=1000 + 3300, started_at=1000, minutes=55)
    assert t["remaining_seconds"] == 0 and t["expired"] is True
    t = srv.session_timing(now=1000 + 99999, started_at=1000, minutes=55)
    assert t["remaining_seconds"] == 0 and t["expired"] is True


@pytest.mark.parametrize("rc,out,online,state", [
    (0, "device", True, "device"),
    (1, "error: device offline", False, "offline"),
    (1, "error: no devices/emulators found", False, "no-device"),
    (1, "unauthorized", False, "unauthorized"),
    (1, "", False, "unknown"),
])
def test_parse_device_state(rc, out, online, state):
    assert srv.parse_device_state(rc, out) == (online, state)


def test_scale_tap_and_wm_size():
    assert srv.scale_tap(0.5, 0.5, 1080, 2340) == (539, 1169)
    assert srv.scale_tap(2, -1, 1080, 2340) == (1079, 0)
    assert srv.parse_wm_size("Physical size: 1080x2340") == (1080, 2340)
    assert srv.parse_wm_size("nope") is None


def test_session_info_offline_state(monkeypatch):
    monkeypatch.setattr(srv, "adb", lambda *a, **k: (1, "error: no devices/emulators found"))
    srv._device_cache.update(ts=0.0)
    srv._screen_cache.update(ts=0.0, png=b"")
    info = srv.session_info()
    assert info["device_online"] is False
    assert info["device_state"] == "no-device"
    assert info["device_error"]
    assert info["frame_available"] is False
    assert info["session_minutes"] == srv.SESSION_MINUTES
    assert info["remaining_seconds"] > 0
    assert info["expired"] is False


def test_session_info_online_state(monkeypatch):
    def fake_adb(*a, **k):
        if a[:1] == ("get-state",):
            return 0, "device"
        if a[:2] == ("shell", "pidof"):
            return 0, "4321"
        if a[:3] == ("shell", "wm", "size"):
            return 0, "Physical size: 1080x2340"
        return 0, ""
    monkeypatch.setattr(srv, "adb", fake_adb)
    srv._device_cache.update(ts=0.0)
    srv._size_cache.update(ts=0.0)
    info = srv.session_info()
    assert info["device_online"] is True
    assert info["pid"] == "4321"
    assert info["resolution"] == "1080x2340"


def test_page_has_robustness_ui():
    page = srv.PAGE
    for needle in [
        "Session expired", "Muse se naya link mango",  # expired state
        "expiredOverlay", "tapMarker", "Reconnect",     # marker + reconnect
        "pollScreen(); // 500ms",                       # faster refresh + backoff
        "cache:'no-store'", "Date.now()",               # cache-bust
        "staleBanner", "deviceBanner", "expiry",        # stale/offline/countdown
        "share mat karo", "Auto Explore", "manual",     # instructions
        "device coordinates",                           # tap confirmation
        "sessionFails>=5",                              # repeated-failure expiry
    ]:
        assert needle in page, needle


def test_http_smoke_no_device(monkeypatch):
    monkeypatch.setattr(srv, "adb", lambda *a, **k: (1, "error: no devices/emulators found"))
    srv._device_cache.update(ts=0.0)
    srv._screen_cache.update(ts=0.0, png=b"")
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), srv.Handler)
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as r:
            assert r.status == 200
            assert b"DynaHook Device Session" in r.read()
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/session", timeout=5) as r:
            info = json.loads(r.read())
        assert info["device_online"] is False
        assert info["remaining_seconds"] > 0
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5) as r:
            assert json.loads(r.read())["ok"] is True
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/screen.png", timeout=5) as r:
            assert r.status == 200  # offline placeholder, never black/broken
            assert r.headers.get("X-DynaHook-Offline") == "1"
            assert srv.validate_png(r.read()) == (540, 1170)
    finally:
        httpd.shutdown()
