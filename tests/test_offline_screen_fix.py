"""VMware issue: live screen + session status load fail.

adb resolution outside PATH, offline placeholder image + header,
exact-reason frontend, emulator wait/env/boot-failure console.
"""
import http.client, importlib.util, json, threading
from http.server import ThreadingHTTPServer
from pathlib import Path
import pytest
from dynahook import emulator

_spec = importlib.util.spec_from_file_location(
    "device_session_server_offline",
    Path(__file__).parent.parent / "scripts" / "device_session_server.py")
srv = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(srv)

@pytest.fixture(autouse=True)
def clean(monkeypatch):
    srv._reset_screen_cache(); srv._adb_cache.update(path=None, ts=0.0)
    srv._device_cache.update(ts=0.0, online=False, state="unknown", error="")
    monkeypatch.delenv("DYNAHOOK_BOOT_ERROR", raising=False)
    yield
    srv._reset_screen_cache(); srv._adb_cache.update(path=None, ts=0.0)

def test_resolve_adb_sdk_env_home_opt_repo():
    exists = lambda p: p.endswith("platform-tools/adb")
    assert srv.resolve_adb(env={"ANDROID_HOME": "/sdk"}, which=lambda n: None,
                           exists=exists) == "/sdk/platform-tools/adb"
    assert srv.resolve_adb(env={"ANDROID_SDK_ROOT": "/sdk2"}, which=lambda n: None,
                           exists=exists) == "/sdk2/platform-tools/adb"
    assert srv.resolve_adb(env={}, home=Path("/home/u"), which=lambda n: None,
                           exists=lambda p: p == "/home/u/Android/Sdk/platform-tools/adb")
    assert srv.resolve_adb(env={"DYNAHOOK_ADB": "/x/adb"}, which=lambda n: "/usr/bin/adb",
                           exists=lambda p: True) == "/x/adb"
    assert srv.resolve_adb(env={}, home=Path("/no"), which=lambda n: None,
                           exists=lambda p: False) is None

def test_adb_not_found_exact_error(monkeypatch):
    monkeypatch.setattr(srv, "resolve_adb", lambda *a, **k: None)
    srv._adb_cache.update(path=None, ts=0.0)
    # adb_path caches resolve_adb result; force refresh path
    monkeypatch.setattr(srv, "adb_path", lambda refresh=False: None)
    rc, out = srv.adb("get-state")
    assert rc == 1 and "adb not found" in out and "doctor" in out

def test_offline_placeholder_valid_png():
    png = srv.offline_placeholder_png()
    assert srv.validate_png(png) == (540, 1170)
    assert srv.offline_placeholder_png() is png

def test_screen_offline_placeholder_header_and_health(monkeypatch):
    monkeypatch.setattr(srv, "adb", lambda *a, **k: (1, "error: no devices/emulators found"))
    monkeypatch.setattr(srv, "adb_path", lambda refresh=False: "/sdk/platform-tools/adb")
    srv._device_cache.update(ts=0.0)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), srv.Handler); httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=5)
        for path in ("/screen.jpg", "/screen.png"):
            conn.request("GET", path); r = conn.getresponse(); body = r.read()
            assert r.status == 200, path
            assert r.getheader("X-DynaHook-Offline") == "1"
            assert "no devices" in (r.getheader("X-DynaHook-Offline-Reason") or "") or \
                   "adb" in (r.getheader("X-DynaHook-Offline-Reason") or "")
            assert srv.validate_png(body) == (540, 1170)
        conn.request("GET", "/health"); r = conn.getresponse()
        health = json.loads(r.read())
        assert health["adb_path"] == "/sdk/platform-tools/adb" and health["adb_found"]
        assert health["device_online"] is False
        conn.request("GET", "/session"); r = conn.getresponse()
        info = json.loads(r.read())
        assert info["device_online"] is False and info["adb_found"]
        conn.close()
    finally:
        httpd.shutdown(); httpd.server_close()

def test_frontend_exact_reason_and_backoff():
    page = srv.PAGE
    for needle in ["reasonText", "showReason", "Live mobile screen load nahi ho rahi",
                   "Session status load nahi ho raha", "X-DynaHook-Offline",
                   "screenDelay=Math.min(5000", "sessionDelay=Math.min(5000",
                   "adb nahi mila", "STATUS LOAD FAIL", "doctor chalao"]:
        assert needle in page, needle

def test_wait_device_online_and_export_env(monkeypatch):
    seq = iter([(1, "offline"), (0, "device")])
    monkeypatch.setattr(emulator, "_run", lambda *a, **k: next(seq))
    monkeypatch.setattr(emulator.time, "sleep", lambda s: None)
    assert emulator.wait_device_online("/sdk/platform-tools/adb", timeout=60) == (True, "device")
    assert emulator.wait_device_online(None) == (False, "adb-not-found")
    sdk = {"root": "/sdk", "adb": "/sdk/platform-tools/adb",
           "emulator": "/sdk/emulator/emulator"}
    emulator._export_sdk_env(sdk)
    import os
    assert os.environ["DYNAHOOK_ADB"] == sdk["adb"]
    assert os.environ["ANDROID_HOME"] == "/sdk"
    assert "/sdk/platform-tools" in os.environ["PATH"]
