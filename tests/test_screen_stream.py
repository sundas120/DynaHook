"""Screen stream: JPEG downscale, PNG fallback, single-flight capture,
HTTP/1.1 keep-alive + Content-Length, /health+/session screen fields,
local mode (DYNAHOOK_LOCAL=1) vs the 55-minute cloud default.

Screencap is faked at the subprocess boundary (no real adb/device):
the fake returns a generated PNG for `adb exec-out screencap -p`.
"""
import http.client
import importlib.util
import io
import json
import struct
import threading
import time
import zlib
from contextlib import contextmanager
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

_spec = importlib.util.spec_from_file_location(
    "device_session_server_screen",
    Path(__file__).parent.parent / "scripts" / "device_session_server.py")
srv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(srv)

try:
    from PIL import Image
except Exception:  # Pillow optional: PNG fallback must still work
    Image = None


def minimal_png(width=4, height=4):
    """Valid PNG bytes built with stdlib only (signature + IHDR + IDAT)."""
    def chunk(kind, data):
        return (struct.pack(">I", len(data)) + kind + data
                + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF))
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)  # RGB
    raw = b"".join(b"\x00" + b"\x20\x40\x60" * width for _ in range(height))
    return (srv.PNG_SIGNATURE + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


def noisy_png(width=1080, height=2340):
    """Full-size phone frame; noise so PNG >> downscaled JPEG."""
    if Image is not None:
        img = Image.effect_noise((width, height), 80).convert("RGB")
        out = io.BytesIO()
        img.save(out, format="PNG")
        return out.getvalue()
    return minimal_png(width, height)


class FakeScreencap:
    """Stands in for subprocess.run for the screencap command only."""

    def __init__(self, png, returncode=0, delay=0.0):
        self.png = png
        self.returncode = returncode
        self.delay = delay
        self.calls = []
        self._lock = threading.Lock()

    def __call__(self, args, capture_output=True, timeout=None, **kw):
        assert args[1:] == ["exec-out", "screencap", "-p"] and args[0].endswith("adb"), args
        with self._lock:
            self.calls.append(list(args))
        if self.delay:
            time.sleep(self.delay)

        class Done:
            pass
        done = Done()
        done.returncode = self.returncode
        done.stdout = self.png if self.returncode == 0 else b""
        done.stderr = b"" if self.returncode == 0 else b"error: device offline"
        return done


@pytest.fixture(autouse=True)
def clean_state(monkeypatch):
    monkeypatch.delenv("DYNAHOOK_LOCAL", raising=False)
    srv._reset_screen_cache()
    srv._device_cache.update(ts=0.0, online=False, state="unknown", error="")
    yield
    srv._reset_screen_cache()
    srv._device_cache.update(ts=0.0, online=False, state="unknown", error="")


def fake_device_online(monkeypatch):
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


@contextmanager
def running_server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), srv.Handler)
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        yield httpd.server_address[1]
    finally:
        httpd.shutdown()
        httpd.server_close()


def get(conn, path):
    conn.request("GET", path)
    resp = conn.getresponse()
    body = resp.read()
    # Every response framed: HTTP/1.1, exact Content-Length, no-store,
    # keep-alive -- the tunnel/black-screen fix.
    assert resp.version == 11, (path, resp.version)
    assert int(resp.getheader("Content-Length")) == len(body), path
    assert resp.getheader("Cache-Control") == "no-store", path
    assert resp.getheader("Connection") == "keep-alive", path
    return resp, body


def test_validate_png_signature_and_ihdr():
    assert srv.validate_png(minimal_png(1080, 2340)) == (1080, 2340)
    assert srv.validate_png(b"") is None
    assert srv.validate_png(b"not a png at all.........") is None
    assert srv.validate_png(srv.PNG_SIGNATURE + b"\x00" * 10) is None
    bad_ihdr = bytearray(minimal_png())
    bad_ihdr[12:16] = b"XXXX"
    assert srv.validate_png(bytes(bad_ihdr)) is None
    zero = bytearray(minimal_png())
    zero[16:20] = struct.pack(">I", 0)  # width 0 in IHDR
    assert srv.validate_png(bytes(zero)) is None


@pytest.mark.skipif(Image is None, reason="Pillow not importable in this env")
def test_jpeg_downscale_to_540_q70(monkeypatch):
    png = noisy_png(1080, 2340)
    fake = FakeScreencap(png)
    monkeypatch.setattr(srv.subprocess, "run", fake)

    frame = srv.get_frame()
    assert frame["format"] == "jpeg"
    assert frame["data"][:2] == b"\xff\xd8"  # JPEG SOI
    assert frame["source_bytes"] == len(png)
    assert len(frame["data"]) < len(png)  # tunnel-friendly
    with Image.open(io.BytesIO(frame["data"])) as img:
        assert img.format == "JPEG"
        assert img.size == (540, 1170)  # max width 540, aspect kept
    assert srv.MAX_FRAME_WIDTH == 540 and srv.JPEG_QUALITY == 70

    # State + screen_info track the frame; cache hit = no new screencap.
    assert srv._state["last_frame_bytes"] == len(frame["data"])
    assert srv._state["last_frame_at"] is not None
    assert srv._state["last_frame_error"] == ""
    assert srv._state["frame_count"] == 1
    info = srv.screen_info()
    assert info["bytes"] == len(frame["data"])
    assert info["format"] == "jpeg"
    assert info["age_seconds"] is not None and info["age_seconds"] < 5
    assert info["error"] == "" and info["count"] == 1
    assert info["source_bytes"] == len(png)
    assert srv.get_frame()["data"] == frame["data"]
    assert len(fake.calls) == 1
    assert srv.screen_jpeg() == frame["data"]
    assert srv.screen_png() == png  # original still available as fallback


def test_png_fallback_when_pillow_unavailable(monkeypatch):
    png = minimal_png(1080, 2340)
    fake = FakeScreencap(png)
    monkeypatch.setattr(srv.subprocess, "run", fake)
    monkeypatch.setattr(srv, "_load_pil_image", lambda: None)
    fake_device_online(monkeypatch)

    frame = srv.get_frame()
    assert frame["format"] == "png"
    assert frame["data"] == png
    assert srv.screen_jpeg() == b""

    with running_server() as port:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            # Page polls JPEG first: 404 here -> falls back to PNG.
            resp, body = get(conn, "/screen.jpg")
            assert resp.status == 404
            assert json.loads(body)["screen"]["format"] == "png"
            resp, body = get(conn, "/screen.png")
            assert resp.status == 200
            assert resp.getheader("Content-Type") == "image/png"
            assert body == png
        finally:
            conn.close()


def test_single_flight_concurrent_polls_one_screencap(monkeypatch):
    fake = FakeScreencap(minimal_png(), delay=0.25)
    monkeypatch.setattr(srv.subprocess, "run", fake)
    monkeypatch.setattr(srv, "_load_pil_image", lambda: None)

    results, errors = [], []

    def poll():
        try:
            results.append(srv.get_frame()["data"])
        except Exception as e:  # pragma: no cover - failure detail
            errors.append(e)

    threads = [threading.Thread(target=poll) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)
    assert not errors
    assert len(results) == 8 and all(r == results[0] and r for r in results)
    assert len(fake.calls) == 1  # no screencap stampede
    assert srv._state["frame_count"] == 1


def test_invalid_frame_records_error_and_503(monkeypatch):
    fake = FakeScreencap(b"garbage, not a png frame")
    monkeypatch.setattr(srv.subprocess, "run", fake)
    fake_device_online(monkeypatch)

    frame = srv.get_frame()
    assert frame["data"] == b"" and frame["format"] is None
    assert "invalid PNG" in srv._state["last_frame_error"]
    assert srv._state["frame_count"] == 0
    assert srv.screen_info()["error"] == srv._state["last_frame_error"]

    with running_server() as port:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            for path in ("/screen.jpg", "/screen.png"):
                resp, body = get(conn, path)
                assert resp.status == 200, path  # offline placeholder image
                assert resp.getheader("X-DynaHook-Offline") == "1"
                assert srv.validate_png(body) == (540, 1170)
                assert srv.screen_info()["count"] == 0  # no fake real frame
        finally:
            conn.close()


def test_http_keep_alive_health_session_screen_fields(monkeypatch):
    png = noisy_png(1080, 2340) if Image is not None else minimal_png(1080, 2340)
    fake = FakeScreencap(png)
    monkeypatch.setattr(srv.subprocess, "run", fake)
    fake_device_online(monkeypatch)
    assert srv.Handler.protocol_version == "HTTP/1.1"

    with running_server() as port:
        # One connection, many requests: keep-alive must really work.
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            resp, body = get(conn, "/screen.jpg")
            if Image is not None:
                assert resp.status == 200
                assert resp.getheader("Content-Type") == "image/jpeg"
                assert body[:2] == b"\xff\xd8"
                expected_format = "jpeg"
            else:  # no Pillow here: 404 -> PNG fallback, like the page
                assert resp.status == 404
                resp, body = get(conn, "/screen.png")
                assert resp.status == 200 and body == png
                expected_format = "png"
            frame_len = len(body) if expected_format == "jpeg" else len(png)

            resp, body = get(conn, "/health")
            health = json.loads(body)
            assert health["ok"] is True
            assert health["device_online"] is True
            assert health["device_state"] == "device"
            assert health["local"] is False
            assert health["remaining_seconds"] > 0
            screen = health["screen"]
            assert screen["bytes"] == frame_len
            assert screen["format"] == expected_format
            assert screen["age_seconds"] is not None
            assert screen["error"] == "" and screen["count"] == 1
            assert screen["source_bytes"] == len(png)

            resp, body = get(conn, "/session")
            info = json.loads(body)
            assert info["device_online"] is True
            assert info["device_state"] == "device"
            assert info["screen"] == screen or info["screen"]["bytes"] == frame_len
            assert info["frame_available"] is True
            assert info["frame_count"] == 1
            assert info["last_frame_bytes"] == frame_len
            assert info["last_frame_error"] == ""

            resp, body = get(conn, "/")
            assert resp.status == 200
            assert b"DynaHook Device Session" in body
            resp, body = get(conn, "/nope")
            assert resp.status == 404
        finally:
            conn.close()


def test_local_mode_no_expiry(monkeypatch):
    monkeypatch.setenv("DYNAHOOK_LOCAL", "1")
    assert srv.is_local_mode() is True
    # Far past any 55-minute window: still not expired, no countdown.
    t = srv.session_timing(now=1000 + 10 * 3600, started_at=1000, minutes=55)
    assert t["local"] is True
    assert t["expired"] is False
    assert t["remaining_seconds"] is None
    assert t["expires_at"] is None

    fake_device_online(monkeypatch)
    info = srv.session_info()
    assert info["local"] is True
    assert info["expired"] is False
    assert info["remaining_seconds"] is None
    assert "screen" in info and info["device_state"] == "device"

    with running_server() as port:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            resp, body = get(conn, "/health")
            health = json.loads(body)
            assert health["local"] is True and health["expired"] is False
            assert health["remaining_seconds"] is None
            assert "screen" in health
        finally:
            conn.close()


def test_cloud_default_unchanged_55_minutes(monkeypatch):
    monkeypatch.delenv("DYNAHOOK_LOCAL", raising=False)
    assert srv.is_local_mode() is False
    t = srv.session_timing(now=1000, started_at=1000, minutes=55)
    assert t["local"] is False
    assert t["remaining_seconds"] == 55 * 60
    assert t["expires_at"] == 1000 + 3300
    assert t["expired"] is False
    t = srv.session_timing(now=1000 + 3300, started_at=1000, minutes=55)
    assert t["expired"] is True and t["remaining_seconds"] == 0


def test_page_jpeg_first_emulator_button_and_local_text():
    page = srv.PAGE
    # JPEG first, PNG fallback on 404; offline = placeholder 200.
    assert page.index("/screen.jpg") < page.index("/screen.png")
    assert "r.status===404" in page and "X-DynaHook-Offline" in page
    # Frame age/bytes in the connection line.
    assert "frame " in page and "age " in page and "fmtBytes" in page
    assert "scr.age_seconds" in page and "scr.bytes" in page
    # Start Emulator status button: disabled, text by device_online.
    assert "id=emulatorBtn disabled" in page
    assert "Emulator chal raha hai" in page
    assert "Emulator offline — dynahook emulator chalao" in page
    assert "s.device_online?'Emulator chal raha hai'" in page
    # Local mode: no countdown text, expired overlay never shows.
    assert "Local mode — koi expiry nahi" in page
    assert "if(localMode) return" in page
    assert "localMode=!!s.local" in page
