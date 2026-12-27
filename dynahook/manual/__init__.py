"""Manual exploration control (user requirement 2026-12-25).

Auto exploration must yield to the user when an app blocks it (login
wall, root/emulator/tamper detection, or no progress), and manual
control must remain available after auto exploration finishes, until
the user explicitly ends the session.

State machine:
    AUTO --blocked--> BLOCKED_MANUAL_REQUIRED --user takes control--> MANUAL
    MANUAL --resume--> AUTO
    AUTO --auto done--> AUTO_DONE_MANUAL   (manual continues)
    any --end--> ENDED
Manual actions are logged as events with source="user".
"""
from __future__ import annotations
import enum, subprocess, time

from ..device import adb, find_adb
from ..events import Event
from ..guard import SIGNALS

KEYEVENTS = {"back": "KEYCODE_BACK", "home": "KEYCODE_HOME",
             "enter": "KEYCODE_ENTER", "menu": "KEYCODE_MENU",
             "recent": "KEYCODE_APP_SWITCH", "power": "KEYCODE_POWER"}

# Extra UI-text signals that mean auto exploration cannot proceed alone.
LOGIN_WALL_NEEDLES = ["sign in", "log in", "login", "otp", "captcha",
                      "verify you are human", "two-factor", "2fa"]

class State(enum.Enum):
    AUTO = "AUTO"
    BLOCKED_MANUAL_REQUIRED = "BLOCKED_MANUAL_REQUIRED"
    MANUAL = "MANUAL"
    AUTO_DONE_MANUAL = "AUTO_DONE_MANUAL"
    ENDED = "ENDED"

class InvalidTransition(Exception):
    pass

_TRANSITIONS = {
    (State.AUTO, "blocked"): State.BLOCKED_MANUAL_REQUIRED,
    (State.AUTO, "take_control"): State.MANUAL,
    (State.AUTO, "auto_done"): State.AUTO_DONE_MANUAL,
    (State.BLOCKED_MANUAL_REQUIRED, "take_control"): State.MANUAL,
    (State.BLOCKED_MANUAL_REQUIRED, "resume"): State.AUTO,
    (State.MANUAL, "resume"): State.AUTO,
    (State.MANUAL, "auto_done"): State.AUTO_DONE_MANUAL,
    (State.AUTO_DONE_MANUAL, "take_control"): State.AUTO_DONE_MANUAL,
}

class SessionControl:
    """Owns exploration mode for one session; records transitions and
    manual actions as source=user events."""
    def __init__(self, session_id="manual", pkg=""):
        self.session_id, self.pkg = session_id, pkg
        self.state = State.AUTO
        self.blocked_reason = None
        self.events = []
        self._seq = 0

    def _event(self, api, args):
        self._seq += 1
        e = Event(session_id=self.session_id, seq=self._seq,
                  module="manual", api=api, source="user",
                  pkg=self.pkg, args=args).validate()
        self.events.append(e)
        return e

    def transition(self, action, reason=None):
        if action == "end":
            if self.state is State.ENDED:
                raise InvalidTransition("session already ended")
            self.state = State.ENDED
            self._event("session.end", {"reason": reason or "user_ended"})
            return self.state
        key = (self.state, action)
        if key not in _TRANSITIONS:
            raise InvalidTransition(f"{action} not allowed from {self.state.value}")
        self.state = _TRANSITIONS[key]
        if action == "blocked":
            self.blocked_reason = reason or "unknown"
        if action in ("resume", "take_control"):
            self.blocked_reason = None if action == "resume" else self.blocked_reason
        self._event(f"control.{action}",
                    {"state": self.state.value, "reason": reason})
        return self.state

    # Named helpers (readable at call sites)
    def blocked(self, reason):
        return self.transition("blocked", reason=reason)
    def take_control(self):
        return self.transition("take_control")
    def resume_auto(self):
        return self.transition("resume")
    def auto_done(self):
        return self.transition("auto_done")
    def end(self):
        return self.transition("end")

    @property
    def manual_allowed(self):
        return self.state in (State.MANUAL, State.AUTO_DONE_MANUAL,
                              State.BLOCKED_MANUAL_REQUIRED)

    def log_action(self, api, args):
        if not self.manual_allowed:
            raise InvalidTransition(
                f"manual action {api} not allowed in {self.state.value}; "
                "take control first")
        return self._event(api, args)

def detect_blocked(logcat_text="", ui_text="", died_early=False,
                   no_progress=False):
    """Return a blocked reason or None. Guard signals (root/emulator/
    injection/debugger/tamper) plus login-wall UI text and explorer
    no-progress all hand control to the user instead of failing."""
    text = ((logcat_text or "") + " " + (ui_text or "")).lower()
    for reason, needles in SIGNALS:
        if any(n.lower() in text for n in needles):
            return reason
    if any(n in text for n in LOGIN_WALL_NEEDLES):
        return "login_wall"
    if died_early:
        return "app_died_early"
    if no_progress:
        return "no_progress"
    return None

# --- adb command builders (pure; unit-tested without a device) ---
def tap_command(x, y):
    return ["shell", "input", "tap", str(int(x)), str(int(y))]

def swipe_command(x1, y1, x2, y2, duration_ms=300):
    return ["shell", "input", "swipe", str(int(x1)), str(int(y1)),
            str(int(x2)), str(int(y2)), str(int(duration_ms))]

def text_command(text):
    # adb input text: spaces must be %s; shell metachars escaped by adb arg list.
    return ["shell", "input", "text", str(text).replace(" ", "%s")]

def key_command(key):
    code = KEYEVENTS.get(str(key).lower(), str(key).upper())
    if not code.startswith("KEYCODE_"):
        code = "KEYCODE_" + code
    return ["shell", "input", "keyevent", code]

def screenshot_command():
    return ["exec-out", "screencap", "-p"]

def dump_commands(remote="/sdcard/dynahook_window_dump.xml"):
    return [["shell", "uiautomator", "dump", remote],
            ["exec-out", "cat", remote]]

# --- device execution (honest errors when no device) ---
def _run(cmd):
    p, out = adb(*cmd)
    if p is None:
        raise RuntimeError(out)
    return p.returncode == 0, out

def tap(x, y, control=None):
    if control: control.log_action("manual.tap", {"x": int(x), "y": int(y)})
    return _run(tap_command(x, y))

def swipe(x1, y1, x2, y2, duration_ms=300, control=None):
    if control:
        control.log_action("manual.swipe",
                           {"x1": int(x1), "y1": int(y1),
                            "x2": int(x2), "y2": int(y2)})
    return _run(swipe_command(x1, y1, x2, y2, duration_ms))

def send_text(text, control=None):
    if control: control.log_action("manual.text", {"length": len(str(text))})
    return _run(text_command(text))

def key(name, control=None):
    if control: control.log_action("manual.key", {"key": str(name)})
    return _run(key_command(name))

def screenshot(path, control=None):
    """Capture PNG via exec-out (binary-safe). Returns path."""
    exe = find_adb()
    if not exe:
        raise RuntimeError("adb not found (install Android platform-tools, "
                           "or set ANDROID_SDK_ROOT)")
    try:
        p = subprocess.run([exe, *screenshot_command()],
                           capture_output=True, timeout=30)
    except subprocess.TimeoutExpired:
        raise RuntimeError("screencap timed out after 30s")
    if p.returncode != 0 or not p.stdout.startswith(b"\x89PNG"):
        raise RuntimeError("screencap failed: " +
                           p.stderr.decode(errors="replace")[:300])
    with open(path, "wb") as f:
        f.write(p.stdout)
    if control: control.log_action("manual.screenshot", {"path": str(path)})
    return str(path)

def ui_dump(control=None):
    cmds = dump_commands()
    ok, out = _run(cmds[0])
    if not ok:
        raise RuntimeError(f"uiautomator dump failed: {out[:300]}")
    ok, xml = _run(cmds[1])
    if control: control.log_action("manual.dump", {"bytes": len(xml)})
    return xml
