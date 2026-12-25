"""Collector session: validation, rate limiting, dedupe, flow grouping."""
from __future__ import annotations
import time
from collections import Counter, defaultdict
from ..events import Event
from . import validate_hello

class Collector:
    def __init__(self, session_id, rate_per_sec=200):
        self.session_id = session_id
        self.rate = rate_per_sec
        self.events = []
        self.dropped = Counter()
        self.hello = None
        self.clock_offset_ms = 0
        self._window = defaultdict(list)
        self._seen = set()

    def handle(self, msg):
        t = msg.get("type")
        if t == "hello":
            self.hello = validate_hello(msg)
            self.clock_offset_ms = int(time.time()*1000) - int(msg.get("ts_ms", time.time()*1000))
            return {"type": "hello_ack", "session_id": self.session_id}
        if t == "heartbeat":
            return {"type": "heartbeat_ack"}
        if t in ("hook_installed", "hook_failed"):
            return {"type": "ack", "hook": msg.get("hook"), "status": t,
                    "reason": msg.get("reason", "")}
        if t == "event_batch":
            accepted = 0
            for raw in msg.get("events", []):
                if self._accept(raw):
                    accepted += 1
            return {"type": "batch_ack", "accepted": accepted,
                    "dropped": dict(self.dropped)}
        if t == "control_result":
            return msg
        raise ValueError(f"unknown message type {t!r}")

    def _accept(self, raw):
        ev = Event.from_dict({**raw, "session_id": self.session_id})
        key = (ev.api, str(sorted(ev.args.items())), ev.ret if isinstance(ev.ret,(str,int)) else "")
        now = time.monotonic()
        win = self._window[ev.api]
        win[:] = [x for x in win if now - x < 1.0]
        if len(win) >= self.rate:
            self.dropped[ev.api] += 1
            return False
        win.append(now)
        if key in self._seen and ev.module == "logging":
            self.dropped[ev.api + ":dedupe"] += 1
            return False
        self._seen.add(key)
        ev.seq = len(self.events) + 1
        self.events.append(ev)
        return True

    def flows(self):
        """Group network events into request/response views (section 8)."""
        flows = {}
        for e in self.events:
            if e.module != "network":
                continue
            dest = str(e.args.get("host") or e.args.get("dest") or "unknown")
            f = flows.setdefault(dest, {"dest": dest, "requests": [], "responses": [],
                                        "bytes_out": 0, "bytes_in": 0})
            direction = e.args.get("direction", "out" if "write" in e.api or "send" in e.api else "in")
            bucket = "requests" if direction == "out" else "responses"
            f[bucket].append({"seq": e.seq, "api": e.api,
                              "preview": str(e.args.get("data",""))[:200]})
            f["bytes_out" if direction == "out" else "bytes_in"] += int(e.args.get("bytes", 0) or 0)
        return list(flows.values())
