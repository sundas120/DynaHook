"""Event schema (section 6). Every source uses it."""
from __future__ import annotations
import hashlib, time
from dataclasses import dataclass, field, asdict

SOURCES = {"agent", "adb", "trigger", "device_apk", "user"}
MAX_VALUE = 512

def _truncate(v):
    if isinstance(v, str) and len(v) > MAX_VALUE:
        return v[:MAX_VALUE] + "...[sha256:" + hashlib.sha256(v.encode()).hexdigest()[:16] + "]", True
    return v, False

@dataclass
class Event:
    session_id: str
    seq: int
    module: str
    api: str
    source: str = "agent"
    pkg: str = ""
    pid: int = 0
    thread: str = ""
    args: dict = field(default_factory=dict)
    ret: object = None
    stack: list = field(default_factory=list)
    owasp: list = field(default_factory=list)
    masvs: str = ""
    sensitive: bool = False
    truncated: bool = False
    ts_ms: int = field(default_factory=lambda: int(time.time() * 1000))
    mono_ms: int = field(default_factory=lambda: int(time.monotonic() * 1000))

    def validate(self):
        if self.source not in SOURCES:
            raise ValueError(f"bad source {self.source!r}")
        if not self.module or not self.api:
            raise ValueError("module and api are required")
        return self

    def to_dict(self):
        d = asdict(self)
        trunc = False
        for k, v in list(d["args"].items()):
            d["args"][k], t = _truncate(v); trunc = trunc or t
        d["ret"], t = _truncate(d["ret"]); trunc = trunc or t
        d["stack"] = d["stack"][:20]
        d["truncated"] = bool(d["truncated"] or trunc)
        return d

    @classmethod
    def from_dict(cls, d):
        known = {f for f in cls.__dataclass_fields__}
        unknown = set(d) - known
        if unknown:
            raise ValueError(f"unknown event fields: {sorted(unknown)}")
        return cls(**d).validate()
