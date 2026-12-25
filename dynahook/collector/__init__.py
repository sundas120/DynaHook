"""Collector: length-prefixed JSON protocol (section 3.6)."""
from __future__ import annotations
import json, struct

def encode(msg: dict) -> bytes:
    body = json.dumps(msg, separators=(",", ":")).encode()
    return struct.pack(">I", len(body)) + body

class Decoder:
    def __init__(self): self.buf = b""
    def feed(self, chunk: bytes):
        self.buf += chunk
        out = []
        while len(self.buf) >= 4:
            (n,) = struct.unpack_from(">I", self.buf)
            if len(self.buf) < 4 + n:
                break
            out.append(json.loads(self.buf[4:4+n]))
            self.buf = self.buf[4+n:]
        return out

HELLO_FIELDS = {"agent_version", "abi", "self_tests"}
def validate_hello(msg):
    if msg.get("type") != "hello":
        raise ValueError("first message must be hello")
    missing = HELLO_FIELDS - set(msg)
    if missing:
        raise ValueError(f"hello missing {sorted(missing)}")
    return msg
