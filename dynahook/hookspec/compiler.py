"""Compile hook specs to a compact binary config for the agent.

Format: magic DHK1, u32 count, then per hook length-prefixed UTF-8
fields: module, target(class|library), name(method|symbol), capture,
handler. Deterministic ordering.
"""
from __future__ import annotations
import struct

def _field(s):
    b = str(s).encode()
    return struct.pack(">H", len(b)) + b

def compile_specs(specs):
    hooks = []
    for spec in specs:
        for h in spec.get("hooks", []):
            hooks.append((spec["module"], h.get("class") or h.get("library",""),
                          h.get("method") or h.get("symbol",""),
                          h.get("capture","args,return"), h.get("handler","log")))
    hooks.sort()
    out = [b"DHK1", struct.pack(">I", len(hooks))]
    for hook in hooks:
        for f in hook:
            out.append(_field(f))
    return b"".join(out)

def decompile(data):
    assert data[:4] == b"DHK1", "bad magic"
    (count,) = struct.unpack_from(">I", data, 4)
    off, hooks = 8, []
    for _ in range(count):
        fields = []
        for _ in range(5):
            (n,) = struct.unpack_from(">H", data, off); off += 2
            fields.append(data[off:off+n].decode()); off += n
        hooks.append(dict(zip(["module","target","name","capture","handler"], fields)))
    return hooks
