"""Declarative YAML hook specs -> compact config dict (stdlib YAML subset).

Supports the subset used in hooks/*.yml: top-level module, hooks list
of flat key: value maps. No script engine in v1.
"""
from __future__ import annotations
import pathlib

def parse_spec(text):
    spec, hooks, current = {}, [], None
    in_hooks = False
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line.strip() or line.strip().startswith("#"):
            continue
        if line.startswith("hooks:"):
            in_hooks = True; continue
        if in_hooks and line.lstrip().startswith("- "):
            current = {}; hooks.append(current)
            rest = line.lstrip()[2:]
            if ":" in rest:
                k, v = rest.split(":", 1); current[k.strip()] = v.strip()
            continue
        if ":" in line:
            k, v = line.split(":", 1)
            target = current if (in_hooks and current is not None and line.startswith(" ")) else spec
            target[k.strip()] = v.strip()
    spec["hooks"] = hooks
    if not spec.get("module"):
        raise ValueError("hook spec missing module")
    for h in hooks:
        if not (h.get("class") or h.get("library")):
            raise ValueError(f"hook missing class/library: {h}")
    return spec

def load_specs(directory):
    return [parse_spec(p.read_text()) for p in sorted(pathlib.Path(directory).glob("*.yml"))]
