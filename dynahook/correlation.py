"""Static/dynamic correlation contract (dual-catalog v2).

correlate(static_findings, dynamic_events) groups both sides by
rule_id + instance (component/method/sink/asset), dedupes by root cause
(retaining every rule tag), and classifies each group as
runtime_validated / dynamic_only / static_only. Evidence levels L0-L3
are retained (group level = max dynamic level, else L0).

Weak signals ALONE are informational, never scored: permission-only,
API-usage-only, public identifier, JavaScript-enabled, reflection,
native-library presence, Firebase URL. A group is informational only
when *every* member is such a signal with no corroboration (no
sensitive-data/exploit evidence, no L2/L3 runtime evidence).

Rule ids: v2 AM ids ('AM-001', 'am1', 1) and v1 ids
('AMASA-CRYPTO-001') are both accepted. No v1->v2 mapping is invented;
pass alias_map={'AMASA-CRYPTO-001': 'AM-004'} to merge known aliases,
or give both sides the same root_cause to dedupe across rule ids.
"""
from __future__ import annotations

import re

from .dual_catalog import normalize_rule_id

CLASSIFICATIONS = ("runtime_validated", "dynamic_only", "static_only",
                   "informational")

# Weak-signal patterns: matched against type/title/tags/signal text.
_EXCLUSION_PATTERNS = {
    "permission_only": r"permission[_ -]?only|dangerous[_ -]?permission|"
                       r"permission[_ -]?declared|uses[_ -]?permission",
    "api_usage_only": r"api[_ -]?usage[_ -]?only|sensitive[_ -]?api[_ -]?(usage|called|present)",
    "public_identifier": r"public[_ -]?(identifier|id)\b|android[_ -]?id|advertising[_ -]?id|device[_ -]?id[_ -]?present",
    "javascript_enabled": r"javascript[_ -]?enabled|setjavascriptenabled",
    "reflection": r"\breflection\b|class\.forname|getdeclaredmethod",
    "native_library": r"native[_ -]?(lib|library)|system\.loadlibrary|\.so[_ -]?(present|loaded)",
    "firebase_url": r"firebase[^ ]*[_ -]?(url|database)|firebaseio\.com",
}
_EXCLUSION_RE = {k: re.compile(v, re.I) for k, v in _EXCLUSION_PATTERNS.items()}

_INSTANCE_FIELDS = ("component", "component_name", "method", "sink",
                    "asset", "class_name", "class", "api", "host", "url",
                    "file", "path")


def _get(item, *names, default=None):
    for n in names:
        if isinstance(item, dict):
            if item.get(n) not in (None, ""):
                return item[n]
            args = item.get("args")
            if isinstance(args, dict) and args.get(n) not in (None, ""):
                return args[n]
        elif getattr(item, n, None) not in (None, ""):
            return getattr(item, n)
    return default


def _evidence_level(item) -> int:
    raw = _get(item, "evidence_level", "level", default="L0")
    if isinstance(raw, int):
        return max(0, min(3, raw))
    m = re.fullmatch(r"L?([0-3])", str(raw).strip().upper())
    return int(m.group(1)) if m else 0


def _instance(item) -> dict:
    inst = {}
    nested = _get(item, "instance")
    if isinstance(nested, dict):
        inst.update({k: str(v) for k, v in nested.items() if v})
    for f in _INSTANCE_FIELDS:
        v = _get(item, f)
        if v not in (None, "") and f not in inst:
            inst[f] = str(v)
    return inst


def _instance_key(inst: dict) -> tuple:
    # Prefer the contract fields; fall back to whatever identifies it.
    preferred = ("component", "component_name", "method", "sink", "asset")
    keys = [k for k in preferred if k in inst] or sorted(inst)
    return tuple((k, inst[k].strip().lower()) for k in keys)


def _exclusion_reason(item) -> str | None:
    explicit = _get(item, "exclusion", "signal_only", "weak_signal")
    if explicit:
        return str(explicit)
    text = " ".join(str(_get(item, f, default="")) for f in
                    ("type", "title", "signal", "finding_type"))
    tags = _get(item, "tags", default=[]) or []
    text += " " + " ".join(str(t) for t in tags)
    for reason, rx in _EXCLUSION_RE.items():
        if rx.search(text):
            return reason
    return None


def _corroborated(item, level: int) -> bool:
    if level >= 2:
        return True
    return bool(_get(item, "sensitive_data", "exploit_confirmed",
                     "corroborated", "data_leaked", default=False))


def _normalize(item, source: str, alias_map: dict) -> dict:
    raw_rule = _get(item, "rule_id", "id", "finding_id", "rule")
    rule = normalize_rule_id(raw_rule) if raw_rule is not None else ""
    rule = alias_map.get(rule, rule)
    level = _evidence_level(item) if source == "dynamic" else 0
    inst = _instance(item)
    root = _get(item, "root_cause", "root_cause_id")
    return {
        "source": source,
        "rule_id": rule,
        "original_rule_id": str(raw_rule) if raw_rule is not None else "",
        "instance": inst,
        "instance_key": _instance_key(inst),
        "root_cause": str(root) if root else None,
        "evidence_level": level,
        "exclusion": _exclusion_reason(item),
        "corroborated": _corroborated(item, level),
        "severity": str(_get(item, "severity", default="") or "").upper(),
        "title": str(_get(item, "title", default="") or ""),
    }


def correlate(static_findings=None, dynamic_events=None, alias_map=None) -> dict:
    """Correlate static findings with dynamic events. See module docstring.

    Returns {"findings": [...scored groups...],
             "informational": [...weak-signal-only groups...],
             "summary": {classification counts, totals}}.
    Each group: root_cause, rule_ids (all tags retained), instance,
    classification, evidence_level ('L0'..'L3'), scored, counts,
    exclusion_reasons.
    """
    aliases = {normalize_rule_id(k): normalize_rule_id(v)
               for k, v in (alias_map or {}).items()}
    items = ([_normalize(f, "static", aliases) for f in static_findings or []]
             + [_normalize(e, "dynamic", aliases)
                for e in dynamic_events or []])

    groups: dict[tuple, dict] = {}
    for it in items:
        if it["root_cause"]:
            key = ("root", it["root_cause"].strip().lower())
        else:
            key = ("rule+instance", it["rule_id"], it["instance_key"])
        g = groups.setdefault(key, {
            "root_cause": it["root_cause"] or
            f"{it['rule_id'] or 'unknown'}@{dict(it['instance_key'])}",
            "rule_ids": [], "instance": it["instance"],
            "static_count": 0, "dynamic_count": 0,
            "max_dynamic_level": 0, "_members": [],
        })
        for tag in (it["rule_id"], it["original_rule_id"]):
            if tag and tag not in g["rule_ids"]:
                g["rule_ids"].append(tag)
        if not g["instance"] and it["instance"]:
            g["instance"] = it["instance"]
        g[f"{it['source']}_count"] += 1
        if it["source"] == "dynamic":
            g["max_dynamic_level"] = max(g["max_dynamic_level"],
                                         it["evidence_level"])
        g["_members"].append(it)

    findings, informational = [], []
    for g in groups.values():
        members = g.pop("_members")
        level = g.pop("max_dynamic_level")
        reasons = sorted({m["exclusion"] for m in members if m["exclusion"]})
        weak_only = bool(reasons) and all(
            m["exclusion"] and not m["corroborated"] for m in members)
        if weak_only:
            classification, scored = "informational", False
        elif g["static_count"] and g["dynamic_count"] and level >= 1:
            classification, scored = "runtime_validated", True
        elif g["dynamic_count"] and not g["static_count"]:
            classification, scored = "dynamic_only", True
        else:  # static only, or dynamic side never rose above L0
            classification, scored = "static_only", True
        entry = {**g, "classification": classification, "scored": scored,
                 "evidence_level": f"L{level}",
                 "exclusion_reasons": reasons}
        (informational if weak_only else findings).append(entry)

    summary = {c: 0 for c in CLASSIFICATIONS}
    for e in findings + informational:
        summary[e["classification"]] += 1
    summary.update({
        "total_groups": len(findings) + len(informational),
        "scored_groups": len(findings),
        "static_inputs": sum(1 for i in items if i["source"] == "static"),
        "dynamic_inputs": sum(1 for i in items if i["source"] == "dynamic"),
    })
    return {"findings": findings, "informational": informational,
            "summary": summary}
