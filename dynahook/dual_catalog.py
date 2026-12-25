"""Loader for the dual-analysis candidate catalog v2 (AM-001..AM-110).

The catalog is a *candidate* catalog extracted from the dual-catalog v2
spec: 110 rules shared between AMASA (static) and DynaHook (dynamic).
Loading a rule here does NOT mean a detector/hook for it is implemented;
see docs/DUAL_CATALOG_V2.md. P1 rules are monitoring-first.
"""
from __future__ import annotations

import json
import pathlib
import re
from collections import Counter

_CATALOG_PATH = pathlib.Path(__file__).parent / "data" / "dual_catalog_v2.json"
EXPECTED_TOTAL = 110
EXPECTED_PRIORITIES = {"P1": 28, "P2": 72, "P3": 10}
RULE_FIELDS = ("id", "title", "cwe", "priority", "capabilities", "category",
               "static_evidence", "dynamic_validation",
               "fp_guard_remediation")

_cache: dict | None = None


def normalize_rule_id(rule_id) -> str:
    """Canonical form: 'am1'/'AM001'/1 -> 'AM-001'; v1 ids upper-cased.

    v1 ids (e.g. AMASA-CRYPTO-001) are kept as-is (upper-cased): there is
    no verified v1->v2 mapping table, so none is invented here.
    """
    if isinstance(rule_id, int):
        return f"AM-{rule_id:03d}"
    s = str(rule_id or "").strip().upper()
    m = re.fullmatch(r"AM-?(\d{1,3})", s) or re.fullmatch(r"(\d{1,3})", s)
    if m:
        return f"AM-{int(m.group(1)):03d}"
    return s


def validate_catalog(data: dict) -> list[dict]:
    """Validate structure; raise ValueError on any inconsistency."""
    rules = data.get("rules") if isinstance(data, dict) else None
    if not isinstance(rules, list):
        raise ValueError("dual catalog: missing 'rules' list")
    if len(rules) != EXPECTED_TOTAL:
        raise ValueError(
            f"dual catalog: expected {EXPECTED_TOTAL} rules, got {len(rules)}")
    ids = [r.get("id") for r in rules]
    if len(set(ids)) != EXPECTED_TOTAL:
        raise ValueError("dual catalog: rule ids are not unique")
    expected_ids = {f"AM-{i:03d}" for i in range(1, EXPECTED_TOTAL + 1)}
    if set(ids) != expected_ids:
        raise ValueError(
            f"dual catalog: ids must be AM-001..AM-110, "
            f"missing={sorted(expected_ids - set(ids))} "
            f"extra={sorted(set(ids) - expected_ids)}")
    for r in rules:
        missing = [f for f in RULE_FIELDS if f not in r]
        if missing:
            raise ValueError(f"dual catalog {r.get('id')}: missing {missing}")
        if r["priority"] not in EXPECTED_PRIORITIES:
            raise ValueError(
                f"dual catalog {r['id']}: bad priority {r['priority']!r}")
    counts = Counter(r["priority"] for r in rules)
    if dict(counts) != EXPECTED_PRIORITIES:
        raise ValueError(
            f"dual catalog: priority counts {dict(counts)} "
            f"!= {EXPECTED_PRIORITIES}")
    return rules


def load_dual_catalog(path=None, *, reload: bool = False) -> dict:
    """Load (and validate) the catalog. Returns the full document dict."""
    global _cache
    if path is None and _cache is not None and not reload:
        return _cache
    p = pathlib.Path(path) if path else _CATALOG_PATH
    data = json.loads(p.read_text())
    validate_catalog(data)
    if path is None:
        _cache = data
    return data


# Short alias.
load_catalog = load_dual_catalog


def all_rules(path=None) -> list[dict]:
    return list(load_dual_catalog(path)["rules"])


def get_rule(rule_id, path=None) -> dict | None:
    """One rule by id (accepts 'AM-001', 'am1', 1); None if absent."""
    rid = normalize_rule_id(rule_id)
    for r in load_dual_catalog(path)["rules"]:
        if r["id"] == rid:
            return r
    return None


def rules_by_priority(priority: str, path=None) -> list[dict]:
    p = str(priority).strip().upper()
    return [r for r in load_dual_catalog(path)["rules"]
            if r["priority"] == p]


def rules_by_category(category: str, path=None) -> list[dict]:
    c = str(category).strip().lower()
    return [r for r in load_dual_catalog(path)["rules"]
            if r["category"].lower() == c]


def catalog_counts(path=None) -> dict:
    rules = load_dual_catalog(path)["rules"]
    return {
        "total": len(rules),
        "by_priority": dict(Counter(r["priority"] for r in rules)),
        "by_category": dict(Counter(r["category"] for r in rules)),
    }
