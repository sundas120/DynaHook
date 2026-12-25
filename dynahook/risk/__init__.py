"""Risk Engine for DynaHook dynamic findings.

SAME scoring system as AMASA static (amasa/risk.py), same constants and
formulas, so static and dynamic scores are directly comparable:
CVSS, EPSS estimate, LEV estimate, DREAD, SSVC, composite 0-100,
job/session risk = 0.6*top + 0.4*mean.

The ONE dynamic difference: detector confidence comes from the runtime
evidence level instead of a static detector:
    L0 static only            -> 0.40
    L1 code reached           -> 0.65
    L2 sensitive data seen    -> 0.85
    L3 leak/exploit confirmed -> 0.98
And SSVC exploitation is upgraded by observed evidence:
    L3 -> "active" (exploitation actually observed/confirmed)
    L2 -> at least "poc"
Everything else (anchors, category base rates, weights, tree) is
identical to static.

EPSS/LEV are deterministic local estimates (no CVE feed, no trained
model), not official FIRST.org EPSS or NIST LEV values.

Dual-catalog v2 additions (identical formula to AMASA):
- AMASA Index = round(70*(cvss/10) + 30*B, 1), B = business
  criticality in [0,1]. None (N/A) when CVSS or B is unknown - never
  fabricated. Default B rubric (configurable, see
  DEFAULT_CRITICALITY_RUBRIC): category base AUTH .90, NETWORK .85,
  STORAGE .80, CRYPTO .75, CODE .70, PLATFORM .65, PRIVACY .60,
  RESILIENCE .40; severity adjustment CRITICAL +.10, HIGH +.05,
  MEDIUM 0, LOW -.10, INFO -.20; clamped to [0.05, 1.0].
- The legacy composite is labelled "internal experimental index, not
  official/calibrated" wherever it is reported.
- epss_official / lev_official / kev stay None unless a *verified*
  CVE input supplies them (cve_id + cve_verified=True).
"""
from __future__ import annotations

import math
from collections import Counter

# --- identical constants to AMASA static risk.py ---
_CATEGORY_BASE = {
    "NETWORK": 0.55, "AUTH": 0.50, "CODE": 0.48, "PLATFORM": 0.45,
    "CRYPTO": 0.38, "STORAGE": 0.34, "PRIVACY": 0.30, "RESILIENCE": 0.26,
}
_SEVERITY_WEIGHT = {"CRITICAL": 1.0, "HIGH": 0.8, "MEDIUM": 0.55,
                    "LOW": 0.3, "INFO": 0.12}
_CVSS_ANCHOR = {"CRITICAL": 9.3, "HIGH": 7.8, "MEDIUM": 5.6,
                "LOW": 3.1, "INFO": 0.5}
_CVSS_VECTOR = {
    "NETWORK": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "AUTH": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
    "CODE": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
    "PLATFORM": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
    "CRYPTO": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "STORAGE": "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "PRIVACY": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "RESILIENCE": "CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
}

# --- dynamic-only: evidence level -> confidence ---
EVIDENCE_CONFIDENCE = {"L0": 0.40, "L1": 0.65, "L2": 0.85, "L3": 0.98}

# Finding type -> (category, default severity) when input omits them.
TYPE_DEFAULTS = {
    "weak_crypto": ("CRYPTO", "HIGH"),
    "hardcoded_secret": ("CRYPTO", "HIGH"),
    "cleartext_http": ("NETWORK", "HIGH"),
    "insecure_storage": ("STORAGE", "MEDIUM"),
    "exported_component": ("PLATFORM", "MEDIUM"),
    "webview_misconfig": ("PLATFORM", "MEDIUM"),
    "ssl_validation_disabled": ("NETWORK", "CRITICAL"),
    "sensitive_logging": ("PRIVACY", "MEDIUM"),
    "other": ("CODE", "MEDIUM"),
}

COMPOSITE_LABEL = "internal experimental index, not official/calibrated"

# v2 catalog category names -> v1 risk categories.
CATEGORY_ALIASES = {
    "CRYPTOGRAPHY": "CRYPTO", "NETWORK AND TLS": "NETWORK",
    "STORAGE AND SECRETS": "STORAGE", "COMPONENTS AND IPC": "PLATFORM",
    "WEBVIEW": "PLATFORM", "CODE AND NATIVE SECURITY": "CODE",
    "AUTHENTICATION AND AUTHORIZATION": "AUTH",
    "CONFIGURATION, PRIVACY AND DEPENDENCIES": "PRIVACY",
}

DEFAULT_CRITICALITY_RUBRIC = {
    "category_base": {"AUTH": 0.90, "NETWORK": 0.85, "STORAGE": 0.80,
                      "CRYPTO": 0.75, "CODE": 0.70, "PLATFORM": 0.65,
                      "PRIVACY": 0.60, "RESILIENCE": 0.40},
    "severity_adjustment": {"CRITICAL": 0.10, "HIGH": 0.05, "MEDIUM": 0.0,
                            "LOW": -0.10, "INFO": -0.20},
}

def amasa_index(cvss, business_criticality):
    """AMASA Index = round(70*(cvss/10) + 30*B, 1); None if either
    input is unknown (None / 'unknown' / 'N/A') or out of range."""
    def _num(x, hi):
        if x is None or (isinstance(x, str) and
                         x.strip().lower() in ("", "unknown", "n/a", "na")):
            return None
        try:
            v = float(x)
        except (TypeError, ValueError):
            return None
        return v if 0.0 <= v <= hi else None
    c, b = _num(cvss, 10.0), _num(business_criticality, 1.0)
    if c is None or b is None:
        return None
    return round(70 * (c / 10) + 30 * b, 1)

def default_business_criticality(category, severity, rubric=None):
    """B from the documented rubric; rubric overrides merge per-key."""
    r = {k: dict(v) for k, v in DEFAULT_CRITICALITY_RUBRIC.items()}
    for k, v in (rubric or {}).items():
        if isinstance(v, dict):
            r.setdefault(k, {}).update(v)
    cat = CATEGORY_ALIASES.get(str(category or "").strip().upper(),
                               str(category or "").strip().upper())
    base = r["category_base"].get(cat)
    if base is None:
        return None
    adj = r["severity_adjustment"].get(
        str(severity or "").strip().upper(), 0.0)
    return round(max(0.05, min(1.0, base + adj)), 2)

def _clamp(x, lo=0.0, hi=1.0):
    return max(lo, min(hi, x))

def _norm_severity(s, default):
    s = str(s or "").strip().upper()
    return s if s in _SEVERITY_WEIGHT else default

def _norm_category(c, default):
    c = str(c or "").strip().upper()
    c = CATEGORY_ALIASES.get(c, c)
    return c if c in _CATEGORY_BASE else default

def finding_risk(finding_id, title="", category="", severity="",
                 finding_type="other", cwe="", evidence_level="L0",
                 cvss_score=None, business_criticality=None,
                 criticality_rubric=None, cve_id=None, cve_verified=False,
                 epss_official=None, lev_official=None, kev=None):
    # cvss_score=None -> catalog anchor estimate; "unknown" -> N/A index.
    # business_criticality=None -> rubric default; "unknown" -> N/A index.
    """Score one dynamic finding with the AMASA static formulas."""
    def_cat, def_sev = TYPE_DEFAULTS.get(finding_type, TYPE_DEFAULTS["other"])
    category = _norm_category(category, def_cat)
    severity = _norm_severity(severity, def_sev)
    level = str(evidence_level or "L0").upper()
    if level not in EVIDENCE_CONFIDENCE:
        level = "L0"
    confidence = EVIDENCE_CONFIDENCE[level]

    sev_w = _SEVERITY_WEIGHT[severity]
    base = _CATEGORY_BASE.get(category, 0.4)

    if cvss_score is None:
        cvss = round(max(0.0, min(10.0,
                     _CVSS_ANCHOR[severity] + (base - 0.4) * 1.2)), 1)
        cvss_known = cvss
    elif isinstance(cvss_score, str) and cvss_score.strip().lower() in (
            "unknown", "n/a", "na", ""):
        cvss, cvss_known = None, None
    else:
        cvss = cvss_known = round(max(0.0, min(10.0, float(cvss_score))), 1)
    if business_criticality is None:
        crit = default_business_criticality(category, severity,
                                            criticality_rubric)
    elif isinstance(business_criticality, str) and \
            business_criticality.strip().lower() in ("unknown", "n/a", "na", ""):
        crit = None
    else:
        crit = round(max(0.0, min(1.0, float(business_criticality))), 2)
    index = amasa_index(cvss_known, crit)
    verified_cve = bool(cve_verified and cve_id)
    z = -2.6 + 2.4 * sev_w + 1.8 * base + 0.9 * confidence
    epss = round(_clamp(1 / (1 + math.exp(-z))), 4)
    lev = round(_clamp(1 - (1 - epss) ** (1 + 2 * sev_w)), 4)
    dread = {
        "damage": round(2 + 8 * sev_w, 1),
        "reproducibility": round(3 + 6 * confidence, 1),
        "exploitability": round(2 + 8 * base, 1),
        "affected_users": round(3 + 6 * sev_w, 1),
        "discoverability": round(4 + 5 * base, 1),
    }
    dread["average"] = round(sum(dread.values()) / 5, 2)

    exploitation = ("active" if epss >= 0.5 else
                    "poc" if epss >= 0.2 else "none")
    # Dynamic upgrade: observed evidence beats the estimate.
    if level == "L3":
        exploitation = "active"
    elif level == "L2" and exploitation == "none":
        exploitation = "poc"
    exposure = "open" if category in ("NETWORK", "AUTH", "PRIVACY") \
        else "controlled"
    automatable = "yes" if base >= 0.45 else "no"
    impact = "total" if severity in ("CRITICAL", "HIGH") else "partial"
    if exploitation == "active" and impact == "total":
        action = "Act"
    elif exploitation in ("active", "poc") and exposure == "open":
        action = "Act" if impact == "total" else "Attend"
    elif exploitation == "poc" or (exposure == "open" and impact == "total"):
        action = "Attend"
    else:
        action = "Track"

    composite = round(100 * _clamp(
        0.35 * ((cvss if cvss is not None else _CVSS_ANCHOR[severity]) / 10) + 0.25 * epss + 0.15 * lev
        + 0.15 * (dread["average"] / 10)
        + 0.10 * {"Act": 1.0, "Attend": 0.6, "Track": 0.25}[action]), 1)

    return {
        "finding_id": finding_id, "title": title or finding_type,
        "type": finding_type, "category": category, "severity": severity,
        "cwe": cwe, "evidence_level": level, "confidence": confidence,
        "cvss_score": cvss, "cvss_vector": _CVSS_VECTOR.get(
            category, _CVSS_VECTOR["CODE"]),
        "epss_estimate": epss, "lev_estimate": lev, "dread": dread,
        "ssvc": {"exploitation": exploitation, "exposure": exposure,
                 "automatable": automatable, "technical_impact": impact,
                 "action": action},
        "composite_risk": composite,
        "composite_label": COMPOSITE_LABEL,
        "amasa_index": index,
        "business_criticality": crit,
        "cve_id": cve_id if verified_cve else None,
        "epss_official": epss_official if verified_cve else None,
        "lev_official": lev_official if verified_cve else None,
        "kev": kev if verified_cve else None,
    }

def compute_risk(findings_dynamic, findings=None):
    """Session risk summary + per-finding risk.

    findings_dynamic: list from evidence.evaluate_all (finding_id,
    evidence_level, optionally type/severity/category/title/cwe).
    findings: optional static Finding objects/dicts for metadata lookup.
    Mutates each findings_dynamic entry adding its "risk" dict.
    """
    meta = {}
    for f in findings or []:
        if isinstance(f, dict):
            meta[f.get("id", "")] = f
        else:
            meta[getattr(f, "id", "")] = {
                "type": getattr(f, "type", "other"),
                "severity": getattr(f, "severity", ""),
                "category": getattr(f, "category", ""),
                "title": getattr(f, "title", ""),
                "cwe": getattr(f, "cwe", ""),
            }
    scored = []
    for d in findings_dynamic or []:
        m = meta.get(d.get("finding_id", ""), {})
        r = finding_risk(
            d.get("finding_id", ""),
            title=d.get("title") or m.get("title", ""),
            category=d.get("category") or m.get("category", ""),
            severity=d.get("severity") or m.get("severity", ""),
            finding_type=d.get("type") or m.get("type", "other"),
            cwe=d.get("cwe") or m.get("cwe", ""),
            evidence_level=d.get("evidence_level", "L0"),
            cvss_score=d.get("cvss_score", m.get("cvss_score")),
            business_criticality=d.get("business_criticality",
                                       m.get("business_criticality")),
            cve_id=d.get("cve_id") or m.get("cve_id"),
            cve_verified=bool(d.get("cve_verified") or m.get("cve_verified")),
            epss_official=d.get("epss_official", m.get("epss_official")),
            lev_official=d.get("lev_official", m.get("lev_official")),
            kev=d.get("kev", m.get("kev")))
        d["risk"] = r
        d["amasa_index"] = r["amasa_index"]
        d["business_criticality"] = r["business_criticality"]
        d["composite_label"] = COMPOSITE_LABEL
        scored.append(r)
    scored.sort(key=lambda f: -f["composite_risk"])
    actions = Counter(f["ssvc"]["action"] for f in scored)
    indices = [f["amasa_index"] for f in scored
               if f["amasa_index"] is not None]
    top = scored[0]["composite_risk"] if scored else 0.0
    mean = (round(sum(f["composite_risk"] for f in scored) / len(scored), 1)
            if scored else 0.0)
    return {
        "engine": "DynaHook Risk Engine v1.0 (same system as AMASA static)",
        "position": "after evidence evaluation, before report generation",
        "note": ("Identical formulas/constants to AMASA static Risk Engine; "
                 "only difference: confidence from evidence level "
                 "L0=0.40/L1=0.65/L2=0.85/L3=0.98 and SSVC exploitation "
                 "upgraded by observed evidence (L3=active, L2>=poc). "
                 "EPSS/LEV are deterministic local estimates (no CVE "
                 "feed, no trained model); CVSS vectors catalog-derived."),
        "findings_scored": len(scored),
        "job_risk_score": round(0.6 * top + 0.4 * mean, 1) if scored else 0.0,
        "session_risk_score": round(0.6 * top + 0.4 * mean, 1) if scored else 0.0,
        "composite_label": COMPOSITE_LABEL,
        "amasa_index_max": max(indices) if indices else None,
        "amasa_index_mean": (round(sum(indices) / len(indices), 1)
                             if indices else None),
        "amasa_index_scored": len(indices),
        "max_composite_risk": top,
        "mean_composite_risk": mean,
        "ssvc_actions": {a: actions.get(a, 0) for a in ("Act", "Attend", "Track")},
        "max_epss_estimate": max((f["epss_estimate"] for f in scored), default=0.0),
        "max_cvss": max((f["cvss_score"] for f in scored
                         if f["cvss_score"] is not None), default=None),
        "findings": scored,
    }
