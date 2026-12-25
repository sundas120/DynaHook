"""Dual-catalog v2: loader, AMASA Index, correlation contract."""
import json

import pytest

from dynahook.correlation import correlate
from dynahook.dual_catalog import (all_rules, catalog_counts, get_rule,
                                   load_dual_catalog, normalize_rule_id,
                                   rules_by_category, rules_by_priority,
                                   validate_catalog)
from dynahook.risk import (COMPOSITE_LABEL, amasa_index, compute_risk,
                           default_business_criticality, finding_risk)


def test_catalog_counts_and_shape():
    counts = catalog_counts()
    assert counts["total"] == 110
    assert counts["by_priority"] == {"P1": 28, "P2": 72, "P3": 10}
    assert counts["by_category"] == {
        "Cryptography": 18, "Network and TLS": 10,
        "Storage and secrets": 18, "Components and IPC": 18,
        "WebView": 12, "Code and native security": 16,
        "Authentication and authorization": 14,
        "Configuration, privacy and dependencies": 4}
    ids = [r["id"] for r in all_rules()]
    assert len(set(ids)) == 110
    assert ids[0] == "AM-001" and "AM-110" in ids
    assert len(rules_by_priority("P1")) == 28
    assert len(rules_by_category("webview")) == 12
    assert get_rule("am1")["id"] == "AM-001"
    assert get_rule(110)["id"] == "AM-110"
    assert get_rule("AM-999") is None
    assert normalize_rule_id("AMASA-CRYPTO-001") == "AMASA-CRYPTO-001"


def test_catalog_validation_rejects_bad_data():
    data = json.loads(json.dumps(load_dual_catalog()))
    data["rules"] = data["rules"][:-1]
    with pytest.raises(ValueError):
        validate_catalog(data)
    data = json.loads(json.dumps(load_dual_catalog()))
    data["rules"][1]["id"] = data["rules"][0]["id"]
    with pytest.raises(ValueError):
        validate_catalog(data)


def test_amasa_index_exact_and_na():
    assert amasa_index(8.1, 0.70) == 77.7
    assert amasa_index(10, 1.0) == 100.0
    assert amasa_index(0, 0) == 0.0
    assert amasa_index(None, 0.7) is None
    assert amasa_index(8.1, None) is None
    assert amasa_index("unknown", 0.7) is None
    assert amasa_index(8.1, "N/A") is None
    assert amasa_index(11, 0.7) is None  # out of range, not clamped


def test_finding_risk_index_rubric_and_official_na():
    r = finding_risk("AM-001", category="Cryptography", severity="HIGH",
                     evidence_level="L2", cvss_score=8.1,
                     business_criticality=0.70)
    assert r["amasa_index"] == 77.7
    assert r["business_criticality"] == 0.70
    assert r["composite_label"] == COMPOSITE_LABEL
    assert "not official/calibrated" in r["composite_label"]
    # Official fields stay None without a verified CVE input...
    assert r["epss_official"] is None and r["lev_official"] is None
    assert r["kev"] is None and r["cve_id"] is None
    unverified = finding_risk("X", epss_official=0.5, kev=True,
                              cve_id="CVE-2026-0001")
    assert unverified["epss_official"] is None and unverified["kev"] is None
    verified = finding_risk("X", epss_official=0.5, lev_official=0.6,
                            kev=True, cve_id="CVE-2026-0001",
                            cve_verified=True)
    assert (verified["epss_official"], verified["lev_official"],
            verified["kev"]) == (0.5, 0.6, True)
    # Unknown CVSS / criticality -> N/A index, composite still labelled.
    assert finding_risk("X", cvss_score="unknown")["amasa_index"] is None
    assert finding_risk("X", business_criticality="unknown")[
        "amasa_index"] is None
    # Rubric default + configurability.
    assert default_business_criticality("NETWORK", "HIGH") == 0.85
    assert default_business_criticality(
        "NETWORK", "HIGH",
        {"category_base": {"NETWORK": 0.5}}) == 0.55
    assert finding_risk("X", category="NETWORK", severity="HIGH")[
        "business_criticality"] == 0.85


def test_session_summary_amasa_index_and_report(tmp_path):
    dyn = [{"finding_id": "A", "evidence_level": "L3",
            "type": "ssl_validation_disabled", "cvss_score": 8.1,
            "business_criticality": 0.70},
           {"finding_id": "B", "evidence_level": "L0",
            "type": "sensitive_logging", "cvss_score": "unknown"}]
    s = compute_risk(dyn)
    assert dyn[0]["amasa_index"] == 77.7 and dyn[1]["amasa_index"] is None
    assert s["amasa_index_max"] == 77.7 and s["amasa_index_mean"] == 77.7
    assert s["amasa_index_scored"] == 1
    assert s["composite_label"] == COMPOSITE_LABEL

    from dynahook.report import write_reports
    session = {"session_id": "t1", "analysis_status": "complete"}
    write_reports(tmp_path, session, dyn, [])
    saved = json.loads((tmp_path / "findings_dynamic.json").read_text())
    assert saved[0]["amasa_index"] == 77.7
    sess = json.loads((tmp_path / "session.json").read_text())
    assert sess["risk_engine"]["amasa_index_max"] == 77.7
    page = (tmp_path / "report.html").read_text()
    assert "AMASA Index" in page and "77.7" in page
    assert "internal experimental index, not official/calibrated" in page


def test_correlation_classify_and_dedupe():
    static = [
        {"rule_id": "AM-001", "method": "a.b", "root_cause": "rc1"},
        {"rule_id": "AMASA-CRYPTO-001", "method": "a.b",
         "root_cause": "rc1"},                      # dedupes, tag kept
        {"rule_id": "AM-020", "component": "ExportedActivity"},
        {"rule_id": "AM-030", "sink": "Log.d"},
    ]
    dynamic = [
        {"rule_id": "am1", "method": "a.b", "root_cause": "rc1",
         "evidence_level": "L2"},
        {"rule_id": "AM-040", "asset": "token", "evidence_level": "L3"},
        {"rule_id": "AM-030", "sink": "Log.d", "evidence_level": "L0"},
    ]
    out = correlate(static, dynamic)
    by_rule = {tuple(sorted(set(f["rule_ids"]))): f
               for f in out["findings"]}
    rc1 = [f for f in out["findings"] if f["root_cause"] == "rc1"][0]
    assert rc1["classification"] == "runtime_validated"
    assert rc1["evidence_level"] == "L2" and rc1["scored"] is True
    assert {"AM-001", "AMASA-CRYPTO-001"} <= set(rc1["rule_ids"])
    assert (rc1["static_count"], rc1["dynamic_count"]) == (2, 1)
    classes = {f["rule_ids"][0]: f["classification"]
               for f in out["findings"]}
    assert classes["AM-020"] == "static_only"
    assert classes["AM-040"] == "dynamic_only"
    assert classes["AM-030"] == "static_only"  # dynamic never above L0
    assert out["summary"]["runtime_validated"] == 1
    assert out["summary"]["scored_groups"] == 4
    # alias_map merges a v1 id into its AM id.
    aliased = correlate(
        [{"rule_id": "AMASA-CRYPTO-001", "method": "a.b"}],
        [{"rule_id": "AM-001", "method": "a.b", "evidence_level": "L1"}],
        alias_map={"AMASA-CRYPTO-001": "AM-001"})
    assert aliased["summary"]["total_groups"] == 1
    assert aliased["findings"][0]["classification"] == "runtime_validated"


@pytest.mark.parametrize("signal", [
    "permission_only", "api_usage_only", "public_identifier",
    "javascript_enabled", "reflection", "native_library", "firebase_url",
])
def test_correlation_exclusions_informational_not_scored(signal):
    out = correlate([{"rule_id": "AM-050", "method": "a.b",
                      "type": signal}], [])
    assert out["findings"] == []
    assert len(out["informational"]) == 1
    info = out["informational"][0]
    assert info["classification"] == "informational"
    assert info["scored"] is False
    assert signal in info["exclusion_reasons"]


def test_correlation_exclusion_corroborated_is_scored():
    out = correlate(
        [{"rule_id": "AM-060", "method": "a.b",
          "type": "javascript_enabled"}],
        [{"rule_id": "AM-060", "method": "a.b", "evidence_level": "L3",
          "type": "javascript_enabled", "sensitive_data": True}])
    assert out["informational"] == []
    assert out["findings"][0]["classification"] == "runtime_validated"
    assert out["findings"][0]["evidence_level"] == "L3"


def test_core_exposes_dual_catalog():
    from dynahook import core
    assert core.load_dual_catalog()["rules"][0]["id"] == "AM-001"
    assert core.amasa_index(8.1, 0.70) == 77.7
    assert core.correlate([], [])["summary"]["total_groups"] == 0
