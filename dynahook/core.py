"""dynahook.core library API for the correlation engine."""
from .apk import apk_info
from .apk.axml import manifest_info
from .coverage import coverage
from .coverage.visibility import visibility_map
from .evidence import evaluate_all
from .evidence.stability import merge_runs
from .findings import load_findings
from .guard import classify
from .correlation import correlate
from .dual_catalog import (all_rules, catalog_counts, get_rule,
                           load_dual_catalog, normalize_rule_id,
                           rules_by_category, rules_by_priority)
from .risk import amasa_index, compute_risk, finding_risk
from .trigger import plan_all
__all__ = ["apk_info","manifest_info","coverage","visibility_map",
           "evaluate_all","merge_runs","load_findings","classify","plan_all",
           "compute_risk","finding_risk","amasa_index","correlate",
           "load_dual_catalog","all_rules","get_rule","rules_by_priority",
           "rules_by_category","catalog_counts","normalize_rule_id"]
