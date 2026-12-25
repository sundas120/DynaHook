"""dynahook.core library API for the correlation engine."""
from .apk import apk_info
from .apk.axml import manifest_info
from .coverage import coverage
from .coverage.visibility import visibility_map
from .evidence import evaluate_all
from .evidence.stability import merge_runs
from .findings import load_findings
from .guard import classify
from .risk import compute_risk, finding_risk
from .trigger import plan_all
__all__ = ["apk_info","manifest_info","coverage","visibility_map",
           "evaluate_all","merge_runs","load_findings","classify","plan_all",
           "compute_risk","finding_risk"]
