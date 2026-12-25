# Dual-Analysis Catalog v2 — honest spec summary

Status: **candidate catalog** (`dynahook/data/dual_catalog_v2.json`,
version `2.0-proposed`, 2026-12-25), shared with AMASA static.
110 rules `AM-001`..`AM-110`: **P1 = 28, P2 = 72, P3 = 10**.
Categories: Cryptography 18, Network and TLS 10, Storage and secrets 18,
Components and IPC 18, WebView 12, Code and native security 16,
Authentication and authorization 14,
Configuration/privacy/dependencies 4.
Each rule carries `id, title, cwe, priority, capabilities, category,
static_evidence, dynamic_validation, fp_guard_remediation`.

## What is implemented vs not

- Implemented here: the catalog loader/validation
  (`dynahook/dual_catalog.py`), the correlation contract
  (`dynahook/correlation.py`), and AMASA Index scoring
  (`dynahook/risk/__init__.py`), all unit-tested.
- **NOT implemented: v2 detectors/hooks for all 110 rules.** A rule
  existing in the catalog does not mean AMASA detects it statically or
  DynaHook validates it dynamically. Existing v1 detectors/hooks cover
  only their original finding types. Do not claim 110-rule coverage.
- **P1 is monitoring-first**: the 28 P1 rules are the priority set for
  runtime monitoring/validation work before P2/P3 expansion.

## Correlation contract

`correlate(static_findings, dynamic_events)` groups by
`rule_id + instance` (component/method/sink/asset), dedupes by
`root_cause` while retaining every rule tag, and classifies groups as
`runtime_validated` (static + dynamic evidence ≥ L1), `dynamic_only`,
or `static_only`. Evidence levels **L0–L3 are retained** (group level =
max dynamic level). v1 ids (`AMASA-CRYPTO-001`) and v2 AM ids are both
accepted; no v1→v2 mapping is invented — pass `alias_map` for known
aliases or a shared `root_cause` to dedupe across ids.

Weak signals **alone** are informational, never scored: permission-only,
API-usage-only, public identifier, JavaScript-enabled, reflection,
native-library presence, Firebase URL. Corroboration (sensitive data,
exploit evidence, L2/L3) takes a group out of the exclusion.

## Scoring (identical formula to AMASA)

- **AMASA Index** = `round(70*(cvss/10) + 30*B, 1)`, B = business
  criticality in [0, 1]. Example: CVSS 8.1, B 0.70 → **77.7**.
  **N/A (`None`) when CVSS or B is unknown** — never fabricated.
- Default B rubric (configurable via `criticality_rubric` /
  explicit `business_criticality`): category base AUTH .85, NETWORK .80,
  STORAGE .75, CRYPTO .75, CODE .70, PLATFORM .65, PRIVACY .70,
  RESILIENCE .45; severity adjustment CRITICAL +.10, HIGH +.05,
  MEDIUM 0, LOW −.10, INFO −.20; clamped to [0.05, 1.0]. This rubric
  is a documented local default, not a measured business value.
- The legacy composite remains, labelled **"internal experimental
  index, not official/calibrated"** in findings, session summary and
  HTML report, alongside the AMASA Index (session max/mean included).
- `epss_official` / `lev_official` / `kev` are `None` unless a
  **verified CVE input** supplies them (`cve_id` + `cve_verified=True`).
  Local EPSS/LEV values are deterministic estimates, not official
  FIRST.org/NIST scores. Scoring audit rule: any score that cannot be
  traced to a known input is reported N/A, not estimated silently.

## Validation gates (before claiming a v2 rule works)

1. Static: detector fires on a labelled vulnerable fixture and stays
   silent on the benign/FP-guard fixture for that rule.
2. Dynamic: hook/trigger produces the rule's `dynamic_validation`
   evidence at the claimed L-level on a real (lab) app, with the
   FP guard checked.
3. Correlation: static + dynamic instances dedupe to one root cause
   with correct classification; weak-signal exclusions stay
   informational.
4. Only then may a rule move from candidate to claimed coverage.

## Benchmarks

Existing benchmark expectations (`benchmarks/*.expected.yml`, real-100)
cover the v1 finding types only. There is **no v2 benchmark result
yet**: no precision/recall numbers exist for the 110 candidate rules,
and none should be quoted until gates 1–3 run on labelled apps.
