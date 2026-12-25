# Scoring — same system in static and dynamic

DynaHook dynamic uses the **identical Risk Engine** as AMASA static
(`amasa/risk.py`): same constants, same formulas, so a static score
and a dynamic score are directly comparable.

Per finding:
- **CVSS** (0-10): severity anchor (CRITICAL 9.3 / HIGH 7.8 /
  MEDIUM 5.6 / LOW 3.1 / INFO 0.5) + (category_base - 0.4) * 1.2,
  with the same category CVSS v3.1 vectors as static.
- **EPSS estimate** (0-1): logistic
  `z = -2.6 + 2.4*severity_weight + 1.8*category_base + 0.9*confidence`.
- **LEV estimate** (0-1): `1 - (1-epss)^(1 + 2*severity_weight)`.
- **DREAD** (1-10 x5): Damage, Reproducibility, Exploitability,
  Affected users, Discoverability + average.
- **SSVC**: CMU SEI/CISA-style tree -> Act / Attend / Track.
- **Composite risk** (0-100):
  `100 * (0.35*CVSS/10 + 0.25*EPSS + 0.15*LEV + 0.15*DREAD/10 + 0.10*SSVC)`
  where SSVC weight Act=1.0, Attend=0.6, Track=0.25.
- **Session/job risk score**: `0.6*max_composite + 0.4*mean_composite`
  (same as static job risk score).

Category base rates and severity weights are copied unchanged from
static (NETWORK .55, AUTH .50, CODE .48, PLATFORM .45, CRYPTO .38,
STORAGE .34, PRIVACY .30, RESILIENCE .26; CRITICAL 1.0, HIGH .8,
MEDIUM .55, LOW .3, INFO .12).

## The one dynamic difference: evidence confidence
Static confidence comes from the detector. Dynamic confidence comes
from the runtime evidence level:

| Level | Meaning | Confidence |
|---|---|---|
| L0 | static only, nothing observed | 0.40 |
| L1 | vulnerable code reached | 0.65 |
| L2 | sensitive data observed | 0.85 |
| L3 | leak/exploit confirmed | 0.98 |

SSVC exploitation is also upgraded by observed evidence:
L3 -> `active`, L2 -> at least `poc`. Observed exploitation beats
the estimate; that is the point of dynamic analysis.

## Finding type defaults
When input findings omit severity/category, defaults by type:
weak_crypto CRYPTO/HIGH, hardcoded_secret CRYPTO/HIGH,
cleartext_http NETWORK/HIGH, insecure_storage STORAGE/MEDIUM,
exported_component PLATFORM/MEDIUM, webview_misconfig PLATFORM/MEDIUM,
ssl_validation_disabled NETWORK/CRITICAL,
sensitive_logging PRIVACY/MEDIUM, other CODE/MEDIUM.
Explicit severity/category in the input always wins.

## Honesty
EPSS/LEV are deterministic local estimates in the spirit of those
systems — no CVE feed, no trained model, not official FIRST.org
EPSS or NIST LEV values. CVSS vectors are catalog-derived estimates.

## Dual-catalog v2: AMASA Index

AMASA Index = `round(70*(cvss/10) + 30*B, 1)` (B = business
criticality 0-1; CVSS 8.1 + B 0.70 = 77.7), identical formula to
AMASA. N/A when CVSS or B is unknown. Default B rubric and the
"internal experimental index, not official/calibrated" composite
label are documented in `docs/DUAL_CATALOG_V2.md`.
`epss_official`/`lev_official`/`kev` are None unless a verified CVE
input supplies them.
