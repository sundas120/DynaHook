# Open1000 Results — 1000 Open-Source APKs Static Testing

Source: F-Droid official index-v2 (5,169 packages). Selected 1,000 smallest
diverse APKs (round-robin 107 categories, all <3 MB, minSdk<=30,
nativecode empty or x86_64). Official F-Droid URLs, SHA-256 verified.

Engine honesty: AMASA built-in engine slot only on this machine;
JADX/Apktool NOT_EVALUATED locally (binaries absent). Three-engine numbers
require Kali/Railway. Pattern findings are indicators, not confirmed
vulnerabilities; mature apps also fire absence/pattern rules (noise floor).

## Counts
- Catalog: 1,000 APKs, 1530 MB scanned
- Completed OK: **998**, errors: 2, SHA verified: 998
- Categories covered: 107

## Aggregate
- Mean findings/APK: 17.78 (median 18.0,
  min 9, max 24)
- Mean job risk: 74.72, mean max AMASA Index: 85.64
- Severity totals: {'CRITICAL': 498, 'HIGH': 4239, 'MEDIUM': 10586, 'LOW': 2420, 'INFO': 0}

## Noise floor (rules firing on >90% of APKs)
- AMASA-AUTH-004: 995/998 (99.7%)
- AMASA-RESILIENCE-003: 994/998 (99.6%)
- AMASA-RESILIENCE-008: 991/998 (99.3%)
- AMASA-RESILIENCE-005: 982/998 (98.4%)
- AMASA-NETWORK-003: 981/998 (98.3%)
- AMASA-PLATFORM-014: 981/998 (98.3%)
- AMASA-RESILIENCE-002: 972/998 (97.4%)
- AMASA-AUTH-007: 963/998 (96.5%)
- AMASA-STORAGE-014: 943/998 (94.5%)
- AMASA-RESILIENCE-001: 924/998 (92.6%)

## Top 20 rules

| Rule | Count | % APKs |
|---|---:|---:|
| AMASA-AUTH-004 | 995 | 99.7 |
| AMASA-RESILIENCE-003 | 994 | 99.6 |
| AMASA-RESILIENCE-008 | 991 | 99.3 |
| AMASA-RESILIENCE-005 | 982 | 98.4 |
| AMASA-NETWORK-003 | 981 | 98.3 |
| AMASA-PLATFORM-014 | 981 | 98.3 |
| AMASA-RESILIENCE-002 | 972 | 97.4 |
| AMASA-AUTH-007 | 963 | 96.5 |
| AMASA-STORAGE-014 | 943 | 94.5 |
| AMASA-RESILIENCE-001 | 924 | 92.6 |
| AMASA-PRIVACY-007 | 874 | 87.6 |
| AMASA-NETWORK-013 | 822 | 82.4 |
| AMASA-STORAGE-001 | 795 | 79.7 |
| AMASA-CODE-014 | 680 | 68.1 |
| AMASA-STORAGE-008 | 652 | 65.3 |
| AMASA-RESILIENCE-006 | 545 | 54.6 |
| AMASA-NETWORK-001 | 522 | 52.3 |
| AMASA-PRIVACY-002 | 495 | 49.6 |
| AMASA-STORAGE-003 | 420 | 42.1 |
| AMASA-AUTH-002 | 344 | 34.5 |

## Dynamic
Dynamic testing for all 1,000 is NOT claimed. A 50-APK sample workflow
(`.github/workflows/open1000-dynamic.yml`, batches 1-5 x 10) is prepared
for GitHub Actions Android 11 emulator (agent hello + monkey auto-explore);
parent runs it via browser. Previous dynamic evidence: 100 F-Droid APKs
96 full pipeline / 4 device-offline.

## Files
- `benchmarks/open1000/catalog.json` — 1,000 entries with URL/SHA/size
- `benchmarks/open1000/results.jsonl` (+ .gz) — per-APK results
- `benchmarks/open1000/summary.json` — aggregates
- `scripts/build_open1000_catalog.py`, `scripts/run_open1000.py`,
  `scripts/summarize_open1000.py` — reproducible pipeline (resume-capable)
