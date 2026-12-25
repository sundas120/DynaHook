# Thesis-ready tables (fill only with measured lab results)
| Phase | Acceptance | Status | Evidence |
|---|---|---|---|
| P0 | doctor passes clean machine | PASS 2026-12-25 (GitHub Actions KVM Android 11) | run 51720336264 |
| P1 | agent hello after injection | PASS 2026-12-25, DYNAHOOK_HELLO pid logged; 5/5 lab matrix; 96/100 real APKs full pipeline, 4 device-offline | runs 51732121018, 51734560362, docs/REAL100.md |
| P2 | libc open/connect traced | pending lab | event log |
| P3 | Cipher hooks, 3 ART builds | pending lab | canary + events |
| P4-P8 | modules/network/triggers/evidence/dashboard | host logic tested; on-device pending | bench output |
Host-side unit tests and agent cross-compile results are recorded in
README status table with real counts from the build machine.
