# Phases and acceptance (section 13) — honest status
| Phase | Built | Acceptance | Status |
|---|---|---|---|
| P0 Setup | repo, doctor, pinned NDK r26d | doctor passes clean machine | doctor all-OK in GitHub Actions KVM Android 11 run 51720336264 (2026-12-25); build VM itself has no /dev/kvm |
| P1 Injector+transport | early wrap.PKG plan, ptrace injector x86_64, agent hello, collector | hello from injected test app | VERIFIED 2026-12-25: DYNAHOOK_HELLO from injected AndroGoat, run 51732121018; 5/5 lab matrix run 51734560362 |
| P2 Native hooks | GOT engine, inline engine + unsafe-prologue refusal, libc/SSL handlers | libc open/connect traced, no crash | code built; on-device PENDING lab |
| P3 Java ART hooks | self-test contract, VM discovery, refuse-if-unverified, closure design | Cipher hooks on 3 ART builds | DECISION GATE open; on-device PENDING lab |
| P4 Hook library | 8 YAML modules, profiles, rate limit/dedupe | fires on InsecureBankv2/DIVA | host-tested; on-device PENDING |
| P5 Network | SSL_read/write + connect handlers, flows, trust-probe recording | HTTPS plaintext + probe flags accept-all | host-tested; on-device PENDING |
| P6 Triggers/coverage | trigger plans, UI explorer logic, env control, coverage, AXML parser | coverage vs monkey on 5 apps | host-tested (AXML verified on AndroGoat); on-device PENDING |
| P7 Evidence/guard | L0-L3, blocked classify, mitigation ladder, stability, scenarios | levels match expected.yml; UnCrackable blocked | host-tested; on-device PENDING |
| P8 Reports/dashboard | JSON/HTML, SQLite, dashboard+ingest, bench harness | outputs + bench | host-tested |
| P9 Docs | README, architecture, limitations, lab steps, thesis tables | docs complete | done (tables fill with lab data) |
