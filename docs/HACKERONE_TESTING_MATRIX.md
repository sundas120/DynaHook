# HackerOne Android Testing Matrix — verified 2026-12-26

No production APK was downloaded or tested. User has a HackerOne
account; testing per program still requires, on the day: scope+policy
re-confirmed in his account, official Play Store APK provided by user
(extracted from own device — never mirrors), own test accounts only,
program headers/rules obeyed, manual PoC + impact before reporting.
Pattern/scanner output alone is ineligible in nearly every program.

Pipeline: `scripts/hackerone_pipeline.py` enforces these gates
(scope-confirmed flag, local official APK only, mode vs policy).

## Matrix

| Program | Android asset | Static | Dynamic/runtime | Automated scanning | Bounty | Next step (user) |
|---|---|---|---|---|---|---|
| Meesho | com.meesho.supply, com.valmo.* | **Eligible — only eligible mobile category** | Not eligible | Production-affecting tools prohibited; PoC required | Mobile static L $100-250 M $250-800 H $800-1700 C $1700-2500 | **Start here.** Provide official Meesho APK + scope screenshot |
| Clubhouse | com.clubhouse.app | Reverse-engineering explicitly suggested | Apps+backend in scope; hooking unverified | Unverified | L100 M500 H1500 C3000 | **Not accepting submissions** — skip until reopened |
| Flipkart | com.flipkart.android, com.myntra.android (latest) | Unverified (not explicit) | Auth/PII/payment/business-logic focus; MITM out | Refrain; tool-only reports out | L200-350 M550-800 H1250-2500 C3500-4000, Signal ≥1.0 | Confirm Signal + ask program re static; provide APK |
| CoinMate | io.coinmate.app.android | Unverified | Hooking unverified; own account, min real funds | High-volume prohibited | L10-20 M20-50 H50-150 C150-500, Signal ≥0.0 | Provide APK; low bounty — low priority |
| Trendyol | trendyol.com, com.trendyol.go, com.dolap.android | Unverified | Mobile API calls in scope; root/pinning excluded | High-frequency + scanner output excluded | L50-150 M150-750 H750-1500 C1500-3000 | wearehackerone email account; provide APK |
| Scopely | com.scopely.monopolygo, startrek, com.foxnextgames.m3 (+8 no-bounty) | Unverified | Hooking unverified | Scanner output out of scope | Tier1 L300 M900 H5000 C10000 | Header X-Security-Testing + IP/userID in report; provide APK |
| Plenty of Fish | com.pof.android, invitation-only | Unverified | Rooted/MITM excluded | **Automated testing prohibited** | Unverified | Invitation required — skip unless invited; manual only |
| Affirm | com.affirm.central.audit (special test app only) | Unverified | Test app/sandbox contemplated; hooking unverified | Unverified | L250-300 M500-600 H1500-2500 C3000-5000 | Join affirmhackerone group, US Play test app, sandbox account |
| Amazon VRP | 31 Android apps, explicit scope only | Unverified; scanner output ineligible | Hooking unverified; no pivoting | **Limited allowed**: UA required, ≤5 req/s/service | Mobile L200 M600 H2000-6000 C12000-25000 | wearehackerone account + UA; provide in-scope APK |
| Freshworks | com.freshchat.agent.android etc | Unverified | Frida/rooted runtime out | **Strictly prohibited, ban risk** | L100 M300 H750 C1500 | **Paused since 2026-12-15 — do not test** |
| Credit Karma | com.creditkarma.mobile(.international) | Eligible only with exploitable PoC | Manual ok; rooted/pinning-bypass out | Recurring scans prohibited | L250 M700 H2250 C5000 | Claim credentials (2 test sets); provide official APK |

## Per-program plan (one by one order)

1. **Meesho** — static only. AMASA triage → manually verify → PoC → report.
   Command: `python3 scripts/hackerone_pipeline.py --program meesho --apk meesho.apk --static --scope-confirmed`
2. **Affirm** — official test app + sandbox; manual dynamic in lab, own account.
3. **Amazon VRP** — limited automated allowed (UA + 5rps); static triage + manual PoC.
4. **Credit Karma** — claim test credentials; static finding must become exploitable PoC.
5. **Flipkart** — Signal ≥1.0 check; clarify static tooling with program first.
6. **Scopely / Trendyol / CoinMate** — manual validation essential; scanner output ineligible.
7. **Skip for now:** Clubhouse (not accepting), Freshworks (paused + automated prohibited),
   POF (invitation-only + automated prohibited).

Dynamic (DynaHook emulator + agent) only where policy allows runtime
testing of own account and does not exclude rooted/hooking findings;
several programs exclude rooted-device-only issues, so dynamic evidence
must show impact implementable without root where required. Never test
other users' data, never move real funds beyond program minimum,
stop and report on system-level access, no public disclosure first.

Sources: hackerone.com program/policy_scopes pages and bugbounty.fyi
summaries read 2026-12-26 (crawls 2026-12-14..25). Recheck live scope
immediately before testing each program.
