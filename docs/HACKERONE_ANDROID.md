# HackerOne Android In-Scope Programs — List & Testing Plan (2026-12-26)

IMPORTANT: No production APK was downloaded or tested. Testing requires: user's HackerOne account, program scope re-confirmed on the day, official Play Store APK provided by user, own test accounts only, program rules obeyed. Facebook/ChatGPT/SadaPay: no public HackerOne Android scope verified — do not test without owner permission.

| Program | Android asset | Scope evidence | Automated/static | Runtime/dynamic | Plan |
|---|---|---|---|---|---|
| Flipkart | Flipkart Android latest Play Store, Myntra apps | https://hackerone.com/flipkart/updates , https://hackerone.com/flipkart | Verify policy; Signal 1.0+ required | Auth/PII/payment focus, own account, respect data | Static triage only after account+scope confirm; manual validation |
| Clubhouse | com.clubhouse.app | https://hackerone.com/clubhouse | Mobile apps in scope | Apps + backend in scope | Same gate |
| CoinMate | io.coinmate.app.android | https://bugbounty.fyi/programs/coinmate-io | Android in scope (summary; verify H1) | Verify rules | Same gate |
| Trendyol | com.trendyol.go etc (4 Android) | https://bugbounty.fyi/programs/trendyol | Verify H1 policy | Verify | Same gate |
| Scopely | 11 Android games incl com.scopely.monopolygo | https://bugbounty.fyi/programs/scopely | Verify | Games | Same gate |
| Plenty of Fish | com.pof.android | https://hackerone.com/pof | Mobile apps in scope; rooted-device client issues excluded | No rooted-only findings | Same gate |
| Affirm | com.affirm.central.audit (special test app, US Play) | https://hackerone.com/affirm | Test app built for H1 | MITM/pinning/rooted local data out of scope | Join group, official test app only |
| Amazon VRP | 31 Android apps listed | https://bugbounty.fyi/programs/amazon-vulnerability-research-program | Only explicitly stated scope | Verify | Same gate |
| Freshworks | mobile (per parent note) | verify on H1 | Automated scanning prohibited (parent note) | Runtime hacking out (parent note) | Manual only, no AMASA automated scan |
| Credit Karma | com.creditkarma.mobile (parent note) | verify on H1 | Verify | Verify | Same gate |
| Meesho | mobile static-only eligible (parent note) | verify on H1 | Static-only | No dynamic | Static only after gate |

Testing plan per program: 1) user creates HackerOne account, opens program, screenshots scope+rules; 2) user provides official Play Store APK (own device extraction) + test account; 3) AMASA static scan, manually verify each finding (pattern != vulnerability); 4) dynamic only if program allows, own account, no bypass of protections beyond scope, no other users' data; 5) report via HackerOne with reproduction, never public disclosure first.
