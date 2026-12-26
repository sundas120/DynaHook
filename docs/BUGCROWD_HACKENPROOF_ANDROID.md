# Bugcrowd + HackenProof Android Programs — Scope Matrix

Researched 2026-12-26 from public program pages. **Re-confirm scope on
the platform on the day of testing** — programs pause, change scope,
and private/invited programs are not listed here. No production APK is
downloaded or tested by this project: the user provides the official
Play Store APK extracted from their own device (Drive link is fine,
upload limit workaround), uses only their own test accounts, and
reports only through the platform. Pattern findings from AMASA are
triage, not vulnerabilities, until manually verified with
reproduction + impact.

## Bugcrowd (public engagements with Android in scope)

| Program | Android asset / package | Static | Dynamic / runtime | Automated | Bounty | Scope |
|---|---|---|---|---|---|---|
| Chipotle | `com.chipotle.ordering` (US), `com.chipotle.ordering.eu` (UK) | triage only | own account | scanner output alone ineligible (standard Bugcrowd VRT) | per VRT, verify live | https://bugcrowd.com/engagements/chipotle-mbb-og |
| CoinDesk Mobile | `com.coindesk.mobile` | triage only | own account (`@bugcrowdninja.com`), `X-Bug-Bounty` header | N-day in scope after 14 days | per VRT, verify live | https://bugcrowd.com/engagements/coindesk-mobile-mbb-og |
| Ultra Mobile / Mint | `com.uvnv.mintsim` (Mint) + Ultra apps | triage only | own account | SSL/TLS + rate-limit excluded | per VRT, verify live | https://bugcrowd.com/engagements/ultramobile-mobile-apps |
| Opsgenie (Atlassian) | Opsgenie Android | triage only | own instance/account | third-party add-ons excluded | per VRT, verify live | https://bugcrowd.com/engagements/opsgenie |
| Nord Security | NordVPN / NordPass / NordLocker / NordLayer Android | triage only | production, own `@bugcrowdninja.com` account; NordLayer plan self-bought + refund | stability-impacting testing out | per VRT, verify live | https://bugcrowd.com/engagements/nord-security-mbb |
| BitGo Mobile | `com.bitgo.verify`, `com.bitgo.mobileapp` | triage only | own account, region limits (Verify: US/SG/EU-PL) | P5 + volumetric excluded | per VRT, verify live | https://bugcrowd.com/engagements/bitgo-mobileapps-mbb-og |
| Carrefour UAE (MAF Retail) | `com.aswat.carrefouruae` | triage only | own account, test cards only | geo-blocked; testing pauses announced periodically — check live | per VRT, verify live | https://bugcrowd.com/engagements/carrefour |

Notes: Bugcrowd mobile focus is OWASP Mobile Top 10 with demonstrated
impact. Raw scanner/static output without PoC is routinely closed
informative. Rooted-device-only and physical-access findings are
generally out. Mastercard's public Bugcrowd program is web/API scope
in the public listing — no Android asset verified, do not assume.

## HackenProof (Web & Mobile programs, mostly crypto exchanges)

Common HackenProof mobile exclusions (AAX / Tapbit / BloFin wording):
root/jailbreak-required, physical access, extensive user interaction,
**static-analysis reports without business-logic PoC**, lack of
obfuscation/root detection, hard-coded OAuth/app secrets in APK,
sensitive data in private directory, runtime hacking (Frida/Xposed)
in jailbroken environment, API keys with no impact. Report within
24 hours, exclusively via hackenproof.com. KYC + submission fee may
apply (Hacken program: KYC required, $5 fee).

| Program | Android asset / package | Static | Dynamic / runtime | Bounty | Scope |
|---|---|---|---|---|---|
| Phemex Web & Mobile | `com.phemex.app` | no PoC = out | own account, root-required out | up to $500,000 headline; Critical $5,000–$30,000 | https://bugbounty.fyi/programs/phemex-web-mobile |
| BloFin Web & Mobile | BloFin Android + BloFin Wallet Android | no PoC = out | Frida/Xposed jailbroken out, pinning bypass on rooted out | verify live | https://hackenproof.com/programs/blofin-web-and-mobile |
| Tapbit Web & Mobile | Tapbit Android (official scope listing only) | no PoC = out | own account | verify live | https://hackenproof.com/programs/tapbit-web-and-mobile |
| AAX | AAX Android | no PoC = out | runtime hacking out | verify live | https://hackenproof.com/programs/aax |
| Zoomex Web & Mobile | Official Zoomex Android (Play Store) | verify live | own account | verify live | https://support.zomkr.com/en/articles/65630685002649 |
| Hacken Web & Apps | `com.hackenai.hackenaiapp` | — | — | $200–$2,000, **PAUSED** at research date | https://hackenproof.com/programs/hacken-web-and-apps |

## Testing gate (same as HackerOne pipeline)

1. User account on the platform + scope/policy re-confirmed that day
   (`--scope-confirmed`).
2. Official Play Store APK provided by user from own device. Mirror
   downloads refused; pipeline never downloads production APKs.
3. Mode allowed by policy: HackenProof static needs business-logic
   PoC; runtime/rooted exploits out. Bugcrowd needs demonstrated
   impact, own `@bugcrowdninja.com` account where stated.
4. Own test accounts only, no other users' data, no funds movement
   beyond minimum PoC on crypto programs, no public disclosure.
5. Triage filter first: universal/noise-floor rules never submitted
   raw (see HackerOne triage notes); verify app-package vs library,
   data flow, reproduction on own account.

Pipeline: `scripts/bugcrowd_hackenproof_pipeline.py --list`, then
`--program <name> --apk app.apk --static --scope-confirmed`.
Dynamic mode prints the local emulator-console plan only; it does not
inject into production apps itself.
