# Benchmark APKs — download manifest + AMASA static results (2026-12-25)

Lab / open-source / intentionally vulnerable training apps ONLY. APKs are stored locally in `~/workspace/benchmark-apks/` and are **NOT committed to git**. Machine-readable: `benchmarks/benchmark_manifest.json`, `benchmarks/static_benchmark_results.json`.

## Environment / honesty box

- Analyzer: AMASA `analyze_apk` run locally (`~/workspace/AMASA`, `.venv` python), 110-rule catalog.
- **Only one engine slot evaluated locally**: the androguard slot ran as built-in DEX/manifest string analysis (androguard package not installed in the venv). JADX and apktool binaries are absent on this machine, so their applicable rules are **NOT_EVALUATED** (JADX 102/110, apktool 58/110; rest NOT_APPLICABLE), never NOT_FOUND. These are therefore **not** three-engine numbers; the live Railway AMASA has all three engines.
- Job risk / AMASA Index from `amasa.risk.compute_risk`. EPSS/LEV inside it are deterministic local estimates, not official CVE-fed scores.
- A FOUND is a string/pattern match, not proof of an exploitable vulnerability. Absence-of-protection rules (root/debugger/emulator/hooking detection, obfuscation, pinning, FLAG_SECURE, …) fire on almost every lean/lab app, which inflates baseline counts: Ghera *secure* apps still score ~14–17 findings and DroidBench micro-apps average ~16. Read unique-finding counts as triage volume, not vulnerability counts.
- Package correction: AMASA's manifest-string heuristic reported `androidx.startup` for OVAA/AndroGoat/allsafe; corrected below from AndroidManifest.xml strings (`oversecured.ovaa`, `owasp.sat.agoat`, `infosecadventures.allsafe`) and flagged in the JSON. This is a real AMASA bug to fix (prefer the manifest `package` attribute / androguard metadata).

## Core lab apps

| App | Package | Size (bytes) | SHA-256 | Unique findings | C/H/M/L | Job risk | AMASA Index max | Engines evaluated/found |
|---|---|---:|---|---:|---|---:|---:|---|
| DIVA (diva-beta) | `jakhar.aseem.diva` | 1502294 | `5cefc51fce9bd760b92ab2340477f4dda84b4ae0c5d04a8c9493e4fe34fab7c5` | 20 | 0/8/9/3 | 74.4 | 82.3 | androguard-slot 110/20; jadx 0/102 NOT_EVALUATED; apktool 0/58 NOT_EVALUATED |
| OVAA 1.0.0 (app-debug) | `oversecured.ovaa` | 5538628 | `073d87a2bcbfcd539146854681d4968960dbee0209673b17cdbe1aaed6705233` | 22 | 2/9/9/2 | 81.3 | 93.5 | androguard-slot 110/22; jadx 0/102 NOT_EVALUATED; apktool 0/58 NOT_EVALUATED |
| InsecureBankv2 v3 | `com.android.insecurebankv2` | 3632378 | `771cdae4693b7f33df702074bf9a0dfb6e38bebdbeb74cfd202314d73a516d9e` | 21 | 2/10/8/1 | 81.4 | 89.8 | androguard-slot 110/21; jadx 0/102 NOT_EVALUATED; apktool 0/58 NOT_EVALUATED |
| InsecureShop v1.0 | `com.insecureshop` | 4754534 | `a83298ae4a37fcab8101e8b41e513dd2199af71a94ea537d556a318e07d4d1bd` | 20 | 1/9/8/2 | 80.4 | 89.8 | androguard-slot 110/20; jadx 0/102 NOT_EVALUATED; apktool 0/58 NOT_EVALUATED |
| AndroGoat v2.0.1 | `owasp.sat.agoat` | 7100535 | `3e6f6b538b82874dd94c0d8cdadd69ba54d49b59d2c7eb055073892e8a4fc0e0` | 25 | 3/12/9/1 | 82.7 | 93.5 | androguard-slot 110/25; jadx 0/102 NOT_EVALUATED; apktool 0/58 NOT_EVALUATED |
| allsafe v1.6 | `infosecadventures.allsafe` | 10890791 | `d6792d6634a033f048f935f1269179d3c27b859c4c34b1e9e5b008a88375efd9` | 22 | 4/11/5/2 | 83.4 | 93.5 | androguard-slot 110/22; jadx 0/102 NOT_EVALUATED; apktool 0/58 NOT_EVALUATED |
| UnCrackable Level 1 | `owasp.mstg.uncrackable1` | 66651 | `1da8bf57d266109f9a07c01bf7111a1975ce01f190b9d914bcd3ae3dbef96f21` | 17 | 1/1/12/3 | 75.4 | 90.6 | androguard-slot 110/17; jadx 0/102 NOT_EVALUATED; apktool 0/58 NOT_EVALUATED |

Sources (HEAD/GET verified 2026-12-25, sizes match release-asset metadata where applicable):

- **DIVA (diva-beta)**: https://raw.githubusercontent.com/kriware/vulnerable_mobile_apps/master/Android/diva-beta.apk — MIRROR (kriware collection). Official payatu/diva-android repo has no APK/release; official Payatu tar.gz URL found in search returned HTTP 404 on 2026-12-25.
- **OVAA 1.0.0 (app-debug)**: https://github.com/oversecured/ovaa/releases/download/1.0.0/app-debug.apk — Official oversecured/ovaa release 1.0.0. Release 2.0.0 exists but has no APK assets.
- **InsecureBankv2 v3**: https://github.com/dineshshetty/Android-InsecureBankv2/releases/download/v3/InsecureBankv2.apk — Official release v3.
- **InsecureShop v1.0**: https://github.com/optiv/InsecureShop/releases/download/v1.0/InsecureShop.apk — Official optiv/InsecureShop release v1.0 (repo archived; development moved to hax0rgb/InsecureShop).
- **AndroGoat v2.0.1**: https://github.com/satishpatnayak/AndroGoat/releases/download/v2.0.1/AndroGoat.apk — Official release v2.0.1.
- **allsafe v1.6**: https://github.com/t0thkr1s/allsafe-android/releases/download/v.1.6/allsafe.apk — Official t0thkr1s/allsafe-android release tag v.1.6.
- **UnCrackable Level 1**: https://github.com/OWASP/owasp-mastg/raw/master/Crackmes/Android/Level_01/UnCrackable-Level1.apk — Official OWASP MASTG crackmes path.

## Ghera paired sample (vulnerable 'Benign' vs 'Secure')

Official repo: https://bitbucket.org/secure-it-i/android-app-vulnerability-benchmarks (archive `get/master.zip`, 24,696,831 bytes, SHA-256 `73eb1e577432a7032301145ad6957f5dc4afc9597229fb6bde20332e1edd1924`). APK entries inside the archive are Git-LFS pointers only; the 28 real APKs below were fetched individually via Bitbucket raw LFS URLs and every SHA-256 matches its LFS oid. 14 of 60 benchmarks sampled, chosen where an AMASA rule maps defensibly by title. Full per-APK hashes/sizes in the manifest JSON.

| Benchmark | Mapped AMASA rule(s) | Benign findings | Secure findings | Mapped rule in benign | Mapped rule in secure | Verdict |
|---|---|---:|---:|---|---|---|
| Crypto/BlockCipher-ECB-InformationExposure-Lean | AMASA-CRYPTO-001 (ECB mode used for encryption) | 15 | 15 | no | no | FN |
| Crypto/BlockCipher-NonRandomIV-InformationExposure-Lean | AMASA-CRYPTO-007 (Hardcoded or static initialization vector) | 16 | 16 | no | no | FN |
| Crypto/ConstantKey-ForgeryAttack-Lean | AMASA-CRYPTO-006 (Hardcoded cryptographic key) | 15 | 15 | no | no | FN |
| Crypto/PBE-ConstantSalt-InformationExposure-Lean | AMASA-CRYPTO-008 (Static salt used in password hashing) | 16 | 16 | no | no | FN |
| Networking/IncorrectHostNameVerification-MITM-Lean | AMASA-NETWORK-005 (HostnameVerifier that accepts all hostnames) | 17 | 16 | no | no | FN |
| Networking/CheckValidity-InformationExposure-Lean | AMASA-NETWORK-004 (Custom TrustManager that accepts all certificates) | 17 | 17 | yes | yes | TP+FP |
| Web/WebViewIgnoreSSLWarning-MITM-Lean | AMASA-NETWORK-006, AMASA-NETWORK-008 (SSL error handler proceeds despite certificate errors; Insecure WebView SSL error handling) | 17 | 16 | yes | yes | TP+FP |
| Web/WebViewAllowFileAccess-UnauthorizedFileAccess-Lean | AMASA-PLATFORM-010 (WebView file access or universal access from file URLs) | 14 | 14 | no | no | FN |
| Web/JavaScriptExecution-CodeInjection-Lean | AMASA-PLATFORM-008 (WebView JavaScript enabled for untrusted content) | 14 | 14 | no | no | FN |
| Storage/SQLlite-SQLInjection-Lean | AMASA-CODE-001 (SQL injection via string-concatenated queries) | 16 | 16 | no | no | FN |
| Storage/ExternalStorage-InformationLeak-Lean | AMASA-STORAGE-003 (Sensitive data written to external storage) | 15 | 14 | no | no | FN |
| System/ClipboardUse-InformationExposure-Lean | AMASA-STORAGE-008 (Sensitive data exposed via clipboard) | 16 | 16 | yes | yes | TP+FP |
| System/DynamicCodeLoading-CodeInjection-Lean | AMASA-CODE-005 (Dynamic code loading from untrusted locations) | 16 | 16 | yes | yes | TP+FP |
| ICC/UnprotectedBroadcastRecv-PrivEscalation-Lean | AMASA-PLATFORM-003 (Exported BroadcastReceiver without permission protection) | 15 | 15 | no | no | FN |

**Mapped-rule paired metrics (14 benchmarks, single evaluated engine slot): recall on benign = 4/14 = 0.286; secure apps flagged for the mapped rule = 4/14; mapped precision = 4/(4+4) = 0.5.**

Interpretation, plainly: with only DEX/manifest strings (no JADX decompiled source, no apktool smali), AMASA usually cannot see the actual crypto/WebView/SQL call sites, so most mapped rules miss on the vulnerable app; and when a pattern string is present in shared library/support code it fires on both twins (TP+FP). This is a limitation of this local one-slot run, not a measured three-engine accuracy. Overall AMASA precision/recall remains **pending** a three-engine run (live Railway or a Kali box with jadx+apktool) on this same paired set; do not quote 0.286/0.5 as AMASA's accuracy.

## DroidBench

Official archive https://api.github.com/repos/secure-software-engineering/DroidBench/zipball/master (43 MB class; exact size/hash in manifest JSON), 188 prebuilt APKs under `apk/`, all 188 scanned locally with 0 scan errors. Mean unique findings 16.05, mean job risk 69.8, findings distribution {15: 40, 16: 119, 17: 14, 18: 13, 20: 1, 22: 1}. DroidBench ground truth is taint source→sink leaks, which AMASA's 110 pattern rules do not model, so no precision/recall is claimed from DroidBench; per-APK results are in the JSON for coverage/regression use.

## CryptoAPI-Bench — no APKs

https://github.com/CryptoGuardOSS/cryptoapi-bench and https://github.com/CryptoAPI-Bench/CryptoAPI-Bench are Java source benchmarks (`src/`, `build.gradle`, details xlsx); no APKs to scan without building a harness app. Recorded as not-downloaded in the manifest.

## kriware/vulnerable_mobile_apps listing

Collection/mirror repo (149,802 KB), not an official source for its contents. Android APKs listed in `benchmark_manifest.json` under `kriware_vulnerable_mobile_apps_listing` (Beetlebug, OWASP Crackmes L1–L4, DERE Frida labs ×11, DVHMA ×4, EVABSv4, FridaLab, InjuredAndroid, InsecureBankv2, InsecureShop, VulnDroid, ch0pin uncrackables, hpandro, cybertruck19, diva-beta, dvba, oversecured, pivaa, r2pay, sieve, …). Only `diva-beta.apk` was taken from here because the official DIVA APK is unavailable (official repo = source only, Payatu tar.gz 404); it is labelled MIRROR everywhere. Cross-checks: its InsecureShop/InsecureBankv2/UnCrackable-L1 sizes match the official assets, but official URLs were used for those.

## Failures / not obtained

- **CryptoAPI-Bench** (https://github.com/CryptoGuardOSS/cryptoapi-bench and https://github.com/CryptoAPI-Bench/CryptoAPI-Bench): Java source benchmark (src/, build.gradle, xlsx); no APKs in repo root listing. Not applicable as APK scan target without building a harness app.
- **DIVA official APK** (https://github.com/payatu/diva-android): Official repo contains source only, no releases/APK; Payatu tar.gz URL from search returned 404. Mirror copy from kriware collection used and labelled as mirror.
- **OVAA 2.0.0** (https://github.com/oversecured/ovaa/releases): Release exists but has zero APK assets; official 1.0.0 app-debug.apk used instead.
- JADX/apktool local evaluation: binaries absent → NOT_EVALUATED (see honesty box).
