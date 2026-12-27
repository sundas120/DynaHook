# DynaHook — Dynamic Analyzer (fully self-built)

**DynaHook** is the dynamic-analysis half of the **Automated Android
Application Security Analyzer** final-year project (FYP). It runs an APK on a
real **Google Pixel 5 / Android 11 (API 30, x86_64)** emulator, injects its
own agent, explores the app automatically and manually, and records runtime
evidence for security findings.

Everything is built here: injector, native + ART Java hook engines, protocol,
network visibility, trigger engine and evidence engine. **No Frida, Gum,
Xposed, LSPosed, Substrate, Dobby, xHook, Pine, LSPlant, mitmproxy,
Objection, MobSF or Drozer anywhere in the product. No LLM/ML anywhere** —
every decision is deterministic and rule-based.

> **Authorized use only:** your own emulator, apps you own, open-source apps,
> or intentionally vulnerable lab/training apps. Never test a proprietary
> app without its owner's permission.

Static half of the project: **AMASA** —
<https://github.com/sundas120/AMASA> · live dashboard
<https://web-production-24053f52.up.railway.app/>

---

## Quick start (Kali Linux)

```bash
git clone https://github.com/sundas120/DynaHook.git
cd DynaHook
./install.sh --with-emulator
dynahook emulator --apk app.apk
```

Then open **<http://127.0.0.1:8765>** in your browser.

That one command boots the Pixel 5 Android 11 emulator, installs the APK,
injects the DynaHook agent, checks the agent hello, and serves the emulator
console: live phone screen, tap/swipe/text control, **Auto Explore**,
manual control, hook events and evidence. Local mode has **no expiry, no
tunnel and no bot-block** — the emulator runs on your own machine, like
MobSF/Genymotion-style tooling (engine: Android Emulator; console, stream,
control, hooks and evidence: ours).

### Minimum requirements / emulator RAM + processors

Setup ke doran (`./install.sh --with-emulator` ya pehli dafa
`dynahook emulator`) tum se poocha jayega emulator ko kitni RAM aur kitne
processors/cores dein hain. Choice `~/.dynahook/config.json` mein save ho
jati hai aur har run par reuse hoti hai.

| Cheez | Minimum | Recommended |
|---|---|---|
| Emulator RAM | **2 GB** (2048 MB) | 3–4 GB |
| Emulator processors/cores | **1** | 2–4 |
| Kali machine / VMware VM RAM | 4 GB | **8 GB** |
| Kali machine / VMware VM processors | 2 cores | **4 cores** |
| Disk free | 10 GB | 20 GB |

Maximum RAM/cores user ki marzi hai (host ke liye reserve chhor kar).
**2 GB / 1 core minimum hai lekin emulator slow chalega; recommended
3 GB RAM + 2 cores hai.** VMware par Kali VM ko kam az kam
**4 GB RAM + 2 processors** do (recommended 8 GB + 4) taake emulator
ko uski RAM/cores mil sakein aur Kali bhi chalti rahe.

```bash
dynahook emulator --setup                 # RAM/cores dobara choose karo
dynahook emulator --ram 4096 --cores 4    # 4 GB RAM, 4 cores (save ho jata hai)
dynahook emulator --ram 4GB --cores 4     # GB mein bhi chalega
```

Useful variants:

```bash
dynahook emulator --doctor          # check KVM/adb/emulator/AVD, with fix steps
dynahook doctor                     # general environment checks
dynahook emulator --apk app.apk --auto     # start auto-exploration too
dynahook emulator --apk https://example.org/app.apk --pkg com.example.app
dynahook run --apk app.apk --pkg com.example.app   # headless analysis run
```

First boot can take 1–2 minutes; after that it is fast. See
[docs/EMULATOR_CONSOLE.md](docs/EMULATOR_CONSOLE.md) and
[docs/KALI.md](docs/KALI.md).

### Try without installing

- **Console preview:** <https://sundas120.github.io/DynaHook/> — this is a
  clearly labelled **simulation preview** of the console UI. Real Android
  cannot run inside a browser; real dynamic testing runs on the emulator
  (locally via the command above, or in the GitHub Actions KVM pipeline).
- **Cloud device session:** a temporary (~55 minute) streamed Pixel 5
  session can be started from GitHub Actions
  (*DynaHook Device Session* workflow). The link expires with the session
  and whoever holds it can control the phone — never share it.

---

## Features

- **Own agent injection** — early injection via `wrap.<pkg>` + `LD_PRELOAD`,
  ptrace late-attach injector, abstract Unix socket protocol
  (length-prefixed JSON), agent hello verified on-device (see Evidence).
- **Hook engines** — native GOT hooking (ELF dynamic parsing, RELRO
  `mprotect`), x86_64 inline hooking with unsafe-prologue refusal, ART Java
  hooking design with runtime canary self-tests that refuse to hook when the
  layout is unverified (no invented offsets).
- **Declarative hook specs** — YAML modules for crypto, storage, network,
  WebView, privacy, logging, code loading and native libc, compiled to a
  compact config; rate limiting (200/s/API) with drop counters.
- **Auto + manual exploration** — trigger engine and UI explorer run the app
  automatically; if a secure app blocks auto-exploration (root detection,
  login wall, OTP/CAPTCHA), control hands over to the user; after
  auto-explore ends, manual exploration stays open until you end the
  session. Manual actions are logged with `source=user`.
- **Evidence levels** — every static finding gets a runtime evidence level:
  **L0** static-only · **L1** code reached · **L2** sensitive data observed ·
  **L3** leak/exploit confirmed (e.g. trust probe accepted).
- **Network visibility** — Conscrypt/OkHttp/`HttpURLConnection` and libc
  socket/DNS observation, flow events, pinning/trust observation; defense
  bypass is off by default and assisted-only.
- **Honest coverage & status** — activities visited/declared, findings
  reached, stability across runs (x/N, flaky flag), session status
  `complete` / `partial` / `blocked` with reason. Blocked is reported as
  blocked, never silently as safe.
- **Reports** — `session.json`, `findings_dynamic.json`, `events.jsonl`,
  SQLite store and an HTML report (sensitive values masked).

---

## Scoring (identical to AMASA static)

Dynamic uses **exactly the same scoring system as static**, so scores are
comparable across both halves:

| System | Meaning |
|---|---|
| **CVSS** (0–10) | Severity from catalog anchor + category exploitability, with vector |
| **EPSS estimate** (0–1) | Exploitation probability estimate, next 30 days |
| **LEV estimate** (0–1) | Likely-exploited estimate from repeated signals |
| **DREAD** (1–10) | Damage, Reproducibility, Exploitability, Affected users, Discoverability |
| **SSVC** | Decision tree → **Act / Attend / Track** |

**AMASA Index (headline score):**

```
AMASA Index = 70 × (CVSS / 10) + 30 × B        B = business criticality (0–1)
Example: CVSS 8.1, B 0.70  →  77.7 / 100
```

The older five-system composite
(`35% CVSS + 25% EPSS + 15% LEV + 15% DREAD + 10% SSVC`, session score
`0.6·max + 0.4·mean`) is kept only as a labelled
**internal experimental index — not official/calibrated**.

Honesty notes: EPSS/LEV here are **deterministic local estimates**, not
official FIRST.org/NIST scores (there is no CVE feed and no trained model).
Official EPSS/LEV/KEV are shown as **N/A** unless a verified CVE is supplied.
The one dynamic difference: **evidence level sets confidence**
(L0 = 0.40, L1 = 0.65, L2 = 0.85, L3 = 0.98), and L3 upgrades SSVC
exploitation to *active* — what was confirmed at runtime scores higher.
Full detail: [docs/SCORING.md](docs/SCORING.md).

---

## Rules — Dual Catalog v2

Static and dynamic share one rule identity: **AM-001 … AM-110**
(110 candidate weakness classes, from
`AMASA_110_Dual_Analysis_Rules_and_Risk_Engine.docx`, spec v2.0).

| Category | Rules | IDs |
|---|---:|---|
| Cryptography | 18 | AM-001–018 |
| Network & TLS | 10 | AM-019–028 |
| Storage & secrets | 18 | AM-029–046 |
| Components & IPC | 18 | AM-047–064 |
| WebView | 12 | AM-065–076 |
| Code & native | 16 | AM-077–092 |
| Authentication & authorization | 14 | AM-093–106 |
| Configuration, privacy & dependencies | 4 | AM-107–110 |

Priority (separate from CVSS): **P1 = 28** (monitoring-first),
**P2 = 72**, **P3 = 10**. Each rule carries CWE, static evidence required,
dynamic validation protocol and a false-positive guard. Permission-only
findings (normal SMS/contacts/camera/location/Internet permissions, ordinary
API use, JavaScript enabled alone) are **not scored**. Correlation joins
static + dynamic by rule **and instance** (component/method/sink/asset),
deduplicates by root cause, and classifies findings as
`runtime_validated` / `dynamic_only` / `static_only`.

The existing AMASA v1.1 110-rule static catalog and detectors are untouched;
v2 is the dual-analysis layer on top. See
[docs/DUAL_CATALOG_V2.md](docs/DUAL_CATALOG_V2.md) and
[docs/P1_COVERAGE.md](docs/P1_COVERAGE.md).

---

## Verified evidence

Real runs on GitHub Actions KVM (Android 11 / API 30, x86_64, Pixel 5
profile), free, no card:

| Check | Result |
|---|---|
| Emulator boot + AndroGoat install + doctor | ✅ run [51720336264](https://github.com/sundas120/DynaHook/actions/runs/51720336264) |
| Agent injection hello (`DYNAHOOK_HELLO`, agent 0.1.0, x86_64) | ✅ run [51732121018](https://github.com/sundas120/DynaHook/actions/runs/51732121018) |
| AndroGoat + allsafe v1.6/v1.5/v1.4/v1.2 matrix | ✅ **5/5 hello** run [51734560362](https://github.com/sundas120/DynaHook/actions/runs/51734560362) |
| 100 real F-Droid APKs (5 batches) | ✅ 100/100 jobs, **96 full pipeline**, 4 emulator device-offline at install |
| Test suite | ✅ **3,815 passed** (1 skipped) |

Benchmark APKs explored and static-scanned (built-in engine slot locally;
three-engine numbers come from AMASA live/Kali — see
[docs/BENCHMARKS.md](docs/BENCHMARKS.md)):

| App | Findings | | App | Findings |
|---|---:|---|---|---:|
| DIVA (labelled mirror) | 20 | | AndroGoat | 25 |
| OVAA | 22 | | allsafe v1.6 | 22 |
| InsecureBankv2 | 21 | | UnCrackable L1 | 17 |
| InsecureShop | 20 | | | |

Plus **Ghera** 14 paired vulnerable+secure APKs and **DroidBench 188/188**
APKs scanned with 0 errors. Precision/recall is **pending** a three-engine
paired run — no accuracy number is claimed yet. Details:
[docs/REAL100.md](docs/REAL100.md), [docs/TEST_MATRIX.md](docs/TEST_MATRIX.md).

---

## Architecture

```
                 ┌────────────────────────────────────────────┐
   APK ────────► │  DynaHook host (Python, stdlib core)       │
   static        │  CLI · trigger/UI explorer · manual ctrl   │
   findings ───► │  evidence L0–L3 · risk engine · correlation│
                 │  reports JSON/HTML · emulator console      │
                 └──────────────┬─────────────────────────────┘
                                │ adb + length-prefixed JSON protocol
                 ┌──────────────▼─────────────────────────────┐
                 │  Pixel 5 · Android 11 (API 30) emulator    │
                 │  target APK + libdynahook.so agent         │
                 │  GOT/inline native hooks · ART hooks       │
                 │  network visibility · event stream         │
                 └────────────────────────────────────────────┘
```

Agent binaries (`libdynahook.so`, `dynahook_inject`, x86_64 + arm64-v8a,
NDK r26d pinned) ship as base64 archive parts, like AMASA:
`cat dynahook-binaries.tar.gz.b64.part* | base64 -d | tar -xzf -`.
No benchmark APKs are committed to this repo (manifests + hashes only).

## CLI

| Command | Purpose |
|---|---|
| `dynahook emulator --apk app.apk` | Boot emulator, install, inject, open console |
| `dynahook emulator --doctor` / `dynahook doctor` | Environment checks with fixes |
| `dynahook devices` / `dynahook ps` | List devices / processes |
| `dynahook run --apk … [--findings …] [--scenario …]` | Headless dynamic analysis |
| `dynahook spawn -f PKG -l hooks.yml` / `attach -n NAME -l …` | Inject with hook specs |
| `dynahook trace -j 'javax.crypto.Cipher!*'` | Trace a Java/native API |
| `dynahook manual tap/swipe/text/key/screenshot/dump` | Manual control primitives |
| `dynahook report --session … --format json\|html` | Regenerate reports |
| `dynahook serve` | Dashboard / ingest API |
| `dynahook bench` / `dynahook repl` | Benchmark harness / interactive shell |

---

## Honest status

**Verified:** emulator boot on KVM, agent injection + hello (AndroGoat,
allsafe ×4, 96/100 F-Droid APKs through the full pipeline), scoring
identical to static, dual catalog loaded in both tools, Kali install +
one-command emulator console, screen-stream fix (downscaled JPEG frames).

**Pending / not claimed:**

- **P2/P3 on-device acceptance** — GOT walker (`pending_p2`) and ART layout
  (`pending_p3`) self-tests still pending; **no P1 rule is dynamically
  proven yet**. P1 coverage today: 6 implemented, 21 partial,
  1 unsupported; P3 native rules mostly **UNSUPPORTED** until native
  tooling is integrated. If Java hooking is not stable, the fallback is
  static instrumentation, reported as such.
- **Local Kali boot proof** — the build VM has no KVM, so
  `dynahook emulator` boot is verified in CI, not yet on the user's Kali.
- **Ghera precision/recall** — pending three-engine paired run.
- Cloud device sessions are temporary (~55 min) and tunnel-dependent;
  the Kali local console is the primary, permanent route.

## Documentation

- [docs/EMULATOR_CONSOLE.md](docs/EMULATOR_CONSOLE.md) — one-command emulator console
- [docs/KALI.md](docs/KALI.md) — Kali deployment
- [docs/SCORING.md](docs/SCORING.md) — risk engine & AMASA Index
- [docs/DUAL_CATALOG_V2.md](docs/DUAL_CATALOG_V2.md) — AM-001…110 dual rules
- [docs/P1_COVERAGE.md](docs/P1_COVERAGE.md) — P1/P3 coverage matrix
- [docs/BENCHMARKS.md](docs/BENCHMARKS.md) — benchmark APK results
- [docs/REAL100.md](docs/REAL100.md) — 100 real APK testing
- [docs/TEST_MATRIX.md](docs/TEST_MATRIX.md) — AndroGoat/allsafe matrix
- [docs/DEVICE_SESSION.md](docs/DEVICE_SESSION.md) — cloud device session
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · [docs/PHASES.md](docs/PHASES.md) ·
  [docs/THESIS_TABLES.md](docs/THESIS_TABLES.md) ·
  [docs/LIMITATIONS.md](docs/LIMITATIONS.md) ·
  [docs/LAB_VERIFICATION.md](docs/LAB_VERIFICATION.md)

## Lab use

DynaHook is a research/education tool for the FYP. Use it only on your own
emulator with apps you own, open-source apps, or intentionally vulnerable
training apps (AndroGoat, allsafe, DIVA, OVAA, InsecureBankv2, …).
Synthetic/authorized test data only; secrets are redacted in reports.

## Update

```bash
dynahook update          # git pull --ff-only + reinstall deps/binaries
dynahook update --check  # only check if a newer version exists
dynahook --version
```

Safe: refuses if you have local changes (commit/stash first, or
`dynahook update --force`). `dynahook doctor` also tells you when an
update is available (checked at most once a day).
