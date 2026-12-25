# DynaHook — Dynamic Analyzer (Method A, fully self-built)

Part of the Automated Android Application Security Analyzer FYP.
DynaHook does its own instrumentation: injector, native + ART Java hook
engines, protocol, network visibility, trigger engine and evidence
engine are all written here. No Frida/Gum/Xposed/Dobby/xHook/Pine/
LSPlant/mitmproxy/Objection/MobSF/Drozer anywhere in the product.
No LLM/ML anywhere: every decision is deterministic and rule-based.

Authorized use only: your own emulator, apps you own, open-source apps,
or intentionally vulnerable lab apps.

## Status (honest, updated 2026-12-25)
- Pinned NDK: r26d. adb (platform-tools) + NDK downloaded on build VM.
- Agent cross-compiled: libdynahook.so x86_64 (870K) and arm64-v8a
  (946K), dynahook_inject both ABIs. Binaries ship as base64 archive
  parts (dynahook-binaries.tar.gz.b64.part*) like AMASA; extract with
  `cat dynahook-binaries.tar.gz.b64.part* | base64 -d | tar -xzf -`.
- Host core P1-P9 logic implemented + 17 tests passing, including our
  own AXML parser verified on real AndroGoat.apk (package/permissions/
  activities extracted).
- doctor on build VM: adb OK, cmake OK, ndk OK, emulator FAIL
  (no /dev/kvm on this VM, software emulation not feasible).
- On-device evidence (GitHub Actions, KVM Android 11 / API 30 x86_64):
  emulator boot + AndroGoat install + doctor all-OK
  (run 51720336264); P1 agent injection hello verified, log line
  DYNAHOOK_HELLO with agent_version 0.1.0, abi x86_64 (run 51732121018);
  AndroGoat + allsafe v1.6/v1.5/v1.4/v1.2 matrix 5/5 hello PASS
  (run 51734560362); 100 real F-Droid APKs tested in 5 batches,
  100/100 jobs success, 96 full pipeline, 4 emulator device-offline
  during install (see docs/REAL100.md for run links and limits).
- P2/P3 on-device acceptance (libc trace, Cipher hooks) is still
  PENDING lab verification — see docs/LAB_VERIFICATION.md.
  Nothing beyond the evidence above is claimed.

## Scoring
Same Risk Engine as AMASA static: CVSS + EPSS/LEV estimates + DREAD +
SSVC -> composite 0-100, session risk = 0.6*max + 0.4*mean. Only
dynamic difference: confidence from evidence level
(L0=0.40/L1=0.65/L2=0.85/L3=0.98), SSVC exploitation upgraded by
observed evidence. See docs/SCORING.md.

## Quick start (host)
    python -m dynahook doctor
    python -m dynahook run --apk app.apk --findings static.json
