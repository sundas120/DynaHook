# DynaHook — Dynamic Analyzer (Method A, fully self-built)

Part of the Automated Android Application Security Analyzer FYP.
DynaHook does its own instrumentation: injector, native + ART Java hook
engines, protocol, network visibility, trigger engine and evidence
engine are all written here. No Frida/Gum/Xposed/Dobby/xHook/Pine/
LSPlant/mitmproxy/Objection/MobSF/Drozer anywhere in the product.
No LLM/ML anywhere: every decision is deterministic and rule-based.

Authorized use only: your own emulator, apps you own, open-source apps,
or intentionally vulnerable lab apps.

## Status (honest, 2026-12-24 build machine)
- Pinned NDK: r26d. adb (platform-tools) + NDK downloaded on build VM.
- Agent cross-compiled: libdynahook.so x86_64 (870K) and arm64-v8a
  (946K), dynahook_inject both ABIs. Binaries ship as base64 archive
  parts (dynahook-binaries.tar.gz.b64.part*) like AMASA; extract with
  `cat dynahook-binaries.tar.gz.b64.part* | base64 -d | tar -xzf -`.
- Host core P1-P9 logic implemented + 15 tests passing, including our
  own AXML parser verified on real AndroGoat.apk (package/permissions/
  activities extracted).
- doctor on build VM: adb OK, cmake OK, ndk OK, emulator FAIL
  (no /dev/kvm on this VM, software emulation not feasible).
- P1/P2/P3 on-device acceptance (injection hello, libc trace, Cipher
  hooks) is PENDING lab verification — see docs/LAB_VERIFICATION.md.
  Nothing on-device is claimed without that evidence.

## Quick start (host)
    python -m dynahook doctor
    python -m dynahook run --apk app.apk --findings static.json
