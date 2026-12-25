# DynaHook real-APK test matrix

Targets are intentionally vulnerable training apps only (authorized lab use).
Matrix run completed 2026-12-25: AndroGoat + allsafe v1.6/v1.5/v1.4/v1.2,
5/5 agent injection + DYNAHOOK_HELLO PASS, no HELLO_FAILED:
https://github.com/sundas120/DynaHook/actions/runs/51734560362
Screenshot/logcat artifact saved per target.

| Target | APK URL | Size | Package | Verified |
|---|---|---|---|---|
| AndroGoat | https://github.com/satishpatnayak/MyTest/raw/master/AndroGoat.apk | 2.63 MB | owasp.sat.agoat | installed on Android 11 emulator, Actions run 51720336264 |
| allsafe v.1.6 | https://github.com/t0thkr1s/allsafe-android/releases/download/v.1.6/allsafe.apk | 10,890,791 B | infosecadventures.allsafe | HEAD 200; downloaded; SHA-256 d6792d6634a033f048f935f1269179d3c27b859c4c34b1e9e5b008a88375efd9; own AXML parser: 4 activities, 7 permissions, deep link allsafe://infosecadventures/congrats, native libs libnative_library.so + libtool-checker.so |
| allsafe v1.5 | https://github.com/t0thkr1s/allsafe-android/releases/download/v1.5/allsafe.apk | 10,822,041 B | infosecadventures.allsafe (assumed, verify in run) | HEAD 200 |
| allsafe v1.4 | https://github.com/t0thkr1s/allsafe-android/releases/download/v1.4/allsafe.apk | 7,908,992 B | infosecadventures.allsafe (assumed, verify in run) | HEAD 200 |
| allsafe v1.2 | https://github.com/t0thkr1s/allsafe-android/releases/download/v1.2/allsafe.apk | 7,914,025 B | infosecadventures.allsafe (assumed, verify in run) | HEAD 200 |

Note: the v1.6 release tag is literally `v.1.6` (with dot); `v1.6` 404s.
Release v1.3 has no APK asset. Default branch: master.

## Manual exploration rule

Auto exploration yields to the user when blocked (login wall, root /
emulator / tamper detection, no progress): state AUTO ->
BLOCKED_MANUAL_REQUIRED -> MANUAL, then resume AUTO. After auto
exploration ends (AUTO_DONE_MANUAL) manual control stays available
until the user explicitly ends the session. See dynahook/manual/.

## Running

Add .github/workflows/test-matrix.yml via GitHub web UI (connector has
no workflows permission), then Actions -> DynaHook Test Matrix -> Run.
Each target is a separate job (fail-fast off): KVM Android 11 emulator,
APK install, agent push + wrap.<pkg> injection, hello client,
auto-explore smoke (monkey, seed 42, 200 events), screenshot + logcat
artifacts per target.
