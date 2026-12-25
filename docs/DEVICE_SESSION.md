# Device session — real emulator, MobSF-style (2026-12-25)

Chosen device: **Google Pixel 5, Android 11 (API 30), x86_64** — the same
AVD profile already verified in the lab runs. This is a REAL Android
emulator (Genymotion/Android Studio class) running on GitHub Actions KVM,
not a simulation and not a picture of a phone.

## Flow (like MobSF dynamic analysis)
1. Actions → **DynaHook Device Session** → Run workflow (apk_url, pkg,
   minutes; defaults AndroGoat, 30 min).
2. Emulator boots, APK installs, DynaHook agent is injected via
   `wrap.<pkg>` + LD_PRELOAD, hello is checked.
3. Logs print `TUNNEL_URL https://….trycloudflare.com` (free Cloudflare
   quick tunnel, no account/card).
4. Open the URL: live Pixel 5 screen streamed from the emulator.
   - Tap the screen = real tap; Back/Home/Recents, swipe, text input.
   - **Auto Explore**: monkey seed 42, 200 events; manual control stays
     open during and after auto-explore. If a secure app blocks
     auto-explore (login wall etc.), take manual control and continue.
   - **Install APK**: AndroGoat or allsafe v1.6; **Inject Agent + Hello**
     re-injects and shows hello JSON + pid.
   - Session panel: device, resolution, package, pid, hello, event log.

## Honest limits
- Tunnel URL is **temporary per session**; session ends when the workflow
  ends (max 55 min per run). Anyone with the URL can control the device
  during the session — do not share it publicly, lab apps only.
- Screen is PNG polling (~0.7s), so latency exists; no GPU, no audio,
  no camera. It is a headless emulator, not a physical phone.
- Only authorized lab apps (own / open-source / intentionally vulnerable).
