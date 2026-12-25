# Device session — real emulator, MobSF-style (2026-12-25)

Chosen device: **Google Pixel 5, Android 11 (API 30), x86_64** — the same
AVD profile already verified in the lab runs. This is a REAL Android
emulator (Genymotion/Android Studio class) running on GitHub Actions KVM,
not a simulation and not a picture of a phone.

## Flow (like MobSF dynamic analysis)
1. Actions → **DynaHook Device Session** → Run workflow (apk_url, pkg,
   minutes; defaults AndroGoat, **55 min** — keep-alive `sleep 3300`,
   job timeout 70 min).
2. Emulator boots, APK installs, DynaHook agent is injected via
   `wrap.<pkg>` + LD_PRELOAD, hello is checked.
3. Logs print `TUNNEL_URL https://….trycloudflare.com` (free Cloudflare
   quick tunnel, no account/card). The workflow health-checks
   `GET /health` and retries the tunnel-URL grep for up to ~60 s before
   printing it.
4. Open the URL **right away**: live Pixel 5 screen streamed from the
   emulator (500 ms poll, 300 ms server frame cache).
   - Header shows a **live expiry countdown** (`Session baaki: 54m 12s`),
     amber under 5 minutes.
   - Tap the screen = real tap; a green marker shows where you tapped and
     the status line confirms `Tap ✓ ho gaya — device coordinates x,y`
     (same confirmation for key/swipe/text/auto/install/inject).
     Back/Home/Recents, swipe, text input included.
   - **Auto Explore**: monkey seed 42, 200 events; manual control stays
     open during and after auto-explore. If a secure app blocks
     auto-explore (login wall etc.), take manual control and continue.
   - **Install APK**: AndroGoat or allsafe v1.6; **Inject Agent + Hello**
     re-injects and shows hello JSON + pid.
   - Session panel: device, resolution, package, pid, hello, event log.
   - On-page instructions (Roman Urdu + English) explain tapping, auto
     vs manual, and that the link is temporary and must not be shared.

## When it looks broken — what the page now tells you
- **Session expired overlay** ("link khatam ho gaya — Muse ko bolo:
  naya session link do"): shown when `/session` polling fails 5 times in
  a row, i.e. the workflow/tunnel really ended. The old link will never
  work again; ask Muse for a fresh session link (new workflow run).
  A **Reconnect** button retries in case it was a transient hiccup.
- **Stale-screen banner**: last frame age + retry notice when screen
  frames stop arriving but the session is still alive.
- **Device-offline banner**: `/session` reports `device_online`,
  `device_state` (device/offline/unauthorized/no-device) and
  `device_error`; the page banners it instead of silently freezing.
- Polling is resilient: cache-busted (`?t=…`, `cache: no-store`),
  failures counted and retried every 500 ms (screen) / 1 s (session),
  never a silent dead page.

## Getting a new session anytime
Ask Muse "naya session link do" (or run Actions → DynaHook Device
Session → Run workflow yourself). Each run boots a fresh emulator and
prints a new `TUNNEL_URL`; open it immediately — it lives 55 minutes.
Note: programmatic `curl` to a trycloudflare URL can get a Cloudflare
403 bot response; verify in a real browser instead.

## Honest limits
- Tunnel URL is **temporary per session**; session ends when the workflow
  ends (55 min default/max per run). Anyone with the URL can control the
  device during the session — do not share it publicly, lab apps only.
- Screen is PNG polling (~0.5 s), so latency exists; no GPU, no audio,
  no camera. It is a headless emulator, not a physical phone.
- Only authorized lab apps (own / open-source / intentionally vulnerable).
