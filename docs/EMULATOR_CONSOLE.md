# DynaHook Emulator Console — aik command, emulator + mobile + testing

Jab user dynamic run kare to emulator chale, mobile screen par dikhe,
tap/type chale, phir testing ho — yehi is console ka kaam hai.

Honest labelling: engine **Android Emulator** hai (Google Pixel 5 profile,
Android 11 / API 30, x86_64), bilkul MobSF/Genymotion model ki tarah.
Console layer, screen stream, manual control, auto-explore, agent
injection aur evidence sab DynaHook ke apne hain. Scratch se emulator
banana FYP scope nahi hai; koi tool aisa nahi karta.

## User flow (Kali Linux — primary, permanent)

```bash
git clone https://github.com/sundas120/DynaHook.git
cd DynaHook
./install.sh --with-emulator
dynahook emulator --apk app.apk
```

Phir browser kholo: **http://127.0.0.1:8765**

- Phone screen live dikhegi, tap/swipe/text/Back/Home sab chalega.
- APK install + agent inject + hello check khud ho jata hai.
- **Auto Explore** dabao to app khud chalega; uske baad bhi manual
  control open rehta hai. Secure/login screen par auto ruk jaye to
  khud tap/type karke aage barho.
- Local mode mein **koi expiry nahi** — jab tak command chal raha hai,
  session chal raha hai. Band karne ke liye terminal mein Ctrl-C.

Options:

```bash
dynahook emulator --doctor          # sirf checks: KVM/adb/SDK/AVD/image
dynahook emulator                   # sirf emulator + console, APK baad mein page se
dynahook emulator --apk app.apk --auto      # boot ke sath auto-explore
dynahook emulator --apk app.apk --headless  # emulator window nahi, sirf web console
dynahook emulator --apk https://.../app.apk --pkg com.example.app
dynahook emulator --port 9000       # doosra port
```

`./install.sh --with-emulator` Android SDK cmdline-tools, platform-tools,
emulator aur `system-images;android-30;google_apis;x86_64` download karta
hai aur `Pixel_5_API30` AVD banata hai. Idempotent hai — dobara chalana safe.

## Requirements / maslay

- **KVM lazmi hai**: `/dev/kvm` hona chahiye. `sudo usermod -aG kvm $USER`
  karke logout/login karo. Kali VirtualBox/VMware mein hai to nested
  virtualization on karo, warna emulator nahi chalega.
- **Java** SDK tools ke liye chahiye (install.sh JRE lagata hai).
- `google_apis` image hi use hoti hai (Play Store image par `adb root`
  nahi chalta, injection fail hogi).
- Screen stream: frame downscale JPEG (Pillow ho to) warna PNG, dono
  Content-Length + keep-alive ke sath. Page par frame size/age dikhta hai;
  screen ruke to wahi line bata degi device offline hai ya frame error.

## Cloud session (temporary)

GitHub Actions par wahi console tunnel se milta hai, lekin link
**temporary (~55 minute)** hota hai aur tunnel block/slow ho sakta hai.
Demo/viva ke liye Kali local console hi primary hai; cloud sirf
bina-Kali walay user ke liye backup hai.

## Authorized use

Sirf apna emulator, apni/open-source/intentionally vulnerable lab apps.
Proprietary app owner ki permission ke baghair test nahi karni.
