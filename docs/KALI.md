# DynaHook on Kali Linux

Install the host tool like any other Kali tool:

```bash
git clone https://github.com/sundas120/DynaHook.git
cd DynaHook
./install.sh
dynahook doctor
```

`install.sh` installs the apt dependencies (adb, python3-venv, cmake, a
JRE), creates `.venv`, extracts the prebuilt agent/injector binaries from
the `dynahook-binaries.tar.gz.b64.part*` archive parts, and installs a
`dynahook` launcher in `~/.local/bin`. It is idempotent — re-running it is
safe. If `~/.local/bin` is not on your `PATH`, the installer prints the
one line to add to `~/.bashrc`/`~/.zshrc`.

That is only the host half. Dynamic analysis needs a rooted Android 11
emulator you control. Authorized lab use only: your own emulator, apps you
own, open-source apps, or intentionally vulnerable lab apps.

## 1. Check KVM (hardware acceleration)

The emulator needs KVM; without it, it is too slow to be usable and
`dynahook doctor` will report the emulator check as FAIL.

```bash
ls -l /dev/kvm                 # must exist
egrep -c '(vmx|svm)' /proc/cpuinfo   # > 0 means VT-x/AMD-V is exposed
sudo apt install qemu-kvm cpu-checker
kvm-ok                         # should say "KVM acceleration can be used"
sudo usermod -aG kvm "$USER"   # then log out and back in
```

Running Kali itself inside VirtualBox/VMware? Enable nested virtualization
for the Kali VM first, or `/dev/kvm` will not appear. On a cloud VM without
nested virtualization there is no workaround — use a physical Kali install
or a VM with nested virt enabled. (This is exactly why the project's build
VM reports `emulator FAIL`: it has no `/dev/kvm`. On-device evidence so far
comes from GitHub Actions KVM runners; see `docs/REAL100.md`.)

## 2. Install Android Studio / SDK + the API 30 system image

DynaHook targets **Android 11 / API 30, x86_64** first. Use the
**`google_apis`** system image — not `google_apis_playstore`. Play Store
images are `user` builds: `adb root` is refused and DynaHook's injector
cannot get the privileges it needs. `google_apis` images are userdebug-style
and allow `adb root`.

Option A — Android Studio (easiest on Kali desktop):

```bash
sudo apt install android-studio   # if your Kali release ships it,
                                  # otherwise download from developer.android.com
```

In Android Studio: SDK Manager → install **Android 11.0 (API 30)** and the
**Google APIs Intel x86_64 Atom System Image**; then Device Manager →
Create Device → pick a phone profile → system image
**API 30 / x86_64 / Google APIs** (not Play Store) → Finish.

Option B — command-line SDK tools only:

```bash
# after installing cmdline-tools and accepting licences:
sdkmanager "platform-tools" "emulator" "platforms;android-30" \
           "system-images;android-30;google_apis;x86_64"
avdmanager create avd -n dynahook-api30 \
  -k "system-images;android-30;google_apis;x86_64" -d pixel
```

Note on adb: `install.sh` tries the Kali/Debian `adb` package, then
`android-sdk-platform-tools`. If neither exists on your release, use
`sudo apt install google-android-platform-tools-installer`, or just use
the `adb` from Android Studio's `platform-tools` and put it on `PATH`.
One adb only — mixing versions causes "adb server version mismatch" errors.

## 3. Boot the emulator and verify

```bash
emulator -avd dynahook-api30 -no-snapshot &
adb wait-for-device
adb root                       # must succeed (google_apis/userdebug image)
adb shell getprop ro.build.version.sdk   # expect 30
adb shell getprop ro.product.cpu.abi     # expect x86_64
dynahook doctor                # adb / cmake / ndk / emulator checks
```

If `adb root` says "adbd cannot run as root in production builds", you
picked a Play Store (`user`) image — recreate the AVD with the
`google_apis` image above. A physical, unrooted phone will hit the same
wall; DynaHook is emulator-first by design.

## 4. Run an analysis

```bash
dynahook doctor
dynahook run --apk app.apk --findings static.json
```

Honest status: host install + `doctor` + agent injection hello are verified
(see README "Status" and `docs/REAL100.md`); deeper P2/P3 on-device
acceptance (libc trace, Cipher hooks) is still pending lab verification —
see `docs/LAB_VERIFICATION.md`. Nothing beyond that evidence is claimed.

## Uninstall

```bash
rm -f ~/.local/bin/dynahook
rm -rf /path/to/DynaHook       # clone, .venv and sessions
# apt packages (adb, cmake, ...) and the Android SDK/AVD are left in place.
```
