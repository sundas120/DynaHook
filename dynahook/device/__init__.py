"""adb wrapper + doctor (P0). All subprocess, no shell."""
from __future__ import annotations
import os, shutil, subprocess

def adb(*args, timeout=30):
    exe = shutil.which("adb")
    if not exe:
        return None, "adb not found on PATH (install Android platform-tools)"
    p = subprocess.run([exe, *args], capture_output=True, text=True, timeout=timeout)
    return p, (p.stdout + p.stderr).strip()

def doctor():
    checks = []
    def add(name, ok, fix):
        checks.append({"check": name, "ok": bool(ok), "fix": "" if ok else fix})
    add("adb", shutil.which("adb"), "Install Android SDK platform-tools and add to PATH")
    add("cmake", shutil.which("cmake"), "Install CMake 3.22+")
    ndk = os.environ.get("ANDROID_NDK_HOME") or os.environ.get("ANDROID_NDK_ROOT")
    add("ndk", ndk and os.path.isdir(ndk),
        "Install pinned NDK r26 and set ANDROID_NDK_HOME")
    p, out = adb("devices") if shutil.which("adb") else (None, "")
    devices = [l for l in out.splitlines()[1:] if "\tdevice" in l] if out else []
    add("emulator/device", devices,
        "Start Android 11 (API 30) x86_64 Google APIs AVD (userdebug)")
    if devices:
        _, rel = adb("shell", "getprop", "ro.build.version.release")
        add("android11", rel.strip() == "11", f"Device reports Android {rel.strip()}; DynaHook supports 11 only")
        _, root = adb("root")
        add("adb root", "adbd is already running as root" in root or "restarting adbd as root" in root,
            "Use a userdebug Google APIs image (not Play Store)")
    return checks
