"""adb wrapper + doctor (P0). All subprocess, no shell."""
from __future__ import annotations
import os, pathlib, shutil, subprocess

def find_adb(env=None, home=None):
    """Locate adb on PATH or in a standard Android SDK layout.

    `dynahook emulator --doctor` and the console server already search
    SDK roots; plain `doctor`/`devices` used PATH only, so the same
    machine reported adb OK in one command and "adb not found" in
    another. Search order matches dynahook.emulator.find_sdk.
    """
    env = os.environ if env is None else env
    home = pathlib.Path.home() if home is None else pathlib.Path(home)
    roots = []
    for var in ("ANDROID_SDK_ROOT", "ANDROID_HOME"):
        if env.get(var):
            roots.append(pathlib.Path(env[var]).expanduser())
    roots += [home / "Android" / "Sdk", home / "workspace" / "android-sdk",
              pathlib.Path("/opt/android-sdk")]
    for root in roots:
        cand = root / "platform-tools" / "adb"
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return shutil.which("adb")

def find_ndk(env=None, home=None):
    """Locate the Android NDK without requiring ANDROID_NDK_HOME.

    Plain `doctor` used to report "FAIL ndk" on machines where the NDK
    was installed inside the SDK folder (the normal sdkmanager layout
    is <sdk>/ndk/<version>, a manual unzip is <sdk>/android-ndk-r26d).
    Same SDK roots as find_adb; a candidate must contain ndk-build so
    an empty folder never counts as an installed NDK.
    """
    env = os.environ if env is None else env
    home = pathlib.Path.home() if home is None else pathlib.Path(home)
    for var in ("ANDROID_NDK_HOME", "ANDROID_NDK_ROOT"):
        if env.get(var) and pathlib.Path(env[var]).expanduser().is_dir():
            return str(pathlib.Path(env[var]).expanduser())
    roots = []
    for var in ("ANDROID_SDK_ROOT", "ANDROID_HOME"):
        if env.get(var):
            roots.append(pathlib.Path(env[var]).expanduser())
    roots += [home / "Android" / "Sdk", home / "workspace" / "android-sdk",
              pathlib.Path("/opt/android-sdk")]
    for root in roots:
        if not root.is_dir():
            continue
        candidates = [root / "ndk-bundle"]
        ndk_dir = root / "ndk"
        if ndk_dir.is_dir():
            candidates += sorted(p for p in ndk_dir.iterdir() if p.is_dir())
        candidates += sorted(p for p in root.glob("android-ndk-*")
                             if p.is_dir())
        for cand in candidates:
            if (cand / "ndk-build").is_file():
                return str(cand)
    return None

def adb(*args, timeout=30):
    exe = find_adb()
    if not exe:
        return None, "adb not found (install Android platform-tools, or set ANDROID_SDK_ROOT)"
    try:
        p = subprocess.run([exe, *args], capture_output=True, text=True,
                           timeout=timeout)
    except subprocess.TimeoutExpired:
        return None, f"adb {' '.join(args)} timed out after {timeout}s"
    except OSError as e:
        return None, f"adb failed to start: {e}"
    return p, (p.stdout + p.stderr).strip()

def doctor():
    checks = []
    def add(name, ok, fix):
        checks.append({"check": name, "ok": bool(ok), "fix": "" if ok else fix})
    adb_exe = find_adb()
    add("adb", adb_exe, "Install Android SDK platform-tools (./install.sh --with-emulator) or set ANDROID_SDK_ROOT")
    add("cmake", shutil.which("cmake"), "Install CMake 3.22+")
    add("ndk", find_ndk(),
        "Install pinned NDK r26 (sdkmanager \"ndk;26.3.11579264\") "
        "or set ANDROID_NDK_HOME")
    p, out = adb("devices") if adb_exe else (None, "")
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
