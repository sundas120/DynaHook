"""One-command local emulator: ``dynahook emulator [--apk app.apk]``.

Boots the Pixel 5 / Android 11 (API 30, x86_64, google_apis) AVD on the
user's own machine (Kali/Debian), optionally installs an APK, injects the
DynaHook agent (wrap.<pkg> + LD_PRELOAD, same logic as the device-session
server's inject), then serves the device-session console page locally at
http://127.0.0.1:<port> for manual + auto exploration.

Honesty rules: doctor reports exactly what is missing with a fix for each
item; a missing AVD/system image is created only when sdkmanager/avdmanager
are actually present (otherwise the fix is ``./install.sh --with-emulator``);
agent injection returns the real DYNAHOOK_HELLO payload or ``None`` -- a
hello is never fabricated. ``adb root`` + ``setenforce 0`` are lab-only
steps on the user's own emulator and are announced as such.

Stdlib only, like the rest of the host tool.
"""
from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import platform
import subprocess
import sys
import threading
import time
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

AVD_NAME = "Pixel_5_API30"
DEVICE_PROFILE = "pixel_5"
SYSTEM_IMAGE = "system-images;android-30;google_apis;x86_64"
AGENT_PORT = 27183
PROJECT_ROOT = Path(__file__).resolve().parent.parent
INSTALL_FIX = "./install.sh --with-emulator"

# Tool locations relative to an SDK root, in preference order.
_TOOL_LAYOUTS = {
    "adb": ("platform-tools/adb",),
    "emulator": ("emulator/emulator",),
    "sdkmanager": ("cmdline-tools/latest/bin/sdkmanager",
                   "cmdline-tools/bin/sdkmanager",
                   "tools/bin/sdkmanager"),
    "avdmanager": ("cmdline-tools/latest/bin/avdmanager",
                   "cmdline-tools/bin/avdmanager",
                   "tools/bin/avdmanager"),
}


class EmulatorError(RuntimeError):
    """A setup/boot step failed; the message carries the fix."""


# --- seams (monkeypatched in tests; real implementations by default) -------

def _which(name):
    return shutil.which(name)


def _exists(path):
    return os.path.exists(path)


def _access(path, mode):
    return os.access(path, mode)


def _run(cmd, timeout=120, input_text=None, env=None, cwd=None):
    """Run a command, return (returncode, combined output). Never raises
    for a missing binary / timeout -- callers decide what failure means."""
    try:
        p = subprocess.run([str(c) for c in cmd], capture_output=True,
                           text=True, timeout=timeout, input=input_text,
                           env=env, cwd=cwd)
        return p.returncode, (p.stdout + p.stderr).strip()
    except Exception as e:  # missing binary, timeout, ...
        return 1, str(e)


def _popen(cmd, **kwargs):
    return subprocess.Popen([str(c) for c in cmd], **kwargs)


# --- SDK discovery ----------------------------------------------------------

def _sdk_candidates(env, home):
    roots = []
    for var in ("ANDROID_SDK_ROOT", "ANDROID_HOME"):
        if env.get(var):
            roots.append(Path(env[var]).expanduser())
    roots += [home / "Android" / "Sdk",
              home / "workspace" / "android-sdk",
              Path("/opt/android-sdk")]
    seen, out = set(), []
    for r in roots:
        if str(r) not in seen:
            seen.add(str(r))
            out.append(r)
    return out


def _root_from_tool(tool, path):
    """Derive the SDK root from a tool found on PATH, e.g.
    ~/Android/Sdk/emulator/emulator -> ~/Android/Sdk."""
    p = Path(path)
    parents = {"adb": 2, "emulator": 2, "sdkmanager": 4, "avdmanager": 4}
    try:
        return p.parents[parents[tool] - 1]
    except (IndexError, KeyError):
        return None


def find_sdk(env=None, home=None):
    """Locate the Android SDK and its tools.

    Search order for the SDK root: $ANDROID_SDK_ROOT, $ANDROID_HOME,
    ~/Android/Sdk, ~/workspace/android-sdk, /opt/android-sdk; each tool is
    then looked up in the standard layout under every candidate root and
    finally on PATH (``which emulator/adb/sdkmanager/avdmanager``).

    Returns {"root", "adb", "emulator", "sdkmanager", "avdmanager"} with
    string paths or None for anything not found.
    """
    env = os.environ if env is None else env
    home = Path.home() if home is None else Path(home)
    candidates = _sdk_candidates(env, home)
    sdk = {"root": None, "adb": None, "emulator": None,
           "sdkmanager": None, "avdmanager": None}
    for tool, layouts in _TOOL_LAYOUTS.items():
        for root in candidates:
            for rel in layouts:
                path = root / rel
                if _exists(str(path)):
                    sdk[tool] = str(path)
                    break
            if sdk[tool]:
                break
        if not sdk[tool]:
            sdk[tool] = _which(tool)
    for root in candidates:
        if _exists(str(root)):
            sdk["root"] = str(root)
            break
    if sdk["root"] is None:  # derive from a PATH tool, else trust the env
        for tool in ("emulator", "adb", "sdkmanager", "avdmanager"):
            if sdk[tool]:
                derived = _root_from_tool(tool, sdk[tool])
                if derived is not None:
                    sdk["root"] = str(derived)
                    break
    if sdk["root"] is None and (env.get("ANDROID_SDK_ROOT")
                                or env.get("ANDROID_HOME")):
        sdk["root"] = str(Path(env.get("ANDROID_SDK_ROOT")
                               or env.get("ANDROID_HOME")).expanduser())
    return sdk


def system_image_path(sdk_root):
    """Directory of the android-30 google_apis x86_64 system image."""
    if not sdk_root:
        return None
    return (Path(sdk_root) / "system-images" / "android-30"
            / "google_apis" / "x86_64")


def parse_avd_list(text):
    """Parse AVD names from ``emulator -list-avds`` (one name per line) or
    ``avdmanager list avd`` (``Name: <name>`` lines). Pure helper."""
    names = []
    for line in (text or "").splitlines():
        line = line.strip()
        m = re.match(r"Name:\s*(\S+)", line)
        if m:
            name = m.group(1)
        elif re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.\-]*", line) \
                and not line.startswith(("INFO", "WARNING", "ERROR")):
            name = line
        else:
            continue
        if name not in names:
            names.append(name)
    return names


def _avd_ini(env=None, home=None):
    env = os.environ if env is None else env
    if env.get("ANDROID_AVD_HOME"):
        return Path(env["ANDROID_AVD_HOME"]).expanduser() / f"{AVD_NAME}.ini"
    home = Path.home() if home is None else Path(home)
    return home / ".android" / "avd" / f"{AVD_NAME}.ini"


def _avd_exists(sdk):
    if _exists(str(_avd_ini())):
        return True
    if sdk.get("emulator"):
        rc, out = _run([sdk["emulator"], "-list-avds"], timeout=30)
        if rc == 0 and AVD_NAME in parse_avd_list(out):
            return True
    return False



# --- VMware / nested virtualization detection ------------------------------
VMWARE_FIX = ("VMware: shut down Kali VM > VM Settings > Processors > check "
  "'Virtualize Intel VT-x/EPT or AMD-V/RVI' (nested virtualization), "
  "Memory >= 8 GB, Processors >= 4 cores, restart VM. Inside Kali: "
  "sudo modprobe kvm_intel  (AMD: sudo modprobe kvm_amd); "
  "sudo usermod -aG kvm $USER; log out/in; ls -l /dev/kvm. "
  "No KVM? Software mode auto: dynahook emulator --software (slow). See docs/VMWARE_KALI.md")

def parse_cpu_flags(text):
    flags=set()
    for line in (text or '').splitlines():
        if line.lower().startswith('flags'):
            flags.update(line.split(':',1)[-1].split())
    return flags

def detect_virtualization(detect_virt='', dmi=''):
    v=(detect_virt or '').strip().lower(); d=(dmi or '').lower()
    if 'vmware' in v or 'vmware' in d: return 'vmware'
    if v and v!='none': return v
    if 'virtualbox' in d: return 'virtualbox'
    if 'qemu' in d or 'kvm' in d: return 'kvm'
    return 'none'

def _read(path):
    try: return Path(path).read_text(errors='ignore')
    except Exception: return ''

def host_info():
    rc,out=_run(['systemd-detect-virt'],timeout=10) if _which('systemd-detect-virt') else (1,'')
    dmi=' '.join(_read(f'/sys/class/dmi/id/{n}') for n in ('sys_vendor','product_name','board_vendor'))
    flags=parse_cpu_flags(_read('/proc/cpuinfo'))
    mem=0
    for line in _read('/proc/meminfo').splitlines():
        if line.startswith('MemTotal:'):
            try: mem=int(line.split()[1])//1024
            except Exception: pass
    try: disk=shutil.disk_usage(str(Path.home())).free//(1024**3)
    except Exception: disk=0
    return {'virt':detect_virtualization(out,dmi),'cpu_flags':flags,'ram_mb':mem,'disk_free_gb':disk,
            'kvm_exists':_exists('/dev/kvm'),'kvm_rw':_exists('/dev/kvm') and _access('/dev/kvm',os.R_OK|os.W_OK)}

def emulator_command(emulator_bin, headless=False, software=False):
    cmd=[emulator_bin,'-avd',AVD_NAME,'-no-boot-anim','-gpu','swiftshader_indirect','-noaudio','-memory','2048','-vm-heap-size','256']
    if software: cmd += ['-accel','off']
    if headless: cmd.append('-no-window')
    return cmd

# --- doctor -----------------------------------------------------------------

def emulator_doctor(sdk=None, host=None):
    """Checks as [{"check", "ok", "fix"}]; fix is "" when ok (same shape
    as dynahook.device.doctor)."""
    sdk = find_sdk() if sdk is None else sdk
    checks = []

    def add(name, ok, fix):
        checks.append({"check": name, "ok": bool(ok),
                       "fix": "" if ok else fix})

    host = host_info() if host is None else host
    is_vmware = host.get("virt") == "vmware"
    add("virtualization", True, "")
    checks[-1]["detail"] = host.get("virt","none")
    add("kvm", host.get("kvm_rw"),
        (VMWARE_FIX if is_vmware else "Enable VT-x/AMD-V in BIOS, sudo modprobe kvm_intel/kvm_amd, sudo usermod -aG kvm $USER, re-login; or --software"))
    flags=host.get("cpu_flags") or set()
    add("cpu-vmx-svm", bool(flags & {"vmx","svm"}), VMWARE_FIX if is_vmware else "No vmx/svm flag: enable virtualization in BIOS/VM settings; or --software")
    add("ram", (host.get("ram_mb") or 0) >= 4096, "VMware Memory >= 8 GB recommended (minimum 4 GB); AVD uses 2048 MB")
    add("disk", (host.get("disk_free_gb") or 0) >= 10, "Free >=10 GB disk for SDK/system image/AVD")
    add("adb", sdk.get("adb"),
        f"Run {INSTALL_FIX} (installs platform-tools), or put adb on PATH")
    add("emulator", sdk.get("emulator"),
        f"Run {INSTALL_FIX} (installs the emulator package)")
    add("sdkmanager", sdk.get("sdkmanager"),
        f"Run {INSTALL_FIX} (downloads Android cmdline-tools)")
    add("avdmanager", sdk.get("avdmanager"),
        f"Run {INSTALL_FIX} (downloads Android cmdline-tools)")
    image = system_image_path(sdk.get("root"))
    add("system-image",
        image is not None and _exists(str(image / "system.img")),
        f'Run {INSTALL_FIX}, or: sdkmanager "{SYSTEM_IMAGE}"')
    add("avd", _avd_exists(sdk),
        f"Run {INSTALL_FIX}, or: dynahook emulator (creates {AVD_NAME} "
        "when sdkmanager/avdmanager are present)")
    add("java", _which("java"),
        "Install a JDK 17+ (sdkmanager needs it): "
        "sudo apt install default-jre-headless")
    return checks


def _print_checks(checks):
    for c in checks:
        print(("OK  " if c["ok"] else "FAIL") + f" {c['check']}" +
              (f" ({c['detail']})" if c.get("detail") else "") +
              ("" if c["ok"] else f"  -> {c['fix']}"))


# --- AVD creation -----------------------------------------------------------

def ensure_avd(sdk=None):
    """Make sure the system image, adb/emulator binaries and the
    Pixel_5_API30 AVD exist, installing/creating what is missing via
    sdkmanager/avdmanager. Raises EmulatorError with fix steps when the
    tools needed to do that are absent. Returns a refreshed sdk dict."""
    sdk = find_sdk() if sdk is None else sdk
    image = system_image_path(sdk.get("root"))
    image_ok = image is not None and _exists(str(image / "system.img"))
    avd_ok = _avd_exists(sdk)
    missing = []
    if not image_ok:
        missing.append(SYSTEM_IMAGE)
    if not sdk.get("adb"):
        missing.append("platform-tools")
    if not sdk.get("emulator"):
        missing.append("emulator")
    if not avd_ok:
        # Creating the AVD from scratch: install the full set (idempotent;
        # sdkmanager skips packages that are already present).
        missing = [SYSTEM_IMAGE, "platform-tools", "emulator"]

    if missing:
        if not sdk.get("sdkmanager"):
            raise EmulatorError(
                "sdkmanager not found, so the Android 11 system image / "
                f"AVD cannot be installed automatically. Fix: run "
                f"{INSTALL_FIX} once (downloads cmdline-tools + image + "
                f"creates {AVD_NAME}), then re-run: dynahook emulator")
        root = sdk.get("root") or str(Path.home() / "Android" / "Sdk")
        print(f"Installing SDK packages into {root}: {', '.join(missing)} "
              "(first run downloads ~1 GB, please wait)...")
        # The user explicitly asked for the emulator setup; accept the
        # SDK licenses the same way install.sh --with-emulator does.
        _run([sdk["sdkmanager"], f"--sdk_root={root}", "--licenses"],
             timeout=300, input_text="y\n" * 50)
        rc, out = _run([sdk["sdkmanager"], f"--sdk_root={root}", *missing],
                       timeout=3600)
        if rc != 0:
            raise EmulatorError(
                f"sdkmanager install failed (rc={rc}):\n{out[-1000:]}\n"
                f"Fix: check network/disk, accept licenses with "
                f"sdkmanager --licenses, or run {INSTALL_FIX}")
        sdk = find_sdk()

    if not _avd_exists(sdk):
        if not sdk.get("avdmanager"):
            raise EmulatorError(
                f"avdmanager not found, so AVD {AVD_NAME} cannot be "
                f"created. Fix: run {INSTALL_FIX}, then re-run: "
                "dynahook emulator")
        print(f"Creating AVD {AVD_NAME} ({DEVICE_PROFILE}, Android 11)...")
        env = dict(os.environ)
        if sdk.get("root"):
            env["ANDROID_SDK_ROOT"] = sdk["root"]
            env["ANDROID_HOME"] = sdk["root"]
        rc, out = _run([sdk["avdmanager"], "create", "avd", "-n", AVD_NAME,
                        "-k", SYSTEM_IMAGE, "-d", DEVICE_PROFILE, "--force"],
                       timeout=300, input_text="no\n", env=env)
        if rc != 0 or not _avd_exists(sdk):
            raise EmulatorError(
                f"avdmanager create avd failed (rc={rc}):\n{out[-1000:]}\n"
                f'Fix: sdkmanager "{SYSTEM_IMAGE}" then '
                f"avdmanager create avd -n {AVD_NAME} -k \"{SYSTEM_IMAGE}\" "
                f"-d {DEVICE_PROFILE} --force, or run {INSTALL_FIX}")
    return find_sdk()


# --- boot -------------------------------------------------------------------

def _device_online(adb):
    if not adb:
        return False
    rc, out = _run([adb, "get-state"], timeout=15)
    return rc == 0 and out.strip().splitlines()[:1] == ["device"]


def _wait_boot_completed(adb, proc=None, timeout=300):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            raise EmulatorError(
                f"emulator exited early (rc={proc.returncode}); see "
                "/tmp/dynahook-emulator.log -- common causes: no KVM "
                "permission (sudo usermod -aG kvm $USER, re-login) or a "
                "corrupt AVD (delete ~/.android/avd/Pixel_5_API30* and "
                "re-run)")
        rc, out = _run([adb, "shell", "getprop", "sys.boot_completed"],
                       timeout=15)
        if rc == 0 and out.strip() == "1":
            return True
        time.sleep(2)
    raise EmulatorError(
        f"emulator did not finish booting within {timeout}s "
        "(sys.boot_completed never became 1); see "
        "/tmp/dynahook-emulator.log and check KVM with: "
        "dynahook emulator --doctor")


def boot_emulator(headless=False, sdk=None, timeout=600, software=None):
    """Boot Pixel_5_API30 (skipped if a device is already online), wait for
    sys.boot_completed, then ``adb root`` + ``setenforce 0`` (lab only).
    Returns {"already_running": bool, "pid": int|None}."""
    sdk = find_sdk() if sdk is None else sdk
    adb = sdk.get("adb") or "adb"
    proc = None
    already = _device_online(adb)
    if already:
        print("Android device/emulator already online; skipping boot.")
    else:
        if not sdk.get("emulator"):
            raise EmulatorError(
                "emulator binary not found. Fix: run "
                f"{INSTALL_FIX}, then re-run: dynahook emulator")
        if software is None:
            software = not host_info().get("kvm_rw")
        if software:
            print("WARNING: no KVM acceleration; SOFTWARE emulation (-accel off). Boot may take 5-15 min and UI will be slow. Fix: docs/VMWARE_KALI.md")
        cmd = emulator_command(sdk["emulator"], headless=headless, software=software)
        print(f"Booting {AVD_NAME} (Pixel 5, Android 11/API 30"
              f"{', headless' if headless else ''})...")
        log = open("/tmp/dynahook-emulator.log", "ab")
        # Detached session: Ctrl-C on the console must not kill the phone;
        # the next `dynahook emulator` reuses the running emulator.
        proc = _popen(cmd, stdout=log, stderr=subprocess.STDOUT,
                      start_new_session=True)
    _wait_boot_completed(adb, proc=proc, timeout=timeout)
    print("Emulator booted (sys.boot_completed=1).")
    rc, out = _run([adb, "root"], timeout=60)
    if rc != 0 and "already running as root" not in out:
        print(f"WARNING: adb root failed ({out[-200:]}); agent injection "
              "needs the google_apis (userdebug-style) image, not a "
              "Play Store image.")
    _run([adb, "wait-for-device"], timeout=60)
    rc, out = _run([adb, "shell", "setenforce", "0"], timeout=30)
    print("Lab note: SELinux set to permissive (setenforce 0) on this "
          "emulator for agent injection; authorized lab use only, and a "
          "reboot restores enforcing mode."
          if rc == 0 else
          f"WARNING: setenforce 0 failed ({out[-200:]}); injection may "
          "be blocked by SELinux.")
    return {"already_running": already,
            "pid": proc.pid if proc is not None else None}


# --- APK install + agent injection ------------------------------------------

def install_apk(apk, pkg=None, sdk=None):
    """Install a local APK file or an http(s) APK URL via adb install -r.
    Detects the package from the manifest when pkg is not given.
    Returns {"apk": local_path, "pkg": pkg_or_empty, "out": adb_output}."""
    sdk = find_sdk() if sdk is None else sdk
    adb = sdk.get("adb") or "adb"
    if re.match(r"https?://", apk or ""):
        name = Path(urllib.request.urlparse(apk).path).name or "target.apk"
        if not name.endswith(".apk"):
            name += ".apk"
        local = Path("/tmp") / re.sub(r"[^A-Za-z0-9_.\-]", "_", name)
        print(f"Downloading {apk} -> {local} ...")
        try:
            urllib.request.urlretrieve(apk, local)
        except Exception as e:
            raise EmulatorError(f"APK download failed: {e}") from e
    else:
        local = Path(apk).expanduser()
        if not _exists(str(local)):
            raise EmulatorError(f"APK not found: {apk}")
    if not pkg:
        try:
            from .apk.axml import manifest_info
            pkg = manifest_info(str(local)).get("package", "") or ""
        except Exception as e:
            print(f"WARNING: could not read package from APK manifest "
                  f"({e}); pass --pkg explicitly for agent injection.")
            pkg = ""
    print(f"Installing {local} (adb install -r)...")
    rc, out = _run([adb, "install", "-r", str(local)], timeout=300)
    if rc != 0 or "Failure" in out:
        raise EmulatorError(f"adb install failed (rc={rc}): {out[-500:]}")
    print(f"Installed {pkg or local.name}.")
    return {"apk": str(local), "pkg": pkg or "", "out": out}


def inject_agent(pkg, sdk=None):
    """Push dist/x86_64/libdynahook.so, set wrap.<pkg>, launch the app and
    read the agent hello via scripts/hello_client.py (same logic as the
    device-session server). Returns the hello dict, or None honestly if
    any step fails -- never a fabricated hello."""
    sdk = find_sdk() if sdk is None else sdk
    adb = sdk.get("adb") or "adb"
    agent = PROJECT_ROOT / "dist" / "x86_64" / "libdynahook.so"
    if not _exists(str(agent)):
        print(f"WARNING: agent not found at {agent}; re-run ./install.sh "
              "to extract the prebuilt binaries. Hello: None.")
        return None
    wrap = Path("/tmp/dynahook_wrap.sh")
    wrap.write_text("#!/system/bin/sh\n"
                    "export LD_PRELOAD=/data/local/tmp/libdynahook.so\n"
                    'exec "$@"\n')
    steps = [
        ("push", str(agent), "/data/local/tmp/libdynahook.so"),
        ("shell", "chmod", "755", "/data/local/tmp/libdynahook.so"),
        ("shell", "chcon", "u:object_r:system_file:s0",
         "/data/local/tmp/libdynahook.so"),
        ("push", str(wrap), "/data/local/tmp/dynahook_wrap.sh"),
        ("shell", "chmod", "755", "/data/local/tmp/dynahook_wrap.sh"),
        ("shell", "chcon", "u:object_r:system_file:s0",
         "/data/local/tmp/dynahook_wrap.sh"),
        ("shell", "setprop", f"wrap.{pkg}",
         "/data/local/tmp/dynahook_wrap.sh"),
        ("forward", f"tcp:{AGENT_PORT}", "localabstract:dynahook_agent"),
        ("shell", "am", "force-stop", pkg),
        ("shell", "monkey", "-p", pkg, "-c",
         "android.intent.category.LAUNCHER", "1"),
    ]
    print(f"Injecting DynaHook agent into {pkg} (wrap.{pkg})...")
    for step in steps:
        rc, out = _run([adb, *step], timeout=120)
        if rc != 0:
            print(f"WARNING: adb {' '.join(step[:2])} failed "
                  f"(rc={rc}): {out[-200:]}")
    time.sleep(5)
    rc, pid = _run([adb, "shell", "pidof", pkg], timeout=15)
    hello = None
    rc, out = _run([sys.executable,
                    str(PROJECT_ROOT / "scripts" / "hello_client.py")],
                   timeout=90, cwd=str(PROJECT_ROOT))
    for line in out.splitlines():
        if line.startswith("DYNAHOOK_HELLO "):
            try:
                hello = json.loads(line[len("DYNAHOOK_HELLO "):])
            except ValueError:
                hello = None
    if hello is not None:
        print(f"DYNAHOOK_HELLO {json.dumps(hello)} (pid {pid.strip()})")
    else:
        print(f"WARNING: no DYNAHOOK_HELLO from {pkg} "
              f"(pid {pid.strip() or 'not running'}); the console still "
              "serves manual control, and Inject can be retried there. "
              "Hello: None.")
    return hello


# --- console ----------------------------------------------------------------

def _load_session_server():
    spec = importlib.util.spec_from_file_location(
        "dynahook_device_session_server",
        PROJECT_ROOT / "scripts" / "device_session_server.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def wait_device_online(adb, timeout=60):
    """Poll adb get-state until 'device' or timeout. Returns (online,state)."""
    if not adb:
        return False, "adb-not-found"
    deadline = time.monotonic() + timeout
    state = "unknown"
    while True:
        rc, out = _run([adb, "get-state"], timeout=10)
        state = out.strip().splitlines()[0] if out.strip() else "unknown"
        if rc == 0 and state == "device":
            return True, state
        if time.monotonic() >= deadline:
            return False, state
        time.sleep(2)


def _export_sdk_env(sdk):
    """Make adb findable by the session server subprocess/in-process page."""
    if sdk.get("root"):
        os.environ["ANDROID_HOME"] = sdk["root"]
        os.environ["ANDROID_SDK_ROOT"] = sdk["root"]
    if sdk.get("adb"):
        os.environ["DYNAHOOK_ADB"] = sdk["adb"]
        dirs = [str(Path(sdk["adb"]).parent)]
        if sdk.get("emulator"):
            dirs.append(str(Path(sdk["emulator"]).parent))
        os.environ["PATH"] = os.pathsep.join(
            dirs + [os.environ.get("PATH", "")])


def run_console(apk=None, pkg=None, port=8765, headless=False, auto=False,
                doctor_only=False, software=False):
    """The one command: doctor gate -> ensure AVD -> boot -> install/inject
    -> serve the device-session console on http://127.0.0.1:<port>.
    Returns a process exit code."""
    checks = emulator_doctor()
    _print_checks(checks)
    if doctor_only:
        return 0 if all(c["ok"] for c in checks) else 1

    sdk = find_sdk()
    _export_sdk_env(sdk)
    boot_error = ""
    online = _device_online(sdk.get("adb"))
    print(f"adb: {sdk.get('adb') or 'NOT FOUND'} | device online: {online}")
    if not online:
        by_name = {c["check"]: c for c in checks}
        installable = ("adb", "emulator", "system-image", "avd")
        missing = [n for n in installable if not by_name[n]["ok"]]
        # Missing image/AVD/binaries are fixable here when the SDK tools
        # + Java are present; anything else fails the gate with fixes.
        can_install = all(by_name[n]["ok"] for n in
                          ("sdkmanager", "avdmanager", "java"))
        fatal = []  # no KVM -> software fallback, not hard fail
        if missing and not can_install:
            fatal += [by_name[n] for n in missing
                      + ["sdkmanager", "avdmanager", "java"]
                      if not by_name[n]["ok"]]
        if fatal:
            boot_error = ("Emulator setup incomplete: "
                          + ", ".join(c["check"] for c in fatal)
                          + f" — fix: {INSTALL_FIX}, phir dynahook emulator --doctor")
            print("\n" + boot_error)
            print("Console phir bhi start ho raha hai offline banner ke sath.")
        else:
            try:
                sdk = ensure_avd(sdk)
                _export_sdk_env(sdk)
            except EmulatorError as e:
                boot_error = str(e)
                print(f"ERROR: {e}\nConsole offline banner ke sath start ho raha hai.")
    if not boot_error:
        try:
            boot_emulator(headless=headless, sdk=sdk,
                          software=True if software else None)
        except EmulatorError as e:
            boot_error = str(e)
            print(f"ERROR: {e}\nConsole offline banner ke sath start ho raha hai "
                  "(fix: docs/VMWARE_KALI.md, dynahook emulator --doctor).")
    # Wait for adb device online before serving; report exact state.
    online, state = wait_device_online(sdk.get("adb"), timeout=60)
    print(f"adb: {sdk.get('adb') or 'NOT FOUND'} | device state: {state} "
          f"| online: {online}")
    if not online and not boot_error:
        boot_error = (f"device online nahi hua (state={state}, "
                      f"adb={sdk.get('adb') or 'NOT FOUND'}) — "
                      "dynahook emulator --doctor chalao")

    hello = None
    try:
        if apk and online:
            pkg = install_apk(apk, pkg=pkg, sdk=sdk)["pkg"] or pkg
        if pkg and online:
            hello = inject_agent(pkg, sdk=sdk)
        elif apk:
            print("WARNING: package unknown, skipping agent injection; "
                  "pass --pkg <package> to inject.")
    except EmulatorError as e:
        boot_error = boot_error or str(e)
        print(f"ERROR: {e} (console offline banner ke sath chalega)")

    # Env must be set before importing the session server: it reads
    # DYNAHOOK_PKG / DYNAHOOK_SESSION_PORT at import time.
    _export_sdk_env(sdk)
    os.environ["DYNAHOOK_BOOT_ERROR"] = boot_error
    os.environ["DYNAHOOK_LOCAL"] = "1"
    os.environ["DYNAHOOK_SESSION_PORT"] = str(port)
    os.environ["DYNAHOOK_PORT"] = str(port)
    if pkg:
        os.environ["DYNAHOOK_PKG"] = pkg
    server = _load_session_server()
    state = getattr(server, "_state", None)
    if isinstance(state, dict):
        if pkg:
            state["pkg"] = pkg
        if hello is not None:
            state["hello"] = hello
    if hasattr(server, "log_event"):
        server.log_event(
            f"local console started by dynahook emulator "
            f"(pkg={pkg or '-'}, hello={bool(hello)}, adb={sdk.get('adb')}, online={online}, boot_error={boot_error or '-'})")

    if auto:
        if pkg and hasattr(server, "do_auto"):
            # do_auto() spawns its own exploration thread and keeps
            # manual control open during/after it.
            print(f"Auto-explore: {server.do_auto()}")
        elif pkg:
            def _explore():
                _run([sdk.get("adb") or "adb", "shell", "monkey", "-p", pkg,
                      "--seed", "42", "--throttle", "200", "-v", "200"],
                     timeout=300)
            threading.Thread(target=_explore, daemon=True).start()
            print("Auto-explore thread started (monkey seed 42).")
        else:
            print("WARNING: --auto needs an APK or --pkg; skipping "
                  "auto-explore.")

    print(f"\nDynaHook device console: http://127.0.0.1:{port}")
    print("Open it in your browser: tap the phone screen, Auto Explore, "
          "manual control stays open. Ctrl-C stops the console "
          "(the emulator keeps running for the next session).")
    try:
        httpd = ThreadingHTTPServer(("127.0.0.1", port), server.Handler)
    except OSError as e:
        print(f"ERROR: cannot listen on 127.0.0.1:{port}: {e} "
              "(try --port 8766)")
        return 1
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nConsole stopped.")
    finally:
        httpd.server_close()
    return 0
