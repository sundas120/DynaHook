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
import socket
import subprocess
import sys
import threading
import time
import urllib.request
import zipfile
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
  "Memory >= 4 GB (8 GB recommended), Processors >= 2 cores "
  "(4 recommended), restart VM. Inside Kali: "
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
            'cpu_cores':os.cpu_count() or 0,
            'kvm_exists':_exists('/dev/kvm'),'kvm_rw':_exists('/dev/kvm') and _access('/dev/kvm',os.R_OK|os.W_OK)}

# --- emulator resources: user-chosen RAM / CPU cores ------------------------
# Minimums (user requirement): emulator ko kam az kam 2 GB RAM + 1 core.
# Default/recommended 3 GB + 2 cores hai (2 GB/1 core slow chalega);
# max user ki marzi (host reserve tak). User setup prompt ya --ram/--cores se de sakta
# hai. Choice ~/.dynahook/config.json mein save hoti hai aur har run par
# reuse hoti hai; `dynahook emulator --setup` dobara poochta hai.
MIN_RAM_MB = 2048
DEFAULT_RAM_MB = 3072
RECOMMENDED_RAM_MB = 3072
MIN_CORES = 1
DEFAULT_CORES = 2
RECOMMENDED_CORES = 2
HOST_RESERVE_MB = 2048   # Kali/host ke liye kam az kam 2 GB chhoro
HOST_RESERVE_CORES = 1   # host ke liye 1 core chhoro
VMWARE_NOTE = ("VMware note: Kali VM ko kam az kam 4 GB RAM + 2 processors do "
               "(recommended 8 GB + 4 processors) taake emulator ko uski "
               "RAM/cores mil sakein aur Kali bhi chalti rahe "
               "(VM Settings > Memory / Processors, VM band karke).")

def config_path(env=None, home=None):
    env = os.environ if env is None else env
    if env.get("DYNAHOOK_CONFIG"):
        return Path(env["DYNAHOOK_CONFIG"]).expanduser()
    home = Path.home() if home is None else Path(home)
    return home / ".dynahook" / "config.json"

def load_config(path=None):
    """Saved emulator config dict ({} when missing/corrupt -- never raises)."""
    p = Path(path) if path else config_path()
    try:
        data = json.loads(p.read_text())
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}

def save_config(cfg, path=None):
    p = Path(path) if path else config_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    merged = load_config(p)
    merged.update(cfg)
    p.write_text(json.dumps(merged, indent=2) + "\n")
    return merged

def parse_ram(value):
    """RAM value -> MB int. Accepts 4096 / '4096' / '4096MB' (MB) and
    4 / '4' / '4GB' / '3.5GB' / '4g' (GB; plain numbers <= 64 are GB)."""
    if isinstance(value, (int, float)):
        num, unit = float(value), ""
    else:
        m = re.fullmatch(r"\s*([0-9]+(?:\.[0-9]+)?)\s*(mb|m|gb|g)?\s*",
                         str(value).strip().lower())
        if not m:
            raise ValueError(f"RAM samajh nahi aaya: {value!r} "
                             "(misal: --ram 4096, --ram 4GB, --ram 4)")
        num, unit = float(m.group(1)), m.group(2) or ""
    if unit in ("gb", "g") or (not unit and num <= 64):
        return int(round(num * 1024))
    return int(round(num))

def parse_cores(value):
    try:
        cores = int(str(value).strip())
    except (TypeError, ValueError):
        raise ValueError(f"cores samajh nahi aaye: {value!r} (misal: --cores 4)")
    return cores

def resource_limits(host=None):
    """(max_ram_mb, max_cores) the user may allocate on this host."""
    host = host_info() if host is None else host
    host_ram = host.get("ram_mb") or 0
    host_cores = host.get("cpu_cores") or os.cpu_count() or MIN_CORES
    max_ram = max(MIN_RAM_MB, host_ram - HOST_RESERVE_MB) if host_ram else 16384
    max_cores = max(MIN_CORES, host_cores - HOST_RESERVE_CORES)
    return max_ram, max_cores

def validate_resources(ram_mb, cores, host=None):
    """Clamp-check against minimums/maximums; returns (ram_mb, cores,
    warnings). Below-minimum is raised to the minimum with a warning --
    emulator kabhi 2 GB / 1 core se kam par nahi chalega. Max user ki
    marzi hai, host reserve tak."""
    max_ram, max_cores = resource_limits(host)
    warnings = []
    if ram_mb < MIN_RAM_MB:
        warnings.append(f"RAM {ram_mb} MB minimum {MIN_RAM_MB} MB (2 GB) se "
                        f"kam hai; {MIN_RAM_MB} MB set kar diya.")
        ram_mb = MIN_RAM_MB
    if ram_mb > max_ram:
        warnings.append(f"RAM {ram_mb} MB host ki had {max_ram} MB se zyada "
                        f"hai (host ke liye {HOST_RESERVE_MB} MB reserve); "
                        f"{max_ram} MB set kar diya.")
        ram_mb = max_ram
    if cores < MIN_CORES:
        warnings.append(f"cores {cores} minimum {MIN_CORES} se kam hain; "
                        f"{MIN_CORES} set kar diye.")
        cores = MIN_CORES
    if cores > max_cores:
        warnings.append(f"cores {cores} host ki had {max_cores} se zyada "
                        f"hain (host ke liye {HOST_RESERVE_CORES} core "
                        f"reserve); {max_cores} set kar diye.")
        cores = max_cores
    if ram_mb < RECOMMENDED_RAM_MB or cores < RECOMMENDED_CORES:
        warnings.append("2 GB RAM / 1 core minimum hai lekin emulator slow "
                        "chalega; recommended 3 GB RAM + 2 cores hai.")
    return ram_mb, cores, warnings

def _prompt_resources(host, current_ram, current_cores, input_fn, print_fn):
    max_ram, max_cores = resource_limits(host)
    host_ram = host.get("ram_mb") or 0
    host_cores = host.get("cpu_cores") or os.cpu_count() or "?"
    print_fn("\n=== DynaHook Emulator Setup / emulator resources ===")
    print_fn(f"Host (Kali machine/VM): RAM {host_ram} MB "
             f"({host_ram / 1024:.1f} GB), processors/cores {host_cores}")
    print_fn(VMWARE_NOTE)
    print_fn(f"Emulator minimum: {MIN_RAM_MB} MB (2 GB) RAM, {MIN_CORES} core; "
             "recommended 3 GB RAM + 2 cores (2 GB/1 core slow chalega). "
             "Max tumhari marzi, host reserve tak.")
    while True:
        raw = input_fn(f"Emulator RAM kitni dein? GB mein "
                       f"[{current_ram // 1024}] (min 2, recommended 3, max {max_ram // 1024}): ").strip()
        if not raw:
            ram_mb = current_ram
            break
        try:
            ram_mb = parse_ram(raw)
        except ValueError as e:
            print_fn(str(e)); continue
        if ram_mb < MIN_RAM_MB:
            print_fn(f"Minimum 2 GB lazmi hai; {raw} kam hai, dobara batao.")
            continue
        if ram_mb > max_ram:
            print_fn(f"Host par itni RAM nahi; max {max_ram} MB "
                     f"({max_ram // 1024} GB) de sakte ho.")
            continue
        break
    while True:
        raw = input_fn(f"Emulator processors/cores kitne dein? "
                       f"[{current_cores}] (min {MIN_CORES}, recommended {RECOMMENDED_CORES}, max {max_cores}): ").strip()
        if not raw:
            cores = current_cores
            break
        try:
            cores = parse_cores(raw)
        except ValueError as e:
            print_fn(str(e)); continue
        if cores < MIN_CORES:
            print_fn(f"Minimum {MIN_CORES} core lazmi hai, dobara batao.")
            continue
        if cores > max_cores:
            print_fn(f"Host par itne cores nahi; max {max_cores} de sakte ho.")
            continue
        break
    print_fn(f"Set ho gaya: emulator RAM {ram_mb} MB ({ram_mb / 1024:.1f} GB), "
             f"cores {cores}. Ye save ho gaya hai; badalna ho to: "
             "dynahook emulator --setup  ya  --ram 4096 --cores 4")
    return ram_mb, cores

def resolve_resources(ram=None, cores=None, setup=False, host=None,
                      interactive=None, input_fn=None, print_fn=print,
                      path=None):
    """Decide emulator RAM/cores: flags > saved config > setup prompt
    (first run, TTY only) > defaults. Persists the choice to
    ~/.dynahook/config.json. Returns {"ram_mb", "cores", "source"}."""
    host = host_info() if host is None else host
    saved = load_config(path)
    saved_ram = saved.get("emulator_ram_mb")
    saved_cores = saved.get("emulator_cores")
    have_saved = isinstance(saved_ram, int) and isinstance(saved_cores, int)
    if interactive is None:
        interactive = bool(sys.stdin.isatty() and sys.stdout.isatty())
    if ram is not None or cores is not None:
        ram_mb = parse_ram(ram) if ram is not None else (
            saved_ram if have_saved else DEFAULT_RAM_MB)
        n_cores = parse_cores(cores) if cores is not None else (
            saved_cores if have_saved else DEFAULT_CORES)
        source = "flags"
    elif setup or (not have_saved and interactive):
        ram_mb, n_cores = _prompt_resources(
            host,
            saved_ram if have_saved else DEFAULT_RAM_MB,
            saved_cores if have_saved else DEFAULT_CORES,
            input_fn or input, print_fn)
        source = "setup"
    elif have_saved:
        ram_mb, n_cores, source = saved_ram, saved_cores, "config"
    else:
        ram_mb, n_cores, source = DEFAULT_RAM_MB, DEFAULT_CORES, "default"
        print_fn(f"Emulator resources: RAM {ram_mb} MB "
                 f"({ram_mb / 1024:.1f} GB), cores {n_cores} "
                 "(default/recommended; minimum 2 GB / 1 core). Badalna ho to: "
                 "dynahook emulator --setup ya --ram 4096 --cores 4")
    ram_mb, n_cores, warnings = validate_resources(ram_mb, n_cores, host)
    for w in warnings:
        print_fn(f"WARNING: {w}")
    if source != "config" or (ram_mb, n_cores) != (saved_ram, saved_cores):
        save_config({"emulator_ram_mb": ram_mb, "emulator_cores": n_cores}, path)
    return {"ram_mb": ram_mb, "cores": n_cores, "source": source}

def avd_config_path(env=None, home=None):
    """Path of Pixel_5_API30.avd/config.ini (via the .ini path= pointer)."""
    ini = _avd_ini(env, home)
    try:
        for line in ini.read_text().splitlines():
            if line.startswith("path="):
                return Path(line[5:].strip()).expanduser() / "config.ini"
    except Exception:
        pass
    return ini.with_suffix(".avd") / "config.ini"

def apply_avd_config(ram_mb, cores, env=None, home=None):
    """Write hw.ramSize / hw.cpu.ncore into the AVD config.ini (preserving
    other keys). Returns the config.ini path, or None if the AVD does not
    exist yet (emulator -memory/-cores flags still apply at boot)."""
    cfg = avd_config_path(env, home)
    if not cfg.parent.exists():
        return None
    updates = {"hw.ramSize": str(ram_mb), "hw.cpu.ncore": str(cores),
               "vm.heapSize": "512" if ram_mb >= 4096 else "256"}
    lines, seen = [], set()
    if cfg.exists():
        for line in cfg.read_text(errors="ignore").splitlines():
            key = line.split("=", 1)[0].strip() if "=" in line else ""
            if key in updates:
                lines.append(f"{key}={updates[key]}")
                seen.add(key)
            else:
                lines.append(line)
    for key, val in updates.items():
        if key not in seen:
            lines.append(f"{key}={val}")
    cfg.write_text("\n".join(lines) + "\n")
    return cfg

def emulator_command(emulator_bin, headless=False, software=False,
                     ram_mb=DEFAULT_RAM_MB, cores=DEFAULT_CORES):
    ram_mb = max(MIN_RAM_MB, int(ram_mb))
    cores = max(MIN_CORES, int(cores))
    heap = '512' if ram_mb >= 4096 else '256'
    cmd=[emulator_bin,'-avd',AVD_NAME,'-no-boot-anim','-gpu','swiftshader_indirect','-noaudio','-memory',str(ram_mb),'-cores',str(cores),'-vm-heap-size',heap]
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
    host_ram = host.get("ram_mb") or 0
    host_cores = host.get("cpu_cores") or 0
    saved = load_config()
    alloc_ram = saved.get("emulator_ram_mb") or DEFAULT_RAM_MB
    alloc_cores = saved.get("emulator_cores") or DEFAULT_CORES
    add("ram", host_ram >= MIN_RAM_MB + HOST_RESERVE_MB,
        f"Host RAM {host_ram} MB kam hai: emulator ko minimum {MIN_RAM_MB} MB "
        f"(2 GB) + Kali ko {HOST_RESERVE_MB} MB chahiye. "
        + ("VMware: VM band karo > Settings > Memory >= 4 GB (4096 MB) do "
           "(8 GB recommended), "
           "phir VM start karo. " if is_vmware else
           "Machine/VM ki RAM badhao (kam az kam 4 GB, 8 GB recommended). ")
        + "Phir: dynahook emulator --setup")
    checks[-1]["detail"] = (f"host {host_ram} MB, emulator {alloc_ram} MB")
    add("cpu-cores", host_cores >= MIN_CORES + HOST_RESERVE_CORES,
        f"Host processors/cores {host_cores} kam hain: emulator ko minimum "
        f"{MIN_CORES} cores + host ko {HOST_RESERVE_CORES} chahiye. "
        + ("VMware: VM band karo > Settings > Processors >= 2 cores do "
           "(4 cores recommended), "
           "phir VM start karo. " if is_vmware else
           "Machine/VM ke processors badhao (kam az kam 2, 4 recommended). ")
        + "Phir: dynahook emulator --setup")
    checks[-1]["detail"] = (f"host {host_cores} cores, "
                            f"emulator {alloc_cores} cores")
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


def boot_emulator(headless=False, sdk=None, timeout=600, software=None,
                  ram_mb=DEFAULT_RAM_MB, cores=DEFAULT_CORES):
    """Boot Pixel_5_API30 (skipped if a device is already online), wait for
    sys.boot_completed, then ``adb root`` + ``setenforce 0`` (lab only).
    Returns {"already_running": bool, "pid": int|None}."""
    sdk = find_sdk() if sdk is None else sdk
    adb = sdk.get("adb") or "adb"
    proc = None
    already = _device_online(adb)
    if already:
        print("Android device/emulator already online; skipping boot. "
              f"(RAM {ram_mb} MB / cores {cores} naye boot par apply honge; "
              "abhi apply karna ho to emulator band karke dobara chalao.)")
    else:
        if not sdk.get("emulator"):
            raise EmulatorError(
                "emulator binary not found. Fix: run "
                f"{INSTALL_FIX}, then re-run: dynahook emulator")
        if software is None:
            software = not host_info().get("kvm_rw")
        if software:
            print("WARNING: no KVM acceleration; SOFTWARE emulation (-accel off). Boot may take 5-15 min and UI will be slow. Fix: docs/VMWARE_KALI.md")
        cfg = apply_avd_config(ram_mb, cores)
        if cfg:
            print(f"AVD config set: hw.ramSize={ram_mb} hw.cpu.ncore={cores} ({cfg})")
        cmd = emulator_command(sdk["emulator"], headless=headless,
                               software=software, ram_mb=ram_mb, cores=cores)
        print(f"Booting {AVD_NAME} (Pixel 5, Android 11/API 30, "
              f"RAM {ram_mb} MB, cores {cores}"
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
        why = explain_install_failure(out)
        raise EmulatorError(f"adb install failed (rc={rc}): {out[-500:]}"
                            + (f"\nWajah/fix: {why}" if why else ""))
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


def inspect_apk(path):
    """Preflight a local APK *before* the slow emulator boot.

    Returns {"ok", "errors", "warnings", "abis", "size_mb"}. Errors are
    things adb install would certainly reject minutes later (not a zip,
    an .apks/.xapk bundle, a split-config APK, no manifest/dex), so the
    command stops now with the exact fix instead of booting first.
    Warnings may still install (e.g. ARM-only native libraries on this
    x86_64 emulator depend on native translation), so they never block.
    """
    p = Path(path).expanduser()
    result = {"ok": True, "errors": [], "warnings": [], "abis": [],
              "size_mb": 0.0}
    try:
        size = p.stat().st_size
    except OSError as e:
        result["errors"].append(f"APK parhi nahi ja saki: {e}")
        result["ok"] = False
        return result
    result["size_mb"] = round(size / (1024 * 1024), 1)
    if size == 0:
        result["errors"].append(
            "APK file khaali hai (0 bytes) — download adhoora lagta hai, "
            "dobara download karo.")
        result["ok"] = False
        return result
    if p.suffix.lower() in (".apks", ".xapk", ".apkm"):
        result["errors"].append(
            f"Ye {p.suffix} bundle hai, single APK nahi — is ke andar "
            "base.apk + split APKs hote hain jo adb install -r se nahi "
            "lagte. Universal/single APK do, ya bundle se base.apk "
            "nikaal kar wo do.")
        result["ok"] = False
        return result
    if p.name.lower().startswith(("split_config", "config.")) \
            and p.suffix.lower() == ".apk":
        result["errors"].append(
            "Ye split-config APK lagti hai (sirf ek hissa), poori app "
            "nahi — base.apk do, warna install fail hoga.")
        result["ok"] = False
        return result
    if not zipfile.is_zipfile(p):
        result["errors"].append(
            "Ye file APK (zip) nahi hai — ghalat file select ho gayi ya "
            "download corrupt hai. Sahi .apk dobara download karo.")
        result["ok"] = False
        return result
    try:
        with zipfile.ZipFile(p) as zf:
            names = zf.namelist()
    except (OSError, zipfile.BadZipFile) as e:
        result["errors"].append(f"APK khul nahi saki (corrupt?): {e}")
        result["ok"] = False
        return result
    if "AndroidManifest.xml" not in names:
        inner = [n for n in names if n.lower().endswith(".apk")]
        if inner:
            result["errors"].append(
                "Is file ke andar aur APKs hain (bundle hai), ye khud "
                "installable APK nahi. Andar wali base.apk nikaal kar "
                "wo do, ya universal APK download karo.")
        else:
            result["errors"].append(
                "APK mein AndroidManifest.xml nahi mila — ye sahi "
                "Android app nahi lagti, sahi .apk do.")
        result["ok"] = False
        return result
    if not any(re.fullmatch(r"classes\d*\.dex", n) for n in names):
        result["errors"].append(
            "APK mein classes.dex nahi mila — ye adhoori/split file "
            "lagti hai, poori base/universal APK do.")
        result["ok"] = False
        return result
    abis = sorted({n.split("/")[1] for n in names
                   if n.startswith("lib/") and len(n.split("/")) > 2
                   and n.split("/")[1]})
    result["abis"] = abis
    if abis and not ({"x86_64", "x86"} & set(abis)):
        result["warnings"].append(
            f"Native libraries sirf {', '.join(abis)} ki hain, x86_64 "
            "nahi — ye emulator x86_64 hai, to install "
            "INSTALL_FAILED_NO_MATCHING_ABIS par ruk sakta hai (native "
            "translation ho to chal bhi sakti hai). Fail ho to isi app "
            "ki universal/x86_64 APK laani hogi, ARM wali nahi chalegi.")
    if result["size_mb"] > 500:
        result["warnings"].append(
            f"APK bari hai ({result['size_mb']} MB) — install mein waqt "
            "lagega aur emulator disk par jagah chahiye hogi.")
    return result


_INSTALL_FAILURE_FIXES = (
    ("INSTALL_FAILED_NO_MATCHING_ABIS",
     "APK ki native libraries is x86_64 emulator se match nahi kartin "
     "(ARM-only APK hai). Isi app ki universal/x86_64 APK do."),
    ("INSTALL_FAILED_UPDATE_INCOMPATIBLE",
     "Ye app pehle se mukhtalif signature ke sath installed hai. "
     "Emulator mein purani app uninstall karo, phir dobara run karo."),
    ("INSTALL_FAILED_INSUFFICIENT_STORAGE",
     "Emulator ki disk full hai. Kuch apps/data delete karo ya AVD "
     "dobara banao, phir run karo."),
    ("INSTALL_FAILED_OLDER_SDK",
     "APK ko Android 11 (API 30) se naye version ki zaroorat hai; ye "
     "emulator API 30 hai, is app ki purani/API-30 compatible APK do."),
    ("INSTALL_PARSE_FAILED",
     "APK parse nahi hui — file corrupt ya split/bundle ka hissa hai. "
     "Poori base/universal APK dobara download karke do."),
    ("INSTALL_FAILED_INVALID_APK",
     "APK invalid hai — corrupt ya adhoori file hai, dobara download "
     "karke do."),
)


def explain_install_failure(out):
    """Plain-language fix for a known adb install failure, else ""."""
    for code, fix in _INSTALL_FAILURE_FIXES:
        if code in (out or ""):
            return f"{code}: {fix}"
    return ""


def choose_console_port(preferred=8765, attempts=20):
    """First free localhost port at/after ``preferred``.

    A previous console is often still running on 8765 (the old tab keeps
    showing the old version). Without this check the command boots the
    emulator first and only then fails to listen, so the browser keeps
    showing the stale console and the update looks broken. Returns the
    chosen port, or None when the whole range is busy.
    """
    for candidate in range(preferred, preferred + attempts):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            try:
                sock.bind(("127.0.0.1", candidate))
            except OSError:
                continue
        return candidate
    return None


def run_console(apk=None, pkg=None, port=8765, headless=False, auto=False, run_all=False,
                doctor_only=False, software=False, ram=None, cores=None,
                setup=False):
    """The one command: resources setup -> doctor gate -> ensure AVD ->
    boot -> install/inject -> serve the device-session console on
    http://127.0.0.1:<port>. Returns a process exit code."""
    try:
        resources = resolve_resources(
            ram=ram, cores=cores, setup=setup,
            interactive=False if (doctor_only and not setup) else None)
    except ValueError as e:
        print(f"ERROR: {e}")
        return 2
    ram_mb, n_cores = resources["ram_mb"], resources["cores"]
    print(f"Emulator resources: RAM {ram_mb} MB ({ram_mb / 1024:.1f} GB), "
          f"cores {n_cores} (source: {resources['source']}, "
          f"config: {config_path()})")
    checks = emulator_doctor()
    _print_checks(checks)
    if doctor_only:
        return 0 if all(c["ok"] for c in checks) else 1

    # Preflight before the slow boot: a missing local APK or a busy
    # console port (old console still running) must fail/adjust now,
    # not after minutes of booting.
    if apk and not re.match(r"https?://", apk) \
            and not _exists(str(Path(apk).expanduser())):
        print(f"ERROR: APK nahi mili: {apk}\n"
              "Sahi path do, maslan: dynahook emulator --apk "
              "~/Downloads/app.apk")
        return 2
    if apk and not re.match(r"https?://", apk):
        # Same preflight for the file itself: a bundle/split/corrupt or
        # ARM-only APK must be named now, not after minutes of booting
        # and a cryptic adb install failure.
        info = inspect_apk(apk)
        for warning in info["warnings"]:
            print(f"WARNING: {warning}")
        if not info["ok"]:
            for error in info["errors"]:
                print(f"ERROR: {error}")
            print("Emulator boot nahi kiya — pehle sahi APK do, phir "
                  "dobara chalao.")
            return 2
        print(f"APK check OK: {info['size_mb']} MB"
              + (f", native ABIs: {', '.join(info['abis'])}"
                 if info["abis"] else ", no native libraries"))
    chosen_port = choose_console_port(port)
    if chosen_port is None:
        print(f"ERROR: ports {port}-{port + 19} sab busy hain. Purana "
              "console band karo (us terminal mein Ctrl-C) ya --port "
              "dusra do.")
        return 1
    if chosen_port != port:
        print(f"NOTE: port {port} par purana console chal raha hai, "
              f"is liye naya console http://127.0.0.1:{chosen_port} par "
              "khulega. Purana tab band kar do taake purana version "
              "confuse na kare.")
        port = chosen_port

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
                          software=True if software else None,
                          ram_mb=ram_mb, cores=n_cores)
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
    os.environ["DYNAHOOK_EMULATOR_RAM_MB"] = str(ram_mb)
    os.environ["DYNAHOOK_EMULATOR_CORES"] = str(n_cores)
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

    if run_all:
        if hasattr(server, "do_run_all"):
            apk_url = apk if apk and re.match(r"https?://", apk) else ""
            print(f"Run All: {server.do_run_all(apk_url, pkg or '')}")
            print("Saaray tests auto sequence mein chal rahe hain; "
                  "console par progress, Stop aur manual takeover hai.")
        else:
            print("WARNING: session server mein Run All nahi mila.")
    elif auto:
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
