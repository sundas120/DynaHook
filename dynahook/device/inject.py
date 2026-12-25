"""Early injection (wrap.PKG + LD_PRELOAD) and late attach host logic (P1).

Early: push agent to a world-readable lab path, set wrap.<pkg> to a
small wrapper script that execs app_process with LD_PRELOAD, launch.
Late: push ptrace injector + agent, run injector as root.
All commands are arg-lists; nothing runs without a device.
"""
from __future__ import annotations
from . import adb

AGENT_REMOTE = "/data/local/tmp/libdynahook.so"
INJECTOR_REMOTE = "/data/local/tmp/dynahook_inject"
WRAP_REMOTE = "/data/local/tmp/dynahook_wrap.sh"

def lab_setup(pkg):
    """Commands for doctor --fix lab settings (section 2)."""
    return [
        ["root"],
        ["shell", "setenforce", "0"],
        ["shell", "cmd", "package", "compile", "-m", "verify", "-f", pkg],
    ]

def early_injection_plan(pkg, agent_local, activity=""):
    wrap = (f"#!/system/bin/sh\n"
            f"export LD_PRELOAD={AGENT_REMOTE}\n"
            f'exec "$@"\n')
    cmds = [
        ["push", str(agent_local), AGENT_REMOTE],
        ["shell", "chmod", "755", AGENT_REMOTE],
        ["shell", "chcon", "u:object_r:system_file:s0", AGENT_REMOTE],
        ["shell", "setprop", f"wrap.{pkg}", WRAP_REMOTE],
        ["shell", "am", "force-stop", pkg],
    ]
    if activity:
        cmds.append(["shell", "am", "start", "-n", f"{pkg}/{activity}"])
    else:
        cmds.append(["shell", "monkey", "-p", pkg, "-c",
                     "android.intent.category.LAUNCHER", "1"])
    return {"wrap_script": wrap, "wrap_remote": WRAP_REMOTE, "commands": cmds,
            "cleanup": [["shell", "setprop", f"wrap.{pkg}", ""]]}

def late_attach_plan(pid, agent_local, injector_local):
    return {"commands": [
        ["push", str(agent_local), AGENT_REMOTE],
        ["push", str(injector_local), INJECTOR_REMOTE],
        ["shell", "chmod", "755", INJECTOR_REMOTE, AGENT_REMOTE],
        ["shell", INJECTOR_REMOTE, str(pid), AGENT_REMOTE],
    ]}

def run_plan(plan):
    results = []
    for cmd in plan["commands"]:
        p, out = adb(*cmd)
        results.append({"cmd": cmd, "ok": bool(p and p.returncode == 0), "out": out[-500:]})
        if not results[-1]["ok"]:
            break
    return results

def env_control(action, **kw):
    """Environment control commands (G2)."""
    table = {
        "geo": ["emu", "geo", "fix", str(kw.get("lon", 0)), str(kw.get("lat", 0))],
        "airplane_on": ["shell", "cmd", "connectivity", "airplane-mode", "enable"],
        "airplane_off": ["shell", "cmd", "connectivity", "airplane-mode", "disable"],
        "grant": ["shell", "pm", "grant", kw.get("pkg",""), kw.get("perm","")],
        "locale": ["shell", "setprop", "persist.sys.locale", kw.get("locale","en-US")],
        "timezone": ["shell", "setprop", "persist.sys.timezone", kw.get("tz","UTC")],
        "battery": ["shell", "dumpsys", "battery", "set", "level", str(kw.get("level", 80))],
        "network_speed": ["emu", "network", "speed", kw.get("speed","full")],
        "network_delay": ["emu", "network", "delay", kw.get("delay","none")],
    }
    if action not in table:
        raise ValueError(f"unknown env action {action}")
    return table[action]
