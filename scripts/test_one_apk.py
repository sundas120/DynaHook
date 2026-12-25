"""CI runner: test ONE real APK on the emulator with DynaHook agent.

Usage: python3 scripts/test_one_apk.py --url URL --package PKG [--sha256 HEX]
Writes lab-output/result.json with honest fields. Exit 0 always when a result
was recorded (fail-soft per APK); exit 2 on usage/setup errors before testing.
Assumes: adb device online (emulator), dist/x86_64/libdynahook.so extracted,
scripts/hello_client.py present. Authorized lab use only: open-source /
intentionally vulnerable training apps on our own emulator.
"""
import argparse, hashlib, json, os, subprocess, sys, time, urllib.request

OUT = "lab-output"

def run(cmd, timeout=180):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except Exception as e:
        return -1, str(e)

def adb(*args, timeout=180):
    return run(["adb"] + list(args), timeout)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument("--package", required=True)
    ap.add_argument("--sha256", default="")
    ap.add_argument("--name", default="")
    a = ap.parse_args()
    os.makedirs(OUT, exist_ok=True)
    r = {"package": a.package, "name": a.name, "url": a.url,
         "download_ok": False, "sha256_ok": None, "install_ok": False,
         "launch_ok": False, "hello_ok": False, "crash_detected": False,
         "monkey_events": 0, "notes": []}
    # download
    apk = "/tmp/app.apk"
    try:
        urllib.request.urlretrieve(a.url, apk)
        r["download_ok"] = os.path.getsize(apk) > 0
        r["apk_size"] = os.path.getsize(apk)
        if a.sha256:
            h = hashlib.sha256(open(apk, "rb").read()).hexdigest()
            r["sha256_ok"] = (h == a.sha256)
    except Exception as e:
        r["notes"].append(f"download failed: {e}")
    if r["download_ok"]:
        adb("root"); adb("shell", "setenforce", "0")
        rc, out = adb("install", "-r", apk, timeout=300)
        r["install_ok"] = "Success" in out
        if not r["install_ok"]:
            r["notes"].append("install: " + out.strip()[-300:])
    if r["install_ok"]:
        # agent push + wrap injection (early, LD_PRELOAD)
        adb("push", "dist/x86_64/libdynahook.so", "/data/local/tmp/libdynahook.so")
        adb("shell", "chmod", "755", "/data/local/tmp/libdynahook.so")
        adb("shell", "chcon", "u:object_r:system_file:s0", "/data/local/tmp/libdynahook.so")
        open("/tmp/dynahook_wrap.sh", "w").write(
            "#!/system/bin/sh\nexport LD_PRELOAD=/data/local/tmp/libdynahook.so\nexec \"$@\"\n")
        adb("push", "/tmp/dynahook_wrap.sh", "/data/local/tmp/dynahook_wrap.sh")
        adb("shell", "chmod", "755", "/data/local/tmp/dynahook_wrap.sh")
        adb("shell", "chcon", "u:object_r:system_file:s0", "/data/local/tmp/dynahook_wrap.sh")
        adb("shell", "setprop", f"wrap.{a.package}", "/data/local/tmp/dynahook_wrap.sh")
        adb("forward", "tcp:27183", "localabstract:dynahook_agent")
        adb("shell", "am", "force-stop", a.package)
        rc, out = adb("shell", "monkey", "-p", a.package, "-c",
                      "android.intent.category.LAUNCHER", "1")
        time.sleep(5)
        rc, pid = adb("shell", "pidof", a.package)
        r["launch_ok"] = bool(pid.strip())
        # hello (fail-soft)
        rc, out = run([sys.executable, "scripts/hello_client.py"], timeout=90)
        r["hello_ok"] = "DYNAHOOK_HELLO " in out
        if not r["hello_ok"]:
            r["notes"].append("hello not received (agent may be blocked by app/SELinux)")
        # auto-explore smoke
        rc, out = adb("shell", "monkey", "-p", a.package, "-s", "42",
                      "--throttle", "100", "200", timeout=300)
        r["monkey_events"] = 200 if "Events injected: 200" in out else 0
        rc, pid = adb("shell", "pidof", a.package)
        r["alive_after_explore"] = bool(pid.strip())
        # screenshot + logcat
        adb("shell", "screencap", "-p", "/sdcard/screen.png")
        adb("pull", "/sdcard/screen.png", f"{OUT}/screen.png")
        rc, log = adb("logcat", "-d", timeout=60)
        open(f"{OUT}/logcat.txt", "w").write(log)
        r["crash_detected"] = ("FATAL EXCEPTION" in log and a.package in log)
        r["dynahook_log_lines"] = sum(1 for ln in log.splitlines() if "dynahook" in ln.lower())
        adb("shell", "setprop", f"wrap.{a.package}", "")
    json.dump(r, open(f"{OUT}/result.json", "w"), indent=1)
    print("RESULT " + json.dumps(r))
    return 0

if __name__ == "__main__":
    sys.exit(main())
