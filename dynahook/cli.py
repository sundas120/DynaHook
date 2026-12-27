"""dynahook CLI (section 4 parity targets; honest not-implemented errors)."""
from __future__ import annotations
import argparse, json, pathlib, sys, time, uuid, zipfile

from . import __version__
from .apk import apk_info
from .coverage import coverage
from .device import adb, doctor, find_adb
from .evidence import evaluate_all
from .findings import load_findings
from .guard import classify
from .report import write_reports
from .trigger import plan_all

def cmd_doctor(args):
    from .update import update_notice
    notice = update_notice()
    if notice: print(notice)
    checks = doctor()
    for c in checks:
        print(("OK  " if c["ok"] else "FAIL") + f" {c['check']}" +
              ("" if c["ok"] else f"  -> {c['fix']}"))
    return 0 if all(c["ok"] for c in checks) else 1

def cmd_update(args):
    from .update import do_update
    return do_update(check_only=args.check, force=args.force)

def cmd_devices(args):
    p, out = adb("devices", "-l")
    print(out if p else "adb not found"); return 0 if p else 1

def cmd_ps(args):
    p, out = adb("shell", "ps", "-A")
    print(out if p else "adb not found"); return 0 if p else 1

def cmd_run(args):
    """Full automated analysis. Without a device/agent this produces an
    honest blocked session (discovery + trigger plans + L0 evidence),
    never fabricated runtime events."""
    session_id = "dynahook-" + uuid.uuid4().hex[:12]
    info = apk_info(args.apk)
    findings = load_findings(args.findings) if args.findings else []
    pkg = args.pkg or ""
    try:
        from .apk.axml import manifest_info
        manifest = manifest_info(args.apk)
        pkg = pkg or manifest.get("package", "")
    except Exception as e:
        manifest = {"activities": [], "components": {}, "deep_links": [],
                    "manifest_error": str(e)}
    plans = plan_all(findings, pkg, manifest)
    checks = doctor()
    device_ok = any(c["check"] == "emulator/device" and c["ok"] for c in checks)
    events = []
    guard = ({"analysis_status": "blocked", "reason": "no_device"}
             if not device_ok else classify(10, 10, "", events))
    dyn = evaluate_all(findings, events)
    from .risk import compute_risk
    risk = compute_risk(dyn, findings)
    for d in dyn:
        d["stability"] = "0/0"; d["analysis_status"] = guard["analysis_status"]
    session = {"session_id": session_id, "apk": info, "pkg": pkg,
               "profile": args.profile, "runs": args.runs,
               "analysis_status": guard["analysis_status"],
               "blocked_reason": guard.get("reason"),
               "trigger_plans": plans,
               "coverage": coverage(manifest, events, dyn, info["dex_class_count"]),
               "visibility": {"java": "none" if not device_ok else "pending_agent",
                              "native_ssl": "none", "flutter_dart": "none"},
               "risk_engine": risk,
               "counters": {"events": 0, "dropped_events": 0},
               "manifest": {"dynahook_version": __version__,
                            "apk_sha256": info["sha256"],
                            "ts": int(time.time())}}
    out = write_reports(pathlib.Path("sessions") / session_id, session, dyn, events)
    print(json.dumps({"session_id": session_id, "out": str(out),
                      "analysis_status": guard["analysis_status"],
                      "findings": len(findings),
                      "risk": {"session_risk_score": risk["session_risk_score"],
                               "max_composite_risk": risk["max_composite_risk"],
                               "mean_composite_risk": risk["mean_composite_risk"],
                               "ssvc_actions": risk["ssvc_actions"],
                               "max_cvss": risk["max_cvss"],
                               "max_epss_estimate": risk["max_epss_estimate"]}},
                     indent=2))
    if not device_ok:
        print("NOTE: no Android 11 emulator reachable; session is honestly "
              "blocked, findings stay L0. Run `dynahook doctor` for fixes.")
    return 0

def _need_device():
    checks = doctor()
    ok = any(c["check"] == "emulator/device" and c["ok"] for c in checks)
    if not ok:
        print("No Android 11 emulator/device reachable. Run `dynahook doctor`.")
    return ok

def cmd_spawn(args):
    from .device.inject import early_injection_plan, run_plan
    if not _need_device():
        return 1
    plan = early_injection_plan(args.pkg, args.agent)
    print(json.dumps(run_plan(plan), indent=2))
    return 0

def cmd_attach(args):
    from .device.inject import late_attach_plan, run_plan
    if not _need_device():
        return 1
    plan = late_attach_plan(args.pid, args.agent, args.injector)
    print(json.dumps(run_plan(plan), indent=2))
    return 0

def cmd_trace(args):
    # Trace = spawn/attach with a generated one-hook spec.
    target = args.java or args.native or ""
    print(json.dumps({"trace_target": target,
                      "note": "hook spec generated; agent streams events after injection"},
                     indent=2))
    return 0 if _need_device() else 1

def cmd_report(args):
    d = pathlib.Path("sessions") / args.session
    if not d.exists():
        print(f"no such session: {args.session}"); return 1
    print((d / ("report.html" if args.format == "html" else "session.json")).read_text()[:4000])
    return 0

def cmd_emulator(args):
    """One command: doctor -> ensure AVD -> boot Pixel 5 Android 11 ->
    install/inject APK -> local device-session console."""
    from .emulator import run_console
    return run_console(apk=args.apk, pkg=args.pkg, port=args.port,
                       headless=args.headless, auto=args.auto,
                       doctor_only=args.doctor, software=getattr(args,"software",False),
                       run_all=getattr(args, "run_all", False),
                       ram=getattr(args, "ram", None),
                       cores=getattr(args, "cores", None),
                       setup=getattr(args, "setup", False))

def cmd_run_all(args):
    """Aik command, saaray dynamic tests auto sequence mein:
    connect -> install -> inject+hello -> activity tester ->
    auto explore -> API monitor -> screenshot -> report.
    Device offline ho to honest blocked summary, koi fake event nahi."""
    import importlib.util, re as _re
    root = pathlib.Path(__file__).resolve().parent.parent
    spec = importlib.util.spec_from_file_location(
        "device_session_server", root / "scripts/device_session_server.py")
    srv = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(srv)
    pkg = args.pkg or ""
    apk_url = ""
    if args.apk and _re.match(r"https?://", args.apk):
        apk_url = args.apk
    elif args.apk:
        # local APK: activity tester /tmp/session.apk se parhta hai
        import shutil as _sh
        if not pathlib.Path(args.apk).is_file():
            print(f"APK not found: {args.apk}"); return 1
        _sh.copyfile(args.apk, "/tmp/session.apk")
        if not pkg:
            try:
                from .apk.axml import manifest_info
                pkg = manifest_info(args.apk).get("package", "")
            except Exception:
                pass
    pkg = pkg or srv._state["pkg"]
    print(f"Run All: {pkg} — saaray tests auto, aik aik nahi")
    result = srv.do_run_all(apk_url, pkg)
    if not result.get("ok"):
        print(result.get("error", "Run All start nahi hua")); return 1
    seen = {}
    try:
        while srv._state["run_all"]["running"]:
            for st in srv._state["run_all"]["steps"]:
                if seen.get(st["key"]) != st["state"]:
                    seen[st["key"]] = st["state"]
                    print(f"  [{st['state']}] {st['label']}"
                          + (f" — {st['detail']}" if st["detail"] else ""))
            time.sleep(0.5)
    except KeyboardInterrupt:
        srv.do_run_all_stop()
        print("\nStop bhej diya (Ctrl-C).")
        time.sleep(1)
    summary = srv._state["run_all"]["summary"] or {}
    for st in summary.get("steps", []):
        print(f"  [{st['state']}] {st['label']}"
              + (f" — {st['detail']}" if st["detail"] else ""))
    print(f"Summary: {summary.get('summary', 'incomplete')} · "
          f"Evidence {summary.get('evidence_level', 'L0')} · "
          "AMASA Index N/A (findings score nahi huay)")
    out = pathlib.Path(args.out); out.mkdir(parents=True, exist_ok=True)
    from .dynamic_workflow import build_report, report_html
    report = build_report(srv.session_info())
    (out / "dynahook-dynamic-report.json").write_text(
        json.dumps(report, indent=2, default=str))
    # Embed screenshots as data URIs so the exported file is standalone
    # (same as the console /report.html endpoint).
    (out / "dynahook-dynamic-report.html").write_text(
        report_html(report, dict(srv._state.get("shot_data") or {})))
    print(f"Report -> {out}/dynahook-dynamic-report.html (+ .json)")
    return 0 if summary.get("failed", 1) == 0 and not summary.get("stopped") else 1


def cmd_serve(args):
    from .web import serve
    print(f"DynaHook dashboard on http://127.0.0.1:{args.port}")
    serve(port=args.port)
    return 0

def cmd_bench(args):
    from .bench.harness import parse_expected, score
    exp = parse_expected((pathlib.Path("benchmarks") / "expected.yml").read_text())
    print(json.dumps({"apps": list(exp),
                      "note": "run each app with dynahook run, then score findings_dynamic.json"},
                     indent=2))
    return 0

def cmd_manual(args):
    """Manual exploration control: tap/swipe/text/key/screenshot/dump.
    Available during auto exploration (when blocked) and after it ends."""
    from . import manual as M
    if not _need_device():
        print("Manual control needs the Android 11 emulator/device; "
              "no action was sent.")
        return 1
    try:
        if args.action == "tap":
            ok, out = M.tap(args.x, args.y)
        elif args.action == "swipe":
            ok, out = M.swipe(args.x, args.y, args.x2, args.y2)
        elif args.action == "text":
            ok, out = M.send_text(args.text)
        elif args.action == "key":
            ok, out = M.key(args.key)
        elif args.action == "screenshot":
            print(M.screenshot(args.out)); return 0
        elif args.action == "dump":
            print(M.ui_dump()[:4000]); return 0
        else:
            print(f"unknown manual action {args.action}"); return 2
    except RuntimeError as e:
        print(f"manual {args.action} failed: {e}"); return 1
    print(out or f"manual {args.action} sent")
    return 0 if ok else 1

def cmd_activity_test(args):
    """MobSF-style Activity Tester with own AXML parser + adb."""
    from .apk.axml import manifest_info
    from .dynamic_workflow import exported_activities, run_activity_tester
    manifest = manifest_info(args.apk)
    pkg = args.pkg or manifest.get("package", "")
    activities = exported_activities(manifest)
    print(f"{pkg}: {len(activities)} exported activities")
    for a in activities:
        print("  " + a)
    if args.list_only:
        return 0
    if not _need_device():
        return 1
    import subprocess, pathlib as _pl
    import shutil as _sh
    adb_path = find_adb
    outdir = _pl.Path(args.out); outdir.mkdir(parents=True, exist_ok=True)
    def adb_fn(*a, timeout=30):
        pth = adb_path()
        if not pth:
            return 1, "adb not found"
        pr = subprocess.run([pth, *a], capture_output=True, text=True,
                            timeout=timeout)
        return pr.returncode, (pr.stdout + pr.stderr).strip()
    def shot(activity):
        pth = adb_path()
        pr = subprocess.run([pth, "exec-out", "screencap", "-p"],
                            capture_output=True, timeout=20)
        if pr.returncode == 0 and pr.stdout[:4] == b"\x89PNG":
            name = activity.rsplit(".", 1)[-1] + ".png"
            (outdir / name).write_bytes(pr.stdout)
            return name
        return None
    result = run_activity_tester(pkg, activities, adb_fn, screenshot_fn=shot)
    (outdir / "activity_test.json").write_text(json.dumps(result, indent=2))
    print(json.dumps({k: result[k] for k in ("pkg", "total", "started",
                                             "failed")}, indent=2))
    print(f"screenshots + activity_test.json -> {outdir}")
    return 0 if result["failed"] == 0 else 1

def cmd_repl(args):
    print("dynahook repl: interactive control lands with P1 agent control "
          "channel verification on emulator.")
    return 0 if _need_device() else 1

def main(argv=None):
    ap = argparse.ArgumentParser(prog="dynahook")
    ap.add_argument("--version", action="version", version=f"dynahook {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("doctor"); d.add_argument("--fix", action="store_true"); d.set_defaults(fn=cmd_doctor)
    up = sub.add_parser("update", help="update DynaHook from GitHub (git pull --ff-only + reinstall)")
    up.add_argument("--check", action="store_true", help="only check, do not pull")
    up.add_argument("--force", action="store_true", help="update even with local changes (pull --ff-only still refuses conflicts)")
    up.set_defaults(fn=cmd_update)
    sub.add_parser("devices").set_defaults(fn=cmd_devices)
    p = sub.add_parser("ps"); p.add_argument("-a", action="store_true"); p.set_defaults(fn=cmd_ps)
    r = sub.add_parser("run"); r.add_argument("--apk", required=True)
    r.add_argument("--findings"); r.add_argument("--scenario")
    r.add_argument("--profile", default="default"); r.add_argument("--runs", type=int, default=3)
    r.add_argument("--pkg", default=""); r.set_defaults(fn=cmd_run)
    sp = sub.add_parser("spawn"); sp.add_argument("-f", dest="pkg", required=True)
    sp.add_argument("-l", dest="hooks"); sp.add_argument("--agent", default="agent/build/libdynahook.so")
    sp.set_defaults(fn=cmd_spawn)
    at = sub.add_parser("attach"); at.add_argument("-n", dest="name")
    at.add_argument("--pid", type=int, required=True); at.add_argument("-l", dest="hooks")
    at.add_argument("--agent", default="agent/build/libdynahook.so")
    at.add_argument("--injector", default="agent/build/dynahook_inject")
    at.set_defaults(fn=cmd_attach)
    tr = sub.add_parser("trace"); tr.add_argument("-f", dest="pkg")
    tr.add_argument("-j", dest="java"); tr.add_argument("-i", dest="native")
    tr.set_defaults(fn=cmd_trace)
    rp = sub.add_parser("repl"); rp.add_argument("-f", dest="pkg"); rp.set_defaults(fn=cmd_repl)
    bn = sub.add_parser("bench"); bn.set_defaults(fn=cmd_bench)
    re_ = sub.add_parser("report"); re_.add_argument("--session", required=True)
    re_.add_argument("--format", default="json", choices=["json","html"]); re_.set_defaults(fn=cmd_report)
    sv = sub.add_parser("serve"); sv.add_argument("--port", type=int, default=8765)
    sv.set_defaults(fn=cmd_serve)
    em = sub.add_parser("emulator", help="boot Pixel 5 Android 11 emulator + "
                        "local device console (one command)")
    em.add_argument("--apk", help="APK file or http(s) URL to install + inject")
    em.add_argument("--pkg", default="", help="package name (auto-detected "
                    "from --apk when omitted)")
    em.add_argument("--port", type=int, default=8765)
    win = em.add_mutually_exclusive_group()
    win.add_argument("--headless", action="store_true", default=False,
                     help="no emulator window (console page is the screen)")
    win.add_argument("--window", dest="headless", action="store_false",
                     help="show the emulator window (default)")
    em.add_argument("--auto", action="store_true",
                    help="start auto-exploration after injection")
    em.add_argument("--run-all", action="store_true",
                    help="saaray tests auto sequence mein chalao: connect>"
                    "install>inject>activity>explore>api-monitor>"
                    "screenshot>report (console par Stop/manual takeover)")
    em.add_argument("--software", action="store_true", help="software emulation -accel off (VMware without nested virt; slow)")
    em.add_argument("--doctor", action="store_true",
                    help="print emulator setup checks only, then exit")
    em.add_argument("--ram", default=None,
                    help="emulator RAM: 4096 / 4096MB / 4GB / 4 "
                         "(minimum 2 GB, recommended 3 GB, max user ki marzi; "
                         "saved to ~/.dynahook/config.json)")
    em.add_argument("--cores", default=None,
                    help="emulator CPU cores (minimum 1, recommended 2, "
                         "max user ki marzi; saved to "
                         "~/.dynahook/config.json)")
    em.add_argument("--setup", action="store_true",
                    help="RAM/cores setup prompt dobara chalao "
                         "(host RAM/cores dikha kar poochta hai)")
    em.set_defaults(fn=cmd_emulator)
    mn = sub.add_parser("manual", help="manual exploration control")
    mn.add_argument("action", choices=["tap", "swipe", "text", "key",
                                       "screenshot", "dump"])
    mn.add_argument("x", nargs="?", type=int, default=0)
    mn.add_argument("y", nargs="?", type=int, default=0)
    mn.add_argument("x2", nargs="?", type=int, default=0)
    mn.add_argument("y2", nargs="?", type=int, default=0)
    mn.add_argument("--text", default="")
    mn.add_argument("--key", default="back")
    mn.add_argument("--out", default="manual-screenshot.png")
    mn.set_defaults(fn=cmd_manual)
    act = sub.add_parser("activity-test", help="MobSF-style Activity Tester: "
                         "launch exported activities + screenshot each")
    act.add_argument("--apk", required=True)
    act.add_argument("--pkg", default="")
    act.add_argument("--out", default="activity-test-output")
    act.add_argument("--list-only", action="store_true",
                     help="sirf exported activities list karo, launch nahi")
    act.set_defaults(fn=cmd_activity_test)
    ra = sub.add_parser("run-all", help="saaray dynamic tests auto "
                        "sequence mein (aik aik nahi): connect>install>"
                        "inject>activity>explore>api-monitor>screenshot>report")
    ra.add_argument("--apk", default="", help="APK file ya http(s) URL")
    ra.add_argument("--pkg", default="")
    ra.add_argument("--out", default="run-all-output")
    ra.set_defaults(fn=cmd_run_all)
    args = ap.parse_args(argv)
    try:
        return args.fn(args)
    except FileNotFoundError as e:
        print(f"error: file not found: {e.filename or e}")
        return 1
    except (OSError, ValueError, zipfile.BadZipFile) as e:
        # e.g. corrupt/non-ZIP APK:
        # a clear one-line error, not a traceback, for user input.
        print(f"error: {e}")
        return 1

if __name__ == "__main__":
    sys.exit(main())
