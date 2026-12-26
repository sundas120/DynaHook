"""Bugcrowd/HackenProof program testing pipeline — gated, per-program.

SAFETY GATE (all must hold before any test runs):
  1. User has a Bugcrowd/HackenProof account and has re-confirmed THIS program's
     scope + policy on the day of testing (--scope-confirmed flag).
  2. APK is the official Play Store build provided by the user from
     their own device (--apk local file). Mirror downloads are refused:
     this script never downloads a production APK.
  3. Mode is allowed by the program policy (see
     docs/BUGCROWD_HACKENPROOF_ANDROID.md): static-only programs refuse
     --dynamic; automated-scanning-prohibited programs refuse --static
     automated scan and print manual-only guidance.
  4. Own test accounts only; no other users' data; no public disclosure.

Static mode: hashes APK, records manifest, and (if AMASA checkout is
present beside this repo or AMASA_DIR set) runs AMASA analyze_apk for a
triage report. Pattern findings are NOT vulnerabilities until manually
verified with reproduction + impact.

Dynamic mode: does NOT inject into production apps itself. It prints the
exact emulator-console command for the user's own Kali lab and records a
plan; runtime testing only where policy allows, own account, no bypass
of protections beyond scope.

Usage:
  python3 scripts/bugcrowd_hackenproof_pipeline.py --program phemex --apk app.apk \
      --static --scope-confirmed
  python3 scripts/hackerone_pipeline.py --list
"""
import argparse
import hashlib
import json
import os
import sys

# Policy summary — verify on HackerOne the day of testing.
# static: eligible | triage_only | prohibited_automated | unverified
# dynamic: allowed_own_account | out_of_scope | unverified
PROGRAMS = {
    "chipotle":    {"asset": "com.chipotle.ordering / .eu (Bugcrowd)",
                    "static": "triage_only", "dynamic": "allowed_own_account"},
    "coindesk":    {"asset": "com.coindesk.mobile (Bugcrowd)",
                    "static": "triage_only", "dynamic": "allowed_own_account"},
    "mint-ultra":  {"asset": "com.uvnv.mintsim + Ultra (Bugcrowd)",
                    "static": "triage_only", "dynamic": "allowed_own_account"},
    "opsgenie":    {"asset": "Opsgenie Android (Bugcrowd)",
                    "static": "triage_only", "dynamic": "allowed_own_account"},
    "nord":        {"asset": "NordVPN/NordPass/NordLocker/NordLayer Android (Bugcrowd)",
                    "static": "triage_only", "dynamic": "allowed_own_account"},
    "bitgo":       {"asset": "com.bitgo.verify / com.bitgo.mobileapp (Bugcrowd)",
                    "static": "triage_only", "dynamic": "allowed_own_account"},
    "carrefour":   {"asset": "com.aswat.carrefouruae (Bugcrowd, pauses possible)",
                    "static": "triage_only", "dynamic": "allowed_own_account"},
    "phemex":      {"asset": "com.phemex.app (HackenProof, static needs PoC)",
                    "static": "triage_only", "dynamic": "allowed_own_account"},
    "blofin":      {"asset": "BloFin + BloFin Wallet Android (HackenProof)",
                    "static": "triage_only", "dynamic": "allowed_own_account"},
    "tapbit":      {"asset": "Tapbit Android (HackenProof)",
                    "static": "triage_only", "dynamic": "allowed_own_account"},
    "aax":         {"asset": "AAX Android (HackenProof)",
                    "static": "triage_only", "dynamic": "allowed_own_account"},
    "zoomex":      {"asset": "Zoomex Android official Play Store (HackenProof)",
                    "static": "unverified", "dynamic": "unverified"},
    "hacken":      {"asset": "com.hackenai.hackenaiapp (HackenProof PAUSED)",
                    "static": "paused", "dynamic": "paused"},
}

OUT = "lab-output/bugcrowd-hackenproof"


def sha256_of(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--program", choices=sorted(PROGRAMS))
    ap.add_argument("--apk", default="", help="official Play Store APK provided by user")
    ap.add_argument("--static", action="store_true")
    ap.add_argument("--dynamic", action="store_true")
    ap.add_argument("--scope-confirmed", action="store_true",
                    help="user re-confirmed scope+policy on the platform today")
    a = ap.parse_args()

    if a.list:
        for name, p in PROGRAMS.items():
            print(f"{name:12s} static={p['static']:20s} dynamic={p['dynamic']:20s} {p['asset']}")
        return 0
    if not a.program:
        ap.error("--program required (or --list)")
    prog = PROGRAMS[a.program]

    if not a.scope_confirmed:
        print("REFUSED: re-confirm scope+policy on the platform today, then pass --scope-confirmed")
        return 2
    if prog["static"] == "paused":
        print(f"REFUSED: {a.program} is paused / not accepting submissions — do not test.")
        return 2
    if not a.apk or not os.path.isfile(a.apk):
        print("REFUSED: --apk must be the official Play Store APK file provided by the user "
              "(extracted from own device). This script never downloads production APKs.")
        return 2
    if prog["static"] == "paused":
        print(f"REFUSED: {a.program} is paused / not accepting submissions — do not test.")
        return 2
    if a.static and prog["static"] == "prohibited_automated":
        print(f"REFUSED: {a.program} prohibits automated scanning — manual testing only, "
              "no AMASA automated scan. See docs/BUGCROWD_HACKENPROOF_ANDROID.md")
        return 2
    if a.dynamic and prog["dynamic"] == "out_of_scope":
        print(f"REFUSED: {a.program} dynamic/runtime testing is out of scope / static-only eligible.")
        return 2
    if (a.static and prog["static"] == "unverified") or \
       (a.dynamic and prog["dynamic"] == "unverified"):
        print(f"REFUSED: {a.program} policy for this mode is unverified — check the live policy, update PROGRAMS + matrix, then re-run.")
        return 2
    if not a.static and not a.dynamic:
        ap.error("choose --static and/or --dynamic")

    os.makedirs(OUT, exist_ok=True)
    record = {"program": a.program, "asset": prog["asset"],
              "apk_file": os.path.basename(a.apk),
              "apk_sha256": sha256_of(a.apk),
              "apk_size": os.path.getsize(a.apk),
              "static_policy": prog["static"], "dynamic_policy": prog["dynamic"],
              "scope_confirmed_by_user": True, "results": {}}

    if a.static:
        amasa_dir = os.environ.get("AMASA_DIR", os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "..", "AMASA"))
        sys.path.insert(0, os.path.abspath(amasa_dir))
        try:
            from amasa.apk_scan import analyze_apk
            with open(a.apk, "rb") as fh:
                job = analyze_apk(fh.read(), os.path.basename(a.apk))
            found = [r for r in job.results if str(r.status) == "ResultStatus.FOUND"
                     or getattr(r.status, "value", "") == "FOUND"]
            record["results"]["static"] = {
                "job_id": job.job_id, "found_results": len(found),
                "note": "Pattern triage only — manually verify each finding "
                        "with reproduction + impact before reporting."}
        except Exception as exc:
            record["results"]["static"] = {"error": f"AMASA not run: {exc}",
                                           "note": "Set AMASA_DIR to AMASA checkout."}
    if a.dynamic:
        record["results"]["dynamic"] = {
            "status": "plan_only",
            "command": f"dynahook emulator --apk {os.path.basename(a.apk)}",
            "rules": "Own test account only, policy-allowed actions only, "
                     "no other users' data, stop on system-level access."}

    path = os.path.join(OUT, f"{a.program}-record.json")
    with open(path, "w") as fh:
        json.dump(record, fh, indent=1)
    print(json.dumps(record, indent=1))
    print(f"Record written: {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
