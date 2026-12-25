"""Dynamic benchmark runner for ONE intentionally-vulnerable APK.

Thin wrapper around scripts/test_one_apk.py (which already does:
download + optional sha256 check + install + agent wrap injection +
hello + monkey auto-explore + screenshot/logcat + lab-output/result.json).
This wrapper adds benchmark bookkeeping only:

- empty --url  -> writes result.json with status "skipped_placeholder"
  (used for DIVA/OVAA until a verified APK URL is supplied as a
  workflow_dispatch input; never invent a URL or a hash)
- records the downloaded APK's actual SHA-256 (observed, not expected)
- stamps benchmark name / expected-file reference into result.json

Usage:
  python3 scripts/benchmark_one.py --name AndroGoat --url URL \
      --package owasp.sat.agoat [--sha256 HEX] [--expected benchmarks/AndroGoat.expected.yml]

Exit 0 whenever a result.json was recorded (fail-soft per APK, matching
test_one_apk.py); exit 2 on usage errors before testing.
Authorized lab use only: open-source / intentionally vulnerable
training apps on our own emulator.
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys

OUT = "lab-output"
APK_TMP = "/tmp/app.apk"  # where test_one_apk.py downloads to


def write_result(result):
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, "result.json"), "w") as fh:
        json.dump(result, fh, indent=1)
    print("RESULT " + json.dumps(result))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", required=True, help="benchmark name, e.g. AndroGoat")
    ap.add_argument("--url", default="", help="APK URL; empty = placeholder, skip")
    ap.add_argument("--package", required=True)
    ap.add_argument("--sha256", default="", help="expected SHA-256 if known")
    ap.add_argument("--expected", default="", help="benchmarks/<name>.expected.yml")
    a = ap.parse_args()

    if not a.url.strip():
        write_result({
            "benchmark": a.name, "package": a.package, "url": "",
            "status": "skipped_placeholder",
            "download_ok": False, "install_ok": False, "hello_ok": False,
            "expected_file": a.expected,
            "notes": ["No verified APK URL supplied; pass it as a "
                      "workflow_dispatch input. Not a test failure."],
        })
        return 0

    cmd = [sys.executable, "scripts/test_one_apk.py",
           "--url", a.url, "--package", a.package, "--name", a.name]
    if a.sha256:
        cmd += ["--sha256", a.sha256]
    rc = subprocess.run(cmd).returncode

    # Enrich the result test_one_apk.py wrote; never fabricate fields.
    path = os.path.join(OUT, "result.json")
    try:
        with open(path) as fh:
            result = json.load(fh)
    except Exception as exc:  # runner died before recording anything
        write_result({"benchmark": a.name, "package": a.package,
                      "url": a.url, "status": "runner_error",
                      "notes": [f"test_one_apk.py rc={rc}, no result.json: {exc}"]})
        return 0

    result["benchmark"] = a.name
    result["expected_file"] = a.expected
    result.setdefault("status", "completed")
    if os.path.exists(APK_TMP) and os.path.getsize(APK_TMP) > 0:
        digest = hashlib.sha256()
        with open(APK_TMP, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                digest.update(chunk)
        result["apk_sha256_observed"] = digest.hexdigest()
    write_result(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
