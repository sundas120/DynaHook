"""Analysis-blocked detection (G4)."""
SIGNALS = [
    ("root_detected", ["su binary","root check","/system/bin/su","test-keys"]),
    ("emulator_detected", ["emulator check","goldfish","ranchu","generic_x86"]),
    ("injection_detected", ["frida","xposed","dynahook","libdynahook","gum-js"]),
    ("debugger_detected", ["isDebuggerConnected","TracerPid"]),
    ("tamper_detected", ["signature check","tamper","integrity check"]),
]
def classify(baseline_lifetime_s, instrumented_lifetime_s, logcat_text, events):
    text = (logcat_text or "").lower() + " " + " ".join(
        (e.api + " " + str(e.args)).lower() for e in events)
    died_early = instrumented_lifetime_s < max(2.0, 0.5 * baseline_lifetime_s)
    for reason, needles in SIGNALS:
        if any(n.lower() in text for n in needles) and died_early:
            return {"analysis_status": "blocked", "reason": reason}
    if died_early:
        return {"analysis_status": "blocked", "reason": "unknown_crash"}
    if instrumented_lifetime_s < baseline_lifetime_s:
        return {"analysis_status": "partial", "reason": None}
    return {"analysis_status": "complete", "reason": None}
