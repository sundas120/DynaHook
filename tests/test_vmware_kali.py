from dynahook import emulator

SDK = {"root": "/sdk", "adb": "/sdk/adb", "emulator": "/sdk/emulator",
       "sdkmanager": "/sdk/sdkmanager", "avdmanager": "/sdk/avdmanager"}

def test_detect_vmware():
    assert emulator.detect_virtualization("vmware", "") == "vmware"
    assert emulator.detect_virtualization("", "VMware, Inc. VMware Virtual Platform") == "vmware"
    assert emulator.detect_virtualization("none", "") == "none"
    assert emulator.detect_virtualization("oracle", "") == "oracle"

def test_parse_cpu_flags():
    assert "vmx" in emulator.parse_cpu_flags("flags : fpu vmx sse4_2\n")
    assert emulator.parse_cpu_flags("") == set()

def test_doctor_vmware_no_kvm_gives_vmware_fix(monkeypatch):
    monkeypatch.setattr(emulator, "_exists", lambda p: True)
    monkeypatch.setattr(emulator, "_which", lambda n: "/usr/bin/java")
    monkeypatch.setattr(emulator, "_avd_exists", lambda sdk: True)
    host = {"virt": "vmware", "cpu_flags": set(), "ram_mb": 8192,
            "disk_free_gb": 50, "kvm_exists": False, "kvm_rw": False}
    checks = {c["check"]: c for c in emulator.emulator_doctor(SDK, host=host)}
    assert checks["virtualization"]["detail"] == "vmware"
    assert not checks["kvm"]["ok"] and "Virtualize Intel VT-x" in checks["kvm"]["fix"]
    assert not checks["cpu-vmx-svm"]["ok"]
    assert checks["ram"]["ok"] and checks["disk"]["ok"]

def test_emulator_command_software():
    cmd = emulator.emulator_command("/sdk/emulator", headless=True, software=True)
    assert "-accel" in cmd and "off" in cmd
    assert "swiftshader_indirect" in cmd and "3072" in cmd and "256" in cmd  # default/recommended 3 GB RAM (minimum 2 GB / 1 core)
    assert "-no-window" in cmd
    cmd2 = emulator.emulator_command("/sdk/emulator")
    assert "-accel" not in cmd2
