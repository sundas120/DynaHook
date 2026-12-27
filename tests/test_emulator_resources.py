"""Emulator RAM/cores setup: minimum 2 GB + 1 core, recommended/default
3 GB + 2 cores, max user ki marzi, choice saved."""
import json

import pytest

from dynahook import emulator

HOST = {"virt": "vmware", "cpu_flags": {"vmx"}, "ram_mb": 8192,
        "cpu_cores": 4, "disk_free_gb": 50,
        "kvm_exists": True, "kvm_rw": True}


def test_parse_ram_mb_and_gb():
    assert emulator.parse_ram(4096) == 4096
    assert emulator.parse_ram("4096") == 4096
    assert emulator.parse_ram("4096MB") == 4096
    assert emulator.parse_ram("4GB") == 4096
    assert emulator.parse_ram("4") == 4096
    assert emulator.parse_ram(4) == 4096
    assert emulator.parse_ram("3.5GB") == 3584
    with pytest.raises(ValueError):
        emulator.parse_ram("bohat")


def test_minimums_enforced():
    # 2 GB / 1 core is allowed (minimum) but warned as slow
    ram, cores, warnings = emulator.validate_resources(2048, 1, HOST)
    assert ram == emulator.MIN_RAM_MB == 2048
    assert cores == emulator.MIN_CORES == 1
    assert len(warnings) == 1 and "slow" in warnings[0]
    assert "recommended 3 GB" in warnings[0]
    # below minimum is raised to 2 GB / 1 core
    ram, cores, warnings = emulator.validate_resources(1024, 0, HOST)
    assert (ram, cores) == (2048, 1)
    assert len(warnings) == 3  # ram min, cores min, slow warning


def test_maximums_reserve_host():
    ram, cores, warnings = emulator.validate_resources(16384, 16, HOST)
    assert ram == 8192 - 2048
    assert cores == 4 - 1
    assert len(warnings) == 2


def test_flags_saved_and_reused(tmp_path):
    cfg = tmp_path / "config.json"
    r = emulator.resolve_resources(ram="4GB", cores=3, host=HOST,
                                   interactive=False, path=cfg,
                                   print_fn=lambda *a: None)
    assert r == {"ram_mb": 4096, "cores": 3, "source": "flags"}
    assert json.loads(cfg.read_text()) == {"emulator_ram_mb": 4096,
                                           "emulator_cores": 3}
    r2 = emulator.resolve_resources(host=HOST, interactive=False, path=cfg,
                                    print_fn=lambda *a: None)
    assert r2 == {"ram_mb": 4096, "cores": 3, "source": "config"}


def test_first_run_prompt_asks_and_reasks_below_minimum(tmp_path):
    cfg = tmp_path / "config.json"
    answers = iter(["1", "4", "0", "3"])  # below-min RAM, ok; below-min cores, ok
    printed = []
    r = emulator.resolve_resources(
        host=HOST, interactive=True, path=cfg,
        input_fn=lambda prompt="": next(answers),
        print_fn=printed.append)
    assert r == {"ram_mb": 4096, "cores": 3, "source": "setup"}
    text = "\n".join(printed)
    assert "8192 MB" in text and "processors/cores 4" in text
    assert "4 GB RAM + 2 processors" in text  # VMware note minimum
    assert "minimum: 2048 MB (2 GB)" in text
    assert "recommended 3 GB" in text
    assert json.loads(cfg.read_text())["emulator_ram_mb"] == 4096


def test_setup_reasks_with_saved_defaults(tmp_path):
    cfg = tmp_path / "config.json"
    emulator.save_config({"emulator_ram_mb": 4096, "emulator_cores": 3}, cfg)
    answers = iter(["", ""])  # Enter = keep current
    r = emulator.resolve_resources(
        setup=True, host=HOST, interactive=True, path=cfg,
        input_fn=lambda prompt="": next(answers),
        print_fn=lambda *a: None)
    assert (r["ram_mb"], r["cores"]) == (4096, 3)


def test_non_tty_first_run_defaults(tmp_path):
    r = emulator.resolve_resources(host=HOST, interactive=False,
                                   path=tmp_path / "c.json",
                                   print_fn=lambda *a: None)
    assert r == {"ram_mb": 3072, "cores": 2, "source": "default"}


def test_emulator_command_memory_cores():
    cmd = emulator.emulator_command("/sdk/emulator", ram_mb=4096, cores=4)
    assert cmd[cmd.index("-memory") + 1] == "4096"
    assert cmd[cmd.index("-cores") + 1] == "4"
    # minimum 2 GB / 1 core allowed; below minimum raised to it
    cmd = emulator.emulator_command("/sdk/emulator", ram_mb=2048, cores=1)
    assert cmd[cmd.index("-memory") + 1] == "2048"
    assert cmd[cmd.index("-cores") + 1] == "1"
    cmd = emulator.emulator_command("/sdk/emulator", ram_mb=1024, cores=0)
    assert cmd[cmd.index("-memory") + 1] == "2048"
    assert cmd[cmd.index("-cores") + 1] == "1"


def test_apply_avd_config(tmp_path):
    avd = tmp_path / ".android" / "avd" / "Pixel_5_API30.avd"
    avd.mkdir(parents=True)
    (avd / "config.ini").write_text(
        "hw.ramSize=2048\nhw.cpu.ncore=2\nhw.lcd.width=1080\n")
    out = emulator.apply_avd_config(4096, 4, env={}, home=tmp_path)
    text = out.read_text()
    assert "hw.ramSize=4096" in text
    assert "hw.cpu.ncore=4" in text
    assert "hw.lcd.width=1080" in text  # other keys preserved
    assert emulator.apply_avd_config(4096, 4, env={},
                                     home=tmp_path / "nope") is None


def test_doctor_ram_cores_checks(monkeypatch):
    monkeypatch.setattr(emulator, "_avd_exists", lambda sdk: True)
    sdk = {"root": "/sdk", "adb": "/sdk/adb", "emulator": "/sdk/emulator",
           "sdkmanager": "/sdk/sdkmanager", "avdmanager": "/sdk/avdmanager"}
    monkeypatch.setattr(emulator, "_exists", lambda p: True)
    monkeypatch.setattr(emulator, "_which", lambda n: "/usr/bin/java")
    checks = {c["check"]: c for c in emulator.emulator_doctor(sdk, HOST)}
    assert checks["ram"]["ok"] and checks["cpu-cores"]["ok"]
    assert "host 8192 MB" in checks["ram"]["detail"]
    # minimum host: 2 GB emulator + 2 GB reserve, 1 core + 1 reserve
    minimum = dict(HOST, ram_mb=4096, cpu_cores=2)
    checks = {c["check"]: c for c in emulator.emulator_doctor(sdk, minimum)}
    assert checks["ram"]["ok"] and checks["cpu-cores"]["ok"]
    small = dict(HOST, ram_mb=3072, cpu_cores=1)
    checks = {c["check"]: c for c in emulator.emulator_doctor(sdk, small)}
    assert not checks["ram"]["ok"] and not checks["cpu-cores"]["ok"]
    assert "Memory >= 4 GB" in checks["ram"]["fix"]
    assert "8 GB recommended" in checks["ram"]["fix"]
    assert "Processors >= 2" in checks["cpu-cores"]["fix"]
    assert "4 cores recommended" in checks["cpu-cores"]["fix"]


def test_cli_emulator_flags(monkeypatch):
    from dynahook import cli
    seen = {}
    monkeypatch.setattr(emulator, "run_console",
                        lambda **kw: seen.update(kw) or 0)
    assert cli.main(["emulator", "--ram", "4GB", "--cores", "4",
                     "--setup"]) == 0
    assert seen["ram"] == "4GB" and seen["cores"] == "4"
    assert seen["setup"] is True
