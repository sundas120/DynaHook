"""One-command emulator CLI: doctor/find_sdk/parse helpers, CLI wiring,
install.sh --with-emulator. No real SDK/emulator/network needed: the
module seams (_which/_exists/_access/_run) are monkeypatched."""
import shutil
import subprocess
from pathlib import Path

import pytest

from dynahook import cli, emulator

ROOT = Path(__file__).parent.parent
INSTALL_SH = ROOT / "install.sh"

FULL_SDK = {"root": "/sdk", "adb": "/sdk/platform-tools/adb",
            "emulator": "/sdk/emulator/emulator",
            "sdkmanager": "/sdk/cmdline-tools/latest/bin/sdkmanager",
            "avdmanager": "/sdk/cmdline-tools/latest/bin/avdmanager"}
EMPTY_SDK = {"root": None, "adb": None, "emulator": None,
             "sdkmanager": None, "avdmanager": None}
CHECK_NAMES = {"virtualization", "kvm", "cpu-vmx-svm", "ram", "cpu-cores", "disk", "adb", "emulator", "sdkmanager", "avdmanager",
               "system-image", "avd", "java"}
GOOD_HOST = {"virt": "vmware", "cpu_flags": {"vmx"}, "ram_mb": 8192, "cpu_cores": 4, "disk_free_gb": 50, "kvm_exists": True, "kvm_rw": True}


# --- pure helpers -----------------------------------------------------------

def test_parse_avd_list_emulator_format():
    out = "Pixel_5_API30\nPixel_6_API33\n"
    assert emulator.parse_avd_list(out) == ["Pixel_5_API30", "Pixel_6_API33"]


def test_parse_avd_list_avdmanager_format_and_junk():
    out = ("Available Android Virtual Devices:\n"
           "    Name: Pixel_5_API30\n"
           "  Device: pixel_5 (Google)\n"
           "    Path: /home/u/.android/avd/Pixel_5_API30.avd\n"
           "    Name: Pixel_5_API30\n"
           "INFO    | Storing crashdata in: /tmp\n"
           "WARNING | something\n")
    assert emulator.parse_avd_list(out) == ["Pixel_5_API30"]
    assert emulator.parse_avd_list("") == []
    assert emulator.parse_avd_list(None) == []


def test_system_image_path():
    p = emulator.system_image_path("/home/u/Android/Sdk")
    assert p == Path("/home/u/Android/Sdk/system-images/android-30"
                     "/google_apis/x86_64")
    assert emulator.system_image_path(None) is None
    assert emulator.system_image_path("") is None


# --- find_sdk ---------------------------------------------------------------

def test_find_sdk_env_root_layout(tmp_path, monkeypatch):
    sdk = tmp_path / "Sdk"
    for rel in ("platform-tools/adb", "emulator/emulator",
                "cmdline-tools/latest/bin/sdkmanager",
                "cmdline-tools/latest/bin/avdmanager"):
        f = sdk / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.touch()
    monkeypatch.setattr(emulator, "_which", lambda name: None)
    found = emulator.find_sdk(env={"ANDROID_SDK_ROOT": str(sdk)},
                              home=tmp_path / "nowhere")
    assert found["root"] == str(sdk)
    assert found["adb"] == str(sdk / "platform-tools/adb")
    assert found["emulator"] == str(sdk / "emulator/emulator")
    assert found["sdkmanager"].endswith("cmdline-tools/latest/bin/sdkmanager")
    assert found["avdmanager"].endswith("cmdline-tools/latest/bin/avdmanager")


def test_find_sdk_home_default_and_which_fallback(tmp_path, monkeypatch):
    # ~/Android/Sdk layout is found without any env vars.
    adb = tmp_path / "Android/Sdk/platform-tools/adb"
    adb.parent.mkdir(parents=True)
    adb.touch()
    monkeypatch.setattr(emulator, "_which", lambda name: None)
    found = emulator.find_sdk(env={}, home=tmp_path)
    assert found["root"] == str(tmp_path / "Android/Sdk")
    assert found["adb"] == str(adb)
    assert found["emulator"] is None

    # Nothing on disk: PATH tools are used and the root is derived.
    on_path = {"adb": "/opt/sdk/platform-tools/adb",
               "emulator": "/opt/sdk/emulator/emulator",
               "sdkmanager": "/opt/sdk/cmdline-tools/latest/bin/sdkmanager",
               "avdmanager": None}
    monkeypatch.setattr(emulator, "_which", lambda name: on_path.get(name))
    monkeypatch.setattr(emulator, "_exists", lambda path: False)
    found = emulator.find_sdk(env={}, home=tmp_path / "empty")
    assert found["emulator"] == "/opt/sdk/emulator/emulator"
    assert found["root"] == "/opt/sdk"
    assert found["avdmanager"] is None


# --- doctor -----------------------------------------------------------------

def test_doctor_all_ok_structure(monkeypatch):
    monkeypatch.setattr(emulator, "find_sdk", lambda *a, **k: dict(FULL_SDK))
    monkeypatch.setattr(emulator, "_exists", lambda path: True)
    monkeypatch.setattr(emulator, "_access", lambda path, mode: True)
    monkeypatch.setattr(emulator, "_which", lambda name: "/usr/bin/java")
    checks = emulator.emulator_doctor(host=GOOD_HOST)
    assert {c["check"] for c in checks} == CHECK_NAMES
    for c in checks:
        assert {"check", "ok", "fix"} <= set(c)
        assert c["ok"] is True and c["fix"] == ""


def test_doctor_missing_everything_has_fixes(monkeypatch):
    monkeypatch.setattr(emulator, "find_sdk", lambda *a, **k: dict(EMPTY_SDK))
    monkeypatch.setattr(emulator, "_exists", lambda path: False)
    monkeypatch.setattr(emulator, "_access", lambda path, mode: False)
    monkeypatch.setattr(emulator, "_which", lambda name: None)
    bad = {"virt": "vmware", "cpu_flags": set(), "ram_mb": 1024, "disk_free_gb": 1, "kvm_exists": False, "kvm_rw": False}
    checks = emulator.emulator_doctor(host=bad)
    assert {c["check"] for c in checks} == CHECK_NAMES
    assert all(c["ok"] is False and c["fix"] for c in checks if c["check"] != "virtualization")
    fixes = " ".join(c["fix"] for c in checks)
    assert "--with-emulator" in fixes
    assert "usermod -aG kvm" in fixes


def test_doctor_kvm_not_writable(monkeypatch):
    monkeypatch.setattr(emulator, "find_sdk", lambda *a, **k: dict(FULL_SDK))
    monkeypatch.setattr(emulator, "_exists", lambda path: True)
    monkeypatch.setattr(emulator, "_access", lambda path, mode: False)
    monkeypatch.setattr(emulator, "_which", lambda name: "/usr/bin/java")
    by_name = {c["check"]: c for c in emulator.emulator_doctor(host={**GOOD_HOST, "kvm_rw": False})}
    assert by_name["kvm"]["ok"] is False
    assert "kvm" in by_name["kvm"]["fix"]
    assert by_name["avd"]["ok"] is True


# --- ensure_avd / boot failure honesty --------------------------------------

def test_ensure_avd_without_sdkmanager_gives_fix(monkeypatch):
    monkeypatch.setattr(emulator, "_exists", lambda path: False)
    with pytest.raises(emulator.EmulatorError, match="--with-emulator"):
        emulator.ensure_avd(sdk=dict(EMPTY_SDK))


def test_boot_skips_when_device_online(monkeypatch):
    def fake_run(cmd, **kwargs):
        cmd = [str(c) for c in cmd]
        if cmd[1:] == ["get-state"]:
            return 0, "device"
        if "sys.boot_completed" in cmd:
            return 0, "1"
        return 0, "adbd is already running as root"
    monkeypatch.setattr(emulator, "_run", fake_run)
    monkeypatch.setattr(emulator, "_popen",
                        lambda *a, **k: pytest.fail("must not boot again"))
    result = emulator.boot_emulator(headless=True, sdk=dict(FULL_SDK))
    assert result == {"already_running": True, "pid": None}


def test_install_apk_missing_file(monkeypatch):
    monkeypatch.setattr(emulator, "_exists", lambda path: False)
    with pytest.raises(emulator.EmulatorError, match="not found"):
        emulator.install_apk("/nope/app.apk", sdk=dict(FULL_SDK))


# --- CLI wiring -------------------------------------------------------------

def test_cli_help_contains_emulator(capsys):
    with pytest.raises(SystemExit) as e:
        cli.main(["--help"])
    assert e.value.code == 0
    assert "emulator" in capsys.readouterr().out


def test_cli_emulator_help(capsys):
    with pytest.raises(SystemExit) as e:
        cli.main(["emulator", "--help"])
    assert e.value.code == 0
    out = capsys.readouterr().out
    for flag in ("--apk", "--pkg", "--port", "--headless", "--window",
                 "--auto", "--doctor"):
        assert flag in out


def test_cli_emulator_dispatch(monkeypatch):
    seen = {}

    def fake_run_console(**kwargs):
        seen.update(kwargs)
        return 7

    monkeypatch.setattr(emulator, "run_console", fake_run_console)
    rc = cli.main(["emulator", "--apk", "app.apk", "--port", "9999",
                   "--headless", "--auto"])
    assert rc == 7
    assert seen == {"apk": "app.apk", "pkg": "", "port": 9999,
                    "headless": True, "auto": True, "doctor_only": False, "software": False,
                    "ram": None, "cores": None, "setup": False, "run_all": False}
    rc = cli.main(["emulator", "--doctor", "--window"])
    assert rc == 7
    assert seen["doctor_only"] is True and seen["headless"] is False
    assert seen["port"] == 8765  # default


# --- install.sh -------------------------------------------------------------

def test_install_sh_with_emulator_content():
    text = INSTALL_SH.read_text()
    assert "--with-emulator" in text
    assert ("https://dl.google.com/android/repository/"
            "commandlinetools-linux-11076708_latest.zip") in text
    assert "system-images;android-30;google_apis;x86_64" in text
    assert "Pixel_5_API30" in text and "pixel_5" in text
    assert "usermod -aG kvm" in text
    assert "--licenses" in text


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
def test_install_sh_bash_syntax_and_help():
    p = subprocess.run(["bash", "-n", str(INSTALL_SH)],
                       capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    p = subprocess.run(["bash", str(INSTALL_SH), "--help"],
                       capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    assert "--with-emulator" in p.stdout
    assert "dynahook emulator" in p.stdout


# --- console port preflight (old console still running) ---------------------

def test_choose_console_port_skips_busy_port():
    import socket as _socket
    with _socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen(1)
        port = busy.getsockname()[1]
        assert emulator.choose_console_port(port) == port + 1


def test_choose_console_port_free_port_unchanged():
    import socket as _socket
    with _socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    assert emulator.choose_console_port(port) == port


def test_run_console_missing_apk_fails_before_boot(monkeypatch, capsys):
    monkeypatch.setattr(emulator, "_exists", lambda path: False)
    monkeypatch.setattr(emulator, "boot_emulator",
                        lambda *a, **k: pytest.fail("must not boot"))
    rc = emulator.run_console(apk="/nope/app.apk")
    assert rc == 2
    assert "APK nahi mili" in capsys.readouterr().out


# --- APK preflight (bundle/split/corrupt/ARM-only caught before boot) -------

def _make_apk(path, entries):
    import zipfile as _zipfile
    with _zipfile.ZipFile(path, "w") as zf:
        for name in entries:
            zf.writestr(name, b"x")
    return str(path)


def test_inspect_apk_ok_x86_64(tmp_path):
    apk = _make_apk(tmp_path / "app.apk",
                    ["AndroidManifest.xml", "classes.dex",
                     "lib/x86_64/libx.so"])
    info = emulator.inspect_apk(apk)
    assert info["ok"] and info["errors"] == [] and info["warnings"] == []
    assert info["abis"] == ["x86_64"]


def test_inspect_apk_arm_only_warns_not_blocks(tmp_path):
    apk = _make_apk(tmp_path / "app.apk",
                    ["AndroidManifest.xml", "classes2.dex",
                     "lib/arm64-v8a/libx.so"])
    info = emulator.inspect_apk(apk)
    assert info["ok"] and info["abis"] == ["arm64-v8a"]
    assert any("NO_MATCHING_ABIS" in w for w in info["warnings"])


def test_inspect_apk_bundle_split_and_corrupt(tmp_path):
    bundle = _make_apk(tmp_path / "app.apks", ["base.apk"])
    assert not emulator.inspect_apk(bundle)["ok"]
    inner = _make_apk(tmp_path / "app.apk", ["base.apk", "split.apk"])
    info = emulator.inspect_apk(inner)
    assert not info["ok"] and "base.apk" in info["errors"][0]
    split = _make_apk(tmp_path / "split_config.arm64_v8a.apk",
                      ["AndroidManifest.xml", "classes.dex"])
    assert not emulator.inspect_apk(split)["ok"]
    junk = tmp_path / "junk.apk"
    junk.write_bytes(b"not a zip")
    assert not emulator.inspect_apk(str(junk))["ok"]
    empty = tmp_path / "empty.apk"
    empty.write_bytes(b"")
    assert not emulator.inspect_apk(str(empty))["ok"]
    nodex = _make_apk(tmp_path / "nodex.apk", ["AndroidManifest.xml"])
    assert not emulator.inspect_apk(nodex)["ok"]


def test_run_console_bad_apk_fails_before_boot(tmp_path, monkeypatch, capsys):
    apk = _make_apk(tmp_path / "app.apks", ["base.apk"])
    monkeypatch.setattr(emulator, "boot_emulator",
                        lambda *a, **k: pytest.fail("must not boot"))
    rc = emulator.run_console(apk=apk)
    assert rc == 2
    assert "bundle" in capsys.readouterr().out


def test_explain_install_failure_known_and_unknown():
    assert "universal/x86_64" in emulator.explain_install_failure(
        "Failure [INSTALL_FAILED_NO_MATCHING_ABIS]")
    assert "uninstall" in emulator.explain_install_failure(
        "Failure [INSTALL_FAILED_UPDATE_INCOMPATIBLE]")
    assert emulator.explain_install_failure("something else") == ""
