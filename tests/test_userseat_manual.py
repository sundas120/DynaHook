"""User-seat manual-run fixes (2026-12-27): doctor/update must not hang
on a slow/offline network, adb discovery must agree across commands,
--check is read-only, bad APK input is a one-line error."""
import os, pathlib, subprocess, sys
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))
from dynahook import cli, update as U
from dynahook.device import adb, find_adb, find_ndk


class P:
    def __init__(s, rc=0, out="", err=""):
        s.returncode, s.stdout, s.stderr = rc, out, err


def _repo(tmp_path):
    (tmp_path / ".git").mkdir()
    (tmp_path / "dynahook").mkdir()
    (tmp_path / "dynahook" / "__init__.py").write_text('__version__ = "0.2.0"\n')
    return tmp_path


def test_update_check_works_on_dirty_tree(tmp_path, capsys):
    def run(cmd, cwd=None, capture_output=True, text=True):
        j = " ".join(cmd)
        if "rev-parse" in j: return P(0, "aaa111\n")
        if "status" in j: return P(0, " M file.py\n")  # dirty
        if "ls-remote" in j: return P(0, "bbb222ccc333\trefs/heads/main\n")
        return P(0, "")
    rc = U.do_update(_repo(tmp_path), runner=run, check_only=True)
    assert rc == 0 and "Update available" in capsys.readouterr().out


def test_update_check_unreachable_remote_is_honest(tmp_path, capsys):
    def run(cmd, cwd=None, capture_output=True, text=True):
        j = " ".join(cmd)
        if "rev-parse" in j: return P(0, "aaa111\n")
        if "ls-remote" in j: return P(124, "", "timed out")
        return P(0, "")
    rc = U.do_update(_repo(tmp_path), runner=run, check_only=True)
    assert rc == 1 and "Could not reach GitHub" in capsys.readouterr().out


def test_run_is_bounded_by_timeout(tmp_path):
    rc, _out, err = U._run(
        [sys.executable, "-c", "import time; time.sleep(5)"],
        tmp_path, timeout=1)
    assert rc == 124 and "timed out" in err


def test_find_adb_in_sdk_layout(tmp_path):
    exe = tmp_path / "sdk" / "platform-tools" / "adb"
    exe.parent.mkdir(parents=True)
    exe.write_text("#!/bin/sh\n")
    exe.chmod(0o755)
    env = {"ANDROID_SDK_ROOT": str(tmp_path / "sdk")}
    assert find_adb(env=env, home=tmp_path / "nohome") == str(exe)


def test_find_ndk_in_sdk_layouts(tmp_path):
    # sdkmanager layout: <sdk>/ndk/<version>/ndk-build
    ndk = tmp_path / "sdk" / "ndk" / "26.3.11579264"
    ndk.mkdir(parents=True)
    (ndk / "ndk-build").write_text("#!/bin/sh\n")
    env = {"ANDROID_SDK_ROOT": str(tmp_path / "sdk")}
    assert find_ndk(env=env, home=tmp_path / "nohome") == str(ndk)
    # manual unzip layout: <sdk>/android-ndk-r26d/ndk-build
    ndk2 = tmp_path / "sdk2" / "android-ndk-r26d"
    ndk2.mkdir(parents=True)
    (ndk2 / "ndk-build").write_text("#!/bin/sh\n")
    env2 = {"ANDROID_HOME": str(tmp_path / "sdk2")}
    assert find_ndk(env=env2, home=tmp_path / "nohome") == str(ndk2)
    # env var still wins, empty folder never counts
    assert find_ndk(env={"ANDROID_NDK_HOME": str(ndk2)},
                    home=tmp_path / "nohome") == str(ndk2)
    empty = tmp_path / "sdk3" / "ndk" / "26.0.0"
    empty.mkdir(parents=True)
    assert find_ndk(env={"ANDROID_SDK_ROOT": str(tmp_path / "sdk3")},
                    home=tmp_path / "nohome") is None


def test_adb_timeout_returns_error_not_raise(monkeypatch):
    monkeypatch.setattr("dynahook.device.find_adb", lambda: "/bin/adb")
    def boom(*a, **k):
        raise subprocess.TimeoutExpired(cmd="adb", timeout=30)
    monkeypatch.setattr("dynahook.device.subprocess.run", boom)
    p, out = adb("devices")
    assert p is None and "timed out" in out


def test_cli_missing_apk_one_line_error(capsys):
    rc = cli.main(["activity-test", "--apk", "/nonexistent.apk", "--list-only"])
    out = capsys.readouterr()
    assert rc == 1 and "file not found" in out.out
    assert "Traceback" not in out.err


def test_cli_corrupt_apk_one_line_error(tmp_path, capsys):
    bad = tmp_path / "bad.apk"
    bad.write_bytes(b"not a zip")
    rc = cli.main(["activity-test", "--apk", str(bad), "--list-only"])
    out = capsys.readouterr()
    assert rc == 1 and "error:" in out.out and "Traceback" not in out.err


def test_cli_run_all_missing_apk(capsys):
    rc = cli.main(["run-all", "--apk", "/nonexistent.apk"])
    assert rc == 1 and "APK not found" in capsys.readouterr().out
