"""dynahook update: mocked git, dirty refusal, check, pull+reinstall."""
import pathlib, subprocess, sys
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))
from dynahook import update as U

class P:
    def __init__(s, rc=0, out="", err=""): s.returncode, s.stdout, s.stderr = rc, out, err

def fake_runner(dirty=False, local="aaa111", remote="bbb222ccc333", pull_rc=0):
    calls = []
    def run(cmd, cwd=None, capture_output=True, text=True):
        calls.append(cmd)
        j = " ".join(cmd)
        if "rev-parse" in j: return P(0, local + "\n")
        if "status" in j: return P(0, " M file.py\n" if dirty else "")
        if "ls-remote" in j: return P(0, remote + "\trefs/heads/main\n")
        if "pull" in j: return P(pull_rc, "Updating", "" if pull_rc == 0 else "diverged")
        if "pip" in j: return P(0, "")
        return P(0, "")
    run.calls = calls
    return run

def _repo(tmp_path):
    (tmp_path / ".git").mkdir()
    (tmp_path / "dynahook").mkdir()
    (tmp_path / "dynahook" / "__init__.py").write_text('__version__ = "0.2.0"\n')
    return tmp_path

def test_check_available(tmp_path):
    info = U.check_update(_repo(tmp_path), runner=fake_runner())
    assert info["update_available"] and info["local"] == "aaa111"

def test_check_up_to_date(tmp_path):
    info = U.check_update(_repo(tmp_path),
                          runner=fake_runner(local="bbb222", remote="bbb222ccc"))
    assert not info["update_available"]

def test_dirty_refusal(tmp_path, capsys):
    rc = U.do_update(_repo(tmp_path), runner=fake_runner(dirty=True))
    assert rc == 1 and "local changes" in capsys.readouterr().out

def test_update_pulls_and_reports(tmp_path, capsys):
    r = fake_runner()
    rc = U.do_update(_repo(tmp_path), runner=r)
    out = capsys.readouterr().out
    assert rc == 0 and "Updated:" in out and "0.2.0" in out
    assert any("pull" in " ".join(c) and "--ff-only" in c for c in r.calls)

def test_check_only_no_pull(tmp_path):
    r = fake_runner()
    assert U.do_update(_repo(tmp_path), runner=r, check_only=True) == 0
    assert not any("pull" in " ".join(c) for c in r.calls)

def test_not_git_clone(tmp_path, capsys):
    assert U.do_update(tmp_path, runner=fake_runner()) == 1
    assert "git clone" in capsys.readouterr().out

def test_pull_failure(tmp_path, capsys):
    rc = U.do_update(_repo(tmp_path), runner=fake_runner(pull_rc=1))
    assert rc == 1 and "git pull failed" in capsys.readouterr().out
