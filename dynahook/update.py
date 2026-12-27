"""Self-update: `dynahook update` (git pull --ff-only + reinstall).

Safe by design: refuses on a dirty working tree, never force-pulls,
never deletes user files/sessions. Works for a normal git clone of
github.com/sundas120/DynaHook installed via ./install.sh.
"""
from __future__ import annotations
import hashlib, json, os, pathlib, subprocess, time

REPO_URL = "https://github.com/sundas120/DynaHook.git"
CACHE_TTL = 24 * 3600

def repo_dir() -> pathlib.Path:
    env = os.environ.get("DYNAHOOK_HOME")
    if env:
        return pathlib.Path(env)
    return pathlib.Path(__file__).resolve().parent.parent

def _run(cmd, cwd, runner=None, timeout=120):
    # Bounded always: an unbounded `git ls-remote` on a slow/offline
    # network hung `dynahook doctor` (update notice) and
    # `dynahook update --check` forever with no output. GIT_TERMINAL_PROMPT=0
    # stops git waiting on a credential prompt nobody can see.
    if runner is not None:
        p = runner(cmd, cwd=str(cwd), capture_output=True, text=True)
        return p.returncode, (p.stdout or "").strip(), (p.stderr or "").strip()
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    try:
        p = subprocess.run(cmd, cwd=str(cwd), capture_output=True,
                           text=True, timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        return 124, "", f"timed out after {timeout}s (network slow/offline?)"
    except OSError as e:
        return 127, "", str(e)
    return p.returncode, (p.stdout or "").strip(), (p.stderr or "").strip()

def _git(cwd, *args, runner=None, timeout=120):
    return _run(["git", *args], cwd, runner, timeout=timeout)

def local_commit(cwd, runner=None):
    rc, out, _ = _git(cwd, "rev-parse", "--short", "HEAD", runner=runner)
    return out if rc == 0 else None

def is_dirty(cwd, runner=None):
    rc, out, _ = _git(cwd, "status", "--porcelain", runner=runner)
    return bool(out) if rc == 0 else True

def remote_commit(cwd, runner=None):
    """Latest commit on origin/main via ls-remote (no fetch side effects)."""
    rc, out, _ = _git(cwd, "ls-remote", "origin", "refs/heads/main",
                      runner=runner, timeout=10)
    if rc != 0 or not out:
        # No origin configured (e.g. ZIP install): ask GitHub directly.
        rc, out, _ = _git(cwd, "ls-remote", REPO_URL, "refs/heads/main",
                          runner=runner, timeout=10)
    return out.split()[0][:12] if rc == 0 and out else None

def _parts_hash(cwd):
    h = hashlib.sha256()
    for p in sorted(pathlib.Path(cwd).glob("dynahook-binaries.tar.gz.b64.part*")):
        h.update(p.read_bytes())
    return h.hexdigest()

def _extract_binaries(cwd, runner=None):
    parts = sorted(pathlib.Path(cwd).glob("dynahook-binaries.tar.gz.b64.part*"))
    if not parts:
        return False
    rc, _, _ = _run(["bash", "-c",
                     "cat dynahook-binaries.tar.gz.b64.part* | base64 -d | tar -xzf -"],
                    cwd, runner)
    return rc == 0

def _reinstall(cwd, runner=None):
    """Reinstall venv deps (requirements.txt if present, else Pillow)."""
    py = pathlib.Path(cwd) / ".venv" / "bin" / "python"
    if not py.exists():
        return "no .venv (re-run ./install.sh)"
    if (pathlib.Path(cwd) / "requirements.txt").exists():
        rc, _, err = _run([str(py), "-m", "pip", "install", "-q",
                           "-r", "requirements.txt"], cwd, runner)
    else:
        rc, _, err = _run([str(py), "-m", "pip", "install", "-q", "pillow"],
                          cwd, runner)
    return "deps reinstalled" if rc == 0 else f"pip failed: {err[:200]}"

def check_update(cwd=None, runner=None):
    cwd = pathlib.Path(cwd or repo_dir())
    local, remote = local_commit(cwd, runner), remote_commit(cwd, runner)
    return {"local": local, "remote": remote,
            "update_available": bool(local and remote and
                                     not remote.startswith(local) and
                                     not local.startswith(remote[:len(local)]))}

def do_update(cwd=None, runner=None, check_only=False, force=False):
    cwd = pathlib.Path(cwd or repo_dir())
    from . import __version__
    if not (cwd / ".git").exists():
        print(f"Not a git clone: {cwd}\nUpdate manually: git clone {REPO_URL} "
              f"then ./install.sh")
        return 1
    # --check is read-only: it must work on a dirty tree too (that is
    # exactly when a user asks "is there a newer version?").
    if is_dirty(cwd, runner) and not force and not check_only:
        print("Working tree has local changes; refusing to update so "
              "nothing of yours is overwritten.\nCommit/stash them first "
              "(git status), or re-run: dynahook update --force")
        return 1
    before, ver_before = local_commit(cwd, runner), __version__
    info = check_update(cwd, runner)
    print(f"DynaHook {ver_before} ({before}) -> latest {info['remote'] or 'unknown'}")
    if check_only:
        if not info["remote"]:
            print("Could not reach GitHub to check (offline/slow network); "
                  "local version unchanged.")
            return 1
        print("Update available: run `dynahook update`" if info["update_available"]
              else "Already up to date.")
        return 0
    if not info["update_available"] and info["remote"]:
        print("Already up to date.")
        return 0
    parts_before = _parts_hash(cwd)
    rc, out, err = _git(cwd, "pull", "--ff-only", runner=runner)
    if rc != 0:
        # ZIP/no-origin clone: pull from the canonical repo URL.
        rc, out, err = _git(cwd, "pull", "--ff-only", REPO_URL, "main",
                            runner=runner)
    if rc != 0:
        print(f"git pull failed:\n{err or out}\nFix the above (often: "
              "diverged history) and retry; nothing was changed.")
        return 1
    after = local_commit(cwd, runner)
    if _parts_hash(cwd) != parts_before:
        print("Agent binaries changed; re-extracting dist/ ...",
              "ok" if _extract_binaries(cwd, runner) else "FAILED")
    print(_reinstall(cwd, runner))
    # Version after pull: read fresh from file (module already loaded).
    ver_after = ver_before
    init = cwd / "dynahook" / "__init__.py"
    if init.exists():
        for line in init.read_text().splitlines():
            if line.startswith("__version__"):
                ver_after = line.split("=")[1].strip().strip('"\'')
    print(f"Updated: {ver_before} ({before}) -> {ver_after} ({after})")
    print("Restart any running dynahook console/session to use the new code.")
    return 0

def update_notice(cwd=None, runner=None):
    """Non-blocking cached notice for doctor; never raises, max 1 check/day."""
    try:
        cache = pathlib.Path.home() / ".cache" / "dynahook" / "update-check.json"
        now = time.time()
        if cache.exists() and now - cache.stat().st_mtime < CACHE_TTL:
            data = json.loads(cache.read_text())
        else:
            data = check_update(cwd, runner)
            cache.parent.mkdir(parents=True, exist_ok=True)
            cache.write_text(json.dumps(data))
        if data.get("update_available"):
            return (f"Update available: {data.get('local')} -> "
                    f"{data.get('remote')}  (run: dynahook update)")
    except Exception:
        pass
    return None
