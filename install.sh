#!/usr/bin/env bash
# DynaHook installer for Kali Linux (also works on Debian/Ubuntu).
# Idempotent and non-destructive: safe to re-run. It never deletes your
# clone, sessions, or apt packages.
#
#   ./install.sh              install deps + .venv + `dynahook` launcher
#   ./install.sh --no-apt     skip apt (deps already installed / testing)
#
# This installs the host tool only. You still need an Android 11 / API 30
# x86_64 emulator (google_apis, userdebug-style image so `adb root` works)
# for dynamic runs -- see docs/KALI.md. Check your setup any time with:
#   dynahook doctor
#
# Uninstall (manual, nothing is removed for you):
#   rm -f ~/.local/bin/dynahook
#   rm -rf /path/to/DynaHook     # the clone, including .venv and sessions
#   # apt packages (adb, cmake, ...) are left installed on purpose.
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SKIP_APT=0
for arg in "$@"; do
  case "$arg" in
    --no-apt) SKIP_APT=1 ;;
    -h|--help) sed -n '2,20p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $arg (try --help)" >&2; exit 2 ;;
  esac
done
[ "${DYNAHOOK_SKIP_APT:-0}" = "1" ] && SKIP_APT=1

# --- OS check ---------------------------------------------------------------
if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  case " ${ID:-} ${ID_LIKE:-} " in
    *" kali "*|*" debian "*|*" ubuntu "*) echo "Detected: ${PRETTY_NAME:-$ID}" ;;
    *) echo "WARNING: DynaHook targets Kali/Debian; detected '${PRETTY_NAME:-unknown}'. Continuing anyway." ;;
  esac
else
  echo "WARNING: no /etc/os-release found; DynaHook targets Kali/Debian. Continuing anyway."
fi

# --- System dependencies ----------------------------------------------------
if [ "$SKIP_APT" = "1" ]; then
  echo "Skipping apt (--no-apt). Make sure adb, python3-venv, cmake and a JRE are installed."
elif command -v apt-get >/dev/null 2>&1; then
  SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo"
  echo "Installing system packages (python3 python3-venv python3-pip cmake default-jre-headless git curl unzip)..."
  $SUDO apt-get update
  $SUDO apt-get install -y python3 python3-venv python3-pip cmake default-jre-headless git curl unzip
  if ! command -v adb >/dev/null 2>&1; then
    echo "Installing adb..."
    # Kali/Debian package names vary by release; try in order.
    $SUDO apt-get install -y adb \
      || $SUDO apt-get install -y android-sdk-platform-tools \
      || echo "NOTE: no adb package installed. Try: sudo apt install google-android-platform-tools-installer  (then re-run ./install.sh --no-apt), or install Android Studio platform-tools and put adb on PATH. See docs/KALI.md."
  fi
else
  echo "ERROR: apt-get not found. Install adb, python3-venv, cmake and a JRE manually, then re-run with --no-apt." >&2
  exit 1
fi

# --- Python virtualenv ------------------------------------------------------
cd "$PROJECT_DIR"
if [ ! -x .venv/bin/python ]; then
  echo "Creating virtualenv in $PROJECT_DIR/.venv ..."
  python3 -m venv .venv
fi
.venv/bin/python -m pip install --upgrade pip
if [ -f requirements.txt ]; then
  .venv/bin/python -m pip install -r requirements.txt
else
  echo "No requirements.txt: DynaHook host tool is stdlib-only, nothing to pip install."
fi

# --- Prebuilt agent/injector binaries (shipped as base64 archive parts) -----
if [ ! -f dist/x86_64/libdynahook.so ] && ls dynahook-binaries.tar.gz.b64.part* >/dev/null 2>&1; then
  echo "Extracting prebuilt agent/injector binaries (dist/)..."
  cat dynahook-binaries.tar.gz.b64.part* | base64 -d | tar -xzf -
fi

# --- Launcher: ~/.local/bin/dynahook ----------------------------------------
mkdir -p "$HOME/.local/bin"
cat > "$HOME/.local/bin/dynahook" <<LAUNCHER
#!/usr/bin/env bash
# DynaHook launcher (installed by $PROJECT_DIR/install.sh)
set -e
PROJECT_DIR="\${DYNAHOOK_HOME:-$PROJECT_DIR}"
cd "\$PROJECT_DIR"
if [ -x .venv/bin/python ]; then
  exec .venv/bin/python -m dynahook "\$@"
else
  echo "WARNING: .venv not found, falling back to system python3. Re-run ./install.sh." >&2
  exec python3 -m dynahook "\$@"
fi
LAUNCHER
chmod +x "$HOME/.local/bin/dynahook"
echo "Installed launcher: $HOME/.local/bin/dynahook"

case ":$PATH:" in
  *":$HOME/.local/bin:"*) ;;
  *) echo "NOTE: ~/.local/bin is not on your PATH. Add this to ~/.bashrc (or ~/.zshrc) and open a new terminal:"
     echo '  export PATH="$HOME/.local/bin:$PATH"' ;;
esac

cat <<EOF

DynaHook installed. Run it like any other Kali tool:

  dynahook doctor
  dynahook run --apk app.apk --findings static.json

Next: set up the Android 11 / API 30 x86_64 emulator -- see docs/KALI.md
(KVM check, google_apis system image, adb root / userdebug note).
Uninstall: see the header of install.sh (rm ~/.local/bin/dynahook + delete this clone).
EOF
