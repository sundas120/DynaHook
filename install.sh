#!/usr/bin/env bash
# DynaHook installer for Kali Linux (also works on Debian/Ubuntu).
# Idempotent and non-destructive: safe to re-run. It never deletes your
# clone, sessions, or apt packages.
#
#   ./install.sh                    install deps + .venv + `dynahook` launcher
#   ./install.sh --no-apt           skip apt (deps already installed / testing)
#   ./install.sh --with-emulator    ALSO set up the Android 11 emulator:
#                                   cmdline-tools -> ~/Android/Sdk, licenses,
#                                   platform-tools + emulator +
#                                   system-images;android-30;google_apis;x86_64,
#                                   AVD Pixel_5_API30 (pixel_5). ~1 GB download.
#                                   Then one command boots it + the console:
#                                     dynahook emulator --apk app.apk
#
# Without --with-emulator this installs the host tool only; you still need
# an Android 11 / API 30 x86_64 emulator (google_apis, userdebug-style
# image so `adb root` works) for dynamic runs -- see docs/KALI.md.
# Check your setup any time with:
#   dynahook doctor
#   dynahook emulator --doctor
#
# Uninstall (manual, nothing is removed for you):
#   rm -f ~/.local/bin/dynahook
#   rm -rf /path/to/DynaHook     # the clone, including .venv and sessions
#   # apt packages (adb, cmake, ...) are left installed on purpose.
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SKIP_APT=0
WITH_EMULATOR=0
for arg in "$@"; do
  case "$arg" in
    --no-apt) SKIP_APT=1 ;;
    --with-emulator) WITH_EMULATOR=1 ;;
    -h|--help) awk 'NR==1{next} /^#/{sub(/^# ?/,""); print; next} {exit}' "${BASH_SOURCE[0]}"; exit 0 ;;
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
  echo "No requirements.txt: host tool is stdlib-only. Installing Pillow (optional, shrinks streamed screen frames to JPEG)..."
  .venv/bin/python -m pip install pillow || echo "NOTE: Pillow install failed; screen stream will use full-size PNG fallback."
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

# --- Optional: Android 11 emulator (--with-emulator) ------------------------
# Idempotent: re-running skips the cmdline-tools download, sdkmanager skips
# installed packages, and an existing AVD is left alone.
if [ "$WITH_EMULATOR" = "1" ]; then
  SDK_ROOT="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-$HOME/Android/Sdk}}"
  CMDLINE_TOOLS_URL="https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip"
  SYSTEM_IMAGE="system-images;android-30;google_apis;x86_64"
  AVD_NAME="Pixel_5_API30"
  SDKMANAGER="$SDK_ROOT/cmdline-tools/latest/bin/sdkmanager"
  AVD_MANAGER="$SDK_ROOT/cmdline-tools/latest/bin/avdmanager"
  echo
  echo "Setting up Android 11 emulator in $SDK_ROOT (AVD $AVD_NAME)..."
  if ! command -v java >/dev/null 2>&1; then
    echo "ERROR: java not found; sdkmanager needs JDK 17+. Install it (sudo apt install default-jre-headless) and re-run ./install.sh --with-emulator." >&2
    exit 1
  fi
  if [ ! -x "$SDKMANAGER" ]; then
    if ! command -v unzip >/dev/null 2>&1; then
      echo "ERROR: unzip not found (sudo apt install unzip), then re-run ./install.sh --with-emulator." >&2
      exit 1
    fi
    echo "Downloading Android cmdline-tools..."
    TMP_ZIP="$(mktemp /tmp/commandlinetools.XXXXXX.zip)"
    TMP_DIR="$(mktemp -d /tmp/commandlinetools.XXXXXX)"
    if command -v curl >/dev/null 2>&1; then
      curl -fL "$CMDLINE_TOOLS_URL" -o "$TMP_ZIP"
    elif command -v wget >/dev/null 2>&1; then
      wget -O "$TMP_ZIP" "$CMDLINE_TOOLS_URL"
    else
      echo "ERROR: need curl or wget to download cmdline-tools (sudo apt install curl), then re-run." >&2
      rm -f "$TMP_ZIP"; rm -rf "$TMP_DIR"; exit 1
    fi
    unzip -q -o "$TMP_ZIP" -d "$TMP_DIR"
    mkdir -p "$SDK_ROOT/cmdline-tools/latest"
    cp -a "$TMP_DIR/cmdline-tools/." "$SDK_ROOT/cmdline-tools/latest/"
    rm -f "$TMP_ZIP"; rm -rf "$TMP_DIR"
  else
    echo "cmdline-tools already present: $SDKMANAGER"
  fi
  export ANDROID_SDK_ROOT="$SDK_ROOT" ANDROID_HOME="$SDK_ROOT"
  echo "Accepting SDK licenses..."
  yes | "$SDKMANAGER" --sdk_root="$SDK_ROOT" --licenses >/dev/null 2>&1 || true
  echo "Installing platform-tools, emulator and $SYSTEM_IMAGE (first run ~1 GB)..."
  "$SDKMANAGER" --sdk_root="$SDK_ROOT" "platform-tools" "emulator" "$SYSTEM_IMAGE"
  AVD_HOME="${ANDROID_AVD_HOME:-$HOME/.android/avd}"
  if [ -f "$AVD_HOME/$AVD_NAME.ini" ] \
     || "$SDK_ROOT/emulator/emulator" -list-avds 2>/dev/null | grep -qx "$AVD_NAME"; then
    echo "AVD $AVD_NAME already exists; leaving it as is."
  else
    echo "Creating AVD $AVD_NAME (pixel_5, Android 11/API 30)..."
    echo no | "$AVD_MANAGER" create avd -n "$AVD_NAME" -k "$SYSTEM_IMAGE" -d pixel_5 --force
  fi
  # Emulator resources: user khud choose kare RAM/cores (minimum 2 GB / 1,
  # recommended 3 GB / 2, max user ki marzi host reserve tak).
  # Host RAM/cores dikha kar poochta hai; choice ~/.dynahook/config.json
  # mein save hoti hai aur AVD config.ini (hw.ramSize/hw.cpu.ncore) set
  # ho jata hai. Non-interactive install par defaults (3 GB / 2 cores recommended).
  echo
  echo "Emulator resources setup (minimum: 2 GB RAM, 1 processor/core; recommended: 3 GB, 2 cores; max: tumhari marzi)"
  echo "Note: 2 GB / 1 core par emulator slow chalega."
  echo "VMware note: Kali VM ko kam az kam 4 GB RAM + 2 processors do (recommended 8 GB + 4) taake"
  echo "emulator ko uski RAM/cores mil sakein (VM Settings, VM band karke)."
  if [ -t 0 ] && [ -t 1 ]; then
    "$PROJECT_DIR/.venv/bin/python" -c \
      "from dynahook.emulator import resolve_resources, apply_avd_config; r = resolve_resources(setup=True); apply_avd_config(r['ram_mb'], r['cores'])" \
      || echo "NOTE: resources setup skip ho gaya; pehli dafa dynahook emulator chalane par poocha jayega."
  else
    "$PROJECT_DIR/.venv/bin/python" -c \
      "from dynahook.emulator import resolve_resources, apply_avd_config; r = resolve_resources(interactive=False); apply_avd_config(r['ram_mb'], r['cores']); print('Emulator resources (default): RAM', r['ram_mb'], 'MB, cores', r['cores'], '- badalna ho to: dynahook emulator --setup')" \
      || echo "NOTE: resources default set nahi huay; dynahook emulator --setup chalao."
  fi
  # KVM group + udev + nested virtualization (VMware Kali)
  if command -v systemd-detect-virt >/dev/null 2>&1; then echo "Virtualization: $(systemd-detect-virt || true)"; fi
  if [ "$(systemd-detect-virt 2>/dev/null || true)" = "vmware" ]; then
    echo "VMware detected: shut down VM > Settings > Processors > check 'Virtualize Intel VT-x/EPT or AMD-V/RVI', Memory >=8GB, restart. See docs/VMWARE_KALI.md"
  fi
  sudo groupadd -f kvm 2>/dev/null || true
  sudo usermod -aG kvm "$USER" 2>/dev/null || true
  echo 'KERNEL=="kvm", GROUP="kvm", MODE="0660"' | sudo tee /etc/udev/rules.d/99-dynahook-kvm.rules >/dev/null 2>&1 || true
  sudo udevadm control --reload-rules 2>/dev/null || true
  sudo modprobe kvm_intel 2>/dev/null || sudo modprobe kvm_amd 2>/dev/null || true
  if [ ! -e /dev/kvm ]; then
    echo "NOTE: /dev/kvm not found (nested virt off?). Software fallback works slow: dynahook emulator --software"
  elif [ ! -w /dev/kvm ]; then
    echo "NOTE: /dev/kvm not writable; log out/in after kvm group add, or: sudo chmod 660 /dev/kvm"
  else
    echo "KVM: /dev/kvm writable. Good."
  fi
  echo "NOTE: dynahook finds the SDK at $SDK_ROOT automatically. For adb/emulator"
  echo "in your own shell too, add to ~/.bashrc (or ~/.zshrc) and open a new terminal:"
  echo "  export ANDROID_SDK_ROOT=\"$SDK_ROOT\""
  echo "  export PATH=\"$SDK_ROOT/platform-tools:$SDK_ROOT/emulator:$SDK_ROOT/cmdline-tools/latest/bin:\$PATH\""
fi

cat <<EOF

DynaHook installed. Run it like any other Kali tool:

  dynahook doctor
  dynahook run --apk app.apk --findings static.json
EOF
if [ "$WITH_EMULATOR" = "1" ]; then
  cat <<EOF

Emulator ready. Boot the Pixel 5 (Android 11) + local console in one command:

  dynahook emulator --doctor          # verify KVM/SDK/AVD setup
  dynahook emulator --apk app.apk     # boot, install, inject, open the console
  # then open http://127.0.0.1:8765 in your browser
EOF
else
  cat <<EOF

Next: set up the Android 11 / API 30 x86_64 emulator -- see docs/KALI.md
(KVM check, google_apis system image, adb root / userdebug note), or let
the installer do it:  ./install.sh --with-emulator
EOF
fi
echo "Uninstall: see the header of install.sh (rm ~/.local/bin/dynahook + delete this clone)."
