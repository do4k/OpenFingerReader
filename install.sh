#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# OpenFingerReader installer for Kubuntu / Ubuntu x86-64.
#
#   git clone https://github.com/do4k/OpenFingerReader
#   cd OpenFingerReader
#   ./install.sh
#
# or, from anywhere:
#
#   curl -fsSL https://raw.githubusercontent.com/do4k/OpenFingerReader/main/install.sh | bash
#
# The script builds the Rust driver and installs:
#   * /usr/local/bin/ofr
#   * an fprintd-compatible D-Bus service (ofrd)
#   * the sensor firmware (extracted from FocalTech's package, checksummed)
#   * a udev rule and the PAM profile for fingerprint login
#
# It deliberately avoids libfprint development packages: the old C driver
# needed libcairo2-dev/libglib2.0-dev/libgusb-dev, which are exactly what
# breaks `apt` on some Ubuntu releases. This driver has no C dependencies.

set -Eeuo pipefail

REPO_URL="${OFR_REPO_URL:-https://github.com/do4k/OpenFingerReader.git}"
BRANCH="${OFR_BRANCH:-main}"
DBUS_SERVICE="/usr/share/dbus-1/system-services/net.reactivated.Fprint.service"
UDEV_RULE="/etc/udev/rules.d/60-openfingerprint.rules"
UNIT="/etc/systemd/system/ofrd.service"
DBUS_POLICY="/usr/share/dbus-1/system.d/net.reactivated.Fprint.openfingerprint.conf"

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    BOLD=$'\033[1m'; DIM=$'\033[2m'; RED=$'\033[31m'
    GREEN=$'\033[32m'; YELLOW=$'\033[33m'; BLUE=$'\033[34m'; RESET=$'\033[0m'
else
    BOLD=""; DIM=""; RED=""; GREEN=""; YELLOW=""; BLUE=""; RESET=""
fi

STEP=0
say()  { STEP=$((STEP + 1)); printf '\n%s==> %s%s %s\n' "$BOLD" "$STEP. " "$*" "$RESET"; }
ok()   { printf '  %s✓%s %s\n' "$GREEN" "$RESET" "$*"; }
warn() { printf '  %s!%s %s\n' "$YELLOW" "$RESET" "$*" >&2; }
die()  { printf '\n  %s✗ %s%s\n\n' "$RED" "$*" "$RESET" >&2; exit 1; }
info() { printf '  %s•%s %s\n' "$BLUE" "$RESET" "$*"; }
debug(){ [ "${DEBUG:-0}" = 1 ] && printf '  %s+ %s%s\n' "$DIM" "$*" "$RESET" >&2 || true; }

trap 'printf "\n"; die "interrupted"' INT TERM

NO_ENROLL=0
FORCE_ENROLL=0
ASSUME_YES=0
NO_DEPS=0
UNINSTALL=0
PURGE=0
DEBUG=0

usage() {
    cat <<EOF
OpenFingerReader installer

Usage: ./install.sh [options]

Options:
  --enroll            Enroll the right index finger after installing
  --no-enroll         Skip the enrollment prompt
  --yes               Answer yes to prompts
  --no-deps           Do not install system packages
  --uninstall         Remove OpenFingerReader (keeps templates and firmware)
  --purge             With --uninstall, also remove templates and firmware
  --debug             Show commands as they run
  -h, --help          Show this help

Environment:
  OFR_REPO_URL        Git repository used when running from a pipe
  OFR_BRANCH          Branch to clone (default: main)
  OFR_SOURCE_DIR      Use an existing checkout instead of cloning
  NO_COLOR            Disable colours
EOF
}

for arg in "$@"; do
    case "$arg" in
        --enroll)     FORCE_ENROLL=1 ;;
        --no-enroll)  NO_ENROLL=1 ;;
        --yes|-y)     ASSUME_YES=1 ;;
        --no-deps)    NO_DEPS=1 ;;
        --uninstall)  UNINSTALL=1 ;;
        --purge)      PURGE=1 ;;
        --debug)      DEBUG=1 ;;
        -h|--help)    usage; exit 0 ;;
        *)            die "unknown option: $arg (try --help)" ;;
    esac
done

if [ "$DEBUG" = 1 ]; then set -x; fi

if [ "$(id -u)" -eq 0 ]; then
    die "run this script as your normal user, not as root or with sudo; it asks for sudo only when needed"
fi

if [ "$(uname -m)" != "x86_64" ]; then
    die "this build targets x86-64 (detected $(uname -m))"
fi

have() { command -v "$1" >/dev/null 2>&1; }
SUDO=""
if [ "$(id -u)" -ne 0 ]; then SUDO="sudo"; fi
run_root() { $SUDO "$@"; }

ask() {
    local prompt="$1" default="${2:-y}" answer=""
    if [ "${ASSUME_YES}" = 1 ]; then return 0; fi
    if [ ! -r /dev/tty ]; then
        [ "$default" = y ]
        return
    fi
    local hint="y/N"
    if [ "$default" = y ]; then hint="Y/n"; fi
    read -r -p "  ${BOLD}${prompt}${RESET} [${hint}] " answer </dev/tty || answer=""
    answer="${answer:-$default}"
    [[ "$answer" =~ ^[Yy] ]]
}

# --------------------------------------------------------------------------
# Locate the source tree (works both from a checkout and from curl | bash)
# --------------------------------------------------------------------------
SRC=""
if [ -n "${OFR_SOURCE_DIR:-}" ] && [ -f "${OFR_SOURCE_DIR}/Cargo.toml" ]; then
    SRC="$(cd "${OFR_SOURCE_DIR}" && pwd)"
else
    SELF="${BASH_SOURCE[0]:-}"
    if [ -n "$SELF" ] && [ -f "$SELF" ]; then
        CANDIDATE="$(cd "$(dirname "$SELF")" && pwd)"
        if [ -f "$CANDIDATE/Cargo.toml" ]; then SRC="$CANDIDATE"; fi
    fi
fi

CLONE_DIR=""
if [ -z "$SRC" ]; then
    if ! have git; then
        say "Installing git (needed to fetch the source)"
        if have apt-get; then
            run_root apt-get install -y --no-install-recommends git ca-certificates curl
        fi
    fi
    have git || die "git is required to fetch the source (install it and retry)"
    CLONE_DIR="$(mktemp -d)"
    trap 'rm -rf "$CLONE_DIR"' EXIT
    say "Fetching OpenFingerReader"
    git clone --depth 1 --branch "$BRANCH" "$REPO_URL" "$CLONE_DIR/src" \
        || die "could not clone $REPO_URL (set OFR_REPO_URL or use a local checkout)"
    SRC="$CLONE_DIR/src"
    ok "Source in $SRC"
fi
cd "$SRC"

# --------------------------------------------------------------------------
# Uninstall
# --------------------------------------------------------------------------
if [ "$UNINSTALL" = 1 ]; then
    say "Stopping and removing OpenFingerReader"
    run_root systemctl disable --now ofrd.service >/dev/null 2>&1 || true
    run_root rm -f "$UNIT" /usr/local/bin/ofr
    run_root systemctl daemon-reload || true

    if [ -f "$DBUS_SERVICE" ] && grep -q '/usr/local/bin/ofr' "$DBUS_SERVICE" 2>/dev/null; then
        run_root rm -f "$DBUS_SERVICE"
    fi
    if run_root dpkg-divert --list "$DBUS_SERVICE" 2>/dev/null | grep -q openfingerprint; then
        run_root dpkg-divert --package openfingerprint --rename --remove "$DBUS_SERVICE" >/dev/null || true
        ok "Restored fprintd's D-Bus service file"
    fi

    run_root rm -f "$UDEV_RULE" "$DBUS_POLICY"
    run_root systemctl reload dbus.service >/dev/null 2>&1 || true
    run_root udevadm control --reload-rules >/dev/null 2>&1 || true
    ok "Removed udev rule and D-Bus policy"

    run_root systemctl unmask fprintd.service >/dev/null 2>&1 || true
    if have pam-auth-update; then
        run_root env DEBIAN_FRONTEND=noninteractive pam-auth-update --disable fprintd >/dev/null 2>&1 || true
        ok "Disabled the fprintd PAM profile"
    fi

    if [ "$PURGE" = 1 ]; then
        run_root rm -rf /var/lib/openfingerprint
        run_root rm -f /usr/lib/firmware/focaltech/ft9338_93a9.bin \
                      /usr/lib/firmware/focaltech/ft9348_93a9.bin \
                      /usr/local/lib/firmware/focaltech/ft9338_93a9.bin \
                      /usr/local/lib/firmware/focaltech/ft9348_93a9.bin
        ok "Removed templates and firmware"
    else
        info "Templates kept in /var/lib/openfingerprint (use --purge to remove)"
    fi

    say "Done"
    info "The system fprintd service is unmasked; it will start again if a client asks."
    exit 0
fi

# --------------------------------------------------------------------------
# OS / dependency checks
# --------------------------------------------------------------------------
say "Checking the system"
if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    case " ${ID:-} ${ID_LIKE:-} " in
        *ubuntu*|*debian*) ok "Detected ${PRETTY_NAME:-Debian-family system}" ;;
        *) warn "Detected ${PRETTY_NAME:-an unknown distribution}; Kubuntu/Ubuntu is the supported target" ;;
    esac
else
    warn "cannot read /etc/os-release; continuing anyway"
fi
have systemctl || die "systemd is required"
have apt-get  || die "this installer supports Debian/Ubuntu (apt-get) only"
ok "x86_64, systemd and apt are available"

if [ "$NO_DEPS" = 0 ]; then
    PACKAGES=()
    for pkg in ca-certificates curl git build-essential libpam-fprintd usbutils; do
        if ! dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep -q "install ok installed"; then
            PACKAGES+=("$pkg")
        fi
    done

    if [ "${#PACKAGES[@]}" -gt 0 ]; then
        say "Installing system packages"
        info "${PACKAGES[*]}"
        run_root apt-get update -qq || warn "apt-get update failed; trying the existing package lists"
        if ! run_root apt-get install -y --no-install-recommends "${PACKAGES[@]}"; then
            die "apt could not install the packages above.
This project does not need libcairo2-dev, libglib2.0-dev or libgusb-dev,
so the old libfprint build conflict is not involved. If apt itself is in a
broken state, run 'sudo apt --fix-broken install' and retry."
        fi
        ok "System packages installed"
    else
        ok "System packages already present"
    fi
else
    warn "Skipping system package installation (--no-deps)"
fi
have curl || die "curl is required (install it with: sudo apt install curl)"

# --------------------------------------------------------------------------
# Rust toolchain
# --------------------------------------------------------------------------
rust_ok() {
    have cargo || return 1
    local v major minor
    v="$(cargo --version 2>/dev/null | awk '{print $2}')"
    major="${v%%.*}"
    minor="${v#*.}"; minor="${minor%%.*}"
    [[ "$major" =~ ^[0-9]+$ && "$minor" =~ ^[0-9]+$ ]] || return 1
    (( major > 1 || (major == 1 && minor >= 85) ))
}

if rust_ok; then
    ok "Rust $(cargo --version | awk '{print $2}')"
else
    say "Installing the Rust toolchain"
    if have rustup; then
        rustup toolchain install stable --profile minimal
    else
        curl --proto '=https' --tlsv1.2 -fsSL https://sh.rustup.rs \
            | sh -s -- -y --profile minimal --default-toolchain stable
    fi
    # shellcheck disable=SC1091
    if [ -f "$HOME/.cargo/env" ]; then . "$HOME/.cargo/env"; fi
    rust_ok || die "the Rust toolchain is still unavailable; open a new shell and retry"
    ok "Rust $(cargo --version | awk '{print $2}') installed"
fi

# --------------------------------------------------------------------------
# Build
# --------------------------------------------------------------------------
say "Building OpenFingerReader (release)"
if [ -f Cargo.lock ]; then
    cargo build --release --locked
else
    cargo build --release
fi
BIN="$SRC/target/release/ofr"
[ -x "$BIN" ] || die "build finished but $BIN is missing"
ok "Built $BIN"

# --------------------------------------------------------------------------
# Install binaries, units, udev rule
# --------------------------------------------------------------------------
say "Installing OpenFingerReader"
run_root install -Dm755 "$BIN" /usr/local/bin/ofr
run_root install -Dm644 packaging/ofrd.service "$UNIT"
run_root install -Dm644 packaging/60-openfingerprint.rules "$UDEV_RULE"
run_root install -Dm644 packaging/net.reactivated.Fprint.conf "$DBUS_POLICY"
run_root systemctl reload dbus.service >/dev/null 2>&1 || true
run_root udevadm control --reload-rules
run_root udevadm trigger --subsystem-match=usb --attr-match=idVendor=2808 >/dev/null 2>&1 || true
ok "Installed /usr/local/bin/ofr, ofrd.service and the udev rule"

# The distribution's fprintd is replaced by our service. It does not know the
# FT9201 anyway, and keeping it masked prevents two daemons fighting for the
# same D-Bus name.
run_root systemctl disable --now fprintd.service >/dev/null 2>&1 || true
run_root systemctl mask fprintd.service >/dev/null 2>&1 || true
ok "Disabled the distribution fprintd service"

if [ -f "$DBUS_SERVICE" ] && ! run_root dpkg-divert --list "$DBUS_SERVICE" 2>/dev/null | grep -q openfingerprint; then
    run_root dpkg-divert --package openfingerprint --rename --add "$DBUS_SERVICE" >/dev/null
fi
run_root install -Dm644 packaging/net.reactivated.Fprint.service "$DBUS_SERVICE"
ok "Installed the net.reactivated.Fprint D-Bus service"

run_root systemctl daemon-reload
run_root systemctl enable --now ofrd.service >/dev/null
# On reinstall, make sure the running daemon uses the freshly built binary.
run_root systemctl restart ofrd.service >/dev/null 2>&1 || true
sleep 1
if ! systemctl is-active --quiet ofrd.service; then
    run_root journalctl -u ofrd.service -n 30 --no-pager || true
    die "ofrd did not start; see the journal above"
fi
ok "ofrd is running"

# --------------------------------------------------------------------------
# Firmware (proprietary, extracted + checksummed locally)
# --------------------------------------------------------------------------
say "Preparing the sensor firmware"
if run_root /usr/local/bin/ofr firmware status >/dev/null 2>&1; then
    ok "Firmware already installed and valid"
else
    info "Extracting the FT9338W/FT9348W firmware from FocalTech's driver package"
    run_root /usr/local/bin/ofr firmware extract-vendor --install
    ok "Firmware installed"
fi

# --------------------------------------------------------------------------
# PAM / login integration
# --------------------------------------------------------------------------
say "Enabling fingerprint authentication in PAM"
if have pam-auth-update; then
    if run_root env DEBIAN_FRONTEND=noninteractive pam-auth-update --enable fprintd >/dev/null 2>&1; then
        ok "fprintd PAM profile enabled (login, lock screen, sudo)"
    else
        warn "could not enable the PAM profile automatically"
        info "Run: sudo pam-auth-update --enable fprintd"
    fi

    # The default pam_fprintd timeout in Ubuntu is 10 s. The FT9348W firmware
    # takes a few seconds to boot and arm the scan engine, so give PAM more
    # time and allow retries. Keep the generated profile in sync as well.
    if [ -f /usr/share/pam-configs/fprintd ]; then
        run_root sed -i 's/max-tries=1 timeout=10/max-tries=3 timeout=30/g' /usr/share/pam-configs/fprintd || true
    fi
    if [ -f /etc/pam.d/common-auth ]; then
        run_root sed -i -E 's/(pam_fprintd\.so).*/\1 max-tries=3 timeout=30/' /etc/pam.d/common-auth || true
        ok "pam_fprintd timeout raised to 30 s (3 tries)"
    fi
else
    warn "pam-auth-update not found; enable pam_fprintd in /etc/pam.d manually"
fi

# --------------------------------------------------------------------------
# Check and offer enrollment
# --------------------------------------------------------------------------
say "Checking the reader"
if /usr/local/bin/ofr devices --check >/dev/null 2>&1; then
    ok "The daemon sees the fingerprint reader"
else
    warn "the daemon does not see the reader yet"
    info "Check the USB connection and run: ofr doctor --verbose"
fi

DO_ENROLL=1
if [ "$NO_ENROLL" = 1 ] && [ "$FORCE_ENROLL" = 0 ]; then DO_ENROLL=0; fi
if [ "$FORCE_ENROLL" = 0 ] && [ "$DO_ENROLL" = 1 ]; then
    ask "Enroll your right index finger now?" y || DO_ENROLL=0
fi
if [ "$DO_ENROLL" = 1 ] && [ ! -r /dev/tty ]; then
    warn "no terminal available for enrollment"
    info "Run later with: ofr enroll --finger right-index-finger"
    DO_ENROLL=0
fi

if [ "$DO_ENROLL" = 1 ]; then
    say "Enrolling your right index finger"
    info "Touch the reader 10 times and lift your finger after each capture."
    info "Vary the position a little between touches (centre, tip, sides)."
    if /usr/local/bin/ofr enroll --finger right-index-finger </dev/tty; then
        if ask "Test the fingerprint now?" y; then
            /usr/local/bin/ofr verify </dev/tty || warn "verification did not match; touch again and retry"
        fi
    else
        warn "Enrollment did not finish. You can retry with: ofr enroll"
        info "Logs: sudo journalctl -u ofrd -f"
    fi
else
    info "Enroll later with: ofr enroll --finger right-index-finger"
fi

say "Installation complete"
cat <<EOF

  ${GREEN}${BOLD}OpenFingerReader is installed.${RESET}

  Your fingerprint now works anywhere PAM is used:
    • login and the KDE lock screen
    • sudo / su
    • polkit prompts

  Your password still works as a fallback. If the fingerprint reader is not
  touched for a few seconds, the password prompt appears.

  Useful commands:
    ofr doctor                 check everything
    ofr enroll -f left-thumb   enroll another finger
    ofr list                   list enrolled fingerprints
    ofr verify                 test verification
    ofr capture                capture a debug PNG
    sudo journalctl -u ofrd -f   # daemon log

  Templates: /var/lib/openfingerprint (root only)
  Firmware:  /usr/lib/firmware/focaltech/ft9338_93a9.bin and ft9348_93a9.bin
  Uninstall: ./install.sh --uninstall

  Note: logging in with a fingerprint does not unlock the GNOME/KDE keyring,
  because the keyring needs your password. This is a PAM limitation.

  While installed, ofrd replaces the distribution fprintd and exposes only the
  FT9201. If you use another fingerprint reader, uninstall OpenFingerReader
  first (./install.sh --uninstall).

EOF
