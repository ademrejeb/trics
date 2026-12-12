#!/usr/bin/env sh
# Install the build/runtime dependencies TRICS needs on Linux or macOS.
#
# Default: Rust toolchain + native C build tools (SQLite is bundled).
# Optional: Git and Docker. Nothing is installed unless needed; Docker is
# opt-in because it changes the host daemon/group configuration.
set -eu

WITH_DOCKER=0
WITH_GIT=0
ASSUME_YES="${TRICS_ASSUME_YES:-0}"
DRY_RUN=0

usage() {
  cat <<'USAGE'
Usage: scripts/install-deps.sh [options]

Options:
  --with-docker     install Docker Engine/Desktop through the OS package manager
  --with-git        install Git if it is missing
  --yes             do not ask for confirmation before package installation
  --dry-run         print actions without changing the machine
  --help            show this help

Environment:
  TRICS_ASSUME_YES=1   same as --yes
  SUDO="sudo"          privilege command (empty when already root)
USAGE
}

for arg in "$@"; do
  case "$arg" in
    --with-docker) WITH_DOCKER=1 ;;
    --with-git) WITH_GIT=1 ;;
    --yes) ASSUME_YES=1 ;;
    --dry-run) DRY_RUN=1 ;;
    --help|-h) usage; exit 0 ;;
    *) echo "error: unknown option: $arg" >&2; usage >&2; exit 2 ;;
  esac
done

run() {
  if [ "$DRY_RUN" = "1" ]; then
    printf 'DRY-RUN: %s\n' "$*"
    return 0
  fi
  "$@"
}

confirm() {
  if [ "$ASSUME_YES" = "1" ]; then return 0; fi
  printf '%s [y/N] ' "$1"
  read -r answer
  case "$answer" in y|Y|yes|YES) return 0 ;; *) return 1 ;; esac
}

OS=$(uname -s 2>/dev/null || echo unknown)
if [ "$OS" = "Darwin" ]; then
  if ! xcode-select -p >/dev/null 2>&1; then
    echo "Xcode Command Line Tools are required. Run: xcode-select --install" >&2
    exit 1
  fi
  if [ "$WITH_GIT" = "1" ] && ! command -v git >/dev/null 2>&1; then
    if command -v brew >/dev/null 2>&1; then
      confirm "Install Git with Homebrew?" && run brew install git
    else
      echo "Install Git: https://git-scm.com/download/mac (or install Homebrew)." >&2
    fi
  fi
  if [ "$WITH_DOCKER" = "1" ]; then
    if command -v brew >/dev/null 2>&1; then
      confirm "Install Docker Desktop with Homebrew Cask?" && run brew install --cask docker
      echo "Open Docker Desktop once to finish installation."
    else
      echo "Install Docker Desktop: https://docs.docker.com/desktop/install/mac-install/" >&2
    fi
  fi
elif [ "$OS" = "Linux" ]; then
  SUDO="${SUDO:-sudo}"
  if [ "$(id -u)" = "0" ]; then SUDO=""; fi
  install_base() {
    if command -v apt-get >/dev/null 2>&1; then
      run $SUDO apt-get update
      run $SUDO apt-get install -y --no-install-recommends ca-certificates curl build-essential pkg-config
    elif command -v dnf >/dev/null 2>&1; then
      run $SUDO dnf install -y ca-certificates curl gcc gcc-c++ make pkgconf-pkg-config
    elif command -v yum >/dev/null 2>&1; then
      run $SUDO yum install -y ca-certificates curl gcc gcc-c++ make pkgconfig
    elif command -v pacman >/dev/null 2>&1; then
      run $SUDO pacman -Sy --needed --noconfirm base-devel ca-certificates curl pkgconf
    elif command -v zypper >/dev/null 2>&1; then
      run $SUDO zypper --non-interactive install ca-certificates curl gcc gcc-c++ make pkg-config
    elif command -v apk >/dev/null 2>&1; then
      run $SUDO apk add --no-cache ca-certificates curl build-base pkgconf
    else
      echo "No supported package manager found. Install a C toolchain, curl, ca-certificates and pkg-config, then rerun." >&2
      exit 1
    fi
  }
  if [ "$WITH_GIT" = "1" ] && ! command -v git >/dev/null 2>&1; then
    if command -v apt-get >/dev/null 2>&1; then run $SUDO apt-get install -y git
    elif command -v dnf >/dev/null 2>&1; then run $SUDO dnf install -y git
    elif command -v pacman >/dev/null 2>&1; then run $SUDO pacman -S --needed --noconfirm git
    elif command -v zypper >/dev/null 2>&1; then run $SUDO zypper --non-interactive install git
    elif command -v apk >/dev/null 2>&1; then run $SUDO apk add --no-cache git
    fi
  fi
  if ! command -v cc >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1; then
    confirm "Install native build tools and curl with the system package manager?" && install_base
  fi
  if [ "$WITH_DOCKER" = "1" ]; then
    confirm "Install Docker Engine and add the current user to the docker group?" || true
    if command -v apt-get >/dev/null 2>&1; then run $SUDO apt-get install -y docker.io
    elif command -v dnf >/dev/null 2>&1; then run $SUDO dnf install -y docker
    elif command -v pacman >/dev/null 2>&1; then run $SUDO pacman -S --needed --noconfirm docker
    elif command -v zypper >/dev/null 2>&1; then run $SUDO zypper --non-interactive install docker
    elif command -v apk >/dev/null 2>&1; then run $SUDO apk add --no-cache docker
    fi
    run $SUDO systemctl enable --now docker 2>/dev/null || true
    if [ -n "$(id -un 2>/dev/null || true)" ]; then
      run $SUDO usermod -aG docker "$(id -un)" 2>/dev/null || true
      echo "Log out and back in (or run 'newgrp docker') so Lens can use the socket without sudo."
    fi
  fi
else
  echo "Unsupported OS: $OS. Use scripts/install.ps1 on Windows." >&2
  exit 1
fi

if ! command -v cargo >/dev/null 2>&1; then
  if ! command -v curl >/dev/null 2>&1; then
    echo "curl is required to install Rust. Install curl first." >&2
    exit 1
  fi
  confirm "Rust is missing. Install rustup with the stable toolchain?" || {
    echo "Install Rust manually: https://rustup.rs" >&2
    exit 1
  }
  if [ "$DRY_RUN" = "1" ]; then
    echo "DRY-RUN: curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable"
  else
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable
    # shellcheck disable=SC1090
    HOME_DIR="${HOME:-${USERPROFILE:-}}"
    [ -n "$HOME_DIR" ] && . "$HOME_DIR/.cargo/env"
  fi
fi

if command -v cargo >/dev/null 2>&1; then
  echo "Rust: $(cargo --version)"
else
  echo "Rust installation did not make cargo available in this shell. Open a new terminal or source \$HOME/.cargo/env." >&2
  exit 1
fi
if command -v cc >/dev/null 2>&1; then echo "C toolchain: $(cc --version 2>/dev/null | head -1)"; fi
echo "Dependency check complete."
