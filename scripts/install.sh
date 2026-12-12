#!/usr/bin/env sh
# TRICS installer for Linux and macOS.
#
# Source (default): build this checkout with cargo.
# Release:          download a prebuilt asset from the GitHub release.
# Dependencies:     run scripts/install-deps.sh first, or pass --install-deps.
set -eu

REPO_SLUG="${TRICS_REPO:-ademrejeb/trics}"
HOME_DIR="${HOME:-${USERPROFILE:-}}"
[ -n "$HOME_DIR" ] || { echo "error: HOME/USERPROFILE is not set" >&2; exit 1; }
INSTALL_DIR="${TRICS_INSTALL_DIR:-$HOME_DIR/.local/bin}"
MODE="source"
VERSION=""
INSTALL_DEPS=0
WITH_DOCKER=0
DRY_RUN=0

usage() {
  cat <<'USAGE'
Usage: scripts/install.sh [options]

Options:
  --from-source          build this checkout (default)
  --from-release         download a prebuilt archive from GitHub Releases
  --version VERSION      release version (default: latest release)
  --install-dir DIR      binary destination (default: ~/.local/bin)
  --install-deps         run scripts/install-deps.sh if cargo is missing
  --with-docker          pass --with-docker to the dependency installer
  --dry-run              print actions without writing/installing
  --help                 show this help

Environment:
  TRICS_REPO             owner/repo override (default: ademrejeb/trics)
  TRICS_INSTALL_DIR      install destination
  TRICS_RELEASE_BASE     release download base URL
  TRICS_ASSUME_YES=1     non-interactive dependency installer
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    --from-source) MODE="source" ;;
    --from-release) MODE="release" ;;
    --version)
      [ $# -ge 2 ] || { echo "error: --version needs a value" >&2; exit 2; }
      VERSION="$2"; shift ;;
    --install-dir)
      [ $# -ge 2 ] || { echo "error: --install-dir needs a value" >&2; exit 2; }
      INSTALL_DIR="$2"; shift ;;
    --install-deps) INSTALL_DEPS=1 ;;
    --with-docker) WITH_DOCKER=1 ;;
    --dry-run) DRY_RUN=1 ;;
    --help|-h) usage; exit 0 ;;
    *) echo "error: unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

run() {
  if [ "$DRY_RUN" = "1" ]; then printf 'DRY-RUN: %s\n' "$*"; return 0; fi
  "$@"
}

need() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "error: $1 is required. Install it and retry." >&2
    exit 1
  }
}

OS=$(uname -s 2>/dev/null || echo unknown)
ARCH=$(uname -m 2>/dev/null || echo unknown)
case "$OS" in
  Linux) OS_SLUG="linux" ;;
  Darwin) OS_SLUG="macos" ;;
  *) echo "error: use scripts/install.ps1 on Windows (detected $OS)." >&2; exit 1 ;;
esac
case "$ARCH" in
  x86_64|amd64) ARCH_SLUG="x64" ;;
  arm64|aarch64) ARCH_SLUG="arm64" ;;
  *) echo "error: unsupported architecture: $ARCH" >&2; exit 1 ;;
esac
ASSET="trics-${OS_SLUG}-${ARCH_SLUG}.tar.gz"

download() {
  url=$1; dest=$2
  if command -v curl >/dev/null 2>&1; then
    curl -fL --retry 3 --proto '=https' --tlsv1.2 -o "$dest" "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -O "$dest" "$url"
  else
    echo "error: curl or wget is required to download a release." >&2
    exit 1
  fi
}

latest_version() {
  need curl
  api="https://api.github.com/repos/${REPO_SLUG}/releases/latest"
  tag=$(curl -fsSL "$api" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)
  [ -n "$tag" ] || { echo "error: could not resolve the latest release for $REPO_SLUG." >&2; exit 1; }
  printf '%s\n' "$tag"
}

install_binary() {
  src=$1
  [ -f "$src" ] || { echo "error: binary not found: $src" >&2; exit 1; }
  run mkdir -p "$INSTALL_DIR"
  run install -m 0755 "$src" "$INSTALL_DIR/trics"
  if [ "$DRY_RUN" != "1" ]; then
    "$INSTALL_DIR/trics" --version
  fi
  echo "Installed: $INSTALL_DIR/trics"
  case ":$PATH:" in
    *":$INSTALL_DIR:"*) ;;
    *) echo "Add this directory to PATH:"; echo "  export PATH=\"$INSTALL_DIR:\$PATH\"" ;;
  esac
  echo
  echo "Next: cd into a project, then run: trics init"
  echo "Shell completions: trics completions bash|zsh|fish"
}

install_from_release() {
  need tar
  tag="${VERSION:-$(latest_version)}"
  version="${tag#v}"
  base="${TRICS_RELEASE_BASE:-https://github.com/${REPO_SLUG}/releases/download/v${version}}"
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/trics-install.XXXXXX")
  trap 'rm -rf "$tmp"' EXIT INT TERM
  echo "Downloading ${base}/${ASSET}"
  download "${base}/${ASSET}" "$tmp/$ASSET"
  if download "${base}/SHA256SUMS" "$tmp/SHA256SUMS" 2>/dev/null; then
    expected=$(awk -v asset="$ASSET" '$2 == asset || $2 == "*"asset {print $1}' "$tmp/SHA256SUMS" | head -n 1)
    if [ -n "$expected" ] && command -v sha256sum >/dev/null 2>&1; then
      actual=$(sha256sum "$tmp/$ASSET" | awk '{print $1}')
      [ "$actual" = "$expected" ] || { echo "error: checksum mismatch for $ASSET" >&2; exit 1; }
    elif [ -n "$expected" ] && command -v shasum >/dev/null 2>&1; then
      actual=$(shasum -a 256 "$tmp/$ASSET" | awk '{print $1}')
      [ "$actual" = "$expected" ] || { echo "error: checksum mismatch for $ASSET" >&2; exit 1; }
    fi
  fi
  tar -xzf "$tmp/$ASSET" -C "$tmp"
  binary=$(find "$tmp" -type f -name trics | head -n 1)
  install_binary "$binary"
}

if [ "$MODE" = "release" ]; then
  install_from_release
  exit 0
fi

if ! command -v cargo >/dev/null 2>&1; then
  if [ "$INSTALL_DEPS" = "1" ]; then
    dep_args="--yes"
    [ "$WITH_DOCKER" = "1" ] && dep_args="$dep_args --with-docker"
    [ "$DRY_RUN" = "1" ] && dep_args="$dep_args --dry-run"
    sh "$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)/install-deps.sh" $dep_args
  else
    echo "error: cargo is not installed." >&2
    echo "Run scripts/install-deps.sh first, or use: scripts/install.sh --install-deps" >&2
    exit 1
  fi
fi
# After a child dependency installer, source/refresh the Cargo environment in
# this shell; child exports do not propagate.
if [ -f "$HOME_DIR/.cargo/env" ]; then . "$HOME_DIR/.cargo/env"; fi
PATH="$HOME_DIR/.cargo/bin:$PATH"
export PATH
need cargo
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
echo "Building TRICS (release)..."
run cargo build --release --locked -p trics-cli --manifest-path "$ROOT/Cargo.toml"
install_binary "$ROOT/target/release/trics"
