#!/usr/bin/env sh
# Remove the TRICS binary from the install directory. Data/config are preserved.
set -eu
HOME_DIR="${HOME:-${USERPROFILE:-}}"
INSTALL_DIR="${TRICS_INSTALL_DIR:-$HOME_DIR/.local/bin}"
if [ -f "$INSTALL_DIR/trics" ]; then
  rm -f "$INSTALL_DIR/trics"
  echo "Removed $INSTALL_DIR/trics"
else
  echo "No binary at $INSTALL_DIR/trics"
fi
echo "Project databases and configuration were left untouched."
echo "To erase personal data, remove the platform TRICS data/config/cache directories (or TRICS_HOME)."
