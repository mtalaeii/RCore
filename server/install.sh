#!/usr/bin/env bash
# Zero-knowledge clean Linux VPS installer for rcore-server (100% single static binary).
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run as root (e.g. curl -fsSL ... | sudo bash)"
  exit 1
fi

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64)   ASSET="rcore-server-linux-x86_64" ;;
  aarch64|arm64)  ASSET="rcore-server-linux-aarch64" ;;
  *)
    echo "Unsupported architecture: $ARCH"
    exit 1
    ;;
esac

REPO="${RCORE_REPO:-mtalaeii/RCore}"
URL="https://github.com/${REPO}/releases/latest/download/${ASSET}"
TMP_BIN="/tmp/rcore-server.$$"

echo "==> Downloading ${ASSET} from ${URL}..."
curl -fsSL "$URL" -o "$TMP_BIN"
chmod +x "$TMP_BIN"

echo "==> Installing rcore-server systemd service..."
"$TMP_BIN" install "$@"
rm -f "$TMP_BIN"
