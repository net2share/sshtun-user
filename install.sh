#!/bin/bash
set -e

REPO="net2share/sshtun-user"
INSTALL_DIR="/usr/local/bin"
BINARY_NAME="sshtun-user"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

error() {
    echo -e "${RED}Error: $1${NC}" >&2
    exit 1
}

success() {
    echo -e "${GREEN}$1${NC}"
}

warn() {
    echo -e "${YELLOW}$1${NC}"
}

# Check if running as root
if [ "$EUID" -ne 0 ]; then
    error "Please run as root (sudo)"
fi

# Detect OS
OS=$(uname -s | tr '[:upper:]' '[:lower:]')
if [ "$OS" != "linux" ]; then
    error "Unsupported OS: $OS. Only Linux is supported."
fi

# Detect architecture
ARCH=$(uname -m)
case "$ARCH" in
    x86_64)
        ARCH="amd64"
        ;;
    aarch64|arm64)
        ARCH="arm64"
        ;;
    armv7l|armv7)
        ARCH="armv7"
        ;;
    i386|i686)
        ARCH="386"
        ;;
    *)
        error "Unsupported architecture: $ARCH"
        ;;
esac

echo "Detected: ${OS}/${ARCH}"

# Get latest release
echo "Fetching latest release..."
LATEST_RELEASE=$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" | grep '"tag_name"' | sed -E 's/.*"([^"]+)".*/\1/')

if [ -z "$LATEST_RELEASE" ]; then
    error "Failed to fetch latest release"
fi

echo "Latest version: ${LATEST_RELEASE}"

# Download binary
DOWNLOAD_URL="https://github.com/${REPO}/releases/download/${LATEST_RELEASE}/${BINARY_NAME}-${OS}-${ARCH}"
echo "Downloading from: ${DOWNLOAD_URL}"

TMP_FILE=$(mktemp)
trap 'rm -f "$TMP_FILE"' EXIT
if ! curl -fsSL "$DOWNLOAD_URL" -o "$TMP_FILE"; then
    error "Failed to download binary"
fi

# Verify download
ASSET="${DOWNLOAD_URL##*/}"
EXPECTED=$(curl -fsSL "${DOWNLOAD_URL%/*}/SHA256SUMS" | awk -v f="$ASSET" '$2 == f || $2 == "*" f { print $1 }') || true
if [ -z "$EXPECTED" ]; then
    error "Could not get the checksum of ${ASSET}"
fi
if [ "$(sha256sum "$TMP_FILE" | cut -d' ' -f1)" != "$EXPECTED" ]; then
    error "Checksum of ${ASSET} does not match"
fi

# Install
mkdir -p "$INSTALL_DIR"
mv "$TMP_FILE" "${INSTALL_DIR}/${BINARY_NAME}"
chmod +x "${INSTALL_DIR}/${BINARY_NAME}"

success "Successfully installed ${BINARY_NAME} ${LATEST_RELEASE} to ${INSTALL_DIR}/${BINARY_NAME}"

# An upgrade brings an already configured server up to the new version.
if [ -f /etc/ssh/sshd_config.d/99-tunnel-base.conf ] &&
    "${INSTALL_DIR}/${BINARY_NAME}" configure --help 2>/dev/null | grep -q -- '--refresh'; then
    "${INSTALL_DIR}/${BINARY_NAME}" configure --refresh || warn "Could not bring the existing configuration up to date"
fi

echo ""
echo "Usage:"
echo "  sudo ${BINARY_NAME}                         # Interactive menu"
echo "  sudo ${BINARY_NAME} configure               # SSHD hardening"
echo "  sudo ${BINARY_NAME} --help                  # Show help"
