#!/usr/bin/env bash
# Automated Rakos installer for Kali Linux / Debian / Ubuntu / Linux
set -euo pipefail

echo "[*] Checking prerequisites (Go toolchain)..."
if ! command -v go >/dev/null 2>&1; then
    if command -v apt-get >/dev/null 2>&1; then
        echo "[*] Go not found. Installing automatically via apt-get..."
        sudo apt-get update
        sudo apt-get install -y golang-go
    else
        echo "[!] Error: Go is not installed. Install Go (https://go.dev/dl/) and re-run this script."
        exit 1
    fi
fi

# GOTOOLCHAIN=auto automatically fetches the required Go version if the OS package is older,
# and CGO_ENABLED=0 builds a 100% static binary without requiring gcc or libsqlite3-dev.
export GOTOOLCHAIN=auto
export CGO_ENABLED=0

echo "[*] Downloading Go module dependencies (go.mod / go.sum)..."
go mod download

echo "[*] Building standalone static binary (rakos)..."
mkdir -p dist
go build -trimpath -ldflags="-s -w" -o dist/rakos ./cmd/rakos

# Atomic binary installation (install to .rakos.new + mv -f) to prevent ETXTBSY ("Text file busy")
# when upgrading while 'rakos update', 'rakos watch --daemon', or 'rakos mcp' is running.
INSTALL_DIR="/usr/local/bin"
if [ -w "$INSTALL_DIR" ]; then
    install -m 0755 dist/rakos "$INSTALL_DIR/.rakos.new"
    mv -f "$INSTALL_DIR/.rakos.new" "$INSTALL_DIR/rakos"
elif command -v sudo >/dev/null 2>&1; then
    echo "[*] Installing rakos to /usr/local/bin/rakos..."
    sudo install -m 0755 dist/rakos "$INSTALL_DIR/.rakos.new"
    sudo mv -f "$INSTALL_DIR/.rakos.new" "$INSTALL_DIR/rakos"
else
    INSTALL_DIR="$HOME/.local/bin"
    mkdir -p "$INSTALL_DIR"
    install -m 0755 dist/rakos "$INSTALL_DIR/.rakos.new"
    mv -f "$INSTALL_DIR/.rakos.new" "$INSTALL_DIR/rakos"
    echo "[!] Installed to $INSTALL_DIR/rakos (make sure $INSTALL_DIR is in your PATH)."
fi

echo "[+] Binary installation completed!"
if [ -f "man/rakos.1" ] && command -v gzip >/dev/null 2>&1; then
    MAN_DIR="/usr/local/share/man/man1"
    if [ -w "/usr/local/share/man" ]; then
        mkdir -p "$MAN_DIR"
        gzip -c man/rakos.1 > "$MAN_DIR/rakos.1.gz"
    elif command -v sudo >/dev/null 2>&1; then
        sudo mkdir -p "$MAN_DIR"
        gzip -c man/rakos.1 | sudo tee "$MAN_DIR/rakos.1.gz" >/dev/null
        if command -v mandb >/dev/null 2>&1; then
            sudo mandb -q || true
        fi
    fi
    echo "[+] Installed manual page: man rakos"
fi

# Install transparent PNG icons & Kali Menu launcher (.desktop) on Linux desktop environments
if [ -f "integrations/kali/rakos-256.png" ] && [ -f "integrations/kali/rakos.desktop" ] && [ -d "/usr/share/applications" ]; then
    if command -v sudo >/dev/null 2>&1; then
        sudo mkdir -p /usr/share/icons/hicolor/256x256/apps /usr/share/icons/hicolor/48x48/apps /usr/share/pixmaps
        sudo rm -f /usr/share/icons/hicolor/scalable/apps/rakos.svg /usr/share/pixmaps/rakos.svg
        sudo cp integrations/kali/rakos-256.png /usr/share/icons/hicolor/256x256/apps/rakos.png
        sudo cp integrations/kali/rakos-48.png /usr/share/icons/hicolor/48x48/apps/rakos.png
        sudo cp integrations/kali/rakos-256.png /usr/share/pixmaps/rakos.png
        sudo cp integrations/kali/rakos.desktop /usr/share/applications/rakos.desktop
        if command -v gtk-update-icon-cache >/dev/null 2>&1; then
            sudo gtk-update-icon-cache -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || true
        fi
        echo "[+] Installed Rakos icon and desktop launcher into the Kali Applications Menu!"
    fi
fi

# Idempotently wire Rakos Shell Integration (mktarget, settarget, lstargets) into ~/.zshrc & ~/.bashrc
REAL_HOME="$HOME"
REAL_USER="${USER:-}"
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ] && command -v getent >/dev/null 2>&1; then
    SUDO_HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6 || true)"
    if [ -n "$SUDO_HOME" ] && [ -d "$SUDO_HOME" ]; then
        REAL_HOME="$SUDO_HOME"
        REAL_USER="$SUDO_USER"
    fi
fi

configure_shell_rc() {
    local rc_file="$1"
    local shell_type="$2"
    if [ -f "$rc_file" ]; then
        if ! grep -q "rakos shell" "$rc_file" 2>/dev/null; then
            printf '\n# Rakos Shell Integration (mktarget, settarget, lstargets)\ncommand -v rakos >/dev/null 2>&1 && eval "$(rakos shell %s)"\n' "$shell_type" >> "$rc_file"
            if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ] && [ -n "$REAL_USER" ]; then
                chown "$REAL_USER:$REAL_USER" "$rc_file" 2>/dev/null || true
            fi
            echo "[+] Enabled mktarget / settarget / lstargets in $rc_file!"
        else
            echo "[=] Rakos Shell Integration is already present in $rc_file."
        fi
    fi
}

configure_shell_rc "$REAL_HOME/.zshrc" "zsh"
configure_shell_rc "$REAL_HOME/.bashrc" "bash"

"$INSTALL_DIR/rakos" version
echo "[*] Open a new terminal (or run: source ~/.zshrc) to start using mktarget & settarget!"
