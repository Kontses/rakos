#!/usr/bin/env bash
# Build Debian / Kali Linux (.deb) packages for Rakos (amd64 / arm64).
# Usage: ./scripts/build-deb.sh [version] [arch]
# Example: ./scripts/build-deb.sh 1.0.0 amd64
set -euo pipefail

RAW_VERSION="${1:-1.2.0}"
DEB_VERSION="${RAW_VERSION#v}"
DEB_ARCH="${2:-amd64}"

case "$DEB_ARCH" in
    amd64) GOARCH="amd64" ;;
    arm64) GOARCH="arm64" ;;
    *)
        echo "[!] Unsupported Debian architecture: $DEB_ARCH (supported: amd64, arm64)" >&2
        exit 1
        ;;
esac

if ! command -v dpkg-deb >/dev/null 2>&1; then
    echo "[!] Error: dpkg-deb is required to build .deb packages (apt-get install dpkg-dev)." >&2
    exit 1
fi

export GOTOOLCHAIN=auto
export CGO_ENABLED=0
export GOOS=linux
export GOARCH="$GOARCH"

mkdir -p dist
STAGE_ROOT="$(mktemp -d)"
trap 'rm -rf "$STAGE_ROOT"' EXIT

PKG_DIR="${STAGE_ROOT}/rakos_${DEB_VERSION}_${DEB_ARCH}"
mkdir -p \
    "$PKG_DIR/DEBIAN" \
    "$PKG_DIR/usr/bin" \
    "$PKG_DIR/usr/share/man/man1" \
    "$PKG_DIR/usr/share/applications" \
    "$PKG_DIR/usr/share/icons/hicolor/256x256/apps" \
    "$PKG_DIR/usr/share/icons/hicolor/48x48/apps" \
    "$PKG_DIR/usr/share/pixmaps" \
    "$PKG_DIR/usr/share/doc/rakos" \
    "$PKG_DIR/etc/profile.d"

echo "[*] Compiling static binary for linux/${GOARCH} (v${DEB_VERSION})..."
go build -trimpath \
    -ldflags="-s -w -X github.com/Kontses/rakos/internal/cli.Version=${DEB_VERSION}" \
    -o "$PKG_DIR/usr/bin/rakos" \
    ./cmd/rakos
chmod 0755 "$PKG_DIR/usr/bin/rakos"

# Manual page (reproducible gzip without timestamp header)
gzip -9nc man/rakos.1 > "$PKG_DIR/usr/share/man/man1/rakos.1.gz"
chmod 0644 "$PKG_DIR/usr/share/man/man1/rakos.1.gz"

# Kali Applications Menu desktop entry & icons
cp integrations/kali/rakos.desktop "$PKG_DIR/usr/share/applications/rakos.desktop"
cp integrations/kali/rakos-256.png "$PKG_DIR/usr/share/icons/hicolor/256x256/apps/rakos.png"
cp integrations/kali/rakos-48.png "$PKG_DIR/usr/share/icons/hicolor/48x48/apps/rakos.png"
cp integrations/kali/rakos-256.png "$PKG_DIR/usr/share/pixmaps/rakos.png"
chmod 0644 \
    "$PKG_DIR/usr/share/applications/rakos.desktop" \
    "$PKG_DIR/usr/share/icons/hicolor/256x256/apps/rakos.png" \
    "$PKG_DIR/usr/share/icons/hicolor/48x48/apps/rakos.png" \
    "$PKG_DIR/usr/share/pixmaps/rakos.png"

# License / copyright
cp LICENSE "$PKG_DIR/usr/share/doc/rakos/copyright"
chmod 0644 "$PKG_DIR/usr/share/doc/rakos/copyright"

# Login-shell profile hook for POSIX / Bash shells
cat > "$PKG_DIR/etc/profile.d/rakos.sh" <<'EOF'
# Rakos Shell Integration for Bash login shells
if [ -n "${BASH_VERSION:-}" ] && command -v rakos >/dev/null 2>&1; then
    eval "$(rakos shell bash)"
fi
EOF
chmod 0644 "$PKG_DIR/etc/profile.d/rakos.sh"

INSTALLED_KB="$(du -sk "$PKG_DIR/usr" "$PKG_DIR/etc" | awk '{s+=$1} END {print s}')"

cat > "$PKG_DIR/DEBIAN/control" <<EOF
Package: rakos
Version: ${DEB_VERSION}
Section: security
Priority: optional
Architecture: ${DEB_ARCH}
Maintainer: Kontses <https://github.com/Kontses/rakos>
Homepage: https://github.com/Kontses/rakos
Installed-Size: ${INSTALLED_KB}
Description: Local-first graph state and context engine for penetration testing
 Rakos (the ragpicker) passively ingests structured security tool outputs
 (Nmap, BloodHound, Kerbrute, Certipy, NetExec, ffuf, Nuclei, Hashcat potfiles)
 into a portable SQLite WAL graph database (engagement.db). Includes live
 workspace lifecycle (rakos up/down), path-aware shell hooks, an MCP server
 for AI agents, and a hardened offline Graph Explorer UI.
EOF

cat > "$PKG_DIR/DEBIAN/conffiles" <<'EOF'
/etc/profile.d/rakos.sh
EOF

cat > "$PKG_DIR/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e

inject_shell_block() {
    rc_file="$1"
    shell_name="$2"
    if [ -f "$rc_file" ] && ! grep -q "# >>> rakos shell integration >>>" "$rc_file" 2>/dev/null; then
        cat >> "$rc_file" <<EOB

# >>> rakos shell integration >>>
command -v rakos >/dev/null 2>&1 && eval "\$(rakos shell ${shell_name})"
# <<< rakos shell integration <<<
EOB
    fi
}

if [ "${1:-}" = "configure" ]; then
    inject_shell_block "/etc/zsh/zshrc" "zsh"
    inject_shell_block "/etc/bash.bashrc" "bash"
    if command -v gtk-update-icon-cache >/dev/null 2>&1 && [ -d /usr/share/icons/hicolor ]; then
        gtk-update-icon-cache -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || true
    fi
    if command -v mandb >/dev/null 2>&1; then
        mandb -q >/dev/null 2>&1 || true
    fi
fi
exit 0
EOF

cat > "$PKG_DIR/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e

remove_shell_block() {
    rc_file="$1"
    if [ -f "$rc_file" ] && grep -q "# >>> rakos shell integration >>>" "$rc_file" 2>/dev/null; then
        sed -i '/# >>> rakos shell integration >>>/,/# <<< rakos shell integration <<</d' "$rc_file" || true
    fi
}

if [ "${1:-}" = "remove" ] || [ "${1:-}" = "purge" ]; then
    remove_shell_block "/etc/zsh/zshrc"
    remove_shell_block "/etc/bash.bashrc"
    if command -v gtk-update-icon-cache >/dev/null 2>&1 && [ -d /usr/share/icons/hicolor ]; then
        gtk-update-icon-cache -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || true
    fi
fi
exit 0
EOF

chmod 0755 "$PKG_DIR/DEBIAN" "$PKG_DIR/DEBIAN/postinst" "$PKG_DIR/DEBIAN/postrm"
chmod 0644 "$PKG_DIR/DEBIAN/control" "$PKG_DIR/DEBIAN/conffiles"

OUT_DEB="dist/rakos_${DEB_VERSION}_${DEB_ARCH}.deb"
dpkg-deb --root-owner-group --build "$PKG_DIR" "$OUT_DEB"
echo "[+] Built Debian package: $OUT_DEB"
