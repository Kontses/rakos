#!/usr/bin/env bash
# Αυτόματο script εγκατάστασης του Rakos για Kali Linux / Debian / Ubuntu / Linux
set -euo pipefail

echo "[*] Έλεγχος προαπαιτουμένων (Go toolchain)..."
if ! command -v go >/dev/null 2>&1; then
    if command -v apt-get >/dev/null 2>&1; then
        echo "[*] Η Go δεν βρέθηκε. Αυτόματη εγκατάσταση μέσω apt-get..."
        sudo apt-get update
        sudo apt-get install -y golang-go
    else
        echo "[!] Σφάλμα: Η Go δεν είναι εγκατεστημένη. Εγκατέστησε Go (https://go.dev/dl/) και ξανατρέξε το script."
        exit 1
    fi
fi

# Η επιλογή GOTOOLCHAIN=auto κατεβάζει αυτόματα τη σωστή έκδοση της Go αν το πακέτο του OS είναι παλαιότερο,
# και το CGO_ENABLED=0 χτίζει 100% static binary χωρίς ανάγκη για gcc ή libsqlite3-dev!
export GOTOOLCHAIN=auto
export CGO_ENABLED=0

echo "[*] Αυτόματη λήψη εξαρτήσεων Go (go.mod / go.sum)..."
go mod download

echo "[*] Μεταγλώττιση αυτόνομου εκτελέσιμου (rakos)..."
mkdir -p dist
go build -trimpath -ldflags="-s -w" -o dist/rakos ./cmd/rakos

INSTALL_DIR="/usr/local/bin"
if [ -w "$INSTALL_DIR" ]; then
    cp dist/rakos "$INSTALL_DIR/rakos"
    chmod +x "$INSTALL_DIR/rakos"
elif command -v sudo >/dev/null 2>&1; then
    echo "[*] Τοποθέτηση του rakos στο /usr/local/bin/rakos..."
    sudo cp dist/rakos "$INSTALL_DIR/rakos"
    sudo chmod +x "$INSTALL_DIR/rakos"
else
    INSTALL_DIR="$HOME/.local/bin"
    mkdir -p "$INSTALL_DIR"
    cp dist/rakos "$INSTALL_DIR/rakos"
    chmod +x "$INSTALL_DIR/rakos"
    echo "[!] Προστέθηκε στο $INSTALL_DIR/rakos (βεβαιώσου ότι το $INSTALL_DIR είναι στο PATH σου)."
fi

echo "[+] Η εγκατάσταση ολοκληρώθηκε επιτυχώς!"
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
    echo "[+] Εγκαταστάθηκε και η σελίδα εγχειριδίου: man rakos"
fi

# Εγκατάσταση transparent PNG εικονιδίων & Kali Menu launcher (.desktop) αν υπάρχει γραφικό περιβάλλον Linux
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
        echo "[+] Προστέθηκε το εικονίδιο και η συντόμευση Rakos στο μενού εφαρμογών του Kali!"
    fi
fi

"$INSTALL_DIR/rakos" version
