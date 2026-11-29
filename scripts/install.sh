#!/usr/bin/env bash
# Αυτόματο script εγκατάστασης του SecMind για Kali Linux / Debian / Ubuntu / Linux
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

echo "[*] Μεταγλώττιση αυτόνομου εκτελέσιμου (secmind)..."
mkdir -p dist
go build -trimpath -ldflags="-s -w" -o dist/secmind ./cmd/secmind

INSTALL_DIR="/usr/local/bin"
if [ -w "$INSTALL_DIR" ]; then
    cp dist/secmind "$INSTALL_DIR/secmind"
    chmod +x "$INSTALL_DIR/secmind"
elif command -v sudo >/dev/null 2>&1; then
    echo "[*] Τοποθέτηση του secmind στο /usr/local/bin/secmind..."
    sudo cp dist/secmind "$INSTALL_DIR/secmind"
    sudo chmod +x "$INSTALL_DIR/secmind"
else
    INSTALL_DIR="$HOME/.local/bin"
    mkdir -p "$INSTALL_DIR"
    cp dist/secmind "$INSTALL_DIR/secmind"
    chmod +x "$INSTALL_DIR/secmind"
    echo "[!] Προστέθηκε στο $INSTALL_DIR/secmind (βεβαιώσου ότι το $INSTALL_DIR είναι στο PATH σου)."
fi

echo "[+] Η εγκατάσταση ολοκληρώθηκε επιτυχώς!"
"$INSTALL_DIR/secmind" version
