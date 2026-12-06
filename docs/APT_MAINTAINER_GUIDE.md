# Rakos — Maintainer Guide for the Official Signed APT Repository

This repository includes an automated Debian/Kali package builder (`scripts/build-deb.sh`) and a GitHub Actions workflow (`.github/workflows/ci-release.yml`) that publishes a cryptographically signed APT repository on **GitHub Pages** (`https://kontses.github.io/rakos`).

---

## One-Time Setup (5 Minutes)

### Step 1: Generate a Dedicated Maintainer GPG Key
Run the following commands locally (on Kali Linux, WSL, or Git Bash) to create a passwordless CI signing key (or protect it with a passphrase):

```bash
gpg --batch --gen-key <<'EOF'
%no-protection
Key-Type: eddsa
Key-Curve: ed25519
Subkey-Type: eddsa
Subkey-Curve: ed25519
Name-Real: Rakos Package Signing Key
Name-Email: kontses@users.noreply.github.com
Expire-Date: 0
%commit
EOF
```

Export the ASCII-armored private key so you can paste it into GitHub Secrets:

```bash
gpg --armor --export-secret-keys "Rakos Package Signing Key"
```
*(Copy everything from `-----BEGIN PGP PRIVATE KEY BLOCK-----` through `-----END PGP PRIVATE KEY BLOCK-----`.)*

---

### Step 2: Add the Key to GitHub Repository Secrets
1. Open **`https://github.com/Kontses/rakos/settings/secrets/actions`**.
2. Click **New repository secret**:
   - **Name:** `GPG_PRIVATE_KEY`
   - **Secret:** Paste the private key block exported above.
3. *(Optional)* If you generated the key with a passphrase instead of `%no-protection`, add a second secret named `GPG_PASSPHRASE`.

---

### Step 3: Enable GitHub Pages & Trigger Your First APT Publish
1. Trigger the first publish either by:
   - Going to **Actions &rarr; CI, Debian Packaging & Signed APT Repo &rarr; Run workflow** (manual one-click publish), **or**
   - Pushing a release tag:
     ```bash
     git tag v1.0.0
     git push origin v1.0.0
     ```
2. Once the workflow creates the `gh-pages` branch, open **`https://github.com/Kontses/rakos/settings/pages`**:
   - Under **Build and deployment &rarr; Source**, select **Deploy from a branch**.
   - Select branch **`gh-pages`** and folder **`/ (root)`**, then click **Save**.

---

## Releasing Future Updates

Whenever you want users on Kali/Debian/Ubuntu to receive a new update via `sudo apt update && sudo apt upgrade`:

```bash
git tag v1.0.1
git push origin v1.0.1
```

GitHub Actions will automatically:
1. Run `go vet` and all unit tests.
2. Build `rakos_1.0.1_amd64.deb`, `rakos_1.0.1_arm64.deb`, and standalone Linux/Windows binaries.
3. Publish a GitHub Release with `SHA256SUMS.txt`.
4. Sign `InRelease` / `Release.gpg` and update `https://kontses.github.io/rakos`.

---

## Building a `.deb` Package Locally (Without CI)

On any Kali, Debian, or Ubuntu machine with `dpkg-deb` installed:

```bash
chmod +x scripts/build-deb.sh
./scripts/build-deb.sh 1.0.0 amd64
sudo dpkg -i dist/rakos_1.0.0_amd64.deb
```
