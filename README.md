<div align="center">
  <img src="assets/rakos.png" width="128" height="128" alt="Rakos Logo" />
  <h1>Rakos</h1>
  <p><strong>Local-First Graph State &amp; Context Engine for Pentesting &amp; Security Assessments</strong></p>
  <p>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-2563eb.svg" alt="MIT License" /></a>
    <img src="https://img.shields.io/badge/Go-Pure%20Static%20(CGO__ENABLED%3D0)-00ADD8.svg" alt="Pure Go" />
    <img src="https://img.shields.io/badge/Platform-Kali%20Linux%20%7C%20Windows-557C94.svg" alt="Platform" />
  </p>
</div>

---

## The Ragpicker Philosophy (Why `Rakos`?)

During any penetration test, red team engagement, or lab, dozens of tools leave behind a mountain of scattered scraps: Nmap XMLs, forgotten JSON fuzzing outputs, half-cracked hashes in potfiles, credentials buried in logs, and quick terminal notes.

Named after *rakos* (a scrap/rag) and the **ragpicker** who pushes his cart collecting what others overlook, sorting out the noise, and keeping only what holds real value — **Rakos** quietly gathers every scattered artifact across your target workspace and links it into a clean, portable, local attack graph (`engagement.db`), ready for both human analysts and AI agents.

## Why Use Rakos?
* **Zero Lost Context:** Automatically correlates hosts, VHosts, internal subnets, credentials, hashes, and findings inside a single portable SQLite file per target.
* **Zero Friction & Zero Hallucinations:** No fragile `stdin` pipes and no LLM-based output parsing. Rakos deterministically parses your native tool output files.
* **Analyst Triage Protection (State Lattice):** Anything you mark as `VERIFIED`, `FALSE_POSITIVE`, or `OUT_OF_SCOPE` is locked at the top of the state lattice and never overwritten by repeat scans.
* **AI-Ready (`MCP`) & Visual (`Graph UI`):** Exposes token-budgeted context over MCP (with `[REDACTED]` secret protection by default) alongside an optional, 100% offline BloodHound-style Graph Explorer.

---

## Methodology (3-Tier Ingestion)

| Tier | What It Covers | How It Works |
| :--- | :--- | :--- |
| **Tier 1: Auto-Ingest** | `Nmap` (`-oA`/`-oX` + fallback `.nmap`/`.gnmap`), `ffuf` (`-of json`), `Gobuster` (`vhost`/`dir`/`dns`), `Nuclei` (`-jsonl`), `NetExec` (`--log`, `--sam`/`--ntds` & scoped SQLite DB), `AWS S3 / LocalStack` (`aws s3`, `s3api`, S3 XML), `Impacket` (`secretsdump`), `Certipy` (`-json`), `Hashcat` (`.potfile`) | Command-driven capture (`rakos run -- <cmd>` / `rk <cmd>`), background watching (`rakos watch --daemon`), or manual `rakos ingest`. `.potfile` entries automatically upgrade matching hashes to `[CRACKED]`. |
| **Tier 2: Micro-CLI & Multi-Hop Pivots** | Usernames, cleartext secrets, SSH keys, shells, VHosts, direct findings, `127.0.0.1` ports, multi-hop Ligolo/Chisel/SOCKS chains | `rakos pivot scan` (local tunnels & `ip a` / `ipconfig` dual-homed merge), `rakos route <ip>`, `rakos host rm`, and fast one-liners (`rakos add identity / secret / access / vhost / finding / pivot / local-port`). |
| **Tier 3: Artifacts & Suggestion Queue** | LinPEAS, WinPEAS, `.kdbx`, `.env`/`wp-config`, SSH keys, CTF/HTB flags, transcript shell access | High-confidence review queue (`rakos suggest` / `accept` / `reject`), SHA-256 attachment (`rakos attach`), and selective promotion (`rakos promote`). |

---

## Installation & Upgrading

### Option 1: Official Signed APT Repository — Kali Linux / Debian / Ubuntu *(Recommended)*
Install Rakos (`amd64` & `arm64`) — including `/usr/bin/rakos`, `man rakos`, the Kali Menu launcher, and automatic shell hooks — with seamless system-wide updates via `apt full-upgrade`:

```bash
curl -fsSL https://kontses.github.io/rakos/rakos-archive-keyring.gpg | sudo tee /usr/share/keyrings/rakos-archive-keyring.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/rakos-archive-keyring.gpg] https://kontses.github.io/rakos stable main" | sudo tee /etc/apt/sources.list.d/rakos.list
sudo apt update
sudo apt install rakos
```

*Upgrade anytime via APT:*
```bash
sudo apt update && sudo apt full-upgrade
```

### Option 2: Direct `.deb` Package (GitHub Releases — Zero Repo Setup)
Download and install the latest signed release package directly from [GitHub Releases](https://github.com/Kontses/rakos/releases/latest):

```bash
curl -fsSLO https://github.com/Kontses/rakos/releases/latest/download/rakos_1.0.1_amd64.deb
sudo dpkg -i rakos_1.0.1_amd64.deb
```
*(For ARM64 / Apple Silicon Kali VMs, replace `amd64` with `arm64`.)*

### Option 3: Build from Source (Pure Go `CGO_ENABLED=0`)
All dependencies are fetched and compiled into a single static binary automatically without requiring `gcc` or external SQLite libraries. Uses atomic `install + mv` replacement so upgrading never fails while `rakos` is running:

```bash
git clone https://github.com/Kontses/rakos.git
cd rakos
chmod +x scripts/install.sh && ./scripts/install.sh
```
*Upgrade anytime from any directory:* `rakos update` *(from `main`)* or `rakos update --release` *(prebuilt SHA-256 verified binary)*.

### Option 4: Windows 11 (PowerShell)
```powershell
git clone https://github.com/Kontses/rakos.git
cd rakos
powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1
```
*(Or download `rakos-windows-amd64.exe` directly from [GitHub Releases](https://github.com/Kontses/rakos/releases/latest).)*

---

## Post-Install Setup & Configuration

Once installed, configure Rakos to match how you work so you **never have to remember tool output flags (`-oX`, `-of json`, `--log`)** during a live session:

### 1. Shell Integration & Automatic Tool Capture (`~/.zshrc` / `~/.bashrc` / `$PROFILE`)
`scripts/install.sh` and the `.deb` package automatically enable the base shell hook (`mktarget`, `settarget`, `lstargets`, `cltarget`, and `rk`).

* **Standard Mode (Default — `rk` prefix + missing-flag hints):**
  ```bash
  # Added automatically to ~/.zshrc (or ~/.bashrc):
  command -v rakos >/dev/null 2>&1 && eval "$(rakos shell zsh)"
  ```
  Prefix any tool with `rk` (e.g., `rk nmap -sC -sV 10.10.10.5`) to auto-inject structured output flags, stream live stdout/stderr, and synchronously ingest results on exit. If you run bare `nmap`/`ffuf`/`nuclei`/`nxc` without output flags inside an active target, Zsh prints a non-intrusive 1-line reminder.

* **Full Zero-Flag Mode (`--wrap` — Transparent Auto-Capture):**
  If you want bare `nmap`, `ffuf`, `gobuster`, `nuclei`, `nxc`/`netexec`, and `aws s3`/`s3api` commands to **automatically route through `rakos run`** whenever you are inside an active target workspace (`$RAKOS_DB` or `./engagement.db`), switch your `~/.zshrc` / `~/.bashrc` line to `--wrap`:
  ```bash
  command -v rakos >/dev/null 2>&1 && eval "$(rakos shell zsh --wrap)"
  ```
  *(PowerShell equivalent in `$PROFILE`: `Invoke-Expression (& rakos shell powershell --wrap)`)*

* **Optional Environment Variables:**
  ```bash
  export RAKOS_TARGETS_DIR="$HOME/Targets"   # Custom root folder for mktarget / settarget
  export RAKOS_NO_HINTS=1                    # Disable Zsh preexec missing-flag hints
  ```

### 2. Persistent Background Watcher & Live Graph UI
Instead of keeping a foreground terminal tab open, run the watcher as a detached background daemon (survives terminal closures via `setsid`):
```bash
rakos watch --daemon          # Start detached watcher (.rakos/watch.pid & .rakos/watch.log)
rakos watch --status          # Check daemon health and recent ingested files
rakos watch --stop            # Stop background watcher
rakos ui --open               # Open offline 60fps Graph UI on http://127.0.0.1:8484 (with ● Live Auto-Sync)
```

### 3. Multi-Hop Pivots & Proxychains Setup
* **Health & `nmap` Capability Check:** On Kali Linux, `/usr/bin/nmap` often carries `cap_net_raw` capabilities which cause `proxychains` (`LD_PRELOAD`) to fail silently. Run `rakos doctor` at the start of an assessment — it automatically detects this and `rakos route <ip>` generates ready-to-run `proxychains4 -q nmap --unprivileged -sT -Pn <ip>` commands.
* **Dual-Homed Host Discovery:** Save `ip a` / `ip -br a` (Linux) or `ipconfig` (Windows) output from any compromised pivot host and run:
  ```bash
  rakos pivot scan --from-file loot/pivot_ip.txt --via 10.10.10.5 --tool chisel --proxy socks5://127.0.0.1:1080 --apply
  rakos route 10.200.50.10
  ```

### 4. AI Agent (`MCP`) Setup (Antigravity `agy`, Claude Code, Cursor, OpenCode)
Rakos exposes a local stdio MCP server with `[REDACTED]` secret protection enabled by default:
* **Antigravity (`agy`) / Claude Code / Cursor (`mcp_config.json` or `.mcp.json`):**
  ```json
  {
    "mcpServers": {
      "rakos": {
        "command": "rakos",
        "args": ["mcp"]
      }
    }
  }
  ```
* **OpenCode (`opencode.json`):**
  ```json
  {
    "mcp": {
      "rakos": {
        "type": "local",
        "command": ["rakos", "mcp"],
        "enabled": true
      }
    }
  }
  ```
*(Pass `["mcp", "--include-raw-secrets"]` **only** when connected to a 100% local offline LLM such as Ollama.)*

---

## Workflow (Out-Of-The-Box)

Open a new terminal after installation to immediately use the path-aware `mktarget`, `settarget`, and `lstargets` functions (powered by `eval "$(rakos shell zsh)"`):

```bash
# 1. Create a target workspace in ANY folder/category under ~/Targets (supports <TAB> completion!)
mktarget 10.10.10.5                 # -> ~/Targets/10.10.10.5
mktarget Clients/Acme/Web01         # -> ~/Targets/Clients/Acme/Web01 ($TARGET="Web01")
# (or `cd ~/Targets/Any_Category` first and run `mktarget Web01`!)

# 2. Start persistent background watching & run tools without worrying about output flags!
rakos watch --daemon
rk nmap -sC -sV 10.10.10.5
rk ffuf -u http://10.10.10.5/FUZZ -w common.txt
rk proxychains4 -q nxc smb 172.16.10.0/24 -u jdoe -p 'Pass!' --shares
# (Optional: enable 'eval "$(rakos shell zsh --wrap)"' so bare nmap/ffuf/nuclei/nxc auto-capture!)

# 3. Multi-hop pivot discovery, route computation & health diagnostics
rakos pivot scan --from-file loot/ipconfig.txt --via 10.10.10.5 --apply
rakos route 172.16.20.10
rakos doctor

# 4. Review queued flags/keys, inspect gaps, launch Graph UI & export SHA-256 report
rakos suggest && rakos accept --all
rakos gaps
rakos ui --open
rakos export -o report.md
```

> **Dynamic Path Resolution:** Rakos never locks you into fixed folder names — `~/Targets` (or `$RAKOS_TARGETS_DIR`) is the only root, and you freely organize subdirectories however you prefer (`mktarget Category/Subfolder/Target` or after `cd`).

---

## CLI Reference & Help

Run `rakos --help`, `rakos <command> --help`, or `man rakos` (on Linux) for detailed flags.

| Command | Description |
| :--- | :--- |
| `rakos init [dir] [--agy]` | Create target directories (`0700` on `loot/` & `evidence/`), `notes.md`, `0600` `engagement.db`, and optional AI Skill. |
| `rakos shell [zsh\|bash\|pwsh] [--wrap]` | Emit shell hooks (`mktarget`, `settarget`, `lstargets`, `cltarget`, `rk`) & optional transparent tool wrappers. |
| `rakos run [--] <cmd> [args...]` | Auto-inject output flags (`-oX`/`-of json`/`-jsonl`/`--log`), tee stdout/stderr, log JSONL event, and ingest on exit. |
| `rakos target <mk\|set\|list>` | Path-aware workspace creation, recursive lookup, and target listing under `~/Targets`. |
| `rakos update [--check]` | Self-update Rakos to the latest version from GitHub. |
| `rakos watch [dir] [--daemon\|--status\|--stop]` | Passively watch directories (foreground or detached daemon) and auto-ingest completed tool outputs. |
| `rakos ingest <path>` | Deterministically parse and ingest a file or directory recursively (`nmap`, `ffuf`, `gobuster`, `nuclei`, `nxc`, `s3`, `secretsdump`, `certipy`, `potfile`). |
| `rakos import-nxc <db> [--subnet C]` | Read-only scoped import from a NetExec SQLite database. |
| `rakos doctor [--json]` | Audit DB/watcher/UI health, unparsed `recon/` files, `identity_only` gaps, and `nmap` setcap/proxychains pitfalls. |
| `rakos pivot scan` / `route <ip>` | Discover local tunnels/SOCKS or dual-homed NICs (`--from-file --apply`) and print multi-hop `proxychains`/`nmap` commands. |
| `rakos status` / `hosts` / `pivots` | Graph summary, host inventory, and multi-hop pivot routes. |
| `rakos creds [--reveal]` / `findings` / `gaps` | Redacted-by-default credentials (`--reveal` for cleartext), categorized findings, and pivot opportunities. |
| `rakos suggest` / `accept` / `reject` | Review queue for auto-extracted flags, SSH keys, `.kdbx` vaults, `net use`, and config secrets without false-positive commits. |
| `rakos trace [target]` | Cycle-safe, priority-scored subgraph around a target host or node. |
| `rakos add <identity\|secret\|access\|vhost\|finding\|pivot\|local-port>` | Fast manual entry for users, secrets, shells, virtual hosts, findings, internal ports, and tunnels. |
| `rakos host <set-access\|merge\|rm>` | Update host shell level, merge dual-homed NICs, or prune stale lab IPs. |
| `rakos attach <file>` / `promote <art>` | Attach raw artifacts with SHA-256 and promote confirmed vectors into findings. |
| `rakos verify` / `fp` / `oos <id>` | Lock a finding as `VERIFIED`, `FALSE_POSITIVE`, or `OUT_OF_SCOPE`. |
| `rakos ui [--port 8484] [--open]` | Offline 60fps Graph UI (Multi-Hop Topology, Blast Radius, Attack Path, `● Live` Auto-Sync, 1-Click Triage & PNG export). |
| `rakos mcp` | Start the JSON-RPC 2.0 Model Context Protocol server over `stdio`. |
| `rakos export [-o report.md]` | Generate a Markdown assessment report with a full SHA-256 evidence manifest. |

---

## Open-Source & Hackable Fine-Tuning

**Rakos** is **100% Open-Source ([MIT License](LICENSE))**, DIY, self-hosted, and local-first — zero cloud dependencies, zero telemetry, and zero proprietary lock-in. Every analyst works differently, so Rakos is built to be easily fine-tuned to your own rig and methodology:

* **Workspace & Shell Customization:** Override `RAKOS_TARGETS_DIR`, `RAKOS_DB`, and `$TARGET`, or customize the shell hooks (`internal/cli/shell.go`) to match your Zsh/Bash/PowerShell prompt.
* **Pure Go Custom Parsers (`internal/parser/`):** Every parser is an isolated pure function (`bytes -> []GraphMutation`) with zero SQL coupling — add support for your own custom recon scripts in a few lines of Go.
* **Open SQLite Schema & Views (`engagement.db`):** Query or extend human-readable SQL views (`v_hosts`, `v_credentials`, `v_findings`, `v_pivots`), tweak the embedded Graph UI lenses (`internal/ui/`), or connect local LLMs (e.g., Ollama) via MCP.

---

## Git Rules & Workflow on Kali Linux

If you install, fine-tune, or contribute to **Rakos** via Git on Kali Linux, follow these repository rules to keep upgrades clean and avoid OpSec leaks:

1. **Never Store Engagement Data Inside the Repo:** Keep all target workspaces outside the Git directory (under `~/Targets/` via `mktarget`). Never commit `engagement.db`, scan logs (`recon/`), `loot/`, `evidence/`, real client IPs, or credentials.
2. **Preserve Unix (`LF`) Line Endings on Kali:** Ensure Git does not convert shell scripts to `CRLF`:
   ```bash
   git config core.autocrlf input
   chmod +x scripts/*.sh
   ```
3. **Pulling Official Updates Cleanly:** On an unmodified clone, pull fast-forward updates and re-run the installer (or run `rakos update` from anywhere):
   ```bash
   git pull --ff-only origin main
   ./scripts/install.sh
   ```
4. **Maintaining Personal Fine-Tuning Without Merge Conflicts:** If you customize parsers, prompts, or UI lenses for your own rig, commit your changes on a local branch instead of `main` and rebase when pulling upstream updates:
   ```bash
   git checkout -b local/my-kali-setup
   # ...make your local tweaks & commit...
   git fetch origin
   git rebase origin/main
   ./scripts/install.sh
   ```
5. **Contributing & Release Tagging:** Keep all code, comments, and docs in **English**, and verify `gofmt`, `go vet ./...`, and `go test ./...` pass before opening a Pull Request. Maintainers publish signed APT `.deb` releases via semver tags (`git tag v1.0.0 && git push origin v1.0.0`).

<details>
<summary><strong>Maintainer / Self-Hosted Fork Setup: Publishing the Signed APT Repository on GitHub Pages</strong></summary>

If you fork Rakos (or maintain the upstream repo) and want GitHub Actions (`.github/workflows/ci-release.yml`) to publish your own cryptographically signed APT repository via GitHub Pages:

1. **Generate an Ed25519 GPG Signing Key:**
   ```bash
   gpg --batch --gen-key <<'EOF'
   %no-protection
   Key-Type: eddsa
   Key-Curve: ed25519
   Subkey-Type: eddsa
   Subkey-Curve: ed25519
   Name-Real: Rakos Package Signing Key
   Name-Email: maintainer@example.com
   Expire-Date: 0
   %commit
   EOF
   gpg --armor --export-secret-keys "Rakos Package Signing Key"
   ```
2. **Add the Repository Secret:** In your GitHub repository, navigate to **Settings &rarr; Secrets and variables &rarr; Actions &rarr; New repository secret**, set Name to `GPG_PRIVATE_KEY`, and paste the exported PGP private key block.
3. **Trigger Initial Publish & Enable GitHub Pages:**
   * Go to **Actions &rarr; CI, Debian Packaging & Signed APT Repo &rarr; Run workflow** (or push a `v*` tag) so CI builds the `.deb` packages, signs `InRelease` / `Release.gpg`, and creates the `gh-pages` branch.
   * Open **Settings &rarr; Pages**, set **Source** to **Deploy from a branch**, select **`gh-pages`** and **`/ (root)`**, and click **Save**.
   * You can also build local `.deb` packages offline anytime with `./scripts/build-deb.sh 1.0.0 amd64` (see [docs/APT_MAINTAINER_GUIDE.md](docs/APT_MAINTAINER_GUIDE.md)).
</details>

See [DESIGN.md](DESIGN.md) for architecture invariants and database schema specifications.
