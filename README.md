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
| **Tier 1: Auto-Ingest** | `Nmap` (`-oA`/`-oX` + fallback `.nmap`/`.gnmap`), `ffuf` (`-of json`), `Nuclei` (`-jsonl`), `NetExec` (`--log`, `--sam`/`--ntds` & scoped SQLite DB), `Impacket` (`secretsdump`), `Certipy` (`-json`), `Hashcat` (`.potfile`) | Command-driven capture (`rakos run -- <cmd>` / `rk <cmd>`), background watching (`rakos watch --daemon`), or manual `rakos ingest`. `.potfile` entries automatically upgrade matching hashes to `[CRACKED]`. |
| **Tier 2: Micro-CLI & Multi-Hop Pivots** | Usernames, cleartext secrets, SSH keys, shells, `127.0.0.1` ports, multi-hop Ligolo/Chisel/SOCKS chains | `rakos pivot scan` (local tunnels & `ip a` / `ipconfig` dual-homed merge), `rakos route <ip>`, and fast one-liners (`rakos add identity / secret / access / pivot / local-port`). |
| **Tier 3: Artifacts & Suggestion Queue** | LinPEAS, WinPEAS, `.kdbx`, `.env`/`wp-config`, SSH keys, CTF/HTB flags | High-confidence review queue (`rakos suggest` / `accept` / `reject`), SHA-256 attachment (`rakos attach`), and selective promotion (`rakos promote`). |

---

## Installation

### Option 1: Official Signed APT Repository — Kali Linux / Debian / Ubuntu *(Recommended)*
Install Rakos (`amd64` & `arm64`) — including `/usr/bin/rakos`, `man rakos`, the Kali Menu launcher, and automatic `mktarget` / `settarget` shell hooks — and receive seamless updates via `sudo apt upgrade`:

```bash
curl -fsSL https://kontses.github.io/rakos/rakos-archive-keyring.gpg | sudo tee /usr/share/keyrings/rakos-archive-keyring.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/rakos-archive-keyring.gpg] https://kontses.github.io/rakos stable main" | sudo tee /etc/apt/sources.list.d/rakos.list
sudo apt update
sudo apt install rakos
```

### Option 2: Build from Source (Pure Go `CGO_ENABLED=0`)
All dependencies are fetched and compiled into a single static binary automatically without requiring `gcc` or external SQLite libraries:

```bash
git clone https://github.com/Kontses/rakos.git
cd rakos
chmod +x scripts/install.sh && ./scripts/install.sh
```
*(You can also build a local `.deb` package directly with `./scripts/build-deb.sh 1.0.0 amd64` — see [docs/APT_MAINTAINER_GUIDE.md](docs/APT_MAINTAINER_GUIDE.md).)*

### Option 3: Windows 11 (PowerShell)
```powershell
git clone https://github.com/Kontses/rakos.git
cd rakos
powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1
```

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
>
> **1-Command Upgrade:** Update via `sudo apt update && sudo apt upgrade` (APT installs) or `rakos update` (from anywhere).
>
> **AI Agent Integration (`MCP` — Agy, Claude Code, OpenCode, Cursor):**
> - *Agy / Claude / Cursor (`mcp_config.json` / `.mcp.json`):* `{"mcpServers": {"rakos": {"command": "rakos", "args": ["mcp"]}}}`
> - *OpenCode (`opencode.json`):* `{"mcp": {"rakos": {"type": "local", "command": ["rakos", "mcp"], "enabled": true}}}`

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
| `rakos ingest <path>` | Deterministically parse and ingest a file or directory recursively (`nmap`, `ffuf`, `nuclei`, `nxc`, `secretsdump`, `certipy`, `potfile`). |
| `rakos import-nxc <db> [--subnet C]` | Read-only scoped import from a NetExec SQLite database. |
| `rakos doctor [--json]` | Audit DB/watcher/UI health, unparsed `recon/` files, `identity_only` gaps, and `nmap` setcap/proxychains pitfalls. |
| `rakos pivot scan` / `route <ip>` | Discover local tunnels/SOCKS or dual-homed NICs (`--from-file --apply`) and print multi-hop `proxychains`/`nmap` commands. |
| `rakos status` / `hosts` / `pivots` | Graph summary, host inventory, and multi-hop pivot routes. |
| `rakos creds [--reveal]` / `findings` / `gaps` | Redacted-by-default credentials (`--reveal` for cleartext), categorized findings, and pivot opportunities. |
| `rakos suggest` / `accept` / `reject` | Review queue for auto-extracted flags, SSH keys, `.kdbx` vaults, `net use`, and config secrets without false-positive commits. |
| `rakos trace [target]` | Cycle-safe, priority-scored subgraph around a target host or node. |
| `rakos add <identity\|secret\|access\|pivot\|local-port>` | Fast manual entry for users, secrets, shells, internal ports, and tunnels. |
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
5. **Contributing & Release Tagging:** Keep all code, comments, and docs in **English**, and verify `gofmt`, `go vet ./...`, and `go test ./...` pass before opening a Pull Request. Maintainers publish signed APT `.deb` releases via semver tags (`git tag v1.0.0 && git push origin v1.0.0` — see [docs/APT_MAINTAINER_GUIDE.md](docs/APT_MAINTAINER_GUIDE.md)).

See [DESIGN.md](DESIGN.md) for architecture invariants and database schema specifications.
