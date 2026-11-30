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
| **Tier 1: Auto-Ingest** | `Nmap` (`-oA`/`-oX`), `ffuf` (`-of json`), `Nuclei` (`-jsonl`), `NetExec` (`--log` & scoped SQLite DB), `Certipy` (`-json`), `Hashcat` (`.potfile`) | Passive directory watching (`rakos watch`) or manual `rakos ingest`. `.potfile` entries automatically upgrade matching hashes to `[CRACKED]`. |
| **Tier 2: Micro-CLI** | Usernames, cleartext secrets, SSH keys, shells, `127.0.0.1` ports, Ligolo/SOCKS pivots | Fast one-liners (`rakos add identity / secret / access / pivot / local-port`). |
| **Tier 3: Artifacts** | LinPEAS, WinPEAS, `.kdbx`, configs, flags | SHA-256 attachment (`rakos attach`) and selective promotion (`rakos promote`) preserving full evidence provenance. |

---

## Installation

Rakos is written in **Pure Go (`CGO_ENABLED=0`)** — all dependencies are fetched and compiled into a single static binary automatically without requiring `gcc` or external SQLite libraries.

**Kali Linux / Debian / Ubuntu** *(installs `rakos`, `man rakos`, the Kali Menu icon, and out-of-the-box `mktarget` / `settarget` shell hooks)*:
```bash
git clone https://github.com/Kontses/rakos.git
cd rakos
chmod +x scripts/install.sh && ./scripts/install.sh
```

**Windows 11 (PowerShell)**:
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

# 2. Start passive watching (in a split pane) & run your tools as usual
rakos watch .
nmap -sC -sV -oA recon/initial 10.10.10.5
ffuf -u http://10.10.10.5/FUZZ -w common.txt -of json -o recon/ffuf.json
nxc smb 10.10.10.5 -u jdoe -p 'Pass!' --shares --log recon/nxc.log

# 3. Jump to any existing target instantly (even 3-5 subdirectories deep!)
settarget Web01
lstargets

# 4. Inspect coverage gaps, launch the optional Graph UI & export a SHA-256 provenance report
rakos gaps
rakos ui --open
rakos export -o report.md
```

> **Dynamic Path Resolution:** Rakos never locks you into fixed folder names — `~/Targets` (or `$RAKOS_TARGETS_DIR`) is the only root, and you freely organize subdirectories however you prefer (`mktarget Category/Subfolder/Target` or after `cd`).
>
> **1-Command Self-Update:** Run `rakos update` from anywhere to upgrade Rakos to the latest GitHub version.
>
> **AI Agent Integration (`agy` / MCP):** Register `{"mcpServers": {"rakos": {"command": "rakos", "args": ["mcp"]}}}` in `~/.gemini/config/mcp_config.json`.

---

## CLI Reference & Help

Run `rakos --help`, `rakos <command> --help`, or `man rakos` (on Linux) for detailed flags.

| Command | Description |
| :--- | :--- |
| `rakos init [dir] [--agy]` | Create target directories, structured `notes.md`, `engagement.db`, and optional AI Skill. |
| `rakos shell [zsh\|bash\|pwsh]` | Emit shell integration hooks (`mktarget`, `settarget`, `lstargets`, `cltarget`). |
| `rakos target <mk\|set\|list>` | Path-aware workspace creation, recursive lookup, and target listing under `~/Targets`. |
| `rakos update [--check]` | Self-update Rakos to the latest version from GitHub. |
| `rakos watch [dir] [--ui]` | Passively watch directories and auto-ingest completed tool outputs. |
| `rakos ingest <path>` | Deterministically parse and ingest a file or directory recursively. |
| `rakos import-nxc <db> [--subnet C]` | Read-only scoped import from a NetExec SQLite database. |
| `rakos status` / `hosts` / `pivots` | Graph summary, host inventory, and active pivot routes. |
| `rakos creds` / `findings` / `gaps` | Credentials, categorized findings, and coverage gaps / pivot opportunities. |
| `rakos trace [target]` | Cycle-safe, priority-scored subgraph around a target host or node. |
| `rakos add <identity\|secret\|access\|pivot\|local-port>` | Fast manual entry for users, secrets, shells, internal ports, and tunnels. |
| `rakos attach <file>` / `promote <art>` | Attach raw artifacts with SHA-256 and promote confirmed vectors into findings. |
| `rakos verify` / `fp` / `oos <id>` | Lock a finding as `VERIFIED`, `FALSE_POSITIVE`, or `OUT_OF_SCOPE`. |
| `rakos ui [--port 8484] [--open]` | Optional offline Graph UI (Topology, Blast Radius, Attack Path & PNG export). |
| `rakos mcp` | Start the JSON-RPC 2.0 Model Context Protocol server over `stdio`. |
| `rakos export [-o report.md]` | Generate a Markdown assessment report with a full SHA-256 evidence manifest. |

---

## Open-Source & Hackable Fine-Tuning

**Rakos** is **100% Open-Source ([MIT License](LICENSE))**, DIY, self-hosted, and local-first — zero cloud dependencies, zero telemetry, and zero proprietary lock-in. Every analyst works differently, so Rakos is built to be easily fine-tuned to your own rig and methodology:

* **Workspace & Shell Customization:** Override `RAKOS_TARGETS_DIR`, `RAKOS_DB`, and `$TARGET`, or customize the shell hooks (`internal/cli/shell.go`) to match your Zsh/Bash/PowerShell prompt.
* **Pure Go Custom Parsers (`internal/parser/`):** Every parser is an isolated pure function (`bytes -> []GraphMutation`) with zero SQL coupling — add support for your own custom recon scripts in a few lines of Go.
* **Open SQLite Schema & Views (`engagement.db`):** Query or extend human-readable SQL views (`v_hosts`, `v_credentials`, `v_findings`, `v_pivots`), tweak the embedded Graph UI lenses (`internal/ui/`), or connect local LLMs (e.g., Ollama) via MCP.

See [DESIGN.md](DESIGN.md) for architecture invariants and database schema specifications.
