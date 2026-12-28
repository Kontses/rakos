<div align="center">
  <img src="assets/rakos.png" width="180" height="180" alt="Rakos Logo" />
  <h1>Rakos</h1>
  <p><strong>Local-First Graph State &amp; Cognitive Context Engine for Penetration Testing</strong></p>
  <p>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-2563eb.svg" alt="MIT License" /></a>
    <img src="https://img.shields.io/badge/Go-Pure%20Static%20(CGO__ENABLED%3D0)-00ADD8.svg" alt="Pure Go" />
    <img src="https://img.shields.io/badge/Platform-Kali%20Linux%20%7C%20Windows-557C94.svg" alt="Platform" />
  </p>
</div>

---

## The Ragpicker Philosophy (Why `Rakos`?)

During any Network, Web, or Active Directory assessment, dozens of tools leave behind a mountain of scattered scraps: Nmap XMLs, forgotten JSON fuzzing outputs, half-cracked hashes in potfiles, credentials buried in logs, dead pivot tunnels from yesterday's session, and half-tested hypotheses.

Named after *rakos* (a scrap/rag) and the **ragpicker** who pushes his cart collecting what others overlook, sorting out the noise, and keeping only what holds real value — **Rakos** gathers every artifact across your target workspace into a clean, portable SQLite attack graph (`engagement.db`), complete with **Pinned Scope/RoE Guardrails**, **Active Analyst Hypotheses (`Intents`)**, and **1-Command Session Handoffs (`rakos resume`)**.

## Why Use Rakos?
* **Low-Friction Exam & Field UX (`rakos`, `rakos up/down`, Interactive `accept`):** Running bare `rakos` inside a target directory prints a live compact dashboard (Watcher/UI status, `resume` briefing, pending loot queue, and `doctor` warnings). `rakos up` (or `mktarget <name> --live`) launches the background watcher and Graph UI together in 1 second, and `rakos accept` reviews queued loot interactively (`[y/n/s/a/q]`).
* **True Context Continuity (`Guardrails` + `Intents` + `Resume`):** Remembers not only what tools found, but *what your Rules of Engagement forbid* (e.g. lockout policies, out-of-scope CIDRs) and *what hypotheses you are actively testing* — ready after a 3-day break via `rakos resume`.
* **Safe, Explicit Capture (`rk <cmd>`, `rakos up` & `rakos harvest`):** Never hijacks bare system binaries (`nmap`, `aws`, etc.) behind your back. Prefix recon commands explicitly with `rk` (2 characters), auto-sync scoped NetExec workspaces (`rakos import-nxc`), or harvest `whoami /priv`, NTLM/Mimikatz hashes, and flags from raw shells/tmux logs (`rakos harvest`).
* **Analyst Triage Protection (State Lattice):** Findings marked `VERIFIED`, `FALSE_POSITIVE`, or `OUT_OF_SCOPE` lock at Rank 3 and are never overwritten by repeat scans.
* **Guardrail-Pinned `MCP` & Bidirectional Offline `Graph UI`:** Exposes token-budgeted context with pinned RoE guardrails over MCP (`[REDACTED]` secrets by default) alongside a CSRF/DNS-rebinding-hardened `127.0.0.1` Graph Explorer featuring 1-click Finding/Host triage, live Loot Queue approval, and Markdown report export.

---

## Methodology (3-Tier Ingestion & Cognitive State)

| Layer | What It Covers | How It Works |
| :--- | :--- | :--- |
| **Cognitive Core** | Scope boundaries (`in_scope`, `out_of_scope`), AD `lockout_policy`, `rate_limit`, active analyst hypotheses (`Intents`), session resume | Bare `rakos` (live dashboard), `rakos guardrail set`, `rakos intent add/done`, `rakos resume`. Out-of-scope CIDRs/IPs/FQDNs are deterministically excluded from `gaps` and pinned to every MCP call. |
| **Tier 1: Deterministic Ingest** | `Nmap` (`-oA`/`-oX` + fallback `.nmap`/`.gnmap`), `BloodHound` (`.json` & `.zip` bundles), `Kerbrute`, `Certipy` (`-json`), `NetExec` (`--log`, `--sam`/`--ntds` & auto-scoped `~/.nxc/workspaces/*.db`), `Impacket` (`secretsdump`), `ffuf` (`-of json`), `Gobuster` (`vhost`/`dir`/`dns`), `Nuclei` (`-jsonl`), `S3-Compatible Storage` (S3 XML, MinIO, LocalStack), `Hashcat` (`.potfile`) | Explicit capture (`rk <cmd>` / `rakos run -- <cmd>`), live workspace mode (`rakos up`), auto-scoped `rakos import-nxc`, or manual `rakos ingest`. `.potfile` entries upgrade matching hashes to `[CRACKED]` in `O(1)`. |
| **Tier 2: Micro-CLI & Live Pivots** | Identities, secrets, SSH keys, shells, VHosts, findings, `127.0.0.1` ports, multi-hop Ligolo/Chisel/SOCKS chains with **live `UP`/`DOWN` tunnel health** | `rakos pivot scan` (`--from-file --apply`), `rakos route <ip>`, `rakos pivot clear-tunnel`, `rakos host rm`, and `rakos add <identity\|secret\|access\|vhost\|finding\|pivot\|local-port>`. |
| **Tier 3: Artifacts, Shell Harvest & Queue** | Raw reverse-shell / `tmux` logs (`whoami /priv` PrivEsc tokens, SAM/Mimikatz NTLM hashes), LinPEAS, WinPEAS, `.kdbx`, `.env`/`wp-config`, SSH keys, CTF/HTB/CPTS flags | ANSI-clean shell harvester (`rakos harvest <log>` / `--tmux -i`), interactive review queue (`rakos accept` `[y/n/s/a/q]` or Graph UI `Queue`), SHA-256 attachment (`rakos attach`), and selective promotion (`rakos promote`). |

---

## Installation & Upgrading

### Option 1: Official Signed APT Repository — Kali Linux / Debian / Ubuntu *(Recommended)*
Install Rakos (`amd64` & `arm64`) — including `/usr/bin/rakos`, `man rakos`, the Kali Menu launcher, and shell hooks — with clean system upgrades via `apt`:

```bash
curl -fsSL https://kontses.github.io/rakos/rakos-archive-keyring.gpg | sudo tee /usr/share/keyrings/rakos-archive-keyring.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/rakos-archive-keyring.gpg] https://kontses.github.io/rakos stable main" | sudo tee /etc/apt/sources.list.d/rakos.list
sudo apt update
sudo apt install rakos
```

*Upgrade anytime via APT (`rakos update` automatically detects `dpkg`-managed installs and protects `/usr/bin/rakos` from unmanaged overwrites):*
```bash
sudo apt update && sudo apt install --only-upgrade rakos
```

### Option 2: Direct `.deb` Package (GitHub Releases)
```bash
curl -fsSLO https://github.com/Kontses/rakos/releases/latest/download/rakos_1.2.0_amd64.deb
sudo dpkg -i rakos_1.2.0_amd64.deb
```
*(For ARM64 / Apple Silicon Kali VMs, replace `amd64` with `arm64`.)*

### Option 3: Build from Source (Pure Go `CGO_ENABLED=0`)
```bash
git clone https://github.com/Kontses/rakos.git
cd rakos
chmod +x scripts/install.sh && ./scripts/install.sh
```
*Upgrade source installs (`/usr/local/bin/rakos`) anytime:* `rakos update` or `rakos update --release`.

### Option 4: Windows 11 (PowerShell)
```powershell
git clone https://github.com/Kontses/rakos.git
cd rakos
powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1
```

---

## Post-Install Setup & Workflow

### 1. Safe Shell Integration (`~/.zshrc` / `~/.bashrc` / `$PROFILE`)
`scripts/install.sh` and the `.deb` package enable the safe shell hook (`mktarget`, `settarget`, `lstargets`, `cltarget`, and explicit `rk`):
```bash
command -v rakos >/dev/null 2>&1 && eval "$(rakos shell zsh)"
```
* **Explicit `rk` Prefix (Zero Shell Hijacking):** Rakos never wraps bare binaries behind your back (pipes, exit codes, and personal CLI tools like `aws` are never touched). Prefix any recon tool with `rk` (e.g., `rk nmap -sC -sV 10.10.10.5`) to auto-inject output flags, tee a `0600` transcript, and ingest results on exit.
* **Optional Environment Variables:** `RAKOS_TARGETS_DIR="$HOME/Targets"`, `RAKOS_NO_HINTS=1` (disables Zsh missing-flag reminders).

### 2. End-to-End Engagement Workflow
```bash
# 1. Create a live target workspace anywhere under ~/Targets (starts watcher + Graph UI in 1s!)
mktarget Clients/Acme/CorpAD --live --open

# 2. Pin Scope & Rules of Engagement (enforced in 'gaps', 'import-nxc' & pinned to every AI MCP call!)
rakos guardrail set --in-scope "10.10.10.0/24, 172.16.10.0/24" \
  --out-of-scope "10.10.10.254, *.prod-pay.corp.local" \
  --lockout "Max 3 failed logins / 30m — NO password spraying"

# 3. Capture recon explicitly with 'rk' + ingest BloodHound (.zip/.json) & auto-scoped NetExec DBs
rk nmap -sC -sV 10.10.10.5
rk kerbrute userenum -d corp.local --dc 10.10.10.5 users.txt
rakos ingest recon/20261228_bloodhound.zip
rakos import-nxc

# 4. Harvest raw reverse-shell / tmux logs (whoami /priv, NTLM hashes, flags) & triage interactively
rakos harvest --tmux -i
rakos accept

# 5. Track hypotheses (Intents) & multi-hop pivot routes with live UP/DOWN tunnel health
rakos intent add "Abuse SeImpersonatePrivilege on IIS foothold" --target 10.10.10.5 --priority high
rakos pivot scan --from-file loot/ipconfig.txt --via 10.10.10.5 --tool chisel --proxy socks5://127.0.0.1:1080 --apply
rakos route 172.16.10.20

# 6. Anytime or next day: run bare 'rakos' for the 1-screen live engagement dashboard, and 'rakos down' when done
settarget CorpAD
rakos
rakos down
```

### 3. AI Agent (`MCP`) Setup (Antigravity `agy`, Claude Code, Cursor, OpenCode, Ollama)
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
* Every `get_engagement_overview`, `find_coverage_gaps`, and `get_host_context` response pins your `guardrails` and `active_intents` at the top so the AI agent respects lockout policies and scope limits.
* Pass `["mcp", "--include-raw-secrets"]` **only** when connected to a 100% local offline LLM such as Ollama.

---

## CLI Reference

Run `rakos --help`, `rakos <command> --help`, or `man rakos` for full flag details.

| Command | Description |
| :--- | :--- |
| `rakos` *(no args)* | Live compact engagement dashboard (Watcher/UI status, `resume` handoff, pending suggestions & `doctor` warnings). |
| `rakos up [--open]` / `rakos down` | Start or stop the background workspace watcher + offline Graph UI in 1 second (`mktarget <name> --live`). |
| `rakos resume [--json]` | 1-screen session handoff: guardrails, footholds, live tunnel health (`UP`/`DOWN`), intents, recent runs & top gaps. |
| `rakos guardrail [set\|list\|rm\|clear]` | Pin engagement scope & RoE (`--in-scope`, `--out-of-scope`, `--lockout`, `--rate-limit`, `--rules`). |
| `rakos intent [add\|list\|done\|block\|drop]` | Track active analyst hypotheses linked to graph nodes (`done --promote` creates a `VERIFIED` finding). |
| `rakos run [--] <cmd> [args...]` | Explicit capture (`rk <cmd>`): inject output flags (`-oX`/`-of json`/`-jsonl`/`--log`/`-o`), save transcript & ingest. |
| `rakos ingest <path>` | Deterministically parse files/directories (`nmap`, `bloodhound` `.json`/`.zip`, `kerbrute`, `certipy`, `nxc`, `secretsdump`, `ffuf`, `gobuster`, `nuclei`, `s3`, `potfile`). |
| `rakos import-nxc [db] [--subnet C]` | Auto-scoped read-only sync from `~/.nxc/workspaces/*.db` (strictly filtered to active engagement scope). |
| `rakos harvest <log...> \| --tmux [-i]` | ANSI-clean loot harvester (`whoami /priv`, SAM/Mimikatz NTLM hashes, flags, SSH keys, shells) from raw shell/tmux logs. |
| `rakos accept [id \| --all]` / `suggest` / `reject` | Interactive `[y/n/s/a/q]` review (or batch commit/reject) of queued items in `.rakos/suggestions.json`. |
| `rakos watch [dir] [--daemon\|--status\|--stop]` | Fine-grained workspace watcher controls (`--auto-attach`, `--settle`, `--ui`). |
| `rakos status` / `hosts` / `creds [--reveal]` | Graph summary, host inventory, and redacted-by-default credentials (`--reveal` for cleartext). |
| `rakos findings` / `gaps` / `trace [target]` | Categorized findings, intent- & guardrail-aware coverage gaps, and cycle-safe subgraphs. |
| `rakos pivot <scan\|list\|route\|clear-tunnel>` | Discover tunnels/NICs, inspect live `UP`/`DOWN` tunnel health, clear stale sessions, or print `proxychains` routes. |
| `rakos triage <verify\|fp\|oos> <id>` | Lock finding/edge status at Rank 3 of the State Lattice (shorthands: `verify`, `fp`, `oos`). |
| `rakos add <identity\|secret\|access\|vhost\|finding\|pivot\|local-port>` | Fast one-line manual graph mutations. |
| `rakos host <set-access\|merge\|rm>` | Update host shell level, merge dual-homed NICs, or prune stale lab IPs. |
| `rakos attach <file>` / `promote <art>` | Attach raw artifacts with SHA-256 and promote confirmed vectors into `VERIFIED` findings. |
| `rakos doctor [--json]` | Audit DB permissions, watcher/UI health, dead pivot tunnels, unparsed `recon/` files, and `nmap` setcap pitfalls. |
| `rakos ui [--port 8484] [--open]` | Offline 60fps Graph UI on `127.0.0.1` with 1-click Finding/Host triage, Loot Queue approval & Markdown report export. |
| `rakos mcp` / `rakos export [-o report.md]` | Start the stdio JSON-RPC 2.0 MCP server or export a SHA-256 provenance-backed Markdown report. |
| `rakos init` / `target` / `shell` / `update` | Initialize workspace, manage `~/Targets` directories, emit safe shell hooks, or upgrade source installs. |

---

## Security & Threat Model

* **Data At Rest (`0600` Unencrypted SQLite by Design):** `engagement.db` (and its `-wal`/`-shm` files), `recon/cmd_*.log` transcripts, `.rakos/suggestions.json`, `loot/` (`0700`), and `evidence/` (`0700`) enforce strict owner-only permissions, and secrets are masked (`[REDACTED]`) by default across CLI, UI, and MCP. However, to preserve `CGO_ENABLED=0` static builds and direct inspection via `sqlite3` / DBeaver, **the SQLite database and transcripts are unencrypted at rest**. For real client engagements (beyond CTFs/labs), always store `~/Targets` on full-disk encrypted storage (LUKS / BitLocker) and securely archive or wipe workspaces upon engagement completion.
* **Localhost Graph UI Protection (`127.0.0.1:8484`):** Because pentesters routinely browse untrusted target web applications from the same browser, `rakos ui` enforces strict `Host` header validation (blocking DNS Rebinding), `Sec-Fetch-Site` / `Origin` checks, `Content-Security-Policy`, and a random **256-bit per-session `X-Rakos-Token`** on API reads and triage/export writes.
* **S3-Compatible Storage Scope:** Rakos's `s3` parser is strictly scoped to S3-compatible HTTP object storage encountered in web/network assessments (S3 XML `ListBucketResult`, MinIO, LocalStack, Ceph, or explicit `--endpoint-url` / `--no-sign-request` checks). Unscoped cloud `aws s3` commands are ignored so personal or corporate AWS accounts are never ingested.

---

## Open-Source, Git Rules & Contributing

**Rakos** is **100% Open-Source ([MIT License](LICENSE))**, DIY, self-hosted, and local-first — zero cloud dependencies and zero telemetry.

1. **Never Commit Engagement Data:** Keep all target workspaces outside the Git repo (`~/Targets/`). Never commit `engagement.db`, `recon/`, `loot/`, or `evidence/`.
2. **Preserve Unix (`LF`) Line Endings on Kali:** `git config core.autocrlf input && chmod +x scripts/*.sh`.
3. **Verification Before PRs / Releases:** Keep code and docs clean, and ensure `gofmt`, `go vet ./...`, and `go test ./...` pass (`git tag v1.2.0 && git push origin v1.2.0` triggers signed `.deb` & APT publication via `.github/workflows/ci-release.yml`; see [docs/APT_MAINTAINER_GUIDE.md](docs/APT_MAINTAINER_GUIDE.md)).

See [DESIGN.md](DESIGN.md) for full architecture invariants and database schema specifications.
