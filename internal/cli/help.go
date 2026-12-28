package cli

import (
	"fmt"
	"strings"
)

// ManPageRoff is the embedded Linux manual page (man 1 rakos) so `rakos man`
// works even when only the standalone static binary is installed.
const ManPageRoff = `.TH RAKOS 1 "December 2026" "Rakos v1.2.0" "User Commands"
.SH NAME
rakos \- local-first graph state and context engine for penetration testing
.SH SYNOPSIS
.B rakos
[\fB\-\-db\fR \fIpath\fR]
.I command
[\fIoptions\fR]
.SH DESCRIPTION
Rakos captures explicit command-driven sessions (rakos run / rk) and passively ingests structured security tool outputs into a portable 0600 SQLite WAL database (engagement.db), tracks pinned scope/RoE guardrails and active analyst intents, checks live multi-hop tunnel health, and exposes a CLI, an MCP server, and a CSRF/DNS-rebinding-hardened localhost Graph UI.
.SH KEY COMMANDS
up, down, resume, guardrail, intent, run (rk), watch (\-\-daemon), ingest (nmap/bloodhound/kerbrute/certipy/nxc), import\-nxc, harvest (\-\-tmux), doctor, pivot, suggest/accept/reject, creds (\-\-reveal), gaps, triage, trace, ui, mcp, export.
.SH SEE ALSO
Run 'rakos --help' or 'rakos help <command>' for detailed subcommand usage.
`

// hasHelpFlagForSub ελέγχει αν ζητήθηκε -h / --help για το ίδιο το subcommand,
// αγνοώντας οτιδήποτε βρίσκεται μετά από "--" ή μετά το όνομα της εντολής στο `rakos run`.
func hasHelpFlagForSub(sub string, args []string) bool {
	isRun := sub == "run" || sub == "exec-capture"
	for _, a := range args {
		if a == "--" {
			return false
		}
		if isRun && !strings.HasPrefix(a, "-") {
			return false
		}
		if a == "-h" || a == "--help" || a == "-help" {
			return true
		}
	}
	return false
}

func (a *App) printHelpBlock(raw string) {
	fmt.Fprintln(a.Out, ColorizeHelpText(raw, a.useColor))
}

func (a *App) printSubcommandHelp(topic string) bool {
	t := strings.ToLower(strings.TrimSpace(topic))
	switch t {
	case "", "all":
		a.printUsage()
		return true

	case "init":
		a.printHelpBlock(`Usage: rakos init [dir] [--agy] [--no-notes] [--name <name>]

Creates the target directory structure (recon/, exploits/, loot/, evidence/), a structured notes.md template, and initializes engagement.db.

Options:
  --agy        Generate .agents/skills/rakos-pentest/SKILL.md for the Antigravity CLI
  --no-notes   Skip automatic creation of notes.md
  --name <S>   Custom target name for the notes.md header

Example:
  rakos init ./10.10.10.5 --agy`)
		return true

	case "resume":
		a.printHelpBlock(`Usage: rakos resume [--json]

Prints a 1-screen engagement handoff briefing ("Where did I leave off?"):
  1. Pinned Scope & Rules of Engagement (Guardrails: out_of_scope, lockout_policy, rate_limit, rules)
  2. Discovered Hosts & Compromised Shell Footholds (access_level)
  3. Multi-Hop Pivot Topology & Live Ephemeral Tunnel Health (UP / DOWN / TOPOLOGY_ONLY)
  4. Active Analyst Hypotheses (Intents) & Pending Loot Queue (.rakos/suggestions.json)
  5. Recent Commands / Ingested Evidence
  6. Top In-Scope Pivot Opportunities & Coverage Gaps`)
		return true

	case "guardrail", "guardrails", "roe", "scope":
		a.printHelpBlock(`Usage:
  rakos guardrail [list] [--json]
  rakos guardrail set [--in-scope "..."] [--out-of-scope "..."] [--lockout "..."] [--rate-limit "..."] [--rules "..."]
  rakos guardrail set <key> <value>
  rakos guardrail rm <key> | clear

Pins engagement Rules of Engagement (RoE) and scope boundaries inside engagement.db:
  - Always pinned at the top of MCP tool responses (get_engagement_overview, find_coverage_gaps, get_host_context) so AI agents never miss lockout policies or constraints.
  - Deterministic filtering: CIDRs, IPs, and FQDNs/wildcards in 'out_of_scope' are automatically excluded from 'rakos gaps' and MCP coverage gaps.`)
		return true

	case "intent", "intents", "hyp":
		a.printHelpBlock(`Usage:
  rakos intent [list] [--all] [--json]
  rakos intent add "<hypothesis>" [--target <ip_or_vhost>] [--priority high|normal|low]
  rakos intent done <id> [-m "note"] [--promote] [--category VULN|PRIVESC|AD_ABUSE|MISCONFIG] [--severity high]
  rakos intent block <id> [-m "reason"]
  rakos intent drop <id> [-m "reason"]

Tracks active analyst hypotheses linked to graph nodes (exposed to both 'rakos resume', 'rakos gaps', and MCP agents).
Pass --promote with 'rakos intent done' to immediately promote a proven hypothesis into a VERIFIED finding.`)
		return true

	case "triage", "verify", "fp", "oos", "progress":
		a.printHelpBlock(`Usage:
  rakos triage <verify|fp|oos|progress> <finding_id_or_edge_id> [-m "note"]
  (Shorthand aliases: rakos verify <id>, rakos fp <id>, rakos oos <id>)

Transitions an edge or finding in the monotonic State Precedence Lattice:
  VERIFIED, FALSE_POSITIVE, and OUT_OF_SCOPE lock at Rank 3 so automated re-scans never overwrite analyst decisions.`)
		return true

	case "shell":
		a.printHelpBlock(`Usage: rakos shell [zsh|bash|powershell]

Prints the built-in shell integration script (mktarget, settarget, lstargets, cltarget, rk + Tab Completion).
Rakos never hijacks bare system binaries — prefix commands explicitly with 'rk' (e.g. 'rk nmap -sC -sV 10.10.10.5') or run 'rakos watch --daemon'.

Manual activation:
  Zsh / Kali : eval "$(rakos shell zsh)"
  Bash       : eval "$(rakos shell bash)"
  PowerShell : Invoke-Expression (& rakos shell powershell)`)
		return true

	case "run", "exec-capture":
		a.printHelpBlock(`Usage: rakos run [--dry-run] [--no-inject] [--out-dir <dir>] [--] <command> [args...]

Executes a command explicitly (shorthand: 'rk <cmd>') while streaming live stdout/stderr, auto-injecting structured output flags when omitted (nmap -oX, ffuf -of json -o, gobuster -o, nuclei -jsonl -o, nxc --log, certipy find -json), capturing S3-compatible / HTTP XML transcripts, recording a JSONL command journal (recon/commands.jsonl), and synchronously ingesting output on exit.
Recognizes tools even behind wrappers such as sudo, proxychains / proxychains4, env, or time.

Options:
  --dry-run         Print the final command with injected flags without executing it
  --no-inject       Do not inject tool-specific output flags (still tees transcript & ingests on exit)
  --out-dir <dir>   Override output directory (defaults to <workspace>/recon)

Examples:
  rakos run -- nmap -sC -sV 10.10.10.5
  rakos run -- proxychains4 -q nxc smb 172.16.10.0/24 -u bob -p 'Pass!' --shares
  rk ffuf -u http://10.10.10.5/FUZZ -w common.txt`)
		return true

	case "target", "targets":
		a.printHelpBlock(`Usage: rakos target <mk|set|list|dirs> [arg]

Dynamic path-aware target workspace management inside ~/Targets (organize freely into any category hierarchy):
  mktarget 10.10.10.5              Creates ~/Targets/10.10.10.5
  mktarget Clients/Acme/Web01      Creates ~/Targets/Clients/Acme/Web01 ($TARGET="Web01")
  mktarget Labs/AD-Forest          Creates ~/Targets/Labs/AD-Forest ($TARGET="AD-Forest")
  settarget Web01                  Recursively locates the target in any subdirectory and cd's into it
  lstargets                        Lists all targets and highlights the active workspace [🎯 *]`)
		return true

	case "update", "upgrade":
		a.printHelpBlock(`Usage: rakos update [--check] [--release]

Upgrades self-installed Rakos binaries (/usr/local/bin or Windows) to the latest version from GitHub.
If Rakos was installed via APT / dpkg (/usr/bin/rakos), 'rakos update' safely refuses to overwrite the package-managed binary and directs you to 'sudo apt update && sudo apt install --only-upgrade rakos'.

Options:
  --check     Check the latest commit and release tag on GitHub without installing
  --release   Download a prebuilt binary with SHA-256 verification from GitHub Releases`)
		return true

	case "ingest":
		a.printHelpBlock(`Usage: rakos ingest <file_or_dir>

Automatically detects and ingests scan outputs (Nmap XML + fallback .nmap/.gnmap, ffuf JSON, Gobuster vhost/dir/dns, Nuclei JSONL, NetExec logs & --sam/--ntds dumps, S3-Compatible Object Storage [S3 XML / MinIO / LocalStack], Impacket secretsdump, Certipy JSON, Hashcat potfile) with SHA-256/offset idempotency.

Examples:
  rakos ingest recon/nmap_initial.xml
  rakos ingest .`)
		return true

	case "import-nxc":
		a.printHelpBlock(`Usage:
  rakos import-nxc [--workspace <name>] [--subnet CIDR] [--host IP] [--unscoped]
  rakos import-nxc <db_or_dir_path> [--subnet CIDR] [--host IP]

Safely imports (read-only) hosts, identities, secrets, and shares from NetExec SQLite databases (smb.db, ldap.db, winrm.db, mssql.db, ssh.db, rdp.db).
When invoked with no path, Rakos automatically discovers the active workspace in ~/.nxc/workspaces/ and filters strictly to your active engagement scope (in_scope guardrail, known hosts/subnets, and $TARGET) to prevent cross-engagement pollution.

Examples:
  rakos import-nxc
  rakos import-nxc --subnet 10.10.10.0/24
  rakos import-nxc ~/.nxc/workspaces/cpts/smb.db --subnet 172.16.10.0/24`)
		return true

	case "watch":
		a.printHelpBlock(`Usage: rakos watch [dir] [--daemon | --status | --stop] [--auto-attach] [--log <file>] [--settle 750ms] [--ui]

Passively watches the target workspace via fsnotify, queues suggestions from loot/exploits/, warns on empty scans, and automatically ingests completed scan outputs once file writes settle.

Options:
  --daemon              Detach watcher in the background (PID & logs stored in .rakos/)
  --status              Check background watcher PID status and recent log tail
  --stop                Gracefully stop the background watcher daemon
  --auto-attach         Opt-in: automatically attach unsupported files dropped into loot/ or exploits/
  --log <file>          Write watcher output/warnings to a log file
  --settle <duration>   File write settle/debounce window (default: 750ms)
  --ui                  Start the optional local Graph UI alongside the watcher on 127.0.0.1
  --ui-port <port>      Listen port for the Graph UI (default: 8484)`)
		return true

	case "doctor", "audit":
		a.printHelpBlock(`Usage: rakos doctor [--json]

Performs a read-only diagnostic check on the active target workspace:
  - Database permissions (0600 OpSec check), node/edge counts, and last ingest timestamp
  - Background watcher daemon status (.rakos/watch.pid) and Graph UI /api/health probe
  - Orphaned or unsupported files left unparsed inside recon/
  - Identities missing secrets (identity_only) & hosts with known credentials but access_level=NONE
  - Linux capabilities on nmap that interfere with proxychains LD_PRELOAD`)
		return true

	case "ui", "gui":
		a.printHelpBlock(`Usage: rakos ui [--port 8484] [--host 127.0.0.1] [--open] [--include-raw-secrets]

Starts the optional, 100% offline visual Graph UI (Query-First: Topology & Pivots, Blast Radius, Attack Path & Side Panel).

Options:
  --port <int>            Listen port (default: 8484)
  --host <ip>             Bind address (default: 127.0.0.1)
  --open                  Automatically open in the default browser
  --include-raw-secrets   Show plaintext secrets in the side panel instead of [REDACTED]`)
		return true

	case "mcp":
		a.printHelpBlock(`Usage: rakos mcp [--include-raw-secrets]

Starts the MCP server (JSON-RPC 2.0 over stdio) for AI agents (e.g. Antigravity agy CLI or Ollama). Redacts all secret values as [REDACTED] by default.`)
		return true

	case "add":
		a.printHelpBlock(`Usage: rakos add <subcommand> [options]

Fast one-line graph mutations (Tier 2 Micro-CLI):
  rakos add identity   --user <U> [--scope corp.local] [--spn ...] [--source kerbrute]
  rakos add secret     --type <password|ntlm_hash|ssh_key|...> --value <V_or_@file> [--user U] [--auth-to IP] [--failed-on IP] [--verified]
  rakos add access     [--host IP_or_$TARGET] --level <USER_SHELL|LOCAL_ADMIN|SYSTEM_ROOT> [--via ssh|winrm] [--user U]
  rakos add vhost      --name <s3.domain.tld> [--host IP_or_$TARGET] [--port 80]
  rakos add finding    [--host IP_or_$TARGET] --title "<title>" [--category VULN|MISCONFIG|PRIVESC|AD_ABUSE] [--severity critical] [--cwe CWE-284] [-d "..."]
  rakos add pivot      --subnet <172.16.10.0/24> [--via IP_or_$TARGET] [--tool ligolo-ng] [--interface ligolo0] [--proxy socks5://...]
  rakos add local-port [--host IP_or_$TARGET] --port <3306> [--service mysql] [--bind 127.0.0.1]`)
		return true

	case "attach":
		a.printHelpBlock(`Usage: rakos attach <file> [--target IP_or_$TARGET] [--kind linpeas|winpeas|config|keepass|flag|loot] [-m "note"]

Computes the SHA-256 hash of a raw file and links it as an ARTIFACT node on the target.`)
		return true

	case "promote":
		a.printHelpBlock(`Usage: rakos promote <artifact_id_or_filename> --title "<title>" [--category PRIVESC|AD_ABUSE|VULN|MISCONFIG] [--severity high] [-d "..."]

Promotes a linked ARTIFACT into a VERIFIED finding while preserving full SHA-256 file provenance.`)
		return true

	case "export":
		a.printHelpBlock(`Usage: rakos export [-o report.md] [--verified-only] [--title "..."] [--include-raw-secrets]

Generates a Markdown technical report with an Executive Summary, Host/Pivot Inventory, findings grouped by severity, and a full SHA-256 Evidence Manifest.`)
		return true

	case "creds":
		a.printHelpBlock(`Usage: rakos creds [--reveal] [--json]

Lists discovered identities and secrets from engagement.db.
Secret values (passwords, hashes, SSH private keys) are redacted by default with length and SHA-256 fingerprint for OpSec safety.

Options:
  --reveal           Display full cleartext secrets (alias: --expose-secrets)
  --json             Output credentials in JSON format`)
		return true

	case "pivot", "pivots", "route":
		a.printHelpBlock(`Usage:
  rakos pivot scan [--from-file <ip_a_or_ipconfig.txt>] [--via <ip>] [--tool ligolo-ng] [--proxy URL] [--apply]
  rakos pivot clear-tunnel [<cidr> | --all]
  rakos route <target_ip_or_vhost> [--json]
  rakos pivots [--json]

Multi-hop pivot discovery, live tunnel health, and route resolution:
  - Separates permanent subnet topology (SUBNET --REACHABLE_VIA--> HOST) from ephemeral tunnel state (live UP / DOWN / TOPOLOGY_ONLY probe).
  - 'rakos pivot clear-tunnel' clears stale Ligolo/Chisel interface/proxy bindings from a previous session while preserving discovered internal subnets.
  - 'rakos route <ip>' traverses the full multi-hop pivot chain, warns on DOWN tunnels, and prints ready-to-run proxychains / nmap / nxc commands.`)
		return true

	case "up", "down":
		a.printHelpBlock(`Usage:
  rakos up [dir] [--open] [--port 8484] [--no-ui] [--auto-attach] [--settle 750ms]
  rakos down

One-command live workspace lifecycle:
  - 'rakos up' starts both the background fsnotify watcher daemon AND the offline localhost Graph UI in 1 second.
  - 'mktarget <name> --live' creates a new target workspace and runs 'rakos up' immediately.
  - 'rakos down' cleanly terminates the background watcher and Graph UI for the active workspace.`)
		return true

	case "harvest":
		a.printHelpBlock(`Usage:
  rakos harvest <logfile_or_dir...> [--target <ip_or_$TARGET>] [-i]
  rakos harvest --tmux [--since 12h] [--target <ip_or_$TARGET>] [-i]

Opt-in ANSI-clean shell & tmux transcript harvester:
  Strips ANSI escape sequences, carriage-return spinners (\r), and backspaces, then extracts high-confidence artifacts into the safe review queue (.rakos/suggestions.json):
  - Windows PrivEsc token privileges from 'whoami /priv' (SeImpersonatePrivilege, SeBackupPrivilege, etc.)
  - SAM / NTDS NTLM hash lines & Mimikatz / Pypykatz console credentials
  - Active shell footholds ('uid=0(root)', 'NT AUTHORITY\SYSTEM'), CTF/HTB/CPTS flags, SSH keys & 'net use' secrets
  Pass -i (--interactive) to immediately step through queued items with [y/n/a/q].`)
		return true

	case "suggest", "suggestions", "accept", "reject":
		a.printHelpBlock(`Usage:
  rakos suggest [--all] [--json]
  rakos accept                        (Interactive [y/n/s/a/q] prompt without copy-pasting IDs)
  rakos accept <suggestion_id | --all> [--target <ip_or_$TARGET>]
  rakos reject <suggestion_id | --all>

High-confidence loot & evidence extractor with a safe review queue (.rakos/suggestions.json):
  Detects HTB/CTF/CPTS/32-hex flags, shell access ('id' / 'NT AUTHORITY\SYSTEM'), 'whoami /priv' PrivEsc tokens, NTLM/Mimikatz hashes, SSH/PEM private keys, .kdbx/.pfx/.ccache containers, 'net use' credentials, and .env / wp-config secrets without polluting engagement.db until explicitly accepted.`)
		return true

	case "status", "hosts", "findings", "gaps", "trace", "note", "host":
		a.printUsage()
		return true
	}
	return false
}
