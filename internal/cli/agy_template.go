package cli

// AgySkillMarkdown is the embedded SKILL.md template written by `rakos init --agy`
// to `.agents/skills/rakos-pentest/SKILL.md` so Antigravity (agy) automatically loads the workflow.
const AgySkillMarkdown = `---
name: rakos-pentest
description: >-
  Graph-driven penetration testing and security assessment workflow powered by Rakos MCP.
  Activate whenever conducting network/web/AD recon, enumeration, vulnerability scanning,
  credential correlation, or coverage gap analysis in a Kali engagement workspace.
---

# Rakos Graph-Driven Pentest Workflow

You have access to the **Rakos** local graph state & context engine via the ` + "`rakos`" + ` MCP server (and the ` + "`rakos`" + ` CLI).

## Mandatory Loop
1. Call ` + "`get_engagement_overview`" + ` and ` + "`find_coverage_gaps`" + ` first. **Strictly obey pinned ` + "`guardrails`" + `** (` + "`out_of_scope`" + `, ` + "`lockout_policy`" + `, ` + "`rate_limit`" + `, ` + "`rules`" + `) and check ` + "`active_intents`" + ` + ` + "`pivot_routes`" + ` (` + "`tunnel_status: UP/DOWN`" + `) before running any tool.
2. Call ` + "`get_host_context`" + ` before targeting a specific host or VHost (abort if ` + "`out_of_scope == true`" + `).
3. Run recon/exploitation commands explicitly via ` + "`rakos run -- <cmd>`" + ` (or ` + "`rk <cmd>`" + `):
   - Nmap: ` + "`rakos run -- nmap -sC -sV <target>`" + ` (pass IP/hostname, never ` + "`http://`" + `)
   - ffuf / Gobuster: ` + "`rakos run -- ffuf -u http://<target>/FUZZ -w <wordlist>`" + ` or ` + "`rakos run -- gobuster vhost -u http://<domain> -w <wordlist> --append-domain`" + `
   - S3-Compatible Storage (MinIO / LocalStack / S3 XML): ` + "`rakos run -- curl -s http://<s3-vhost>/`" + ` or ` + "`rakos run -- aws s3 ls [s3://bucket] --endpoint-url http://<s3-vhost> --no-sign-request`" + `
   - Nuclei: ` + "`rakos run -- nuclei -u http://<target>`" + `
   - NetExec: ` + "`rakos run -- nxc smb <target> -u <user> -p <pass> --shares`" + ` (or sync ` + "`~/.nxc/workspaces/`" + ` via ` + "`rakos import-nxc`" + `)
   - Kerbrute / BloodHound / Certipy: ` + "`rakos run -- kerbrute userenum -d <domain> --dc <dc> <wordlist>`" + `, ` + "`rakos ingest <bloodhound.zip>`" + `, ` + "`rakos run -- certipy find -u <user>@<domain> -p <pass> -dc-ip <dc>`" + `
   - Hashcat: ` + "`hashcat ... --potfile-path loot/hashcat.potfile`" + `
4. Track your investigation threads with ` + "`record_analyst_observation`" + ` (` + "`action: \"add_intent\"`" + ` / ` + "`\"update_intent\"`" + ` / ` + "`\"set_guardrail\"`" + `). Call ` + "`ingest_scan_output`" + ` if files were written outside ` + "`rakos run`" + `, run ` + "`rakos suggest`" + ` to review queued flags/keys/secrets, and use ` + "`export_markdown_report`" + ` for SHA-256 provenance-backed Markdown reports.
5. Record confirmed vulnerabilities (` + "`add_finding`" + ` / ` + "`add_note`" + `), virtual hosts (` + "`add_vhost`" + `), shell access (` + "`set_host_access`" + `), Ligolo/SOCKS pivots (` + "`add_pivot`" + `), 127.0.0.1 ports (` + "`add_local_port`" + `), stale host cleanup (` + "`remove_host`" + `), and payloads/flags (` + "`attach_artifact`" + ` + ` + "`promote_artifact`" + `) via ` + "`record_analyst_observation`" + `. Never re-test items marked ` + "`FALSE_POSITIVE`" + ` or ` + "`OUT_OF_SCOPE`" + `.
`
