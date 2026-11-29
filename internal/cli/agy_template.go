package cli

// AgySkillMarkdown είναι το ενσωματωμένο πρότυπο SKILL.md που γράφει το `secmind init --agy`
// στο `.agents/skills/secmind-pentest/SKILL.md` ώστε το Antigravity (agy) στο Kali να φορτώνει αυτόματα τη ροή εργασίας.
const AgySkillMarkdown = `---
name: secmind-pentest
description: >-
  Graph-driven penetration testing and security assessment workflow powered by SecMind MCP.
  Activate whenever conducting network/web/AD recon, enumeration, vulnerability scanning,
  credential correlation, or coverage gap analysis in a Kali engagement workspace.
---

# SecMind Graph-Driven Pentest Workflow

You have access to the **SecMind** local graph state & context engine via the ` + "`secmind`" + ` MCP server (and the ` + "`secmind`" + ` CLI).

## Mandatory Loop
1. Call ` + "`get_engagement_overview`" + ` and ` + "`find_coverage_gaps`" + ` first to see hosts, VHosts, pivot opportunities, and untested services.
2. Call ` + "`get_host_context`" + ` before targeting a specific host or VHost.
3. Always save structured outputs into workspace directories instead of piping stdout:
   - Nmap: ` + "`nmap -sC -sV -oX scans/nmap_<target>.xml <target>`" + `
   - ffuf: ` + "`ffuf -u http://<target>/FUZZ -w <wordlist> -of json -o web/ffuf_<target>.json`" + `
   - Nuclei: ` + "`nuclei -u http://<target> -jsonl -o findings/nuclei_<target>.jsonl`" + `
   - NetExec: ` + "`nxc smb <target> -u <user> -p <pass> --shares --log scans/nxc_<target>.log`" + `
4. Call ` + "`ingest_scan_output`" + ` right after running a tool, then inspect updated context. Use ` + "`export_markdown_report`" + ` to produce SHA-256 provenance-backed Markdown reports.
5. Record confirmed manual bugs or shell access via ` + "`record_analyst_observation`" + `. Never re-test items marked ` + "`FALSE_POSITIVE`" + ` or ` + "`OUT_OF_SCOPE`" + `.
`
