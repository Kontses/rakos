package cli

import (
	"fmt"
	"strings"
)

// ManPageRoff είναι το ενσωματωμένο Linux manual page (man 1 rakos) ώστε η εντολή
// `rakos man` να δουλεύει ακόμα και αν εγκαταστάθηκε μόνο το static binary.
const ManPageRoff = `.TH RAKOS 1 "November 2026" "Rakos v0.6.0" "User Commands"
.SH NAME
rakos \- local-first graph state and context engine for penetration testing
.SH SYNOPSIS
.B rakos
[\fB\-\-db\fR \fIpath\fR]
.I command
[\fIoptions\fR]
.SH DESCRIPTION
Rakos passively ingests structured security tool outputs into a portable SQLite WAL database (engagement.db), correlates hosts, VHosts, subnets, identities, secrets, and findings, and exposes a CLI, an MCP server, and an optional offline Graph UI.
.SH SEE ALSO
Run 'rakos --help' or 'rakos help <command>' for detailed subcommand usage.
`

func hasHelpFlag(args []string) bool {
	for _, a := range args {
		if a == "-h" || a == "--help" || a == "-help" {
			return true
		}
	}
	return false
}

func (a *App) printSubcommandHelp(topic string) bool {
	t := strings.ToLower(strings.TrimSpace(topic))
	switch t {
	case "", "all":
		a.printUsage()
		return true

	case "init":
		fmt.Fprintln(a.Out, `Χρήση: rakos init [φάκελος] [--agy]

Δημιουργεί τη δομή φακέλων του στόχου (recon/, exploits/, loot/, evidence/) και αρχικοποιεί τη βάση engagement.db.

Επιλογές:
  --agy    Δημιουργεί αυτόματα το .agents/skills/rakos-pentest/SKILL.md για το Antigravity CLI

Παράδειγμα:
  rakos init ./10.10.10.5 --agy`)
		return true

	case "ingest":
		fmt.Fprintln(a.Out, `Χρήση: rakos ingest <αρχείο_ή_φάκελος>

Αναγνωρίζει αυτόματα και εισάγει δομημένα αρχεία εξόδου (Nmap XML, ffuf JSON, Nuclei JSONL, NetExec log, Certipy JSON, Hashcat potfile) με SHA-256/offset idempotency.

Παραδείγματα:
  rakos ingest recon/nmap_initial.xml
  rakos ingest .`)
		return true

	case "import-nxc":
		fmt.Fprintln(a.Out, `Χρήση: rakos import-nxc <διαδρομή_db> [--subnet CIDR] [--host IP]

Εισάγει με ασφάλεια (read-only) hosts, identities, secrets και shares από SQLite βάση του NetExec (π.χ. smb.db), φιλτραρισμένα αποκλειστικά στο scope σου.

Παράδειγμα:
  rakos import-nxc ~/.nxc/workspaces/default/smb.db --subnet 10.10.10.0/24`)
		return true

	case "watch":
		fmt.Fprintln(a.Out, `Χρήση: rakos watch [φάκελος] [--settle 750ms] [--ui] [--ui-port 8484]

Παρακολουθεί παθητικά τον φάκελο του στόχου μέσω fsnotify και εισάγει αυτόματα κάθε νέο αρχείο μόλις ολοκληρωθεί η εγγραφή του.

Επιλογές:
  --settle <duration>   Χρόνος σταθεροποίησης αρχείου (προεπιλογή: 750ms)
  --ui                  Παράλληλη εκκίνηση του προαιρετικού Graph UI στο 127.0.0.1
  --ui-port <port>      Θύρα του Graph UI (προεπιλογή: 8484)`)
		return true

	case "ui", "gui":
		fmt.Fprintln(a.Out, `Χρήση: rakos ui [--port 8484] [--host 127.0.0.1] [--open] [--include-raw-secrets]

Ξεκινά την προαιρετική, 100% offline οπτική προβολή γραφήματος (Query-First: Τοπολογία & Pivots, Blast Radius, Attack Path & Side-Panel).

Επιλογές:
  --port <int>            Θύρα ακρόασης (προεπιλογή: 8484)
  --host <ip>             Διεύθυνση δέσμευσης (προεπιλογή: 127.0.0.1)
  --open                  Αυτόματο άνοιγμα στον default browser
  --include-raw-secrets   Εμφάνιση καθαρών κωδικών στο Side-Panel αντί [REDACTED]`)
		return true

	case "mcp":
		fmt.Fprintln(a.Out, `Χρήση: rakos mcp [--include-raw-secrets]

Ξεκινά τον MCP Server (JSON-RPC 2.0 over stdio) για σύνδεση με AI Agents (π.χ. Antigravity agy CLI ή Ollama). Εξ ορισμού αποκρύπτει όλα τα μυστικά ως [REDACTED].`)
		return true

	case "add":
		fmt.Fprintln(a.Out, `Χρήση: rakos add <υποεντολή> [επιλογές]

Γρήγορες 1-line καταχωρίσεις (Tier 2 Micro-CLI):
  rakos add identity   --user <U> [--scope corp.local] [--spn ...] [--source kerbrute]
  rakos add secret     --type <password|ntlm_hash|ssh_key|...> --value <V_ή_@file> [--user U] [--auth-to IP] [--failed-on IP] [--verified]
  rakos add access     [--host IP_ή_$TARGET] --level <USER_SHELL|LOCAL_ADMIN|SYSTEM_ROOT> [--via ssh|winrm] [--user U]
  rakos add pivot      --subnet <172.16.10.0/24> [--via IP_ή_$TARGET] [--tool ligolo-ng] [--interface ligolo0] [--proxy socks5://...]
  rakos add local-port [--host IP_ή_$TARGET] --port <3306> [--service mysql] [--bind 127.0.0.1]`)
		return true

	case "attach":
		fmt.Fprintln(a.Out, `Χρήση: rakos attach <αρχείο> [--target IP_ή_$TARGET] [--kind linpeas|winpeas|config|keepass|flag|loot] [-m "σημείωση"]

Υπολογίζει το SHA-256 ενός raw αρχείου και το συνδέει ως ARTIFACT πάνω στον στόχο.`)
		return true

	case "promote":
		fmt.Fprintln(a.Out, `Χρήση: rakos promote <artifact_id_ή_filename> --title "<τίτλος>" [--category PRIVESC|AD_ABUSE|VULN|MISCONFIG] [--severity high] [-d "..."]

Προάγει ένα συνδεδεμένο ARTIFACT σε επιβεβαιωμένο εύρημα (VERIFIED), μεταφέροντας αυτόματα το SHA-256 provenance του αρχείου.`)
		return true

	case "export":
		fmt.Fprintln(a.Out, `Χρήση: rakos export [-o report.md] [--verified-only] [--title "..."] [--include-raw-secrets]

Παράγει τεχνική αναφορά Markdown με Executive Summary, Host/Pivot Inventory, ευρήματα ανά κρισιμότητα και πλήρες SHA-256 Evidence Manifest.`)
		return true

	case "status", "hosts", "pivots", "findings", "creds", "gaps", "trace", "verify", "fp", "oos", "note", "host":
		a.printUsage()
		return true
	}
	return false
}
