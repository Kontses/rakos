# SecMind 🧠

**Local-First Graph-Based State & Context Engine για Pentesting & Security Assessments**

Το **SecMind** λειτουργεί ως το κεντρικό «μυαλό» ανάμεσα στα εργαλεία ασφαλείας (Kali Linux) και στον αναλυτή ή τον AI Agent. Παρακολουθεί παθητικά τα δομημένα αρχεία εξόδου των εργαλείων σου, τα μετατρέπει ντετερμινιστικά σε ένα ενιαίο γράφημα γνώσης μέσα σε **ένα φορητό αρχείο SQLite (`engagement.db`)** ανά έργο, και απαντά ακαριαία σε ερωτήματα συσχέτισης και κάλυψης (coverage gaps) χωρίς βαριά Enterprise εργαλεία (DefectDojo) και χωρίς εύθραυστα `stdin` pipes.

---

## 1. Τι Ακριβώς Έχουμε Υλοποιήσει (`v0.6.0` — Ontology v2, 3-Tier Ingestion & Opt-In Graph UI)

### Πυρήνας Γραφήματος & Αποθήκευσης
* **Pure-Go SQLite Engine (`internal/store`):** Ενσωματωμένη SQLite (`modernc.org/sqlite` με `CGO_ENABLED=0`) σε `WAL` mode για ταυτόχρονη ανάγνωση/εγγραφή χωρίς εξωτερικές υπηρεσίες.
* **Ontology v2 πάνω στους 5 Πίνακες:** Κόμβοι `HOST`, `VHOST`, `SUBNET`, `SERVICE` (με `EXTERNAL` / `LOCAL_ONLY`), `ENDPOINT`, `IDENTITY`, `SECRET`, `FINDING` (`VULN`, `PRIVESC`, `AD_ABUSE`, `MISCONFIG`) και `ARTIFACT`.
* **5 Έτοιμα SQLite Views για τον Αναλυτή:** `v_hosts`, `v_credentials` (με αυτόματη ένδειξη `[CRACKED]` και στήλη `failed_targets`), `v_findings`, `v_pivots` και `v_coverage_gaps`.
* **Έξυπνη Κανονικοποίηση & Entity Resolution (`internal/canon`, `internal/engine`):**
  * **Διαχωρισμός `HOST` (IP) και `VHOST` (Domain/FQDN)** μέσω ακμής `RESOLVES_TO` ώστε να μην καταστρέφεται το Virtual Hosting.
  * **Union-Find Host Merge:** Αυτόματη συγχώνευση δύο IPs του ίδιου μηχανήματος μόνο με ισχυρό κλειδί ταυτότητας (`MAC`, `SSH HostKey fingerprint`, `SMB GUID`) ή με ρητή εντολή χρήστη.
  * **Σύμπτυξη Παραμετρικών URLs:** Μετατρέπει `/api/v1/users/101?b=2&a=1` και `/api/v1/users/102?a=1&b=2` στον ίδιο κόμβο `/api/v1/users/{int}?a&b`, διατηρώντας παράλληλα έως 5 πραγματικά URL δείγματα ανά HTTP status code (`samples_by_status`) ώστε να μη χάνεται ποτέ το ακριβές ID που προκάλεσε π.χ. `500 Error`.
* **State Precedence Lattice:** Αυστηρή ιεραρχία `DISCOVERED (1) < IN_PROGRESS (2) < VERIFIED | FALSE_POSITIVE | OUT_OF_SCOPE (3)`. Κανένα επαναληπτικό scan δεν μπορεί να ακυρώσει ή να υποβαθμίσει ανθρώπινη απόφαση.
* **6 Tier 1 Parsers & Importers (`internal/parser`, `internal/importer`):**
  * **Nmap XML (`-oX`):** Εξαγωγή hosts, MAC/OS, VHosts, ανοιχτών ports/services, SSH hostkeys και ευρημάτων NSE scripts.
  * **ffuf JSON (`-of json`):** Εξαγωγή VHosts, κανονικοποιημένων endpoints και HTTP status samples.
  * **Nuclei JSONL (`-jsonl`):** Incremental/streaming ανάγνωση γραμμή-γραμμή μέσω `last_offset`.
  * **NetExec Logs (`--log`):** Αφαίρεση ANSI χρωμάτων, εξαγωγή `IDENTITY` + `SECRET`, ακμών `AUTHENTICATES_TO` / `AUTH_FAILED_ON` και δικαιωμάτων SMB shares ανά χρήστη (`CAN_ACCESS_RESOURCE`).
  * **Hashcat / John Potfiles (`.potfile`, `.pot`):** Αυτόματη `O(1)` αναβάθμιση υπαρχόντων hashes σε `[CRACKED]` με το αντίστοιχο cleartext.
  * **Certipy JSON (`-json`) & Scoped NetExec DB (`import-nxc`):** Αυτόματη καταγραφή ευάλωτων ADCS templates (`AD_ABUSE`) και ασφαλής read-only εισαγωγή από βάσεις SQLite του NetExec με φίλτρο `--subnet` / `--host`.
* **Cycle-Safe Traversal & Context Compression:** Αναδρομικά ερωτήματα `WITH RECURSIVE` με προστασία κύκλων (`visited_path`), ντετερμινιστική βαθμολόγηση κόμβων, σκληρό όριο `max_nodes` (`omitted_summary`) και αυτόματο **Secret Redaction** (`[REDACTED:cred_...]`).

### Passive Watcher Daemon & Zero-Friction CLI (Milestone 2)
* **Auto-Detecting Ingestion Router (`internal/ingest`):** Αναγνωρίζει αυτόματα τον τύπο κάθε αρχείου από τη δομή/περιεχόμενό του (ανεξάρτητα από το όνομα αρχείου) και εντοπίζει ημιτελή αρχεία (`ErrFileIncomplete`) χωρίς crashes.
* **Directory Watcher με Settling Window (`internal/watcher`):** Παρακολουθεί αναδρομικά όλους τους υποφακέλους μέσω `fsnotify`, ενσωματώνει δυναμικά νέους φακέλους την ώρα που δημιουργούνται και περιμένει να σταθεροποιηθούν τα `size` και `mtime` (debounce `750ms`) πριν την εισαγωγή.
* **Πλήρες CLI (`internal/cli`, `cmd/secmind`):** 16 υποεντολές για αυτόματη εισαγωγή, ζωντανή παρακολούθηση, ερωτήματα κάλυψης/pivots και γρήγορη χειροκίνητη καταχώριση του 20% των παρατηρήσεων ενός pentester.

### MCP Server, Report Export & Ενσωμάτωση με AI Agents (Milestones 3 & 4)
* **JSON-RPC 2.0 MCP Server (`internal/mcp`):** Εντολή `secmind mcp` (μέσω `stdio`) συμβατή με το Antigravity (`agy`), Claude Code, Cursor και local MCP hosts.
* **8 Εξειδικευμένα MCP Tools:** Read-first αρχιτεκτονική με token budgeting (`max_nodes` + `omitted_summary`), OpSec Secret Redaction (`[REDACTED:cred_...]`), ντετερμινιστικό `ingest_scan_output` και `export_markdown_report`.
* **Αυτόματο `agy` Workspace Scaffolding:** Η εντολή `secmind init ./target --agy` δημιουργεί αυτόματα το `.agents/skills/secmind-pentest/SKILL.md` ώστε το `agy` CLI (π.χ. με Gemini Flash στο Kali) να γνωρίζει αυτόματα όλη τη ροή εργασίας.
* **Markdown Report & Provenance Exporter (`internal/report`):** Εντολή `secmind export -o report.md` που παράγει έτοιμη τεχνική αναφορά με πίνακα συστημάτων, ταξινομημένα ευρήματα ανά κρισιμότητα και πλήρες μητρώο πειστηρίων SHA-256.
* **Προαιρετικό Query-First Graph UI (`internal/ui` — `secmind ui`):** 100% offline, ενσωματωμένο μέσα στο ίδιο εκτελέσιμο (`//go:embed`), δεμένο αποκλειστικά στο `127.0.0.1`. Ανοίγει σε καθαρό καμβά (System Light/Dark mode) με Instant Autocomplete, 4 στοχευμένους φακούς (**Τοπολογία & Pivoting**, **Credential Blast Radius** με πράσινες/κόκκινες/γκρι-διακεκομμένες `UNTESTED` ακμές, **Attack Path** και **Host Focus**), δεξί Side-Panel για ports/endpoints/SHA-256, και 1-κλικ αποθήκευση `2x` PNG κατευθείαν στον φάκελο `evidence/`!

---

## 2. Οδηγίες Εγκατάστασης (Αυτόματη Λήψη Όλων των Requirements)

Το SecMind είναι γραμμένο σε **100% Pure Go (`CGO_ENABLED=0`)** με κλειδωμένα dependencies στα `go.mod` / `go.sum`. **Δεν χρειάζεται C compiler (`gcc`), Python venv ή εξωτερική εγκατάσταση SQLite** — όλα τα πακέτα κατεβαίνουν και ενσωματώνονται αυτόματα μέσα σε ένα ενιαίο εκτελέσιμο!

### Τρόπος 1 (Προτεινόμενος για Kali Linux): Clone & 1-Click Script
Το script ελέγχει αν υπάρχει η Go (αν λείπει, την εγκαθιστά μέσω `apt`), κατεβάζει αυτόματα όλα τα dependencies με την ακριβή έκδοση toolchain (`GOTOOLCHAIN=auto`) και εγκαθιστά το `secmind` στο `/usr/local/bin/secmind`:
```bash
git clone https://github.com/Kontses/SecMind.git
cd SecMind
chmod +x scripts/install.sh
./scripts/install.sh
```

### Τρόπος 2 (Προτεινόμενος για Windows 11): Clone & PowerShell Installer
Κατεβάζει αυτόματα τη Go (αν λείπει, μέσω `winget`), όλες τις βιβλιοθήκες και προσθέτει το `secmind.exe` στο User `PATH`:
```powershell
git clone https://github.com/Kontses/SecMind.git
cd SecMind
powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1
```

### Τρόπος 3: Εγκατάσταση με 1 Εντολή (`go install`, αν έχεις ήδη Go)
```bash
GOTOOLCHAIN=auto CGO_ENABLED=0 go install github.com/Kontses/SecMind/cmd/secmind@latest
```

### Τρόπος 4: Cross-Compile από Windows για Kali Linux (Χωρίς τίποτα εγκατεστημένο στο Kali)
Από το Windows μηχάνημά σου παράγεις έτοιμο Linux static binary σε 1 δευτερόλεπτο:
```powershell
$env:CGO_ENABLED = "0"
$env:GOOS = "linux"
$env:GOARCH = "amd64"
go build -trimpath -ldflags="-s -w" -o dist/secmind-linux-amd64 ./cmd/secmind
```
Στη συνέχεια μεταφέρεις απλώς το `dist/secmind-linux-amd64` στο Kali Linux (`/usr/local/bin/secmind`) και τρέχει ακαριαία χωρίς κανένα dependency!

---

## 3. Οδηγός Χειρισμού (Ροή Πραγματικού Engagement & `~/Targets`)

Το SecMind βρίσκει αυτόματα το `engagement.db` με σειρά προτεραιότητας:
1. Flag `--db` ή μεταβλητή `$SECMIND_DB`.
2. `./engagement.db` στον τρέχοντα φάκελο ή **Git-style Walk-Up** στους γονικούς φακέλους (ώστε αν βρίσκεσαι μέσα στο `recon/` ή `exploits/` να μη φτιάχνει νέα βάση!).
3. Αυτόματο fallback στο **`~/Targets/$TARGET/engagement.db`** αν έχεις ενεργή τη μεταβλητή `$TARGET` στο Zsh σου! *(Επίσης, αν παραλείψεις το `--target` / `--host` στις εντολές CLI, διαβάζεται αυτόματα το `$TARGET`!).*

### Βήμα 1: Αρχικοποίηση & Εκκίνηση του Watcher
Σε ένα τερματικό στο Kali φτιάχνεις τον φάκελο του έργου (`recon/`, `exploits/`, `loot/`, `evidence/`) και αφήνεις τον daemon να παρακολουθεί:
```bash
secmind init ./corp-pentest --agy
cd ./corp-pentest

# Ξεκινά την παθητική παρακολούθηση όλων των υποφακέλων (recon/, exploits/, loot/, evidence/)
secmind watch .
```

### Βήμα 2: Εκτέλεση Εργαλείων (Μηδενική Αλλαγή στη Ροή σου)
Σε άλλα τερματικά (ή μέσω του `agy` AI agent) τρέχεις κανονικά τα εργαλεία σου σώζοντας δομημένα outputs μέσα στο `recon/` ή `loot/`:
```bash
# 1. Port & Service Discovery (το -oA παράγει .nmap για ανάγνωση και .xml για το SecMind!)
nmap -sC -sV -O -oA recon/initial_tcp 10.10.10.0/24

# 2. Web Content / VHost Discovery (ffuf JSON)
ffuf -u http://10.10.10.5:8080/FUZZ -H "Host: api.corp.local" -w /usr/share/seclists/Discovery/Web-Content/common.txt -of json -o recon/ffuf_api.json

# 3. Vulnerability Scanning (Nuclei JSONL — ενημερώνει τη βάση live γραμμή-γραμμή!)
nuclei -u http://api.corp.local:8080 -jsonl -o recon/nuclei_api.jsonl

# 4. SMB / Active Directory / WinRM Enumeration (NetExec log)
nxc smb 10.10.10.0/24 -u jdoe -p 'Summer2026!@#' --shares --log recon/nxc_smb.log
```
*Αν δεν θέλεις να τρέχεις τον daemon στο παρασκήνιο, μπορείς ανά πάσα στιγμή να κάνεις μαζική εισαγωγή χειροκίνητα:*
```bash
secmind ingest .
# ή μεμονωμένο αρχείο:
secmind ingest scans/initial_tcp.xml
```

### Βήμα 3: Επισκόπηση Γραφήματος & Εντοπισμός Κενών (`gaps`)
```bash
# Γενική εικόνα κόμβων, ακμών και αρχείων τεκμηρίωσης
secmind status

# Λίστα όλων των Hosts (IP, OS, επίπεδο πρόσβασης, συνδεδεμένα VHosts, ανοιχτές υπηρεσίες)
secmind hosts

# Λίστα όλων των ευρημάτων (με φίλτρο κατάστασης αν θέλεις)
secmind findings
secmind findings --status VERIFIED

# Εντοπισμός Ευκαιριών Pivot (όπου έχεις credential αλλά όχι ακόμα shell) & Ανεξερεύνητων Υπηρεσιών!
secmind gaps

# Συμπιεσμένο υπογράφημα γύρω από έναν Host ή VHost (με token budget & secret redaction)
secmind trace 10.10.10.5 --hops 2 --max-nodes 30
```
*(Όλες οι εντολές ανάγνωσης υποστηρίζουν `--json` για scripting ή κατανάλωση από εργαλεία).*

### Βήμα 4: Χειροκίνητες Ενέργειες Αναλυτή (Το 20% της Ουσίας)
```bash
# Καταχώριση credential που βρέθηκε π.χ. σε metadata αρχείου PDF και σύνδεσή του με Host
secmind cred add \
  --user jdoe \
  --secret 'Summer2026!@#' \
  --scope corp.local \
  --type password \
  --leaked-from annual_report.pdf \
  --auth-to 10.10.10.5 \
  --verified

# Προβολή όλων των αποθηκευμένων credentials (εμφανίζει τα πλήρη secrets στον αναλυτή)
secmind creds

# Επικύρωση ευρήματος ή απόρριψη ως False Positive / Out-of-Scope
# (Κλειδώνει στη Βαθμίδα 3 ώστε κανένα μελλοντικό scan να μην το επαναφέρει σε DISCOVERED!)
secmind verify find_a1b2c3d4 -m "Επιβεβαιώθηκε RCE μέσω curl"
secmind fp find_9f8e7d6c -m "Εσωτερικό endpoint μπλοκαρισμένο από reverse proxy"
secmind oos svc_11223344 -m "Εκτός συμβολαίου πελάτη"

# Προσθήκη χειροκίνητου ευρήματος (π.χ. Business Logic / IDOR)
secmind note \
  --target api.corp.local \
  --title "IDOR στο /api/v1/users/{int} επιτρέπει ανάγνωση προφίλ τρίτων" \
  --severity high \
  -d "Με αλλαγή του ID από 101 σε 102 επιστρέφονται στοιχεία διαχειριστή"

# Ενημέρωση επιπέδου πρόσβασης μόλις πάρεις shell ή root/SYSTEM
secmind host set-access 10.10.10.5 USER
secmind host set-access 10.10.10.5 ADMIN

# Χειροκίνητη ένωση δύο IPs που ανήκουν στο ίδιο dual-homed μηχάνημα
secmind host merge 10.10.10.5 172.16.1.5

# Εξαγωγή τελικής αναφοράς Markdown με SHA-256 provenance references (εξ ορισμού κρύβει τα raw secrets)
secmind export -o report.md
secmind export -o verified_report.md --verified-only
```

### Βήμα 4β: 3-Tier Εντολές για Ταυτότητες, Pivoting & Raw Artifacts (`v0.5.0`)
```bash
# Tier 1: Ασφαλής read-only εισαγωγή από NetExec SQLite DB περιορισμένη αποκλειστικά στο scope σου
secmind import-nxc ~/.nxc/workspaces/default/smb.db --subnet 10.10.10.0/24

# Tier 2: Καταχώριση ταυτότητας (χωρίς κωδικό ακόμα), μυστικού, πρόσβασης, εσωτερικής πόρτας & διαδρομής Pivot
secmind add identity --user svc_sql --scope corp.local --source kerbrute
secmind add secret --type password --value 'Winter2026!' --user jdoe --scope corp.local --failed-on 10.10.10.12
secmind add access --host 10.10.10.5 --level USER_SHELL --via ssh --user jdoe
secmind add local-port --host 10.10.10.5 --port 3306 --service mysql
secmind add pivot --subnet 172.16.10.0/24 --via 10.10.10.5 --tool ligolo-ng --interface ligolo0
secmind pivots

# Tier 3: Επισύναψη raw αρχείου (με SHA-256) και προαγωγή επιβεβαιωμένου ευρήματος με διατήρηση provenance
secmind attach loot/diagnostic_collect.txt --target 10.10.10.5 --kind linpeas
secmind promote diagnostic_collect.txt --title "Local Privilege Escalation via Misconfigured Binary" --category PRIVESC --severity high
```

### Βήμα 5: Άμεση Επιθεώρηση της SQLite Βάσης (`engagement.db`)
Μπορείς να ανοίξεις το `engagement.db` με *DB Browser for SQLite*, *DBeaver* ή `sqlite3`:
```sql
SELECT * FROM v_hosts;
SELECT * FROM v_credentials;
SELECT * FROM v_findings;
SELECT * FROM v_pivots;
SELECT * FROM v_coverage_gaps;
```

### Βήμα 6 (Προαιρετικό): Οπτική Εξερεύνηση Γραφήματος (`secmind ui`)
Όλο το SecMind δουλεύει 100% από το τερματικό χωρίς κανένα GUI. **Μόνο όποτε θέλεις οπτική εικόνα** των συνδέσεων (όπως στο BloodHound, αλλά χωρίς θόρυβο), τρέχεις:
```bash
# Εκκίνηση του τοπικού Graph Explorer στο http://127.0.0.1:8484 (και άνοιγμα στον browser)
secmind ui --open

# Ή παράλληλα μαζί με τον Watcher σε ένα τερματικό:
secmind watch . --ui
```
* Ανοίγει σε καθαρή οθόνη αναζήτησης (προσαρμόζεται αυτόματα σε Light/Dark θέμα συστήματος).
* Επιλέγεις **Τοπολογία & Pivoting**, **Blast Radius** (Πράσινο `VALID`, Κόκκινο `FAILED`, Γκρι Διακεκομμένο `UNTESTED`), **Attack Path** ή **Host Focus**, ενώ τα ports/banners/endpoints εμφανίζονται καθαρά στο δεξί Side-Panel όταν κάνεις κλικ σε κόμβο.
* Με το κουμπί **`Save PNG -> evidence/`**, αποθηκεύεις το διάγραμμα της αλυσίδας επίθεσης κατευθείαν μέσα στον φάκελο `evidence/` του στόχου!

---

## 4. Σύνδεση με AI Agents (`agy` CLI στο Kali & Τοπικό Ollama)

### Α. Εφάπαξ Δήλωση του MCP Server στο Antigravity (`agy`)
Στο Kali Linux (ή στα Windows), πρόσθεσε το `secmind` στο `~/.gemini/config/mcp_config.json` (υπάρχει έτοιμο αρχείο στο `integrations/agy/mcp_config.json`):
```json
{
  "mcpServers": {
    "secmind": {
      "command": "secmind",
      "args": ["mcp"]
    }
  }
}
```
> **OpSec Σημείωση:** Εξ ορισμού, το `secmind mcp` αντικαθιστά όλα τα passwords/hashes με `[REDACTED:cred_...]` ώστε αν τρέχεις cloud μοντέλο (π.χ. **Gemini Flash** στο `agy`) να μη διαρρέουν ποτέ μυστικά εκτός μηχανήματος. Αν χρησιμοποιείς 100% τοπικό μοντέλο (π.χ. **Ollama**) και θέλεις το μοντέλο να βλέπει τις ωμές τιμές, μπορείς να περάσεις `"args": ["mcp", "--include-raw-secrets"]`.

### Β. Εκκίνηση Engagement με Αυτόματο `agy` Skill
Όταν ξεκινάς νέο target στο Kali:
```bash
secmind init ./htb-target --agy
cd ./htb-target
agy
```
Το `--agy` δημιουργεί αυτόματα το `.agents/skills/secmind-pentest/SKILL.md`. Μόλις ανοίξεις το `agy`, φορτώνει τόσο τα 7 MCP εργαλεία του SecMind όσο και τις οδηγίες του Skill!

### Γ. Τα 8 Διαθέσιμα Εργαλεία του `secmind mcp`
| MCP Tool | Ρόλος |
| :--- | :--- |
| `get_engagement_overview` | Επιστρέφει στατιστικά γραφήματος, λίστα hosts, redacted credentials και πλήθος κενών/pivots. |
| `get_host_context` | Cycle-safe υπογράφημα γύρω από IP/VHost με scoring, `max_nodes` budget & `omitted_summary`. |
| `find_coverage_gaps` | Εντοπίζει ευκαιρίες pivot (valid credentials χωρίς shell) και ανεξερεύνητες υπηρεσίες/endpoints. |
| `list_findings` | Λίστα ευρημάτων με φίλτρα `status` και `severity` + πηγές τεκμηρίωσης. |
| `get_evidence_by_id` | Ακριβή στοιχεία provenance (`raw_file_path`, `sha256_hash`, `notes`) ανά `ev_`, `find_` ή `ed_`. |
| `ingest_scan_output` | Ντετερμινιστική εισαγωγή αρχείου/φακέλου (`nmap`/`ffuf`/`nuclei`/`netexec`) από τον AI Agent. |
| `record_analyst_observation` | Καταχώριση επιβεβαιωμένων ευρημάτων (`add_note`), triage (`set_status`) και πρόσβασης (`set_host_access`). |
| `export_markdown_report` | Παραγωγή πλήρους αναφοράς Markdown με αλυσίδα πειστηρίων SHA-256 (`report.md`). |

---

## 5. Εκτέλεση Δοκιμών (Automated Tests)

```powershell
go test -v ./...
```

---

## 6. Οδικός Χάρτης (Roadmap)

- [x] **Milestone 1:** Core SQLite WAL Engine (5 πίνακες + 4 Views), Canonicalizer, State Precedence Lattice & Pure Parsers (`nmap`, `ffuf`, `nuclei`).
- [x] **Milestone 2:** Auto-Detecting Router, `fsnotify` Watcher Daemon με Settling Window & πλήρες Zero-Friction CLI.
- [x] **Milestone 3:** MCP Server (`secmind mcp` over JSON-RPC stdio) + αυτόματο Skill (`--agy`) για αυτοματοποίηση με το `agy` CLI (Gemini Flash / Ollama) στο Kali.
- [x] **Milestone 4:** Parser για NetExec (`nxc`) + `secmind export` για αυτόματη παραγωγή Markdown αναφοράς με SHA-256 provenance references.
- [x] **Milestone 5 (`v0.5.0`–`v0.5.1`):** Ontology v2 (`IDENTITY`, `SECRET`, `SUBNET`, `FINDING.category`), 3-Tier Ingestion (`potfile`, `Certipy JSON`, scoped `import-nxc`, `add pivot/access/local-port`, `attach` & `promote`) & Kali `~/Targets` tuning.
- [x] **Milestone 6 (`v0.6.0`):** Προαιρετικό, 100% offline Query-First Graph UI (`secmind ui`) ενσωματωμένο στο ίδιο single binary (`Topology`, `Blast Radius`, `Attack Path`, Side-Panel & PNG export στο `evidence/`).

Για τις εσωτερικές αρχιτεκτονικές προδιαγραφές και τα invariants του συστήματος, δες το [DESIGN.md](DESIGN.md).
