# SecMind 🧠

**Local-First Graph-Based State & Context Engine για Pentesting & Security Assessments**

Το **SecMind** λειτουργεί ως το κεντρικό «μυαλό» ανάμεσα στα εργαλεία ασφαλείας (Kali Linux) και στον αναλυτή ή τον AI Agent. Παρακολουθεί παθητικά τα δομημένα αρχεία εξόδου των εργαλείων σου, τα μετατρέπει ντετερμινιστικά σε ένα ενιαίο γράφημα γνώσης μέσα σε **ένα φορητό αρχείο SQLite (`engagement.db`)** ανά έργο, και απαντά ακαριαία σε ερωτήματα συσχέτισης και κάλυψης (coverage gaps) χωρίς βαριά Enterprise εργαλεία (DefectDojo) και χωρίς εύθραυστα `stdin` pipes.

---

## 1. Τι Ακριβώς Έχουμε Υλοποιήσει (Milestones 1–4 Ολοκληρωμένα)

### Πυρήνας Γραφήματος & Αποθήκευσης (Milestone 1)
* **Pure-Go SQLite Engine (`internal/store`):** Ενσωματωμένη SQLite (`modernc.org/sqlite` με `CGO_ENABLED=0`) σε `WAL` mode για ταυτόχρονη ανάγνωση/εγγραφή χωρίς εξωτερικές υπηρεσίες.
* **Ευέλικτο Property-Graph Σχήμα (5 Πίνακες):** `nodes`, `aliases`, `edges`, `evidence` και `edge_evidence` (πολλά-προς-πολλά provenance ώστε πολλαπλά εργαλεία να επιβεβαιώνουν την ίδια σχέση με πλήρες ιστορικό SHA-256).
* **4 Έτοιμα SQLite Views για τον Αναλυτή:** `v_hosts`, `v_credentials`, `v_findings` και `v_coverage_gaps` ώστε να ανοίγεις την `engagement.db` σε οποιονδήποτε SQLite viewer και να βλέπεις καθαρούς πίνακες αντί για ωμά JSON.
* **Έξυπνη Κανονικοποίηση & Entity Resolution (`internal/canon`, `internal/engine`):**
  * **Διαχωρισμός `HOST` (IP) και `VHOST` (Domain/FQDN)** μέσω ακμής `RESOLVES_TO` ώστε να μην καταστρέφεται το Virtual Hosting.
  * **Union-Find Host Merge:** Αυτόματη συγχώνευση δύο IPs του ίδιου μηχανήματος μόνο με ισχυρό κλειδί ταυτότητας (`MAC`, `SSH HostKey fingerprint`, `SMB GUID`) ή με ρητή εντολή χρήστη.
  * **Σύμπτυξη Παραμετρικών URLs:** Μετατρέπει `/api/v1/users/101?b=2&a=1` και `/api/v1/users/102?a=1&b=2` στον ίδιο κόμβο `/api/v1/users/{int}?a&b`, διατηρώντας παράλληλα έως 5 πραγματικά URL δείγματα ανά HTTP status code (`samples_by_status`) ώστε να μη χάνεται ποτέ το ακριβές ID που προκάλεσε π.χ. `500 Error`.
* **State Precedence Lattice:** Αυστηρή ιεραρχία `DISCOVERED (1) < IN_PROGRESS (2) < VERIFIED | FALSE_POSITIVE | OUT_OF_SCOPE (3)`. Κανένα επαναληπτικό scan δεν μπορεί να ακυρώσει ή να υποβαθμίσει ανθρώπινη απόφαση.
* **4 Καθαροί (Pure) Parsers (`internal/parser`):**
  * **Nmap XML (`-oX`):** Εξαγωγή hosts, MAC/OS, VHosts, ανοιχτών ports/services, SSH hostkeys και ευρημάτων NSE scripts (π.χ. SMB signing, anonymous FTP).
  * **ffuf JSON (`-of json`):** Εξαγωγή VHosts (συμπεριλαμβανομένου Host header fuzzing), κανονικοποιημένων endpoints και HTTP status samples.
  * **Nuclei JSONL (`-jsonl`):** Incremental/streaming ανάγνωση γραμμή-γραμμή μέσω `last_offset` (διαβάζει μόνο τις νέες γραμμές όσο τρέχει το scan).
  * **NetExec / CrackMapExec Logs (`--log` / `.log`):** Αφαίρεση ANSI χρωμάτων, εξαγωγή OS & domain banners, credentials (passwords & NTLM hashes), `(Pwn3d!)` markers, SMB shares και αυτόματος εντοπισμός writable shares & disabled SMB signing.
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

---

## 2. Οδηγίες Εγκατάστασης

### Προαπαιτούμενα (για Build από τον Κώδικα)
* **Go 1.24+** (δεν απαιτείται GCC / CGO — το εκτελέσιμο είναι 100% αυτόνομο).

### Α. Build & Χρήση σε Windows 11
```powershell
git clone https://github.com/Kontses/SecMind.git
cd SecMind

$env:CGO_ENABLED = "0"
go build -o dist/secmind.exe ./cmd/secmind

# Έλεγχος λειτουργίας
.\dist\secmind.exe version
```

### Β. Cross-Compile από Windows & Εγκατάσταση σε Kali Linux
Από το Windows μηχάνημά σου παράγεις έτοιμο Linux static binary σε 1 δευτερόλεπτο:
```powershell
$env:CGO_ENABLED = "0"
$env:GOOS = "linux"
$env:GOARCH = "amd64"
go build -o dist/secmind-linux-amd64 ./cmd/secmind
```
Στη συνέχεια μεταφέρεις το `dist/secmind-linux-amd64` στο Kali Linux (π.χ. μέσω `scp` / Tailscale / shared folder) και το εγκαθιστάς:
```bash
chmod +x secmind-linux-amd64
sudo mv secmind-linux-amd64 /usr/local/bin/secmind

secmind version
```
*(Εναλλακτικά, αν έχεις Go απευθείας στο Kali: `CGO_ENABLED=0 go build -o secmind ./cmd/secmind`)*

---

## 3. Οδηγός Χειρισμού (Ροή Πραγματικού Engagement)

Από προεπιλογή το SecMind χρησιμοποιεί το αρχείο `engagement.db` στον τρέχοντα φάκελο. Μπορείς να ορίσεις διαφορετική βάση είτε με `--db /path/to/project.db` σε οποιαδήποτε εντολή είτε μέσω της μεταβλητής περιβάλλοντος `export SECMIND_DB=/path/to/project.db`.

### Βήμα 1: Αρχικοποίηση & Εκκίνηση του Watcher
Σε ένα τερματικό στο Kali φτιάχνεις τον φάκελο του έργου και αφήνεις τον daemon να παρακολουθεί:
```bash
secmind init ./corp-pentest
cd ./corp-pentest

# Ξεκινά την παθητική παρακολούθηση όλων των υποφακέλων (scans/, web/, findings/, loot/)
secmind watch .
```

### Βήμα 2: Εκτέλεση Εργαλείων (Μηδενική Αλλαγή στη Ροή σου)
Σε άλλα τερματικά (ή μέσω του `agy` AI agent) τρέχεις κανονικά τα εργαλεία σου σώζοντας δομημένα outputs μέσα στον φάκελο:
```bash
# 1. Port & Service Discovery (Nmap XML)
nmap -sC -sV -O -oX scans/initial_tcp.xml 10.10.10.0/24

# 2. Web Content / VHost Discovery (ffuf JSON)
ffuf -u http://10.10.10.5:8080/FUZZ -H "Host: api.corp.local" -w /usr/share/seclists/Discovery/Web-Content/common.txt -of json -o web/ffuf_api.json

# 3. Vulnerability Scanning (Nuclei JSONL — ενημερώνει τη βάση live γραμμή-γραμμή!)
nuclei -u http://api.corp.local:8080 -jsonl -o findings/nuclei_api.jsonl

# 4. SMB / Active Directory / WinRM Enumeration (NetExec log)
nxc smb 10.10.10.0/24 -u jdoe -p 'Summer2026!@#' --shares --log scans/nxc_smb.log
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

### Βήμα 5: Άμεση Επιθεώρηση της SQLite Βάσης (`engagement.db`)
Μπορείς να ανοίξεις το `engagement.db` με *DB Browser for SQLite*, *DBeaver* ή `sqlite3`:
```sql
SELECT * FROM v_hosts;
SELECT * FROM v_credentials;
SELECT * FROM v_findings;
SELECT * FROM v_coverage_gaps;
```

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

Για τις εσωτερικές αρχιτεκτονικές προδιαγραφές και τα invariants του συστήματος, δες το [DESIGN.md](DESIGN.md).
