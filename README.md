# SecMind 🧠

**Local-First Graph-Based State & Context Engine για Pentesting & Security Assessments**

Το **SecMind** είναι το «μυαλό» ανάμεσα στα εργαλεία ασφαλείας του Kali Linux και στον αναλυτή / AI Agent. Παρακολουθεί παθητικά τα δομημένα αρχεία εξόδου των εργαλείων (`Nmap XML`, `ffuf JSON`, `Nuclei JSONL`), τα μετατρέπει ντετερμινιστικά σε ένα ενιαίο γράφημα γνώσης μέσα σε **ένα φορητό αρχείο SQLite (`engagement.db`)** ανά έργο, και προσφέρει:
* **Μηδενική τριβή (Zero-Friction Capture):** Χωρίς εύθραυστα stdin pipes που σπάνε το τερματικό και χωρίς βαριά Enterprise εργαλεία (DefectDojo).
* **Entity Resolution χωρίς καταστροφή του Virtual Hosting:** Αυστηρός διαχωρισμός `HOST` (IP/μηχάνημα) και `VHOST` (FQDN/domain), με αυτόματο Union-Find merge μόνο όταν εντοπίζεται ισχυρό κλειδί ταυτότητας (`MAC`, `SSH HostKey`, `SMB GUID`).
* **State Precedence Lattice:** Κανένα επαναληπτικό scan δεν διαγράφει ή υποβαθμίζει ανθρώπινη ανάλυση (`VERIFIED`, `FALSE_POSITIVE`, `OUT_OF_SCOPE`).
* **Πλήρης Ιχνηλασιμότητα (M:N Provenance):** Κάθε σχέση και εύρημα συνδέεται με τα ακριβή αρχεία πειστηρίων (`SHA-256` & streaming byte offsets).
* **Έτοιμα SQLite Views & AI Context Compression:** Καθαρές προβολές (`v_hosts`, `v_credentials`, `v_findings`, `v_coverage_gaps`) για τον αναλυτή και cycle-safe υπογραφήματα με secret redaction για AI Agents (π.χ. `agy` CLI ή Ollama).

---

## Τι έχει υλοποιηθεί (Milestone 1)

- **Core SQLite Graph Store (`internal/store`):** Pure-Go SQLite (`modernc.org/sqlite`, `CGO_ENABLED=0`) σε `WAL` mode με 5 βασικούς πίνακες (`nodes`, `aliases`, `edges`, `evidence`, `edge_evidence`) και 4 αναγνώσιμα SQLite Views.
- **Canonicalizer (`internal/canon`):** Κανονικοποίηση κλειδιών, αλφαβητική ταξινόμηση query parameters και σύμπτυξη παραμετρικών paths (`/api/v1/users/{int}`, `{uuid}`, `{hex}`) με διατήρηση πραγματικών δειγμάτων ανά HTTP status code (`samples_by_status`).
- **Graph Engine (`internal/engine`):** Ατομικά transactions, `O(1)` SHA-256 idempotency για snapshots, incremental `last_offset` parsing για live `.jsonl` αρχεία, Union-Find Host Merge, και Bounded BFS traversal με ντετερμινιστικό scoring & token budgeting.
- **Deterministic Parsers (`internal/parser`):** Καθαρές συναρτήσεις (χωρίς SQL) για `nmap` (`-oX`), `ffuf` (`-of json`) και `nuclei` (`-jsonl`).

---

## Εγκατάσταση & Build

### Προαπαιτούμενα
* **Go 1.24+** (χωρίς καμία εξάρτηση από C compiler / CGO).

### Native Build (Windows)
```powershell
$env:CGO_ENABLED = "0"
go build -o dist/secmind.exe ./cmd/secmind
```

### Cross-Compile Αυτόνομου Binary για Kali Linux (από Windows ή Linux)
```powershell
$env:CGO_ENABLED = "0"
$env:GOOS = "linux"
$env:GOARCH = "amd64"
go build -o dist/secmind-linux-amd64 ./cmd/secmind
```
Μεταφέρεις απλώς το `secmind-linux-amd64` στο Kali Linux (`chmod +x secmind && sudo mv secmind /usr/local/bin/`) — δεν απαιτείται κανένα επιπλέον πακέτο ή βιβλιοθήκη.

---

## Βασική Χρήση & Δοκιμές

```bash
# Έλεγχος έκδοσης
secmind version

# Αρχικοποίηση βάσης για νέο engagement
secmind init engagement.db

# Εκτέλεση όλης της σουίτας ελέγχων
go test -v ./...
```

Για την πλήρη αρχιτεκτονική προδιαγραφή, δες το [DESIGN.md](DESIGN.md).
