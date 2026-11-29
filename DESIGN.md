# SecMind — Αρχιτεκτονική Προδιαγραφή (DESIGN.md)

> **Single Source of Truth:** Αυτό το έγγραφο ορίζει τις αμετάβλητες συνθήκες (invariants), το σχήμα βάσης δεδομένων, την ενδιάμεση αναπαράσταση (IR) και τους κανόνες κανονικοποίησης του **SecMind** πριν από κάθε προσθήκη κώδικα.

---

## 1. Σκοπός & Φιλοσοφία

Το **SecMind** είναι ένας **100% Local-First, Zero-Friction Graph State & Context Engine** για security assessments και pentests:
* Διαβάζει παθητικά δομημένα αρχεία εξόδου εργαλείων (`XML`, `JSON`, `JSONL`) από τον φάκελο του εκάστοτε engagement.
* Ενοποιεί τις οντότητες και τις σχέσεις τους σε **ένα φορητό αρχείο SQLite (`engagement.db`)** ανά έργο.
* Εκθέτει καθαρά SQLite Views και CLI εντολές για τον αναλυτή, καθώς και έναν **Read-First MCP Server** για AI Agents (όπως το **Antigravity `agy` CLI με Gemini Flash** στο Kali ή τοπικό **Ollama**).

### Βρόχος Αυτοματοποίησης με AI Agent (`agy` στο Kali)
1. Ο AI Agent καλεί μέσω MCP τα `find_coverage_gaps` ή `get_host_context`.
2. Βλέπει τι εκκρεμεί (π.χ. ανοιχτή υπηρεσία HTTP στην πόρτα `8080` χωρίς web enumeration ή valid credential χωρίς δοκιμή πρόσβασης).
3. Εκτελεί το κατάλληλο εργαλείο στο Kali γράφοντας δομημένο αρχείο στον φάκελο παρακολούθησης (π.χ. `ffuf ... -of json -o workspace/web/ffuf_8080.json`).
4. Ο `secmind watch` daemon εντοπίζει το αρχείο, περιμένει να ολοκληρωθεί η εγγραφή (Settling Window) και ενημερώνει ατομικά το γράφημα.
5. Ο Agent λαμβάνει συμπιεσμένο context (υπογράφημα με token budget) και προχωρά στο επόμενο βήμα, ενώ τα ωμά passwords/hashes παραμένουν ασφαλή τοπικά στη SQLite (`[REDACTED]` στο MCP εξ ορισμού).

---

## 2. Οι 5+3 Αλγοριθμικοί Κανόνες (Invariants)

### 2.1 Ingestion Pipeline, Debounce & Idempotency
1. **Όχι Stdin Pipes:** Η είσοδος γίνεται από δομημένα αρχεία στο filesystem ή ρητές εντολές CLI.
2. **Settling Window:** Κάθε αρχείο επεξεργάζεται μόνο όταν τα `size` και `mtime` παραμείνουν σταθερά για τουλάχιστον `750ms` και περάσει δομικό έλεγχο ακεραιότητας.
3. **Pure Parsers:** Κανένας parser δεν εκτελεί SQL. Όλοι οι parsers είναι καθαρές συναρτήσεις:
   `Parse(raw []byte, meta SourceMeta) ([]GraphMutation, error)`
4. **Snapshot vs Streaming (`.jsonl`) Αρχεία:**
   * Για snapshot αρχεία (`nmap.xml`, `ffuf.json`), αν το `sha256_hash` υπάρχει ήδη στον πίνακα `evidence`, η εισαγωγή τερματίζει αμέσως σε `O(1)`.
   * Για append-only αρχεία (`nuclei.jsonl`), αποθηκεύεται το `last_offset` (σε bytes) ανά `raw_file_path` ώστε να διαβάζονται μόνο οι νέες γραμμές.
5. **SQLite Concurrency:** Ενεργοποίηση `PRAGMA journal_mode=WAL;`, `PRAGMA foreign_keys=ON;` και `PRAGMA busy_timeout=5000;`. Κάθε εισαγωγή εκτελείται σε **ένα ατομικό transaction**.

### 2.2 Entity Resolution & Canonical Keys
1. **Αυστηρός Διαχωρισμός `HOST` και `VHOST`:** Ένα FQDN (`api.corp.local`) και μια IP (`10.10.10.5`) **δεν** συγχωνεύονται στον ίδιο κόμβο, ώστε να μην καταστρέφεται το Virtual Hosting. Συνδέονται με ακμή `VHOST --[RESOLVES_TO]--> HOST`.
2. **Union-Find Merge για `HOST`:** Δύο κόμβοι `HOST` συγχωνεύονται αυτόματα μόνο αν μοιράζονται ισχυρό κλειδί ταυτότητας στον πίνακα `aliases` (`mac`, `ssh_hostkey`, `smb_guid`) ή με ρητή εντολή χρήστη.
3. **Κανονικοποίηση `ENDPOINT` & Samples:**
   * Τα query parameters ταξινομούνται αλφαβητικά ως προς τα κλειδιά τους (`?b=2&a=1` -> `?a&b`).
   * Αριθμητικά segments και UUIDs σε paths συμπτύσσονται (`/api/users/102` -> `/api/users/{int}`, `/items/550e8400-...` -> `/items/{uuid}`).
   * Στο `properties_json` του κόμβου `ENDPOINT` διατηρείται bounded λίστα `samples_by_status` (έως 5 πραγματικά URLs ανά HTTP status code) ώστε να μη χάνεται ποτέ το ακριβές URI που έδωσε π.χ. `500` ή `200`.

#### Μορφή Κανονικών Κλειδιών (`canonical_key` — Ontology v2)
| Node Type | Μορφή `canonical_key` | Παράδειγμα |
| :--- | :--- | :--- |
| `HOST` | `host:{ip_or_uid}` | `host:10.10.10.5` |
| `VHOST` | `vhost:{lowercase_fqdn}` | `vhost:app.corp.local` |
| `SUBNET` | `subnet:{normalized_cidr}` | `subnet:172.16.10.0/24` |
| `SERVICE` | `svc:{host_key}:{proto}:{port}[:local]` | `svc:host:10.10.10.5:tcp:3306:local` |
| `ENDPOINT` | `ep:{svc_key}:{vhost_or_ip}:{method}:{norm_path}` | `ep:svc:host:10.10.10.5:tcp:443:app.corp.local:GET:/api/users/{int}?active` |
| `IDENTITY` | `ident:{scope}:{username}` | `ident:corp.local:jdoe` |
| `SECRET` | `sec:{type_or_hash}:{sha256_fp}` | `sec:hash:9f86d081884c7d65` |
| `FINDING` | `find:{target_key}:{detector_id}` | `find:svc:host:10.10.10.5:tcp:445:smb-signing-disabled` |
| `ARTIFACT` | `art:{sha256_or_slug}` | `art:e3b0c44298fc1c14` |

### 2.3 State Precedence Lattice (Προστασία Ανθρώπινης Ανάλυσης)
Οι καταστάσεις ακολουθούν αυστηρή αριθμητική ιεραρχία (`status_rank`):
* **Βαθμίδα 1:** `DISCOVERED` (`rank = 1`) — παράγεται από όλους τους αυτοματοποιημένους parsers.
* **Βαθμίδα 2:** `IN_PROGRESS` (`rank = 2`) — υπό έλεγχο.
* **Βαθμίδα 3:** `VERIFIED`, `FALSE_POSITIVE`, `OUT_OF_SCOPE` (`rank = 3`) — τελική απόφαση αναλυτή.

**Κανόνας Μη-Υποβάθμισης:** Ένας αυτοματοποιημένος parser (`is_manual = false`) δεν επιτρέπεται ποτέ να μειώσει υπάρχον `status_rank` ούτε να αλλάξει κατάσταση ίσης/ανώτερης βαθμίδας. Ενημερώνει μόνο το `last_seen`, εμπλουτίζει μη-καταστροφικά το `properties_json` και προσθέτει εγγραφή στον πίνακα `edge_evidence`.

### 2.4 Cycle-Safe Graph Traversal & Coverage Gaps
* Κάθε αναδρομικό `WITH RECURSIVE` query επιβάλλει όριο βάθους (`depth <= max_hops`) και path tracking (`instr(visited_path, ',' || next_id || ',') = 0`).
* Τα κενά κάλυψης (Coverage Gaps) υπολογίζονται ντετερμινιστικά μέσω `NOT EXISTS` anti-joins.

### 2.5 MCP Context Compression & Secret Redaction
* **Scoring:** `VERIFIED` findings / credentials / manual notes (`100`) > ενεργά services & ενδιαφέροντα HTTP statuses `200/302/401/405/500` (`50`) > `403/404` & static assets (`10`).
* **Hard Budget:** Σκληρό όριο `max_nodes` ανά απόκριση MCP, με πεδίο `omitted_summary` για όσα κόπηκαν.
* **OpSec Redaction:** Στη SQLite αποθηκεύονται **όλα** τα secrets κανονικά για τον χρήστη. Στο MCP layer το πεδίο `secret_value` αντικαθίσταται εξ ορισμού από `[REDACTED:{cred_id}]` (εκτός αν δοθεί ρητά `--include-raw-secrets`).

---

## 3. Σχήμα Βάσης Δεδομένων (5 Core Πίνακες + 4 SQLite Views)

### Πυρήνας Γραφήματος (5 Πίνακες)
1. `nodes`: `id`, `type`, `canonical_key`, `label`, `properties_json`, `first_seen`, `last_seen`
2. `aliases`: `alias_type`, `alias_value`, `node_id`
3. `edges`: `id`, `source_id`, `target_id`, `relation_type`, `status`, `status_rank`, `confidence`, `properties_json`, `first_seen`, `last_seen`
4. `evidence`: `id`, `source_tool`, `raw_file_path`, `sha256_hash`, `last_offset`, `ingested_at`, `notes`
5. `edge_evidence`: `edge_id`, `evidence_id`, `observed_at`

### Προβολές Χρήστη (Human-Readable SQLite Views)
Για άμεση επιθεώρηση της `engagement.db` από τον αναλυτή (π.χ. μέσω DB Browser for SQLite, DBeaver ή CLI):
* `v_hosts`: Συγκεντρωτική εικόνα κάθε host (IP, OS, `access_level`, συνδεδεμένα VHosts, πλήθος ανοιχτών services).
* `v_credentials`: Ενοποιημένη εικόνα `IDENTITY` + `SECRET` (`cred_id`, `scope`, `username`, `secret_type` με `[CRACKED]`, `secret_value` / `cleartext_value`, `authenticated_targets`, `failed_targets` από `AUTH_FAILED_ON`, `leaked_from`).
* `v_findings`: Όλα τα ευρήματα με `category` (`VULN`, `PRIVESC`, `AD_ABUSE`, `MISCONFIG`), `severity`, `status`, target κόμβο και τις πηγές τεκμηρίωσης (`evidence` files).
* `v_pivots`: Εσωτερικά υποδίκτυα (`SUBNET`), μέσω ποιου gateway `HOST` είναι προσβάσιμα (`REACHABLE_VIA`), `tool` (`ligolo-ng`/`chisel`/`ssh`), `interface`/`proxy` και πλήθος συνδεδεμένων hosts (`IN_SUBNET`).
* `v_coverage_gaps`: Ανοιχτές υπηρεσίες και endpoints που βρίσκονται ακόμα σε `DISCOVERED` χωρίς συσχετισμένα ευρήματα ή περαιτέρω έλεγχο.

---

## 4. Δομή Πακέτων (Go Standard Layout)

```text
SecMind/
├── DESIGN.md
├── go.mod
├── cmd/
│   └── secmind/          # CLI & MCP Server binary entrypoint
├── internal/
│   ├── model/            # GraphMutation IR, Node/Edge types, State Precedence Lattice
│   ├── canon/            # Canonicalizer (IP, VHost, URL query sorting, path parameterization)
│   ├── store/            # Pure-Go SQLite (WAL) migrations, queries & SQL Views
│   ├── engine/           # Atomic ingestion, SHA-256/offset idempotency, Host merge
│   └── parser/           # Pure deterministic parsers (μηδέν SQL)
│       ├── nmap/         # Nmap XML (-oX)
│       ├── ffuf/         # ffuf JSON (-of json)
│       └── nuclei/       # Nuclei JSONL (-jsonl)
└── testdata/
    └── fixtures/         # Στατικά δείγματα εξόδου για τα tests του Milestone 1
```
