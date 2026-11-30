<div align="center">
  <img src="assets/rakos.png" width="128" height="128" alt="Rakos Logo" />
  <h1>Rakos</h1>
  <p><strong>Local-First Graph State &amp; Context Engine για Pentesting &amp; Security Assessments</strong></p>
  <p>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-2563eb.svg" alt="MIT License" /></a>
    <img src="https://img.shields.io/badge/Go-Pure%20Static%20(CGO__ENABLED%3D0)-00ADD8.svg" alt="Pure Go" />
    <img src="https://img.shields.io/badge/Platform-Kali%20Linux%20%7C%20Windows-557C94.svg" alt="Platform" />
  </p>
</div>

---

## Η Φιλοσοφία του «Ρακοσυλλέκτη» (Γιατί `Rakos`;)

Σε κάθε pentest, εργαστήριο ή CTF, δεκάδες εργαλεία αφήνουν πίσω τους ένα βουνό από σκόρπια «κουρέλια» πληροφορίας: XML από scans, ξεχασμένα JSON, μισο-σπασμένα hashes σε potfiles, credentials μέσα σε logs και πρόχειρες σημειώσεις.

Όπως ακριβώς ο **ρακοσυλλέκτης** γυρνάει με το καρότσι του, μαζεύει ό,τι άλλοι προσπερνούν, ξεδιαλέγει τη σαβούρα και κρατάει ό,τι έχει πραγματική αξία — έτσι και το **Rakos** μαζεύει αθόρυβα κάθε σκόρπιο εύρημα από τον φάκελο του στόχου σου και το ενώνει σε ένα καθαρό, τοπικό γράφημα επίθεσης (`engagement.db`), έτοιμο για σένα και τους AI Agents σου.

## Γιατί είναι Χρήσιμο
* **Τέλος στις χαμένες πληροφορίες:** Συσχετίζει αυτόματα hosts, VHosts, εσωτερικά subnets, credentials, hashes και ευρήματα σε ένα ενιαίο φορητό αρχείο SQLite ανά στόχο.
* **Μηδέν τριβή & μηδέν ψευδαισθήσεις (Hallucinations):** Δεν χρησιμοποιεί εύθραυστα `stdin` pipes ούτε LLM για το parsing. Διαβάζει ντετερμινιστικά τα αρχεία εξόδου των εργαλείων σου.
* **Προστασία Ανθρώπινης Ανάλυσης (State Lattice):** Ό,τι μαρκάρεις ως `VERIFIED`, `FALSE_POSITIVE` ή `OUT_OF_SCOPE` δεν ακυρώνεται ποτέ από επαναληπτικά scans.
* **Έτοιμο για AI (`MCP`) & Οπτική Ανάλυση (`UI`):** Εκθέτει συμπιεσμένο context μέσω MCP (με αυτόματη απόκρυψη κωδικών `[REDACTED]`) και προαιρετικό offline Graph UI τύπου BloodHound.

---

## Μεθοδολογία (3-Tier Ingestion)

| Επίπεδο | Τι Καλύπτει | Πώς Λειτουργεί |
| :--- | :--- | :--- |
| **Tier 1: Auto-Ingest** | `Nmap` (`-oA`/`-oX`), `ffuf` (`-of json`), `Nuclei` (`-jsonl`), `NetExec` (`--log` & scoped SQLite DB), `Certipy` (`-json`), `Hashcat` (`.potfile`) | Παθητική παρακολούθηση φακέλου (`rakos watch`) ή `rakos ingest`. Το `.potfile` αναβαθμίζει αυτόματα υπάρχοντα hashes σε `[CRACKED]`. |
| **Tier 2: Micro-CLI** | Usernames, cleartext secrets, SSH keys, shells, `127.0.0.1` ports, Ligolo/SOCKS pivots | Γρήγορες εντολές μιας γραμμής (`rakos add identity / secret / access / pivot / local-port`). |
| **Tier 3: Artifacts** | LinPEAS, WinPEAS, `.kdbx`, configs, flags | Επισύναψη με SHA-256 (`rakos attach`) και προαγωγή μόνο των πραγματικών ευρημάτων (`rakos promote`) με διατήρηση provenance. |

---

## Εγκατάσταση

Το Rakos είναι γραμμένο σε **Pure Go (`CGO_ENABLED=0`)** — όλα τα requirements κατεβαίνουν και ενσωματώνονται αυτόματα σε ένα μόνο εκτελέσιμο χωρίς ανάγκη για `gcc` ή εξωτερική SQLite.

**Kali Linux / Debian / Ubuntu** *(εγκαθιστά αυτόματα το `rakos`, το `man rakos` και το εικονίδιο στο Kali Menu)*:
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

## Τρόπος Λειτουργίας (Βασική Ροή)

```bash
# 1. Δημιουργία φακέλων στόχου (recon/, exploits/, loot/, evidence/) & εκκίνηση παρακολούθησης
rakos init ./10.10.10.5 --agy
cd ./10.10.10.5
rakos watch .

# 2. Εκτέλεση εργαλείων κανονικά (σε άλλο τερματικό)
nmap -sC -sV -oA recon/initial 10.10.10.5
ffuf -u http://10.10.10.5/FUZZ -w common.txt -of json -o recon/ffuf.json
nxc smb 10.10.10.5 -u jdoe -p 'Pass!' --shares --log recon/nxc.log

# 3. Έλεγχος κενών κάλυψης, pivots ή άνοιγμα του προαιρετικού Graph UI
rakos gaps
rakos ui --open

# 4. Εξαγωγή τελικής αναφοράς Markdown με SHA-256 provenance
rakos export -o report.md
```

> **Συνεργασία με `~/Targets` & `$TARGET`:** Αν βρίσκεσαι σε υποφάκελο (π.χ. `exploits/`), το `rakos` εντοπίζει αυτόματα τη γονική `engagement.db`, ενώ αν έχεις ενεργό `$TARGET` στο shell σου δεν χρειάζεται να γράφεις `--target` / `--host`.
>
> **Σύνδεση με AI Agent (`agy`):** Δήλωσε μία φορά το `{"mcpServers": {"rakos": {"command": "rakos", "args": ["mcp"]}}}` στο `~/.gemini/config/mcp_config.json`.

---

## Εντολές CLI & Βοήθεια

Για αναλυτικές επιλογές τρέξε `rakos --help`, `rakos <εντολή> --help` ή `man rakos` (σε Linux).

| Εντολή | Περιγραφή |
| :--- | :--- |
| `rakos init [dir] [--agy]` | Δημιουργία φακέλων στόχου, `engagement.db` και προαιρετικά του AI Skill. |
| `rakos watch [dir] [--ui]` | Αυτόματη παρακολούθηση και εισαγωγή νέων αρχείων εξόδου. |
| `rakos ingest <path>` | Χειροκίνητη εισαγωγή αρχείου ή ολόκληρου φακέλου. |
| `rakos import-nxc <db> [--subnet C]` | Ασφαλής read-only εισαγωγή από NetExec SQLite DB εντός scope. |
| `rakos status` / `hosts` / `pivots` | Σύνοψη γραφήματος, λίστα συστημάτων και ενεργών διαδρομών pivot. |
| `rakos creds` / `findings` / `gaps` | Προβολή διαπιστευτηρίων, ευρημάτων και ανεξερεύνητων υπηρεσιών/pivots. |
| `rakos trace [target]` | Εξαγωγή συμπιεσμένου υπογραφήματος γύρω από έναν στόχο. |
| `rakos add <identity\|secret\|access\|pivot\|local-port>` | Γρήγορη καταχώριση χειροκίνητων ευρημάτων, shells και δικτυακών tunnels. |
| `rakos attach <file>` / `promote <art>` | Επισύναψη raw αρχείου με SHA-256 και προαγωγή του σε επιβεβαιωμένο εύρημα. |
| `rakos verify` / `fp` / `oos <id>` | Κλείδωμα ευρήματος ως `VERIFIED`, `FALSE_POSITIVE` ή `OUT_OF_SCOPE`. |
| `rakos ui [--port 8484] [--open]` | Προαιρετικό offline Graph UI (Τοπολογία, Blast Radius, Attack Path & PNG export). |
| `rakos mcp` | Εκκίνηση του MCP Server (JSON-RPC 2.0 over stdio). |
| `rakos export [-o report.md]` | Παραγωγή τεχνικής αναφοράς Markdown με πλήρες μητρώο SHA-256 πειστηρίων. |

---

## Open-Source & Fine-Tuning για το Σύστημά σου

Το **Rakos** διατίθεται ανοιχτά υπό την άδεια **[MIT License](LICENSE)** με καθαρά **DIY, self-hosted & local-first** φιλοσοφία (μηδέν cloud, μηδέν τηλεμετρία, μηδέν κλειδωμένα formats). Κάθε αναλυτής έχει διαφορετική ροή εργασίας, γι' αυτό η αρχιτεκτονική του είναι φτιαγμένη ώστε να κάνεις εύκολα **fine-tuning** στα μέτρα σου:

* **Δομή Workspace & Shell Hooks:** Προσάρμοσε τις μεταβλητές `RAKOS_TARGETS_DIR`, `RAKOS_DB` και `$TARGET` ώστε να κουμπώνουν απευθείας στις δικές σου συναρτήσεις Zsh/Bash (π.χ. `mktarget` / `settarget` στο Kali).
* **Custom Parsers σε Λίγες Γραμμές (`internal/parser/`):** Κάθε parser είναι μια αυτόνομη συνάρτηση Go (`bytes -> GraphMutation`), ώστε να προσθέτεις εύκολα υποστήριξη για τα δικά σου εργαλεία και scripts.
* **Ανοιχτή Βάση SQLite & Views (`engagement.db`):** Διάβασε ή επέκτεινε απευθείας τα έτοιμα SQL Views (`v_hosts`, `v_attack_surface`, `v_pivots`), προσάρμοσε τους φακούς του Graph UI (`internal/ui/`) ή σύνδεσε το δικό σου τοπικό AI setup μέσω MCP.

Για τις αναλυτικές τεχνικές προδιαγραφές και το σχήμα βάσης, δες το [DESIGN.md](DESIGN.md).
