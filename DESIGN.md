# Rakos — Architecture Specification (DESIGN.md)

> **Single Source of Truth:** This document defines the core invariants, database schema, intermediate representation (IR), and canonicalization rules of **Rakos**.

---

## 1. Purpose & Philosophy

**Rakos** is a **100% Local-First, Zero-Friction Graph State & Context Engine** for penetration testing and security assessments:
* Passively ingests structured tool output files (`XML`, `JSON`, `JSONL`, logs, potfiles) from your target workspace directory.
* Consolidates entities and relationships into **a single portable SQLite file (`engagement.db`)** per target/engagement.
* Exposes clean SQLite Views and CLI commands for human analysts alongside a **Read-First MCP Server** for AI Agents (such as **Antigravity `agy` CLI** on Kali Linux or local **Ollama** models) and an optional **Offline Graph Explorer UI**.

### AI-Assisted Assessment Loop (`agy` on Kali)
1. The AI Agent calls `find_coverage_gaps` or `get_host_context` over MCP.
2. It identifies pending attack surface (e.g., an open HTTP service on port `8080` lacking web enumeration, or a valid credential not yet tested for shell access).
3. It runs standard Kali tools writing structured output to the watched folder (e.g., `ffuf ... -of json -o recon/ffuf_8080.json`).
4. The `rakos watch` daemon detects the file, waits for writes to settle (Settling Window), and atomically updates the graph.
5. The Agent receives a token-budgeted subgraph while raw cleartext secrets remain safely redacted (`[REDACTED]`) over MCP by default.

---

## 2. Core Algorithmic Invariants

### 2.1 Ingestion Pipeline, Debounce & Idempotency
1. **No Fragile Stdin Pipes:** Ingestion operates on structured files on disk or explicit micro-CLI commands.
2. **Settling Window:** Watched files are ingested only after `size` and `mtime` stabilize for at least `750ms` and pass format-level completeness checks (e.g., closing `</nmaprun>`).
3. **Pure Parsers:** Parsers never execute SQL. Every parser is a deterministic pure function:
   `Parse(raw []byte, meta SourceMeta) ([]GraphMutation, error)`
4. **Snapshot vs. Streaming (`.jsonl`) Files:**
   * Snapshot files (`nmap.xml`, `ffuf.json`, `certipy.json`): if `sha256_hash` already exists in `evidence`, ingestion short-circuits in `O(1)`.
   * Append-only files (`nuclei.jsonl`, `netexec.log`, `hashcat.potfile`): `last_offset` (in bytes) is tracked per `raw_file_path` so only newly appended lines are processed.
5. **SQLite Concurrency:** Configured with `PRAGMA journal_mode=WAL;`, `PRAGMA foreign_keys=ON;`, and `PRAGMA busy_timeout=5000;`. Each batch commits inside **a single atomic transaction**.

### 2.2 Entity Resolution & Canonical Keys
1. **Strict `HOST` vs. `VHOST` Separation:** An FQDN (`api.corp.local`) and an IP (`10.10.10.5`) are **never** merged into the same node, preserving Virtual Hosting relationships via `VHOST --[RESOLVES_TO]--> HOST`.
2. **Union-Find Merge for Dual-Homed `HOST` Nodes:** Two `HOST` nodes merge automatically only when sharing a strong hardware/cryptographic alias in `aliases` (`mac`, `ssh_hostkey`, `smb_guid`) or via explicit `rakos host merge`.
3. **`ENDPOINT` Canonicalization & Bounded Samples:**
   * Query parameter keys are sorted alphabetically (`?b=2&a=1` -> `?a&b`).
   * Numeric path segments and UUIDs collapse (`/api/users/102` -> `/api/users/{int}`, `/items/550e8400-...` -> `/items/{uuid}`).
   * `properties_json` retains a bounded `samples_by_status` map (up to 5 concrete URIs per HTTP status code) so exact high-interest URLs (`200`, `500`, etc.) are never lost.

#### Canonical Key Format (`canonical_key` — Ontology v2)
| Node Type | `canonical_key` Pattern | Example |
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

### 2.3 State Precedence Lattice (Analyst Triage Protection)
Edge and finding states follow a strict monotonic rank (`status_rank`):
* **Rank 1:** `DISCOVERED` (`rank = 1`) — emitted by automated parsers.
* **Rank 2:** `IN_PROGRESS` (`rank = 2`) — under active investigation.
* **Rank 3:** `VERIFIED`, `FALSE_POSITIVE`, `OUT_OF_SCOPE` (`rank = 3`) — analyst decision.

**Non-Downgrade Invariant:** Automated parsers (`is_manual = false`) can never downgrade `status_rank` or overwrite an equal/higher rank status. They only refresh `last_seen`, non-destructively merge `properties_json`, and link `edge_evidence`.

### 2.4 Cycle-Safe Graph Traversal & Coverage Gaps
* Every recursive `WITH RECURSIVE` CTE enforces both a hop limit (`depth <= max_hops`) and visited-node cycle prevention (`instr(visited_path, ',' || next_id || ',') = 0`).
* Coverage gaps and unexploited credential pivot opportunities are computed deterministically via `NOT EXISTS` anti-joins.

### 2.5 MCP Context Compression & Secret Redaction
* **Priority Scoring:** `VERIFIED` findings / credentials / manual notes (`100`) > open services & high-signal HTTP statuses `200/302/401/405/500` (`50`) > `403/404` & static assets (`10`).
* **Hard Node Budget:** Enforces `max_nodes` per response with an `omitted_summary` count per truncated node type.
* **OpSec Redaction:** Full secrets are stored locally in SQLite for the operator, while MCP responses and default Graph UI views mask `secret_value` as `[REDACTED:{cred_id}]` unless `--include-raw-secrets` is explicitly passed.

---

## 3. Database Schema (5 Core Tables + 5 SQLite Views)

### Core Property Graph Tables
1. `nodes`: `id`, `type`, `canonical_key`, `label`, `properties_json`, `first_seen`, `last_seen`
2. `aliases`: `alias_type`, `alias_value`, `node_id`
3. `edges`: `id`, `source_id`, `target_id`, `relation_type`, `status`, `status_rank`, `confidence`, `properties_json`, `first_seen`, `last_seen`
4. `evidence`: `id`, `source_tool`, `raw_file_path`, `sha256_hash`, `last_offset`, `ingested_at`, `notes`
5. `edge_evidence`: `edge_id`, `evidence_id`, `observed_at`

### Human-Readable SQLite Views
Inspect `engagement.db` directly in DB Browser for SQLite, DBeaver, or `sqlite3`:
* `v_hosts`: Consolidated host inventory (IP, OS, `access_level`, associated VHosts, open service count).
* `v_credentials`: Unified `IDENTITY` + `SECRET` view (`cred_id`, `scope`, `username`, `secret_type` including `[CRACKED]`, `secret_value`, `authenticated_targets`, `failed_targets`, `leaked_from`).
* `v_findings`: Findings with `category` (`VULN`, `PRIVESC`, `AD_ABUSE`, `MISCONFIG`), `severity`, `status`, target label, and provenance files.
* `v_pivots`: Internal `SUBNET` routes, gateway `HOST` (`REACHABLE_VIA`), tunneling `tool` (`ligolo-ng`/`chisel`/`ssh`), `interface`/`proxy`, and discovered subnet hosts (`IN_SUBNET`).
* `v_coverage_gaps`: Open services and endpoints still at `DISCOVERED` with no linked findings or triage.

---

## 4. Package Layout

```text
rakos/
├── DESIGN.md
├── README.md
├── LICENSE
├── go.mod
├── cmd/
│   └── rakos/            # CLI, Watcher, UI & MCP binary entrypoint
├── internal/
│   ├── model/            # GraphMutation IR, Ontology v2 types, State Lattice
│   ├── canon/            # Canonicalizer (IP, VHost, URL query sorting, path parameterization)
│   ├── store/            # Pure-Go SQLite (WAL) schema, queries & SQL Views
│   ├── engine/           # Atomic ingestion, SHA-256/offset idempotency, Union-Find merge, BFS
│   ├── ingest/           # File format auto-detection & completeness router
│   ├── watcher/          # fsnotify directory watcher with settling window
│   ├── importer/nxcdb/   # Read-only scoped NetExec SQLite importer
│   ├── parser/           # Pure deterministic parsers (nmap, ffuf, gobuster, nuclei, netexec, s3, certipy, potfile)
│   ├── cli/              # CLI commands, ANSI help, shell hooks (mktarget/settarget), self-updater
│   ├── mcp/              # JSON-RPC 2.0 MCP server over stdio
│   ├── ui/               # Optional embedded offline Query-First Graph Explorer UI
│   └── report/           # Markdown report exporter with SHA-256 provenance manifest
├── integrations/
│   ├── agy/              # Antigravity MCP config & pentest Skill
│   └── kali/             # Kali Linux .desktop launcher & menu icons
├── man/
│   └── rakos.1           # Linux manual page (man 1 rakos)
└── scripts/
    ├── install.sh        # Automated Linux / Kali installer
    └── install.ps1       # Automated Windows 11 PowerShell installer
```
