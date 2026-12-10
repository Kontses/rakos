# Rakos — Architecture Specification (DESIGN.md)

> **Single Source of Truth (v1.1.0):** This document defines the core invariants, database schema, cognitive context model, intermediate representation (IR), and security architecture of **Rakos**.

---

## 1. Purpose & Philosophy

**Rakos** is a **100% Local-First, Zero-Friction Graph State & Cognitive Context Engine** for Network, Web, and Active Directory penetration testing:
* **Explicit Opt-In Capture & Passive Ingestion:** Captures tool runs explicitly via `rakos run -- <cmd>` (`rk <cmd>`) or passively via `rakos watch` without hijacking bare system binaries in the operator's shell.
* **Single Portable SQLite Database (`engagement.db`):** Consolidates discovered entities, relationships, **Pinned Scope/RoE Guardrails**, and **Active Analyst Hypotheses (`Intents`)** into one `0600` SQLite WAL database per target.
* **Dual Human + AI Interface:** Exposes clean SQLite Views, `rakos resume` session handoffs, a **Guardrail-Pinned MCP Server** for AI Agents (`agy` CLI, Claude Code, local Ollama), and a **CSRF/DNS-Rebinding-Hardened Localhost Graph Explorer UI**.

### AI-Assisted Assessment Loop (`agy` / Ollama)
1. The AI Agent calls `get_engagement_overview` or `find_coverage_gaps` over MCP and immediately receives **pinned `guardrails`** (`out_of_scope`, `lockout_policy`, `rate_limit`, `rules`) alongside **`active_intents`** and live pivot tunnel states (`UP` / `DOWN` / `TOPOLOGY_ONLY`).
2. Targets matching `out_of_scope` CIDRs, IPs, or FQDNs/wildcards are **deterministically suppressed** from coverage gaps and pivot opportunities.
3. The Agent runs standard Kali tools explicitly via `rakos run -- <cmd>` (or writes structured files into watched directories).
4. `rakos` parses the output deterministically (`bytes -> []GraphMutation`), queues high-confidence transcript loot into `.rakos/suggestions.json` for human approval, and updates `engagement.db` atomically.
5. Secrets remain safely redacted (`[REDACTED:...]`) over MCP and default CLI/UI views unless explicitly revealed by the operator.

---

## 2. Core Algorithmic & Architectural Invariants

### 2.1 Explicit Capture (`rk`) & Passive Ingestion Pipeline
1. **No Transparent Shell Hijacking:** Rakos intentionally avoids wrapping bare binaries (`nmap`, `aws`, `ffuf`, etc.) in the user's shell to guarantee zero interference with pipes, subshells, exit codes, or non-engagement workloads. Operators opt in explicitly via `rk <cmd>` (`rakos run -- <cmd>`) or run `rakos watch --daemon`.
2. **Settling Window:** Watched files are ingested only after `size` and `mtime` stabilize for at least `750ms` and pass format-level completeness checks (e.g., closing `</nmaprun>` or `</ListBucketResult>`).
3. **Pure Deterministic Parsers:** Parsers never execute SQL. Every parser is a deterministic pure function:
   `Parse(raw []byte, meta SourceMeta) ([]GraphMutation, error)`
   * **S3-Compatible Storage Boundary:** The `s3` parser strictly models on-prem / web / lab S3-compatible object storage (S3 XML, MinIO, LocalStack, Ceph, or scoped `--endpoint-url` / `--no-sign-request` bucket checks) as an `ENDPOINT` (`resource_type="s3_bucket"`) with bounded `sample_objects` (`<= 20`). Unscoped cloud `aws s3` calls are explicitly rejected to prevent cloud ontology creep and personal account leakage.
4. **Snapshot vs. Streaming (`.jsonl`) Files:**
   * Snapshot files (`nmap.xml`, `ffuf.json`, `gobuster.txt`, `certipy.json`, `s3.xml`): deduplicated via `sha256_hash` in `O(1)`. Empty scans (`0 hosts scanned`) emit warnings without polluting `evidence`.
   * Append-only files (`nuclei.jsonl`, `netexec.log`, `secretsdump`, `hashcat.potfile`): `last_offset` (in bytes) is tracked per `raw_file_path` so only newly appended lines are processed.
5. **SQLite Concurrency:** Configured with `PRAGMA journal_mode=WAL;`, `PRAGMA foreign_keys=ON;`, and `PRAGMA busy_timeout=5000;`. Each batch commits inside **a single atomic transaction**.

### 2.2 Entity Resolution & Canonical Keys (Ontology v2)
1. **Strict `HOST` vs. `VHOST` Separation:** An FQDN (`api.corp.local`) and an IP (`10.10.10.5`) are **never** merged into the same node, preserving Virtual Hosting via `VHOST --[RESOLVES_TO]--> HOST`.
2. **Union-Find Merge for Dual-Homed `HOST` Nodes:** Dual-homed pivot hosts merge cleanly via cryptographic/hardware aliases (`mac`, `ssh_hostkey`, `smb_guid`), `rakos pivot scan --from-file <ip_a|ipconfig> --apply`, or `rakos host merge`.
3. **`ENDPOINT` Canonicalization & Bounded Samples:**
   * Query parameter keys are sorted alphabetically (`?b=2&a=1` -> `?a&b`).
   * Numeric path segments and UUIDs collapse (`/api/users/102` -> `/api/users/{int}`, `/items/550e8400-...` -> `/items/{uuid}`).
   * `properties_json` retains bounded samples (`samples_by_status` up to 5 URIs per HTTP status; `sample_objects` up to 20 prioritized keys per S3 bucket).

| Node Type | `canonical_key` Pattern | Example |
| :--- | :--- | :--- |
| `HOST` | `host:{ip_or_uid}` | `host:10.10.10.5` |
| `VHOST` | `vhost:{lowercase_fqdn}` | `vhost:app.corp.local` |
| `SUBNET` | `subnet:{normalized_cidr}` | `subnet:172.16.10.0/24` |
| `SERVICE` | `svc:{host_key}:{proto}:{port}[:local]` | `svc:host:10.10.10.5:tcp:3306:local` |
| `ENDPOINT` | `ep:{svc_key}:{vhost_or_ip}:{method}:{norm_path}` | `ep:svc:host:10.10.10.5:tcp:443:app.corp.local:GET:/api/users/{int}` |
| `IDENTITY` | `ident:{scope}:{username}` | `ident:corp.local:jdoe` |
| `SECRET` | `sec:{type_or_hash}:{sha256_fp}` | `sec:hash:9f86d081884c7d65` |
| `FINDING` | `find:{target_key}:{detector_id}` | `find:svc:host:10.10.10.5:tcp:445:smb-signing-disabled` |
| `ARTIFACT` | `art:{sha256_or_slug}` | `art:e3b0c44298fc1c14` |

### 2.3 State Precedence Lattice (Analyst Triage Protection)
Edge and finding states follow a strict monotonic rank (`status_rank`):
* **Rank 1:** `DISCOVERED` (`rank = 1`) — emitted by automated parsers.
* **Rank 2:** `IN_PROGRESS` (`rank = 2`) — under active investigation.
* **Rank 3:** `VERIFIED`, `FALSE_POSITIVE`, `OUT_OF_SCOPE` (`rank = 3`) — locked analyst decision.

**Non-Downgrade Invariant:** Automated parsers (`is_manual = false`) never downgrade `status_rank` or overwrite an equal/higher rank status.

### 2.4 Permanent Pivot Topology vs. Ephemeral Tunnel Health
* **Permanent Fact:** The edge `SUBNET --[REACHABLE_VIA]--> HOST` records permanent network topology (e.g., `172.16.10.0/24` sits behind dual-homed `10.10.10.5`) and persists across reboots.
* **Ephemeral Session State:** Tunnel metadata (`interface: "ligolo0"`, `proxy: "socks5://127.0.0.1:1080"`) is probed **dynamically at runtime** (`CheckTunnelHealth`: OS interface `UP` flag and `80ms` TCP dial check) whenever `rakos pivots`, `rakos route`, `rakos doctor`, `rakos resume`, or MCP `get_engagement_overview` runs, reporting `UP`, `DOWN`, or `TOPOLOGY_ONLY`. Stale tunnel bindings can be cleared non-destructively via `rakos pivot clear-tunnel` without losing subnet topology.

### 2.5 Cognitive Context Continuity (`Guardrails`, `Intents`, `Resume`)
* **Guardrails (`guardrails` table):** Stores `in_scope`, `out_of_scope`, `lockout_policy`, `rate_limit`, and `rules`. `OutOfScopeMatcher` parses CIDRs, IPs, and FQDNs/wildcards (`*.prod.corp.local`) to deterministically filter out-of-scope targets from `gaps` and warn on `get_host_context`.
* **Intents (`intents` table):** Tracks active analyst hypotheses (`ACTIVE`, `BLOCKED`, `PROVEN`, `DROPPED`) linked to graph nodes, bridging raw mechanical coverage gaps with human reasoning and promoting proven hypotheses directly into `VERIFIED` findings (`rakos intent done <id> --promote`).

---

## 3. Database Schema & Workspace State

### SQLite Schema (`engagement.db` — 5 Property Graph Tables + 2 Cognitive Tables + 6 Views)
**Property Graph Tables:**
1. `nodes`: `id`, `type`, `canonical_key`, `label`, `properties_json`, `first_seen`, `last_seen`
2. `aliases`: `alias_type`, `alias_value`, `node_id`
3. `edges`: `id`, `source_id`, `target_id`, `relation_type`, `status`, `status_rank`, `confidence`, `properties_json`, `first_seen`, `last_seen`
4. `evidence`: `id`, `source_tool`, `raw_file_path`, `sha256_hash`, `last_offset`, `ingested_at`, `notes`
5. `edge_evidence`: `edge_id`, `evidence_id`, `observed_at`

**Cognitive Context Tables:**
6. `guardrails`: `key` (`in_scope`, `out_of_scope`, `lockout_policy`, `rate_limit`, `rules`, ...), `value`, `updated_at`
7. `intents`: `id`, `target_node_id`, `target_ref`, `hypothesis`, `status`, `priority`, `resolution_note`, `created_at`, `updated_at`

**Human-Readable SQLite Views:**
* `v_hosts`, `v_credentials`, `v_findings`, `v_pivots`, `v_coverage_gaps`, `v_intents`

### Ephemeral Workspace Runtime Files
* `.rakos/watch.pid` & `.rakos/watch.log`: Detached background `rakos watch --daemon` state.
* `.rakos/suggestions.json`: High-confidence loot/flag/SSH-key/shell review queue (`rakos suggest` / `accept` / `reject`).
* `recon/commands.jsonl` & `recon/cmd_*.log`: Timestamped journal and `0600` transcripts of explicit `rakos run` (`rk`) executions.

---

## 4. Security & Threat Model

1. **Localhost Graph UI Hardening (`127.0.0.1:8484`):**
   * **DNS Rebinding Protection:** Strict `Host` header whitelist (`127.0.0.1`, `localhost`, `::1`, or explicit bind IP); external `Host` headers receive `403 Forbidden`.
   * **Cross-Site / CSRF Defense:** Enforces `Sec-Fetch-Site` (`same-origin` / `none`), `Origin` matching, strict `Content-Security-Policy` (`frame-ancestors 'none'`), and a cryptographically random **256-bit per-session token (`X-Rakos-Token`)** injected into the port-isolated DOM `<meta>` tag and required on all `/api/*` endpoints (except read-only node counts on `/api/health`).
2. **At-Rest Data & Secrets (`0600` Unencrypted SQLite by Design):**
   * `engagement.db` (plus `-wal`/`-shm`), `recon/cmd_*.log`, `loot/` (`0700`), and `evidence/` (`0700`) enforce owner-only filesystem permissions, and secrets are masked (`[REDACTED]`) across CLI, UI, and MCP by default.
   * By design — to preserve `CGO_ENABLED=0` static portability and direct inspection in `sqlite3` / DBeaver — **`engagement.db` and command transcripts are unencrypted at rest**. Operators conducting real client engagements must run Rakos on full-disk encrypted storage (e.g., LUKS on Linux / BitLocker on Windows) and securely archive or wipe target workspaces after engagement delivery.
3. **Package Manager Integrity (`APT` vs. `rakos update`):**
   * `rakos update` inspects whether the running binary is managed by `dpkg` or installed under `/usr/bin/rakos` and refuses to overwrite package-managed binaries (even with `--release`), preventing `dpkg` checksum corruption or split `$PATH` installations.

---

## 5. Package Layout

```text
rakos/
├── DESIGN.md
├── README.md
├── LICENSE
├── go.mod
├── cmd/rakos/                # CLI, Watcher, Hardened UI & MCP binary entrypoint
├── internal/
│   ├── model/                # GraphMutation IR, Ontology v2 types, State Lattice
│   ├── canon/                # Canonicalizer (IP, VHost, URL query sorting, path parameterization)
│   ├── store/                # Pure-Go SQLite (WAL) schema, Guardrails/Intents & SQL Views
│   ├── engine/               # Atomic ingestion, Union-Find merge, BFS, multi-hop routes & live tunnel probes
│   ├── ingest/               # File format auto-detection & completeness router
│   ├── watcher/              # fsnotify directory watcher with settling window
│   ├── importer/nxcdb/       # Read-only scoped NetExec SQLite importer
│   ├── parser/               # Pure parsers (nmap, nmaptext, ffuf, gobuster, nuclei, netexec, s3, secretsdump, certipy, potfile)
│   ├── cli/                  # CLI commands, resume/guardrail/intent, safe shell hooks (rk/mktarget), dpkg-safe updater
│   ├── mcp/                  # Guardrail-pinned JSON-RPC 2.0 MCP server over stdio
│   ├── ui/                   # Optional offline CSRF/DNS-rebinding-hardened Graph Explorer UI
│   └── report/               # Markdown report exporter with SHA-256 provenance manifest
├── integrations/             # Antigravity (agy) MCP Skill & Kali Linux .desktop menu icons
├── man/rakos.1               # Linux manual page (man 1 rakos)
└── scripts/                  # Linux/Kali (install.sh), Debian (.deb), and Windows (install.ps1) scripts
```
