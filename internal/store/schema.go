package store

// SchemaSQL defines the 5 core graph tables (Ontology v2), indexes,
// and 5 human-readable SQLite views for direct database inspection.
const SchemaSQL = `
CREATE TABLE IF NOT EXISTS nodes (
    id TEXT PRIMARY KEY,
    type TEXT NOT NULL CHECK(type IN ('HOST','VHOST','SUBNET','SERVICE','ENDPOINT','IDENTITY','SECRET','CREDENTIAL','FINDING','ARTIFACT')),
    canonical_key TEXT NOT NULL UNIQUE,
    label TEXT NOT NULL,
    properties_json TEXT NOT NULL DEFAULT '{}',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_nodes_type ON nodes(type);

CREATE TABLE IF NOT EXISTS aliases (
    alias_type TEXT NOT NULL,
    alias_value TEXT NOT NULL,
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    PRIMARY KEY (alias_type, alias_value)
);

CREATE INDEX IF NOT EXISTS idx_aliases_node_id ON aliases(node_id);

CREATE TABLE IF NOT EXISTS edges (
    id TEXT PRIMARY KEY,
    source_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    target_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    relation_type TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'DISCOVERED' CHECK(status IN ('DISCOVERED','IN_PROGRESS','VERIFIED','FALSE_POSITIVE','OUT_OF_SCOPE')),
    status_rank INTEGER NOT NULL DEFAULT 1,
    confidence INTEGER NOT NULL DEFAULT 50,
    properties_json TEXT NOT NULL DEFAULT '{}',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    UNIQUE(source_id, target_id, relation_type)
);

CREATE INDEX IF NOT EXISTS idx_edges_source ON edges(source_id, relation_type);
CREATE INDEX IF NOT EXISTS idx_edges_target ON edges(target_id, relation_type);
CREATE INDEX IF NOT EXISTS idx_edges_status ON edges(status);

CREATE TABLE IF NOT EXISTS evidence (
    id TEXT PRIMARY KEY,
    source_tool TEXT NOT NULL,
    raw_file_path TEXT NOT NULL DEFAULT '',
    sha256_hash TEXT NOT NULL DEFAULT '',
    last_offset INTEGER NOT NULL DEFAULT 0,
    ingested_at TEXT NOT NULL,
    notes TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_evidence_sha256 ON evidence(sha256_hash);
CREATE INDEX IF NOT EXISTS idx_evidence_filepath ON evidence(raw_file_path);

CREATE TABLE IF NOT EXISTS edge_evidence (
    edge_id TEXT NOT NULL REFERENCES edges(id) ON DELETE CASCADE,
    evidence_id TEXT NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
    observed_at TEXT NOT NULL,
    PRIMARY KEY (edge_id, evidence_id)
);

CREATE TABLE IF NOT EXISTS guardrails (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS intents (
    id TEXT PRIMARY KEY,
    target_node_id TEXT REFERENCES nodes(id) ON DELETE SET NULL,
    target_ref TEXT NOT NULL DEFAULT '',
    hypothesis TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK(status IN ('ACTIVE','BLOCKED','PROVEN','DROPPED')),
    priority TEXT NOT NULL DEFAULT 'normal' CHECK(priority IN ('high','normal','low')),
    resolution_note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_intents_status ON intents(status);

-- ============================================================================
-- Human-Readable SQLite Views (Ontology v2)
-- ============================================================================

DROP VIEW IF EXISTS v_hosts;
CREATE VIEW v_hosts AS
SELECT
    h.id AS host_id,
    h.label AS ip_or_name,
    COALESCE(json_extract(h.properties_json, '$.os'), '') AS os,
    COALESCE(json_extract(h.properties_json, '$.access_level'), 'NONE') AS access_level,
    COALESCE((
        SELECT GROUP_CONCAT(vh.label, ', ')
        FROM edges e_vh
        JOIN nodes vh ON vh.id = e_vh.source_id
        WHERE e_vh.target_id = h.id AND e_vh.relation_type = 'RESOLVES_TO'
    ), '') AS vhosts,
    (
        SELECT COUNT(*)
        FROM edges e_svc
        WHERE e_svc.source_id = h.id AND e_svc.relation_type = 'EXPOSES'
    ) AS open_services,
    h.first_seen,
    h.last_seen
FROM nodes h
WHERE h.type = 'HOST';

DROP VIEW IF EXISTS v_credentials;
CREATE VIEW v_credentials AS
-- 1. Ontology v2: SECRET nodes linked (or unlinked) to an IDENTITY
SELECT
    s.id AS cred_id,
    COALESCE(json_extract(idn.properties_json, '$.scope'), json_extract(s.properties_json, '$.scope'), 'local') AS scope,
    COALESCE(json_extract(idn.properties_json, '$.username'), idn.label, json_extract(s.properties_json, '$.username'), '(unassigned)') AS username,
    CASE
        WHEN json_extract(s.properties_json, '$.cracked') = 1
        THEN COALESCE(json_extract(s.properties_json, '$.secret_type'), 'hash') || ' [CRACKED]'
        ELSE COALESCE(json_extract(s.properties_json, '$.secret_type'), '')
    END AS secret_type,
    COALESCE(
        NULLIF(json_extract(s.properties_json, '$.cleartext_value'), ''),
        COALESCE(json_extract(s.properties_json, '$.secret_value'), '')
    ) AS secret_value,
    COALESCE((
        SELECT GROUP_CONCAT(tgt.label || ' [' || ea.status || ']', ', ')
        FROM edges ea
        JOIN nodes tgt ON tgt.id = ea.target_id
        WHERE ea.source_id = s.id AND ea.relation_type = 'AUTHENTICATES_TO'
    ), '') AS authenticated_targets,
    COALESCE((
        SELECT GROUP_CONCAT(ftgt.label, ', ')
        FROM edges ef
        JOIN nodes ftgt ON ftgt.id = ef.target_id
        WHERE ef.source_id = s.id AND ef.relation_type = 'AUTH_FAILED_ON'
    ), '') AS failed_targets,
    COALESCE((
        SELECT GROUP_CONCAT(src.label, ', ')
        FROM edges el
        JOIN nodes src ON src.id = el.target_id
        WHERE el.source_id = s.id AND el.relation_type = 'LEAKED_FROM'
    ), '') AS leaked_from,
    s.first_seen,
    s.last_seen
FROM nodes s
LEFT JOIN edges eb ON eb.source_id = s.id AND eb.relation_type = 'BELONGS_TO'
LEFT JOIN nodes idn ON idn.id = eb.target_id AND idn.type = 'IDENTITY'
WHERE s.type = 'SECRET'

UNION ALL

-- 2. Identities (IDENTITY) discovered without an associated SECRET yet (e.g. Kerbrute / RID cycling)
SELECT
    idn.id AS cred_id,
    COALESCE(json_extract(idn.properties_json, '$.scope'), 'local') AS scope,
    COALESCE(json_extract(idn.properties_json, '$.username'), idn.label) AS username,
    'identity_only' AS secret_type,
    '' AS secret_value,
    '' AS authenticated_targets,
    '' AS failed_targets,
    '' AS leaked_from,
    idn.first_seen,
    idn.last_seen
FROM nodes idn
WHERE idn.type = 'IDENTITY'
  AND NOT EXISTS (
      SELECT 1 FROM edges eb WHERE eb.target_id = idn.id AND eb.relation_type = 'BELONGS_TO'
  )

UNION ALL

-- 3. Backward compatibility with legacy CREDENTIAL nodes (v0.1-v0.4)
SELECT
    c.id AS cred_id,
    COALESCE(json_extract(c.properties_json, '$.scope'), 'local') AS scope,
    COALESCE(json_extract(c.properties_json, '$.username'), c.label) AS username,
    COALESCE(json_extract(c.properties_json, '$.secret_type'), '') AS secret_type,
    COALESCE(json_extract(c.properties_json, '$.secret_value'), '') AS secret_value,
    COALESCE((
        SELECT GROUP_CONCAT(tgt.label || ' [' || ea.status || ']', ', ')
        FROM edges ea
        JOIN nodes tgt ON tgt.id = ea.target_id
        WHERE ea.source_id = c.id AND ea.relation_type = 'AUTHENTICATES_TO'
    ), '') AS authenticated_targets,
    COALESCE((
        SELECT GROUP_CONCAT(ftgt.label, ', ')
        FROM edges ef
        JOIN nodes ftgt ON ftgt.id = ef.target_id
        WHERE ef.source_id = c.id AND ef.relation_type = 'AUTH_FAILED_ON'
    ), '') AS failed_targets,
    COALESCE((
        SELECT GROUP_CONCAT(src.label, ', ')
        FROM edges el
        JOIN nodes src ON src.id = el.target_id
        WHERE el.source_id = c.id AND el.relation_type = 'LEAKED_FROM'
    ), '') AS leaked_from,
    c.first_seen,
    c.last_seen
FROM nodes c
WHERE c.type = 'CREDENTIAL';

DROP VIEW IF EXISTS v_findings;
CREATE VIEW v_findings AS
SELECT
    f.id AS finding_id,
    e.id AS edge_id,
    COALESCE(json_extract(f.properties_json, '$.category'), 'VULN') AS category,
    f.label AS title,
    COALESCE(json_extract(f.properties_json, '$.severity'), 'info') AS severity,
    COALESCE(json_extract(f.properties_json, '$.detector_id'), '') AS detector_id,
    e.status AS status,
    t.type AS target_type,
    t.label AS target_label,
    COALESCE(json_extract(f.properties_json, '$.matched_at'), '') AS matched_at,
    COALESCE((
        SELECT GROUP_CONCAT(DISTINCT ev.source_tool || ':' || CASE WHEN ev.raw_file_path != '' THEN ev.raw_file_path ELSE 'manual' END)
        FROM edge_evidence ee
        JOIN evidence ev ON ev.id = ee.evidence_id
        WHERE ee.edge_id = e.id
    ), '') AS evidence_sources,
    e.last_seen
FROM edges e
JOIN nodes f ON f.id = e.target_id AND f.type = 'FINDING'
JOIN nodes t ON t.id = e.source_id
WHERE e.relation_type = 'HAS_FINDING';

DROP VIEW IF EXISTS v_pivots;
CREATE VIEW v_pivots AS
SELECT
    sub.id AS subnet_id,
    sub.label AS cidr,
    COALESCE(gw.label, '') AS via_host,
    COALESCE(json_extract(er.properties_json, '$.tool'), '') AS pivot_tool,
    COALESCE(json_extract(er.properties_json, '$.interface'), '') AS tunnel_iface,
    COALESCE(json_extract(er.properties_json, '$.proxy'), '') AS proxy_url,
    (
        SELECT COUNT(*)
        FROM edges ein
        WHERE ein.target_id = sub.id AND ein.relation_type = 'IN_SUBNET'
    ) AS hosts_in_subnet,
    sub.last_seen
FROM nodes sub
LEFT JOIN edges er ON er.source_id = sub.id AND er.relation_type = 'REACHABLE_VIA'
LEFT JOIN nodes gw ON gw.id = er.target_id
WHERE sub.type = 'SUBNET';

DROP VIEW IF EXISTS v_coverage_gaps;
CREATE VIEW v_coverage_gaps AS
SELECT
    n.id AS node_id,
    n.type AS node_type,
    n.label AS label,
    n.canonical_key AS canonical_key,
    n.first_seen,
    n.last_seen
FROM nodes n
WHERE n.type IN ('SERVICE', 'ENDPOINT')
  AND NOT EXISTS (
      SELECT 1 FROM edges ef
      WHERE ef.source_id = n.id AND ef.relation_type = 'HAS_FINDING'
  )
  AND NOT EXISTS (
      SELECT 1 FROM edges ep
      WHERE ep.source_id = n.id AND ep.relation_type = 'HAS_ENDPOINT'
  )
  AND NOT EXISTS (
      SELECT 1 FROM edges es
      WHERE es.target_id = n.id AND es.status IN ('VERIFIED', 'FALSE_POSITIVE', 'OUT_OF_SCOPE')
  );

DROP VIEW IF EXISTS v_intents;
CREATE VIEW v_intents AS
SELECT
    i.id AS intent_id,
    i.status AS status,
    i.priority AS priority,
    COALESCE(n.label, NULLIF(i.target_ref, ''), '(engagement)') AS target_label,
    COALESCE(n.type, '') AS target_type,
    i.hypothesis AS hypothesis,
    i.resolution_note AS resolution_note,
    i.created_at,
    i.updated_at
FROM intents i
LEFT JOIN nodes n ON n.id = i.target_node_id;
`
