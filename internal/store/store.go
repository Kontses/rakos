package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/Kontses/rakos/internal/model"
	_ "modernc.org/sqlite"
)

// Store manages the SQLite database connection for an engagement.
type Store struct {
	db   *sql.DB
	path string
}

// StoredNode represents a persisted node from the nodes table.
type StoredNode struct {
	ID           string
	Type         model.NodeType
	CanonicalKey string
	Label        string
	Properties   map[string]any
	FirstSeen    string
	LastSeen     string
}

// StoredEdge represents a persisted edge from the edges table.
type StoredEdge struct {
	ID           string
	SourceID     string
	TargetID     string
	RelationType model.RelationType
	Status       model.EdgeStatus
	StatusRank   int
	Confidence   int
	Properties   map[string]any
	FirstSeen    string
	LastSeen     string
}

// GraphStats aggregates high-level graph metrics.
type GraphStats struct {
	NodesByType   map[string]int
	EdgesByStatus map[string]int
	TotalNodes    int
	TotalEdges    int
	TotalEvidence int
}

// HostSummary maps to a row from the v_hosts view.
type HostSummary struct {
	HostID       string
	IPOrName     string
	OS           string
	AccessLevel  string
	VHosts       string
	OpenServices int
	FirstSeen    string
	LastSeen     string
}

// CredentialRow maps to a row from the v_credentials view.
type CredentialRow struct {
	CredID               string
	Scope                string
	Username             string
	SecretType           string
	SecretValue          string
	AuthenticatedTargets string
	FailedTargets        string
	LeakedFrom           string
	FirstSeen            string
	LastSeen             string
}

// FindingRow maps to a row from the v_findings view.
type FindingRow struct {
	FindingID       string
	EdgeID          string
	Category        string
	Title           string
	Severity        string
	DetectorID      string
	Status          string
	TargetType      string
	TargetLabel     string
	MatchedAt       string
	EvidenceSources string
	LastSeen        string
}

// PivotRouteRow maps to a row from the v_pivots view (enriched dynamically with live TunnelStatus).
type PivotRouteRow struct {
	SubnetID      string `json:"subnet_id"`
	CIDR          string `json:"cidr"`
	ViaHost       string `json:"via_host,omitempty"`
	PivotTool     string `json:"pivot_tool,omitempty"`
	TunnelIface   string `json:"tunnel_iface,omitempty"`
	ProxyURL      string `json:"proxy_url,omitempty"`
	TunnelStatus  string `json:"tunnel_status,omitempty"`
	TunnelDetail  string `json:"tunnel_detail,omitempty"`
	HostsInSubnet int    `json:"hosts_in_subnet"`
	LastSeen      string `json:"last_seen"`
}

// PivotOpportunity describes a host where a valid credential exists while shell access has not yet been obtained (access_level = NONE).
type PivotOpportunity struct {
	HostID      string
	HostLabel   string
	CredID      string
	CredLabel   string
	AuthTarget  string
	AuthStatus  string
	OpenService string
}

// CoverageGapRow maps to a row from the v_coverage_gaps view.
type CoverageGapRow struct {
	NodeID       string
	NodeType     string
	Label        string
	CanonicalKey string
	FirstSeen    string
	LastSeen     string
}

// EvidenceRow represents a provenance record from the evidence table.
type EvidenceRow struct {
	ID          string `json:"id"`
	SourceTool  string `json:"source_tool"`
	RawFilePath string `json:"raw_file_path,omitempty"`
	SHA256Hash  string `json:"sha256_hash,omitempty"`
	LastOffset  int64  `json:"last_offset,omitempty"`
	IngestedAt  string `json:"ingested_at"`
	Notes       string `json:"notes,omitempty"`
}

// Open opens (or creates) the SQLite database with WAL mode, busy_timeout, and foreign keys enabled,
// and applies the schema of 5 tables and 5 views.
func Open(dbPath string) (*Store, error) {
	dsn := buildDSN(dbPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("opening SQLite connection: %w", err)
	}

	// Serialize connections within the same process to prevent SQLITE_BUSY,
	// while external readers (e.g. DB Browser / MCP) can read concurrently via WAL.
	db.SetMaxOpenConns(1)

	pragmas := []string{
		"PRAGMA foreign_keys = ON;",
		"PRAGMA busy_timeout = 5000;",
	}
	if !isMemoryPath(dbPath) {
		pragmas = append(pragmas, "PRAGMA journal_mode = WAL;", "PRAGMA synchronous = NORMAL;")
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("executing %s: %w", p, err)
		}
	}

	if _, err := db.Exec(SchemaSQL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("applying SQLite schema: %w", err)
	}

	// Περιορισμός δικαιωμάτων σε 0600 (OpSec hardening για αποφυγή world-readable secrets)
	if !isMemoryPath(dbPath) {
		hardenDBPermissions(dbPath)
	}

	return &Store{db: db, path: dbPath}, nil
}

// hardenDBPermissions κλειδώνει τα δικαιώματα του αρχείου SQLite (και των WAL/SHM αρχείων) σε 0600.
func hardenDBPermissions(dbPath string) {
	cleanPath := dbPath
	if qIdx := strings.IndexByte(cleanPath, '?'); qIdx >= 0 {
		cleanPath = cleanPath[:qIdx]
	}
	cleanPath = strings.TrimPrefix(cleanPath, "file:")
	if cleanPath == "" {
		return
	}
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		target := cleanPath + suffix
		if info, err := os.Stat(target); err == nil && !info.IsDir() {
			_ = os.Chmod(target, 0o600)
		}
	}
}

func isMemoryPath(p string) bool {
	trimmed := strings.TrimSpace(p)
	return trimmed == ":memory:" || strings.Contains(trimmed, "mode=memory")
}

func buildDSN(dbPath string) string {
	if isMemoryPath(dbPath) {
		return dbPath
	}
	params := url.Values{}
	params.Add("_pragma", "busy_timeout(5000)")
	params.Add("_pragma", "foreign_keys(1)")
	params.Add("_pragma", "journal_mode(WAL)")
	params.Add("_pragma", "synchronous(NORMAL)")
	if strings.Contains(dbPath, "?") {
		return dbPath + "&" + params.Encode()
	}
	return dbPath + "?" + params.Encode()
}

// DB returns the underlying *sql.DB handle for atomic transactions in the Graph Engine.
func (s *Store) DB() *sql.DB {
	return s.db
}

// Close safely closes the SQLite connection.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// Stats returns aggregate metrics for the graph.
func (s *Store) Stats(ctx context.Context) (GraphStats, error) {
	stats := GraphStats{
		NodesByType:   make(map[string]int),
		EdgesByStatus: make(map[string]int),
	}

	rows, err := s.db.QueryContext(ctx, `SELECT type, COUNT(*) FROM nodes GROUP BY type`)
	if err != nil {
		return stats, err
	}
	defer rows.Close()
	for rows.Next() {
		var t string
		var c int
		if err := rows.Scan(&t, &c); err != nil {
			return stats, err
		}
		stats.NodesByType[t] = c
		stats.TotalNodes += c
	}
	if err := rows.Err(); err != nil {
		return stats, err
	}

	eRows, err := s.db.QueryContext(ctx, `SELECT status, COUNT(*) FROM edges GROUP BY status`)
	if err != nil {
		return stats, err
	}
	defer eRows.Close()
	for eRows.Next() {
		var st string
		var c int
		if err := eRows.Scan(&st, &c); err != nil {
			return stats, err
		}
		stats.EdgesByStatus[st] = c
		stats.TotalEdges += c
	}
	if err := eRows.Err(); err != nil {
		return stats, err
	}

	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM evidence`).Scan(&stats.TotalEvidence); err != nil {
		return stats, err
	}

	return stats, nil
}

// GetNodeByCanonicalKey retrieves a node by its canonical_key.
func (s *Store) GetNodeByCanonicalKey(ctx context.Context, key string) (*StoredNode, error) {
	var n StoredNode
	var rawProps string
	var nodeType string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, type, canonical_key, label, properties_json, first_seen, last_seen
		 FROM nodes WHERE canonical_key = ?`, key,
	).Scan(&n.ID, &nodeType, &n.CanonicalKey, &n.Label, &rawProps, &n.FirstSeen, &n.LastSeen)
	if err != nil {
		return nil, err
	}
	n.Type = model.NodeType(nodeType)
	n.Properties = make(map[string]any)
	_ = json.Unmarshal([]byte(rawProps), &n.Properties)
	return &n, nil
}

// ListNodesByType returns all nodes of a given type.
func (s *Store) ListNodesByType(ctx context.Context, nodeType model.NodeType) ([]StoredNode, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, type, canonical_key, label, properties_json, first_seen, last_seen
		 FROM nodes WHERE type = ? ORDER BY canonical_key`, string(nodeType),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []StoredNode
	for rows.Next() {
		var n StoredNode
		var rawProps, t string
		if err := rows.Scan(&n.ID, &t, &n.CanonicalKey, &n.Label, &rawProps, &n.FirstSeen, &n.LastSeen); err != nil {
			return nil, err
		}
		n.Type = model.NodeType(t)
		n.Properties = make(map[string]any)
		_ = json.Unmarshal([]byte(rawProps), &n.Properties)
		result = append(result, n)
	}
	return result, rows.Err()
}

// ListEdges returns all edges in the graph.
func (s *Store) ListEdges(ctx context.Context) ([]StoredEdge, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, source_id, target_id, relation_type, status, status_rank, confidence, properties_json, first_seen, last_seen
		 FROM edges ORDER BY id`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []StoredEdge
	for rows.Next() {
		var e StoredEdge
		var rel, st, rawProps string
		if err := rows.Scan(&e.ID, &e.SourceID, &e.TargetID, &rel, &st, &e.StatusRank, &e.Confidence, &rawProps, &e.FirstSeen, &e.LastSeen); err != nil {
			return nil, err
		}
		e.RelationType = model.RelationType(rel)
		e.Status = model.EdgeStatus(st)
		e.Properties = make(map[string]any)
		_ = json.Unmarshal([]byte(rawProps), &e.Properties)
		result = append(result, e)
	}
	return result, rows.Err()
}

// ListHostSummaries queries the v_hosts view.
func (s *Store) ListHostSummaries(ctx context.Context) ([]HostSummary, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT host_id, ip_or_name, os, access_level, vhosts, open_services, first_seen, last_seen
		 FROM v_hosts ORDER BY ip_or_name`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []HostSummary
	for rows.Next() {
		var h HostSummary
		if err := rows.Scan(&h.HostID, &h.IPOrName, &h.OS, &h.AccessLevel, &h.VHosts, &h.OpenServices, &h.FirstSeen, &h.LastSeen); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// ListCredentials queries the v_credentials view (including full secrets for the analyst).
func (s *Store) ListCredentials(ctx context.Context) ([]CredentialRow, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT cred_id, scope, username, secret_type, secret_value, authenticated_targets, failed_targets, leaked_from, first_seen, last_seen
		 FROM v_credentials ORDER BY scope, username`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []CredentialRow
	for rows.Next() {
		var c CredentialRow
		if err := rows.Scan(&c.CredID, &c.Scope, &c.Username, &c.SecretType, &c.SecretValue, &c.AuthenticatedTargets, &c.FailedTargets, &c.LeakedFrom, &c.FirstSeen, &c.LastSeen); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ListFindings queries the v_findings view.
func (s *Store) ListFindings(ctx context.Context) ([]FindingRow, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT finding_id, edge_id, category, title, severity, detector_id, status, target_type, target_label, matched_at, evidence_sources, last_seen
		 FROM v_findings ORDER BY title`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []FindingRow
	for rows.Next() {
		var f FindingRow
		if err := rows.Scan(&f.FindingID, &f.EdgeID, &f.Category, &f.Title, &f.Severity, &f.DetectorID, &f.Status, &f.TargetType, &f.TargetLabel, &f.MatchedAt, &f.EvidenceSources, &f.LastSeen); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// ListPivots queries the v_pivots view (internal subnets and Ligolo/Chisel/SOCKS routes).
func (s *Store) ListPivots(ctx context.Context) ([]PivotRouteRow, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT subnet_id, cidr, via_host, pivot_tool, tunnel_iface, proxy_url, hosts_in_subnet, last_seen
		FROM v_pivots ORDER BY cidr
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []PivotRouteRow
	for rows.Next() {
		var r PivotRouteRow
		if err := rows.Scan(&r.SubnetID, &r.CIDR, &r.ViaHost, &r.PivotTool, &r.TunnelIface, &r.ProxyURL, &r.HostsInSubnet, &r.LastSeen); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListPivotOpportunities identifies hosts where a valid/discovered SECRET or CREDENTIAL exists
// while shell/host access has not yet been achieved (access_level = 'NONE').
func (s *Store) ListPivotOpportunities(ctx context.Context) ([]PivotOpportunity, error) {
	// Φόρτωση του out_of_scope matcher ΠΡΙΝ ανοίξει το cursor (SetMaxOpenConns=1).
	oos := s.LoadOutOfScopeMatcher(ctx)

	rows, err := s.db.QueryContext(ctx, `
		SELECT DISTINCT
			h.id AS host_id,
			h.label AS host_label,
			c.id AS cred_id,
			COALESCE(idn.label, c.label) AS cred_label,
			tgt.label AS auth_target,
			ea.status AS auth_status,
			COALESCE((
				SELECT GROUP_CONCAT(svc.label, ', ')
				FROM edges es
				JOIN nodes svc ON svc.id = es.target_id
				WHERE es.source_id = h.id AND es.relation_type = 'EXPOSES'
			), '') AS open_services
		FROM edges ea
		JOIN nodes c ON c.id = ea.source_id AND c.type IN ('SECRET', 'CREDENTIAL')
		LEFT JOIN edges eb ON eb.source_id = c.id AND eb.relation_type = 'BELONGS_TO'
		LEFT JOIN nodes idn ON idn.id = eb.target_id AND idn.type = 'IDENTITY'
		JOIN nodes tgt ON tgt.id = ea.target_id
		LEFT JOIN edges es_parent ON es_parent.target_id = tgt.id AND es_parent.relation_type = 'EXPOSES'
		JOIN nodes h ON h.type = 'HOST' AND (h.id = tgt.id OR h.id = es_parent.source_id)
		WHERE ea.relation_type = 'AUTHENTICATES_TO'
		  AND ea.status NOT IN ('FALSE_POSITIVE', 'OUT_OF_SCOPE')
		  AND COALESCE(json_extract(h.properties_json, '$.access_level'), 'NONE') = 'NONE'
		ORDER BY h.label, cred_label
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []PivotOpportunity
	for rows.Next() {
		var p PivotOpportunity
		if err := rows.Scan(&p.HostID, &p.HostLabel, &p.CredID, &p.CredLabel, &p.AuthTarget, &p.AuthStatus, &p.OpenService); err != nil {
			return nil, err
		}
		if !oos.IsEmpty() && oos.Matches(p.HostLabel, p.AuthTarget) {
			continue
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ListCoverageGaps queries the v_coverage_gaps view (automatically excluding targets matched by out_of_scope guardrails).
func (s *Store) ListCoverageGaps(ctx context.Context) ([]CoverageGapRow, error) {
	// Φόρτωση του out_of_scope matcher ΠΡΙΝ ανοίξει το cursor (SetMaxOpenConns=1).
	oos := s.LoadOutOfScopeMatcher(ctx)

	rows, err := s.db.QueryContext(ctx,
		`SELECT node_id, node_type, label, canonical_key, first_seen, last_seen
		 FROM v_coverage_gaps ORDER BY canonical_key`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []CoverageGapRow
	for rows.Next() {
		var g CoverageGapRow
		if err := rows.Scan(&g.NodeID, &g.NodeType, &g.Label, &g.CanonicalKey, &g.FirstSeen, &g.LastSeen); err != nil {
			return nil, err
		}
		if !oos.IsEmpty() && oos.Matches(g.CanonicalKey, g.Label) {
			continue
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// GetEvidenceByIDOrRef retrieves evidence records directly by evidence_id (ev_...),
// by edge_id (ed_...), or by node_id (e.g. find_..., svc_...).
func (s *Store) GetEvidenceByIDOrRef(ctx context.Context, refID string) ([]EvidenceRow, error) {
	trimmed := strings.TrimSpace(refID)
	if trimmed == "" {
		return nil, nil
	}

	// 1. Direct lookup in the evidence table.
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, source_tool, raw_file_path, sha256_hash, last_offset, ingested_at, notes
		FROM evidence WHERE id = ?
	`, trimmed)
	if err != nil {
		return nil, err
	}
	direct, err := scanEvidenceRows(rows)
	if err != nil || len(direct) > 0 {
		return direct, err
	}

	// 2. Lookup via edge_id or node_id (edge source/target).
	rows2, err := s.db.QueryContext(ctx, `
		SELECT DISTINCT ev.id, ev.source_tool, ev.raw_file_path, ev.sha256_hash, ev.last_offset, ev.ingested_at, ev.notes
		FROM evidence ev
		JOIN edge_evidence ee ON ee.evidence_id = ev.id
		JOIN edges ed ON ed.id = ee.edge_id
		WHERE ed.id = ? OR ed.target_id = ? OR ed.source_id = ?
		ORDER BY ev.ingested_at DESC
	`, trimmed, trimmed, trimmed)
	if err != nil {
		return nil, err
	}
	return scanEvidenceRows(rows2)
}

// ListAllEvidence returns all evidence records ordered chronologically for the Report Appendix.
func (s *Store) ListAllEvidence(ctx context.Context) ([]EvidenceRow, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, source_tool, raw_file_path, sha256_hash, last_offset, ingested_at, notes
		FROM evidence ORDER BY ingested_at ASC, id ASC
	`)
	if err != nil {
		return nil, err
	}
	return scanEvidenceRows(rows)
}

// GetNodeByID retrieves a stored node by its primary ID.
func (s *Store) GetNodeByID(ctx context.Context, id string) (*StoredNode, error) {
	var n StoredNode
	var rawProps, nodeType string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, type, canonical_key, label, properties_json, first_seen, last_seen
		 FROM nodes WHERE id = ?`, id,
	).Scan(&n.ID, &nodeType, &n.CanonicalKey, &n.Label, &rawProps, &n.FirstSeen, &n.LastSeen)
	if err != nil {
		return nil, err
	}
	n.Type = model.NodeType(nodeType)
	n.Properties = make(map[string]any)
	_ = json.Unmarshal([]byte(rawProps), &n.Properties)
	return &n, nil
}

func scanEvidenceRows(rows *sql.Rows) ([]EvidenceRow, error) {
	defer rows.Close()
	var out []EvidenceRow
	for rows.Next() {
		var r EvidenceRow
		if err := rows.Scan(&r.ID, &r.SourceTool, &r.RawFilePath, &r.SHA256Hash, &r.LastOffset, &r.IngestedAt, &r.Notes); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
