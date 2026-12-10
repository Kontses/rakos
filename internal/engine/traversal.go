package engine

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/Kontses/rakos/internal/model"
	"github.com/Kontses/rakos/internal/store"
)

// ContextNode is the compact node representation for MCP / CLI consumption.
type ContextNode struct {
	ID           string         `json:"id"`
	Type         model.NodeType `json:"type"`
	CanonicalKey string         `json:"canonical_key"`
	Label        string         `json:"label"`
	Score        int            `json:"score"`
	HopDepth     int            `json:"hop_depth"`
	Properties   map[string]any `json:"properties,omitempty"`
}

// ContextEdge is the edge representation within a subgraph.
type ContextEdge struct {
	ID         string             `json:"id"`
	SourceID   string             `json:"source_id"`
	TargetID   string             `json:"target_id"`
	Relation   model.RelationType `json:"relation"`
	Status     model.EdgeStatus   `json:"status"`
	Confidence int                `json:"confidence"`
}

// SubgraphResponse returns a cycle-safe subgraph with token budgeting, pinned guardrails, and active intents.
type SubgraphResponse struct {
	Guardrails     map[string]string `json:"guardrails,omitempty"`
	OutOfScope     bool              `json:"out_of_scope,omitempty"`
	ActiveIntents  []store.IntentRow `json:"active_intents,omitempty"`
	RootID         string            `json:"root_id"`
	Nodes          []ContextNode     `json:"nodes"`
	Edges          []ContextEdge     `json:"edges"`
	OmittedSummary map[string]int    `json:"omitted_summary,omitempty"`
}

// TraceSubgraph executes a bounded BFS in SQLite (WITH RECURSIVE + visited_path to prevent cycles),
// deterministically scores nodes, enforces the maxNodes cap, and applies Secret Redaction.
func (e *Engine) TraceSubgraph(
	ctx context.Context,
	rootCanonicalKey string,
	maxHops int,
	maxNodes int,
	redactSecrets bool,
) (SubgraphResponse, error) {
	if maxHops <= 0 {
		maxHops = 2
	}
	if maxHops > 5 {
		maxHops = 5
	}
	if maxNodes <= 0 {
		maxNodes = 40
	}

	tx, err := e.store.DB().BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		// For in-memory databases where read-only TxOptions may fail, fall back to standard BeginTx.
		tx, err = e.store.DB().BeginTx(ctx, nil)
		if err != nil {
			return SubgraphResponse{}, err
		}
	}
	defer func() { _ = tx.Rollback() }()

	rootID, err := resolveNodeIDTx(ctx, tx, rootCanonicalKey)
	if err != nil {
		return SubgraphResponse{}, err
	}

	// Cycle-safe WITH RECURSIVE (Invariant 4):
	// Traverses both outgoing and incoming edges up to maxHops,
	// preventing cycles via instr(visited_path, ',' || next_id || ',') = 0.
	rows, err := tx.QueryContext(ctx, `
		WITH RECURSIVE walk(node_id, depth, visited_path) AS (
			SELECT ?, 0, ',' || ? || ','
			UNION ALL
			SELECT
				CASE WHEN ed.source_id = w.node_id THEN ed.target_id ELSE ed.source_id END AS next_id,
				w.depth + 1,
				w.visited_path || (CASE WHEN ed.source_id = w.node_id THEN ed.target_id ELSE ed.source_id END) || ','
			FROM walk w
			JOIN edges ed ON (ed.source_id = w.node_id OR ed.target_id = w.node_id)
			WHERE w.depth < ?
			  AND ed.status != 'OUT_OF_SCOPE'
			  AND instr(
			        w.visited_path,
			        ',' || (CASE WHEN ed.source_id = w.node_id THEN ed.target_id ELSE ed.source_id END) || ','
			      ) = 0
		)
		SELECT n.id, n.type, n.canonical_key, n.label, n.properties_json, MIN(w.depth) AS min_depth
		FROM walk w
		JOIN nodes n ON n.id = w.node_id
		GROUP BY n.id
	`, rootID, rootID, maxHops)
	if err != nil {
		return SubgraphResponse{}, fmt.Errorf("execute cycle-safe recursive query: %w", err)
	}

	var candidates []ContextNode
	for rows.Next() {
		var cn ContextNode
		var tStr, rawProps string
		if err := rows.Scan(&cn.ID, &tStr, &cn.CanonicalKey, &cn.Label, &rawProps, &cn.HopDepth); err != nil {
			rows.Close()
			return SubgraphResponse{}, err
		}
		cn.Type = model.NodeType(tStr)
		cn.Properties = make(map[string]any)
		_ = json.Unmarshal([]byte(rawProps), &cn.Properties)
		if redactSecrets && (cn.Type == model.NodeCredential || cn.Type == model.NodeSecret) {
			if _, hasSecret := cn.Properties["secret_value"]; hasSecret {
				cn.Properties["secret_value"] = fmt.Sprintf("[REDACTED:%s]", cn.ID)
			}
			if _, hasClear := cn.Properties["cleartext_value"]; hasClear {
				cn.Properties["cleartext_value"] = fmt.Sprintf("[REDACTED:%s]", cn.ID)
			}
		}
		candidates = append(candidates, cn)
	}
	rows.Close()

	// Load edges between candidate nodes for scoring and subgraph assembly.
	idSet := make(map[string]bool, len(candidates))
	for _, c := range candidates {
		idSet[c.ID] = true
	}

	edgeRows, err := tx.QueryContext(ctx, `
		SELECT id, source_id, target_id, relation_type, status, confidence FROM edges
	`)
	if err != nil {
		return SubgraphResponse{}, err
	}
	var allEdges []ContextEdge
	highestEdgeStatusByNode := make(map[string]model.EdgeStatus)
	for edgeRows.Next() {
		var ce ContextEdge
		var relStr, stStr string
		if err := edgeRows.Scan(&ce.ID, &ce.SourceID, &ce.TargetID, &relStr, &stStr, &ce.Confidence); err != nil {
			edgeRows.Close()
			return SubgraphResponse{}, err
		}
		if !idSet[ce.SourceID] || !idSet[ce.TargetID] {
			continue
		}
		ce.Relation = model.RelationType(relStr)
		ce.Status = model.EdgeStatus(stStr)
		allEdges = append(allEdges, ce)

		for _, nid := range []string{ce.SourceID, ce.TargetID} {
			prev := highestEdgeStatusByNode[nid]
			if model.StatusRank(ce.Status) > model.StatusRank(prev) {
				highestEdgeStatusByNode[nid] = ce.Status
			}
		}
	}
	edgeRows.Close()

	// Compute deterministic score for each node (Invariant 5).
	for i := range candidates {
		candidates[i].Score = scoreContextNode(candidates[i], rootID, highestEdgeStatusByNode[candidates[i].ID])
	}

	// Sort: highest Score first, then lowest HopDepth, then CanonicalKey for 100% determinism.
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].Score != candidates[j].Score {
			return candidates[i].Score > candidates[j].Score
		}
		if candidates[i].HopDepth != candidates[j].HopDepth {
			return candidates[i].HopDepth < candidates[j].HopDepth
		}
		return candidates[i].CanonicalKey < candidates[j].CanonicalKey
	})

	keptNodes := candidates
	omitted := make(map[string]int)
	if len(candidates) > maxNodes {
		keptNodes = candidates[:maxNodes]
		for _, dropped := range candidates[maxNodes:] {
			bucket := classifyOmittedBucket(dropped)
			omitted[bucket]++
		}
	}

	keptIDs := make(map[string]bool, len(keptNodes))
	for _, kn := range keptNodes {
		keptIDs[kn.ID] = true
	}

	var keptEdges []ContextEdge
	for _, ce := range allEdges {
		if keptIDs[ce.SourceID] && keptIDs[ce.TargetID] {
			keptEdges = append(keptEdges, ce)
		}
	}

	resp := SubgraphResponse{
		RootID: rootID,
		Nodes:  keptNodes,
		Edges:  keptEdges,
	}
	if len(omitted) > 0 {
		resp.OmittedSummary = omitted
	}
	return resp, nil
}

func scoreContextNode(n ContextNode, rootID string, bestEdgeStatus model.EdgeStatus) int {
	if n.ID == rootID {
		return 1000
	}
	if bestEdgeStatus == model.StatusFalsePositive || bestEdgeStatus == model.StatusOutOfScope {
		return 5
	}
	if bestEdgeStatus == model.StatusVerified || n.Type == model.NodeCredential || n.Type == model.NodeSecret {
		return 100
	}
	if n.Type == model.NodeSubnet || n.Type == model.NodeIdentity {
		return 90
	}
	if n.Type == model.NodeFinding {
		sev, _ := n.Properties["severity"].(string)
		switch strings.ToLower(sev) {
		case "critical", "high":
			return 95
		case "medium":
			return 80
		default:
			return 65
		}
	}
	if n.Type == model.NodeEndpoint {
		if statusNum, ok := extractHTTPStatus(n.Properties); ok {
			switch {
			case statusNum == 500 || statusNum == 401 || statusNum == 405 || statusNum == 200 || statusNum == 302 || statusNum == 301:
				return 50
			case statusNum == 403 || statusNum == 404:
				return 10
			}
		}
		if isStaticAssetPath(n.Label) {
			return 10
		}
		return 40
	}
	// HOST, VHOST, SERVICE, and ARTIFACT receive medium-high weight.
	return 60
}

func classifyOmittedBucket(n ContextNode) string {
	if n.Type == model.NodeEndpoint {
		if code, ok := extractHTTPStatus(n.Properties); ok {
			return fmt.Sprintf("endpoints_%d", code)
		}
		if isStaticAssetPath(n.Label) {
			return "endpoints_static"
		}
	}
	return strings.ToLower(string(n.Type)) + "s_other"
}

func extractHTTPStatus(props map[string]any) (int, bool) {
	if props == nil {
		return 0, false
	}
	switch v := props["status_code"].(type) {
	case float64:
		return int(v), true
	case int:
		return v, true
	}
	return 0, false
}

func isStaticAssetPath(p string) bool {
	lower := strings.ToLower(p)
	for _, ext := range []string{".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}
