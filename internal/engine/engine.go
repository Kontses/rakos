package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/Kontses/rakos/internal/canon"
	"github.com/Kontses/rakos/internal/model"
	"github.com/Kontses/rakos/internal/store"
)

const maxSamplesPerStatus = 5

// ParserFunc is the signature of every pure Rakos parser.
type ParserFunc func(raw []byte, meta model.SourceMeta) ([]model.GraphMutation, error)

// IngestResult summarizes the outcome of a graph ingestion operation.
type IngestResult struct {
	EvidenceID       string
	SkippedDuplicate bool
	EmptyScanWarning string
	NodesTouched     int
	EdgesTouched     int
	BytesProcessed   int
}

// Engine is the central core for graph persistence, normalization, and entity resolution.
type Engine struct {
	store *store.Store
}

// New creates a new Graph Engine backed by an open SQLite Store.
func New(st *store.Store) *Engine {
	return &Engine{store: st}
}

// IngestSnapshot atomically ingests a complete scan output file (e.g., Nmap XML, ffuf JSON).
// If the SHA-256 hash has already been processed for the same tool, it short-circuits in O(1).
func (e *Engine) IngestSnapshot(ctx context.Context, raw []byte, meta model.SourceMeta, parseFn ParserFunc) (IngestResult, error) {
	sum := sha256.Sum256(raw)
	hashHex := hex.EncodeToString(sum[:])

	if !meta.IsManual {
		var existingID string
		err := e.store.DB().QueryRowContext(ctx,
			`SELECT id FROM evidence WHERE sha256_hash = ? AND source_tool = ? LIMIT 1`,
			hashHex, meta.ToolName,
		).Scan(&existingID)
		if err == nil && existingID != "" {
			return IngestResult{
				EvidenceID:       existingID,
				SkippedDuplicate: true,
			}, nil
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return IngestResult{}, fmt.Errorf("check evidence idempotency: %w", err)
		}
	}

	mutations, err := parseFn(raw, meta)
	if err != nil {
		return IngestResult{}, fmt.Errorf("parser error (%s): %w", meta.ToolName, err)
	}

	// Αν το scan ήταν κενό (π.χ. `0 hosts scanned` ή `No targets were specified` λόγω URL αντί IP στο nmap),
	// αποφεύγουμε να ρυπάνουμε τον πίνακα evidence με κενές εγγραφές και επιστρέφουμε καθαρή προειδοποίηση.
	if countMutationEntities(mutations) == 0 && !meta.IsManual {
		return IngestResult{
			EmptyScanWarning: buildEmptyScanWarning(meta.ToolName, raw),
			BytesProcessed:   len(raw),
		}, nil
	}

	// Dedupe evidence ανά raw_file_path: όταν το ίδιο αρχείο εξόδου (π.χ. recon/all_ports.txt) ξαναγράφεται,
	// ενημερώνουμε την υπάρχουσα εγγραφή evidence αντί να δημιουργούμε πολλαπλά ορφανά αντίγραφα.
	var evID string
	if !meta.IsManual && meta.FilePath != "" {
		_ = e.store.DB().QueryRowContext(ctx,
			`SELECT id FROM evidence WHERE raw_file_path = ? AND source_tool = ? LIMIT 1`,
			meta.FilePath, meta.ToolName,
		).Scan(&evID)
		if evID == "" {
			evID = canon.DeterministicID("ev", meta.ToolName+":file:"+meta.FilePath)
		}
	}
	if evID == "" {
		evID = canon.DeterministicID("ev", meta.ToolName+":"+hashHex)
	}

	res, err := e.commitMutations(ctx, evID, hashHex, int64(len(raw)), mutations, meta)
	if err != nil {
		return IngestResult{}, err
	}
	res.BytesProcessed = len(raw)
	return res, nil
}

// IngestStreamingJSONL incrementally ingests line-delimited files (.jsonl, e.g., Nuclei)
// by reading only from the last persisted byte offset (last_offset).
func (e *Engine) IngestStreamingJSONL(ctx context.Context, raw []byte, meta model.SourceMeta, parseFn ParserFunc) (IngestResult, error) {
	if meta.FilePath == "" {
		return e.IngestSnapshot(ctx, raw, meta, parseFn)
	}

	sum := sha256.Sum256(raw)
	fullHash := hex.EncodeToString(sum[:])

	var evID string
	var prevHash string
	var lastOffset int64
	err := e.store.DB().QueryRowContext(ctx,
		`SELECT id, sha256_hash, last_offset FROM evidence WHERE raw_file_path = ? AND source_tool = ? LIMIT 1`,
		meta.FilePath, meta.ToolName,
	).Scan(&evID, &prevHash, &lastOffset)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return IngestResult{}, fmt.Errorf("read streaming offset: %w", err)
	}

	// If the file was replaced with a smaller one (new scan at the same path), restart from offset 0.
	if int64(len(raw)) < lastOffset {
		lastOffset = 0
	}

	if evID != "" && prevHash == fullHash && int64(len(raw)) == lastOffset {
		return IngestResult{
			EvidenceID:       evID,
			SkippedDuplicate: true,
		}, nil
	}

	chunk := raw[lastOffset:]
	// Process up to the last complete line (\n) to avoid half-written JSON,
	// unless the file ends with '}' (complete JSON object without a trailing newline).
	validLen := lastCompleteJSONLLength(chunk)
	if validLen == 0 {
		return IngestResult{
			EvidenceID:       evID,
			SkippedDuplicate: true,
		}, nil
	}

	sliceToParse := chunk[:validLen]
	newOffset := lastOffset + int64(validLen)

	mutations, err := parseFn(sliceToParse, meta)
	if err != nil {
		return IngestResult{}, fmt.Errorf("streaming parser error (%s): %w", meta.ToolName, err)
	}

	if evID == "" {
		evID = canon.DeterministicID("ev", meta.ToolName+":stream:"+meta.FilePath)
	}

	res, err := e.commitMutations(ctx, evID, fullHash, newOffset, mutations, meta)
	if err != nil {
		return IngestResult{}, err
	}
	res.BytesProcessed = validLen
	return res, nil
}

func lastCompleteJSONLLength(chunk []byte) int {
	trimmedRight := bytes.TrimRight(chunk, " \t\r")
	if len(trimmedRight) == 0 {
		return 0
	}
	if idx := bytes.LastIndexByte(chunk, '\n'); idx >= 0 {
		return idx + 1
	}
	trimmedLeft := bytes.TrimLeft(trimmedRight, " \t\r")
	if len(trimmedLeft) > 0 && trimmedLeft[0] != '{' {
		return len(chunk)
	}
	if trimmedRight[len(trimmedRight)-1] == '}' {
		return len(chunk)
	}
	return 0
}

// ApplyMutations applies graph mutations directly (e.g., from manual CLI/MCP commands).
func (e *Engine) ApplyMutations(ctx context.Context, mutations []model.GraphMutation, meta model.SourceMeta) (IngestResult, error) {
	ts := normalizeTimestamp(meta.ObservedAt)
	evSeed := fmt.Sprintf("%s:%s:%s:%s", meta.ToolName, meta.FilePath, ts, meta.Notes)
	evID := canon.DeterministicID("ev", evSeed)
	return e.commitMutations(ctx, evID, "", 0, mutations, meta)
}

func (e *Engine) commitMutations(
	ctx context.Context,
	evID string,
	sha256Hash string,
	lastOffset int64,
	mutations []model.GraphMutation,
	meta model.SourceMeta,
) (IngestResult, error) {
	ts := normalizeTimestamp(meta.ObservedAt)

	tx, err := e.store.DB().BeginTx(ctx, nil)
	if err != nil {
		return IngestResult{}, fmt.Errorf("begin SQLite transaction: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	// Insert or update the Evidence record.
	_, err = tx.ExecContext(ctx, `
		INSERT INTO evidence (id, source_tool, raw_file_path, sha256_hash, last_offset, ingested_at, notes)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			sha256_hash = excluded.sha256_hash,
			last_offset = excluded.last_offset,
			ingested_at = excluded.ingested_at,
			notes = CASE WHEN excluded.notes != '' THEN excluded.notes ELSE evidence.notes END
	`, evID, defaultIfEmpty(meta.ToolName, "unknown"), meta.FilePath, sha256Hash, lastOffset, ts, meta.Notes)
	if err != nil {
		return IngestResult{}, fmt.Errorf("upsert evidence: %w", err)
	}

	nodesTouched := 0
	edgesTouched := 0

	// Pass 1: Upsert all nodes and resolve strong aliases (Union-Find Host Merge).
	for _, mut := range mutations {
		for _, n := range mut.Nodes {
			if err := e.upsertNodeTx(ctx, tx, n, ts); err != nil {
				return IngestResult{}, err
			}
			nodesTouched++
		}
	}

	// Automatically link HOST nodes to existing SUBNET CIDRs (IN_SUBNET).
	if err := autoLinkHostsToSubnetsTx(ctx, tx, ts, evID); err != nil {
		return IngestResult{}, err
	}

	// Pass 2: Upsert all edges applying the State Precedence Lattice and M:N provenance.
	for _, mut := range mutations {
		for _, ed := range mut.Edges {
			if err := e.upsertEdgeTx(ctx, tx, ed, evID, ts, meta.IsManual); err != nil {
				return IngestResult{}, err
			}
			edgesTouched++
		}
	}

	// Αυτόματη σύνδεση subdomain VHosts (π.χ. s3.thetoppers.htb) στον μοναδικό HOST του parent domain (π.χ. thetoppers.htb -> 10.129.179.48).
	if err := autoLinkSubdomainVHostsTx(ctx, tx, ts, evID); err != nil {
		return IngestResult{}, err
	}

	if err := tx.Commit(); err != nil {
		return IngestResult{}, fmt.Errorf("commit SQLite transaction: %w", err)
	}

	return IngestResult{
		EvidenceID:   evID,
		NodesTouched: nodesTouched,
		EdgesTouched: edgesTouched,
	}, nil
}

func (e *Engine) upsertNodeTx(ctx context.Context, tx *sql.Tx, in model.NodeInput, ts string) error {
	if in.CanonicalKey == "" {
		return errors.New("empty CanonicalKey in NodeInput")
	}
	label := defaultIfEmpty(in.Label, in.CanonicalKey)

	// For HOST nodes, check whether a strong alias (MAC, SSH key, SMB GUID) or IP
	// already points to an existing HOST node (Entity Resolution & Union-Find Merge).
	var targetNodeID string
	if in.Type == model.NodeHost {
		var matchedStrongIDs []string
		for _, al := range in.Aliases {
			if al.Value == "" {
				continue
			}
			var foundID string
			err := tx.QueryRowContext(ctx,
				`SELECT node_id FROM aliases WHERE alias_type = ? AND alias_value = ?`,
				string(al.Type), normalizeAliasValue(al),
			).Scan(&foundID)
			if err == nil && foundID != "" {
				if model.IsStrongIdentityAlias(al.Type) {
					matchedStrongIDs = appendUniqueString(matchedStrongIDs, foundID)
				} else if targetNodeID == "" {
					targetNodeID = foundID
				}
			}
		}
		if len(matchedStrongIDs) > 0 {
			targetNodeID = matchedStrongIDs[0]
			for _, otherID := range matchedStrongIDs[1:] {
				if otherID != targetNodeID {
					if err := mergeHostNodesTx(ctx, tx, targetNodeID, otherID); err != nil {
						return err
					}
				}
			}
		}
	}

	// For SECRET nodes, check whether a secret_hash alias already exists (e.g., O(1) hashcat.potfile lookup).
	if in.Type == model.NodeSecret && targetNodeID == "" {
		for _, al := range in.Aliases {
			if al.Type != model.AliasSecretHash || al.Value == "" {
				continue
			}
			var foundSecID string
			err := tx.QueryRowContext(ctx,
				`SELECT node_id FROM aliases WHERE alias_type = ? AND alias_value = ?`,
				string(model.AliasSecretHash), normalizeAliasValue(al),
			).Scan(&foundSecID)
			if err == nil && foundSecID != "" {
				targetNodeID = foundSecID
				break
			}
		}
	}

	// Check whether a node with this canonical_key already exists.
	var existingByKeyID string
	var existingPropsRaw string
	err := tx.QueryRowContext(ctx,
		`SELECT id, properties_json FROM nodes WHERE canonical_key = ?`,
		in.CanonicalKey,
	).Scan(&existingByKeyID, &existingPropsRaw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("lookup node %s: %w", in.CanonicalKey, err)
	}

	// If a strong alias matched another HOST AND a separate node existed for this IP,
	// automatically merge them into the primary/older node.
	if in.Type == model.NodeHost && targetNodeID != "" && existingByKeyID != "" && targetNodeID != existingByKeyID {
		if err := mergeHostNodesTx(ctx, tx, targetNodeID, existingByKeyID); err != nil {
			return err
		}
		existingByKeyID = targetNodeID
	}

	nodeID := existingByKeyID
	if nodeID == "" && targetNodeID != "" {
		nodeID = targetNodeID
	}

	if nodeID != "" {
		if err := tx.QueryRowContext(ctx, `SELECT properties_json FROM nodes WHERE id = ?`, nodeID).Scan(&existingPropsRaw); err != nil {
			return fmt.Errorf("fetch properties for node %s: %w", nodeID, err)
		}
		mergedPropsJSON, err := mergeNodeProperties(existingPropsRaw, in.Properties)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `
			UPDATE nodes
			SET properties_json = ?, last_seen = ?
			WHERE id = ?
		`, mergedPropsJSON, ts, nodeID)
		if err != nil {
			return fmt.Errorf("update node %s: %w", nodeID, err)
		}
	} else {
		nodeID = nodeIDPrefixForType(in.Type, in.CanonicalKey)
		propsJSON, err := mergeNodeProperties("{}", in.Properties)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `
			INSERT INTO nodes (id, type, canonical_key, label, properties_json, first_seen, last_seen)
			VALUES (?, ?, ?, ?, ?, ?, ?)
		`, nodeID, string(in.Type), in.CanonicalKey, label, propsJSON, ts, ts)
		if err != nil {
			return fmt.Errorf("insert node %s: %w", in.CanonicalKey, err)
		}
	}

	// Persist all aliases.
	for _, al := range in.Aliases {
		val := normalizeAliasValue(al)
		if val == "" {
			continue
		}
		_, err := tx.ExecContext(ctx, `
			INSERT INTO aliases (alias_type, alias_value, node_id)
			VALUES (?, ?, ?)
			ON CONFLICT(alias_type, alias_value) DO UPDATE SET node_id = excluded.node_id
		`, string(al.Type), val, nodeID)
		if err != nil {
			return fmt.Errorf("upsert alias (%s=%s): %w", al.Type, val, err)
		}
	}

	return nil
}

func (e *Engine) upsertEdgeTx(
	ctx context.Context,
	tx *sql.Tx,
	ed model.EdgeInput,
	evID string,
	ts string,
	isManual bool,
) error {
	srcID, err := resolveNodeIDTx(ctx, tx, ed.SourceKey)
	if err != nil {
		return fmt.Errorf("resolve source node (%s): %w", ed.SourceKey, err)
	}
	dstID, err := resolveNodeIDTx(ctx, tx, ed.TargetKey)
	if err != nil {
		return fmt.Errorf("resolve target node (%s): %w", ed.TargetKey, err)
	}

	incomingStatus := ed.Status
	if !model.IsValidStatus(incomingStatus) {
		incomingStatus = model.StatusDiscovered
	}
	incomingConf := ed.Confidence
	if incomingConf <= 0 {
		incomingConf = 50
	}

	var edgeID string
	var curStatusStr string
	var curConf int
	var curPropsRaw string

	err = tx.QueryRowContext(ctx, `
		SELECT id, status, confidence, properties_json
		FROM edges
		WHERE source_id = ? AND target_id = ? AND relation_type = ?
	`, srcID, dstID, string(ed.Relation)).Scan(&edgeID, &curStatusStr, &curConf, &curPropsRaw)

	if errors.Is(err, sql.ErrNoRows) {
		edgeSeed := fmt.Sprintf("%s->%s:%s", srcID, dstID, ed.Relation)
		edgeID = canon.DeterministicID("ed", edgeSeed)
		propsJSON, err := mergeNodeProperties("{}", ed.Properties)
		if err != nil {
			return err
		}
		rank := model.StatusRank(incomingStatus)
		_, err = tx.ExecContext(ctx, `
			INSERT INTO edges (id, source_id, target_id, relation_type, status, status_rank, confidence, properties_json, first_seen, last_seen)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, edgeID, srcID, dstID, string(ed.Relation), string(incomingStatus), rank, incomingConf, propsJSON, ts, ts)
		if err != nil {
			return fmt.Errorf("insert edge (%s -> %s): %w", ed.SourceKey, ed.TargetKey, err)
		}
	} else if err != nil {
		return fmt.Errorf("lookup edge: %w", err)
	} else {
		nextStatus := model.ResolveStateTransition(model.EdgeStatus(curStatusStr), incomingStatus, isManual)
		nextRank := model.StatusRank(nextStatus)
		nextConf := curConf
		if isManual || incomingConf > curConf {
			nextConf = incomingConf
		}
		mergedProps, err := mergeNodeProperties(curPropsRaw, ed.Properties)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `
			UPDATE edges
			SET status = ?, status_rank = ?, confidence = ?, properties_json = ?, last_seen = ?
			WHERE id = ?
		`, string(nextStatus), nextRank, nextConf, mergedProps, ts, edgeID)
		if err != nil {
			return fmt.Errorf("update edge %s: %w", edgeID, err)
		}
	}

	// Record M:N provenance in the edge_evidence table.
	_, err = tx.ExecContext(ctx, `
		INSERT INTO edge_evidence (edge_id, evidence_id, observed_at)
		VALUES (?, ?, ?)
		ON CONFLICT(edge_id, evidence_id) DO UPDATE SET observed_at = excluded.observed_at
	`, edgeID, evID, ts)
	if err != nil {
		return fmt.Errorf("upsert edge_evidence: %w", err)
	}

	return nil
}

// UpdateEdgeStatus allows the analyst (manual action) to change an edge's status
// (e.g., to VERIFIED, FALSE_POSITIVE, or OUT_OF_SCOPE) with full provenance tracking.
func (e *Engine) UpdateEdgeStatus(ctx context.Context, edgeID string, newStatus model.EdgeStatus, note string) error {
	if !model.IsValidStatus(newStatus) {
		return fmt.Errorf("invalid edge status: %s", newStatus)
	}
	ts := normalizeTimestamp(time.Now().UTC())
	evID := canon.DeterministicID("ev", fmt.Sprintf("manual:status:%s:%s:%s", edgeID, newStatus, ts))

	tx, err := e.store.DB().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	_, err = tx.ExecContext(ctx, `
		INSERT INTO evidence (id, source_tool, raw_file_path, sha256_hash, last_offset, ingested_at, notes)
		VALUES (?, 'manual', '', '', 0, ?, ?)
	`, evID, ts, note)
	if err != nil {
		return err
	}

	res, err := tx.ExecContext(ctx, `
		UPDATE edges SET status = ?, status_rank = ?, last_seen = ? WHERE id = ?
	`, string(newStatus), model.StatusRank(newStatus), ts, edgeID)
	if err != nil {
		return err
	}
	aff, _ := res.RowsAffected()
	if aff == 0 {
		return fmt.Errorf("no edge found with ID %s", edgeID)
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO edge_evidence (edge_id, evidence_id, observed_at)
		VALUES (?, ?, ?)
		ON CONFLICT(edge_id, evidence_id) DO UPDATE SET observed_at = excluded.observed_at
	`, edgeID, evID, ts)
	if err != nil {
		return err
	}

	return tx.Commit()
}

// MergeHosts explicitly merges two HOST nodes (Union-Find merge), transferring edges and aliases to the primary node.
func (e *Engine) MergeHosts(ctx context.Context, primaryCanonicalKey, secondaryCanonicalKey string) error {
	tx, err := e.store.DB().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	primaryID, err := resolveNodeIDTx(ctx, tx, primaryCanonicalKey)
	if err != nil {
		return err
	}
	secondaryID, err := resolveNodeIDTx(ctx, tx, secondaryCanonicalKey)
	if err != nil {
		return err
	}
	if primaryID == secondaryID {
		return nil
	}
	if err := mergeHostNodesTx(ctx, tx, primaryID, secondaryID); err != nil {
		return err
	}
	return tx.Commit()
}

func resolveNodeIDTx(ctx context.Context, tx *sql.Tx, canonicalKey string) (string, error) {
	var id string
	err := tx.QueryRowContext(ctx, `SELECT id FROM nodes WHERE canonical_key = ?`, canonicalKey).Scan(&id)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	// If the node was a HOST merged into another node, look up its IP in aliases.
	if strings.HasPrefix(canonicalKey, "host:") {
		ipPart := strings.TrimPrefix(canonicalKey, "host:")
		err = tx.QueryRowContext(ctx,
			`SELECT node_id FROM aliases WHERE alias_type = 'ip' AND alias_value = ?`,
			ipPart,
		).Scan(&id)
		if err == nil {
			return id, nil
		}
	}
	return "", fmt.Errorf("node %q does not exist in database", canonicalKey)
}

func autoLinkHostsToSubnetsTx(ctx context.Context, tx *sql.Tx, ts string, evID string) error {
	subRows, err := tx.QueryContext(ctx, `SELECT id, label FROM nodes WHERE type = 'SUBNET'`)
	if err != nil {
		return err
	}
	type subnetItem struct {
		id  string
		net *net.IPNet
	}
	var subnets []subnetItem
	for subRows.Next() {
		var sid, cidr string
		if err := subRows.Scan(&sid, &cidr); err != nil {
			subRows.Close()
			return err
		}
		if _, ipNet, pErr := net.ParseCIDR(strings.TrimSpace(cidr)); pErr == nil {
			subnets = append(subnets, subnetItem{id: sid, net: ipNet})
		}
	}
	subRows.Close()
	if len(subnets) == 0 {
		return nil
	}

	aliasRows, err := tx.QueryContext(ctx, `SELECT alias_value, node_id FROM aliases WHERE alias_type = 'ip'`)
	if err != nil {
		return err
	}
	type hostIP struct {
		ip     net.IP
		hostID string
	}
	var hostIPs []hostIP
	for aliasRows.Next() {
		var ipStr, hid string
		if err := aliasRows.Scan(&ipStr, &hid); err != nil {
			aliasRows.Close()
			return err
		}
		if parsed := net.ParseIP(strings.TrimSpace(ipStr)); parsed != nil {
			hostIPs = append(hostIPs, hostIP{ip: parsed, hostID: hid})
		}
	}
	aliasRows.Close()

	for _, hip := range hostIPs {
		for _, sn := range subnets {
			if sn.net.Contains(hip.ip) {
				edgeSeed := fmt.Sprintf("%s->%s:%s", hip.hostID, sn.id, model.RelInSubnet)
				edgeID := canon.DeterministicID("ed", edgeSeed)
				_, err := tx.ExecContext(ctx, `
					INSERT INTO edges (id, source_id, target_id, relation_type, status, status_rank, confidence, properties_json, first_seen, last_seen)
					VALUES (?, ?, ?, 'IN_SUBNET', 'DISCOVERED', 1, 100, '{}', ?, ?)
					ON CONFLICT(source_id, target_id, relation_type) DO UPDATE SET last_seen = excluded.last_seen
				`, edgeID, hip.hostID, sn.id, ts, ts)
				if err != nil {
					return err
				}
				_, _ = tx.ExecContext(ctx, `
					INSERT OR IGNORE INTO edge_evidence (edge_id, evidence_id, observed_at)
					VALUES (?, ?, ?)
				`, edgeID, evID, ts)
			}
		}
	}
	return nil
}

// autoLinkSubdomainVHostsTx συνδέει ορφανά subdomain VHOSTs (π.χ. s3.thetoppers.htb) στον parent HOST
// όταν το parent domain (π.χ. thetoppers.htb) κάνει ήδη RESOLVES_TO σε έναν μοναδικό HOST στη βάση.
func autoLinkSubdomainVHostsTx(ctx context.Context, tx *sql.Tx, ts string, evID string) error {
	// 1. Φόρτωση όλων των VHOSTs που έχουν ήδη μοναδικό RESOLVES_TO -> HOST
	resolvedRows, err := tx.QueryContext(ctx, `
		SELECT lower(vh.label), MIN(ed.target_id), COUNT(DISTINCT ed.target_id)
		FROM nodes vh
		JOIN edges ed ON ed.source_id = vh.id AND ed.relation_type = 'RESOLVES_TO'
		WHERE vh.type = 'VHOST'
		GROUP BY lower(vh.label)
	`)
	if err != nil {
		return err
	}
	parentDomainToHostID := make(map[string]string)
	for resolvedRows.Next() {
		var dom, hid string
		var cnt int
		if err := resolvedRows.Scan(&dom, &hid, &cnt); err != nil {
			resolvedRows.Close()
			return err
		}
		if cnt == 1 && dom != "" && hid != "" {
			parentDomainToHostID[dom] = hid
		}
	}
	resolvedRows.Close()
	if len(parentDomainToHostID) == 0 {
		return nil
	}

	// 2. Εύρεση VHOSTs χωρίς RESOLVES_TO
	orphanRows, err := tx.QueryContext(ctx, `
		SELECT vh.id, lower(vh.label)
		FROM nodes vh
		WHERE vh.type = 'VHOST'
		  AND NOT EXISTS (
		      SELECT 1 FROM edges ed
		      WHERE ed.source_id = vh.id AND ed.relation_type = 'RESOLVES_TO'
		  )
	`)
	if err != nil {
		return err
	}
	type orphanVH struct {
		id   string
		fqdn string
	}
	var orphans []orphanVH
	for orphanRows.Next() {
		var o orphanVH
		if err := orphanRows.Scan(&o.id, &o.fqdn); err != nil {
			orphanRows.Close()
			return err
		}
		orphans = append(orphans, o)
	}
	orphanRows.Close()

	for _, o := range orphans {
		parts := strings.Split(o.fqdn, ".")
		var matchedHostID, matchedParent string
		for i := 1; i+1 < len(parts); i++ {
			candParent := strings.Join(parts[i:], ".")
			if hid, ok := parentDomainToHostID[candParent]; ok {
				matchedHostID = hid
				matchedParent = candParent
				break
			}
		}
		if matchedHostID == "" {
			continue
		}

		edgeSeed := fmt.Sprintf("%s->%s:%s", o.id, matchedHostID, model.RelResolvesTo)
		edgeID := canon.DeterministicID("ed", edgeSeed)
		propsJSON := fmt.Sprintf(`{"inferred_from":%q}`, matchedParent)
		_, err := tx.ExecContext(ctx, `
			INSERT INTO edges (id, source_id, target_id, relation_type, status, status_rank, confidence, properties_json, first_seen, last_seen)
			VALUES (?, ?, ?, 'RESOLVES_TO', 'DISCOVERED', 1, 80, ?, ?, ?)
			ON CONFLICT(source_id, target_id, relation_type) DO UPDATE SET last_seen = excluded.last_seen
		`, edgeID, o.id, matchedHostID, propsJSON, ts, ts)
		if err != nil {
			return err
		}
		_, _ = tx.ExecContext(ctx, `
			INSERT OR IGNORE INTO edge_evidence (edge_id, evidence_id, observed_at)
			VALUES (?, ?, ?)
		`, edgeID, evID, ts)
	}
	return nil
}

func countMutationEntities(mutations []model.GraphMutation) int {
	total := 0
	for _, m := range mutations {
		total += len(m.Nodes) + len(m.Edges)
	}
	return total
}

func buildEmptyScanWarning(toolName string, raw []byte) string {
	lower := bytes.ToLower(raw)
	if bytes.Contains(lower, []byte("no targets were specified")) || bytes.Contains(lower, []byte("0 hosts scanned")) {
		return "empty scan (0 hosts scanned — check target syntax, e.g. pass IP/hostname without http://)"
	}
	if bytes.Contains(lower, []byte("0 hosts up")) {
		return "empty scan (0 hosts up — try -Pn if ICMP probes are blocked)"
	}
	return fmt.Sprintf("empty %s output (0 discovered hosts/endpoints)", toolName)
}

func mergeHostNodesTx(ctx context.Context, tx *sql.Tx, primaryID, secondaryID string) error {
	if primaryID == secondaryID {
		return nil
	}

	// 1. Merge properties_json.
	var primProps, secProps, secKey string
	if err := tx.QueryRowContext(ctx, `SELECT properties_json FROM nodes WHERE id = ?`, primaryID).Scan(&primProps); err != nil {
		return err
	}
	if err := tx.QueryRowContext(ctx, `SELECT canonical_key, properties_json FROM nodes WHERE id = ?`, secondaryID).Scan(&secKey, &secProps); err != nil {
		return err
	}
	var secMap map[string]any
	_ = json.Unmarshal([]byte(secProps), &secMap)
	mergedJSON, err := mergeNodeProperties(primProps, secMap)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE nodes SET properties_json = ? WHERE id = ?`, mergedJSON, primaryID); err != nil {
		return err
	}

	// 2. Reassign all aliases (including the secondary host's IP).
	if _, err := tx.ExecContext(ctx, `UPDATE aliases SET node_id = ? WHERE node_id = ?`, primaryID, secondaryID); err != nil {
		return err
	}
	if strings.HasPrefix(secKey, "host:") {
		secIP := strings.TrimPrefix(secKey, "host:")
		_, _ = tx.ExecContext(ctx, `
			INSERT INTO aliases (alias_type, alias_value, node_id)
			VALUES ('ip', ?, ?)
			ON CONFLICT(alias_type, alias_value) DO UPDATE SET node_id = excluded.node_id
		`, secIP, primaryID)
	}

	// 3. Rewire outgoing and incoming edges while avoiding UNIQUE(source_id, target_id, relation_type) duplicates.
	if err := rewireEdgesTx(ctx, tx, primaryID, secondaryID, true); err != nil {
		return err
	}
	if err := rewireEdgesTx(ctx, tx, primaryID, secondaryID, false); err != nil {
		return err
	}

	// 4. Delete the secondary node.
	_, err = tx.ExecContext(ctx, `DELETE FROM nodes WHERE id = ?`, secondaryID)
	return err
}

func rewireEdgesTx(ctx context.Context, tx *sql.Tx, primaryID, secondaryID string, outgoing bool) error {
	query := `SELECT id, target_id, relation_type, status, status_rank, confidence FROM edges WHERE source_id = ?`
	if !outgoing {
		query = `SELECT id, source_id, relation_type, status, status_rank, confidence FROM edges WHERE target_id = ?`
	}
	rows, err := tx.QueryContext(ctx, query, secondaryID)
	if err != nil {
		return err
	}
	type edgeRow struct {
		id      string
		otherID string
		rel     string
		status  string
		rank    int
		conf    int
	}
	var list []edgeRow
	for rows.Next() {
		var r edgeRow
		if err := rows.Scan(&r.id, &r.otherID, &r.rel, &r.status, &r.rank, &r.conf); err != nil {
			rows.Close()
			return err
		}
		list = append(list, r)
	}
	rows.Close()

	for _, r := range list {
		src, dst := primaryID, r.otherID
		if !outgoing {
			src, dst = r.otherID, primaryID
		}
		var dupEdgeID, dupStatus string
		var dupRank int
		err := tx.QueryRowContext(ctx,
			`SELECT id, status, status_rank FROM edges WHERE source_id = ? AND target_id = ? AND relation_type = ?`,
			src, dst, r.rel,
		).Scan(&dupEdgeID, &dupStatus, &dupRank)
		if err == nil && dupEdgeID != "" {
			// Transfer provenance to the existing edge and retain the highest status rank.
			_, _ = tx.ExecContext(ctx, `
				INSERT OR IGNORE INTO edge_evidence (edge_id, evidence_id, observed_at)
				SELECT ?, evidence_id, observed_at FROM edge_evidence WHERE edge_id = ?
			`, dupEdgeID, r.id)
			if r.rank > dupRank {
				_, _ = tx.ExecContext(ctx, `UPDATE edges SET status = ?, status_rank = ? WHERE id = ?`, r.status, r.rank, dupEdgeID)
			}
			_, _ = tx.ExecContext(ctx, `DELETE FROM edges WHERE id = ?`, r.id)
		} else {
			if outgoing {
				_, err = tx.ExecContext(ctx, `UPDATE edges SET source_id = ? WHERE id = ?`, primaryID, r.id)
			} else {
				_, err = tx.ExecContext(ctx, `UPDATE edges SET target_id = ? WHERE id = ?`, primaryID, r.id)
			}
			if err != nil {
				return err
			}
		}
	}
	return nil
}

// mergeNodeProperties non-destructively merges node/edge properties:
// - Protects access_level from being downgraded (NONE < USER < ADMIN).
// - Merges bounded samples_by_status lists (up to 5 sample URLs per HTTP status code).
func mergeNodeProperties(existingJSON string, incoming map[string]any) (string, error) {
	base := make(map[string]any)
	if existingJSON != "" && existingJSON != "{}" {
		_ = json.Unmarshal([]byte(existingJSON), &base)
	}
	for k, v := range incoming {
		if v == nil {
			continue
		}
		if s, ok := v.(string); ok && s == "" {
			if _, exists := base[k]; exists {
				continue
			}
		}
		if k == "access_level" {
			oldLvl, _ := base[k].(string)
			newLvl, _ := v.(string)
			if accessRank(newLvl) >= accessRank(oldLvl) {
				base[k] = newLvl
			}
			continue
		}
		if k == "samples_by_status" {
			base[k] = mergeSamplesByStatus(base[k], v)
			continue
		}
		if k == "sample_objects" {
			base[k] = mergeBoundedStringSlice(base[k], v, 20)
			continue
		}
		if k == "permissions" {
			base[k] = mergePermissionsString(base[k], v)
			continue
		}
		if k == "object_count" {
			oldCnt := toIntValue(base[k])
			newCnt := toIntValue(v)
			if newCnt >= oldCnt {
				base[k] = newCnt
			}
			continue
		}
		base[k] = v
	}
	if objs, ok := base["sample_objects"].([]string); ok {
		if len(objs) > toIntValue(base["object_count"]) {
			base["object_count"] = len(objs)
		}
	}
	out, err := json.Marshal(base)
	if err != nil {
		return "{}", err
	}
	return string(out), nil
}

func accessRank(lvl string) int {
	switch strings.ToUpper(strings.TrimSpace(lvl)) {
	case "SYSTEM", "SYSTEM_ROOT":
		return 4
	case "ADMIN", "LOCAL_ADMIN", "ROOT":
		return 3
	case "USER", "USER_SHELL", "SHELL":
		return 2
	default:
		return 1
	}
}

func mergeSamplesByStatus(existingAny, incomingAny any) map[string][]string {
	merged := toSamplesMap(existingAny)
	inc := toSamplesMap(incomingAny)
	for status, urls := range inc {
		cur := merged[status]
		for _, u := range urls {
			if len(cur) >= maxSamplesPerStatus {
				break
			}
			cur = appendUniqueString(cur, u)
		}
		merged[status] = cur
	}
	return merged
}

func toSamplesMap(v any) map[string][]string {
	out := make(map[string][]string)
	if v == nil {
		return out
	}
	switch typed := v.(type) {
	case map[string][]string:
		for k, arr := range typed {
			cp := make([]string, len(arr))
			copy(cp, arr)
			out[k] = cp
		}
	case map[string]any:
		for k, rawArr := range typed {
			if slice, ok := rawArr.([]any); ok {
				for _, item := range slice {
					if s, ok := item.(string); ok {
						out[k] = appendUniqueString(out[k], s)
					}
				}
			}
		}
	}
	return out
}

func nodeIDPrefixForType(t model.NodeType, canonicalKey string) string {
	switch t {
	case model.NodeHost:
		return canon.DeterministicID("host", canonicalKey)
	case model.NodeVHost:
		return canon.DeterministicID("vhost", canonicalKey)
	case model.NodeSubnet:
		return canon.DeterministicID("sub", canonicalKey)
	case model.NodeService:
		return canon.DeterministicID("svc", canonicalKey)
	case model.NodeEndpoint:
		return canon.DeterministicID("ep", canonicalKey)
	case model.NodeIdentity:
		return canon.DeterministicID("ident", canonicalKey)
	case model.NodeSecret:
		return canon.DeterministicID("sec", canonicalKey)
	case model.NodeCredential:
		return canon.DeterministicID("cred", canonicalKey)
	case model.NodeFinding:
		return canon.DeterministicID("find", canonicalKey)
	case model.NodeArtifact:
		return canon.DeterministicID("art", canonicalKey)
	default:
		return canon.DeterministicID("nd", canonicalKey)
	}
}

func normalizeAliasValue(al model.AliasInput) string {
	v := strings.TrimSpace(al.Value)
	if v == "" {
		return ""
	}
	if al.Type == model.AliasIP {
		return canon.NormalizeHost(v)
	}
	if al.Type == model.AliasSecretHash {
		return canon.NormalizeHashValue(v)
	}
	return strings.ToLower(v)
}

func normalizeTimestamp(t time.Time) string {
	if t.IsZero() {
		return time.Now().UTC().Format(time.RFC3339)
	}
	return t.UTC().Format(time.RFC3339)
}

func defaultIfEmpty(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}

func appendUniqueString(slice []string, item string) []string {
	for _, existing := range slice {
		if existing == item {
			return slice
		}
	}
	return append(slice, item)
}

func mergeBoundedStringSlice(existingAny, incomingAny any, limit int) []string {
	var out []string
	appendFrom := func(v any) {
		switch typed := v.(type) {
		case []string:
			for _, s := range typed {
				if len(out) >= limit {
					return
				}
				if strings.TrimSpace(s) != "" {
					out = appendUniqueString(out, s)
				}
			}
		case []any:
			for _, it := range typed {
				if len(out) >= limit {
					return
				}
				if s, ok := it.(string); ok && strings.TrimSpace(s) != "" {
					out = appendUniqueString(out, s)
				}
			}
		}
	}
	appendFrom(existingAny)
	appendFrom(incomingAny)
	return out
}

func mergePermissionsString(existingAny, incomingAny any) string {
	oldStr, _ := existingAny.(string)
	newStr, _ := incomingAny.(string)
	combined := strings.ToUpper(oldStr + "," + newStr)
	hasRead := strings.Contains(combined, "READ")
	hasWrite := strings.Contains(combined, "WRITE")
	switch {
	case hasRead && hasWrite:
		return "READ, WRITE"
	case hasWrite:
		return "WRITE"
	case hasRead:
		return "READ"
	default:
		if strings.TrimSpace(newStr) != "" {
			return newStr
		}
		return oldStr
	}
}

func toIntValue(v any) int {
	switch typed := v.(type) {
	case int:
		return typed
	case int64:
		return int(typed)
	case float64:
		return int(typed)
	default:
		return 0
	}
}
