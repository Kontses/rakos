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

	"github.com/Kontses/SecMind/internal/canon"
	"github.com/Kontses/SecMind/internal/model"
	"github.com/Kontses/SecMind/internal/store"
)

const maxSamplesPerStatus = 5

// ParserFunc είναι η υπογραφή κάθε καθαρού (pure) parser του SecMind.
type ParserFunc func(raw []byte, meta model.SourceMeta) ([]model.GraphMutation, error)

// IngestResult συνοψίζει το αποτέλεσμα μιας εισαγωγής στο γράφημα.
type IngestResult struct {
	EvidenceID       string
	SkippedDuplicate bool
	NodesTouched     int
	EdgesTouched     int
	BytesProcessed   int
}

// Engine αποτελεί τον κεντρικό πυρήνα εγγραφής, κανονικοποίησης και συγχώνευσης του γραφήματος.
type Engine struct {
	store *store.Store
}

// New δημιουργεί νέο Graph Engine πάνω από ένα ανοιχτό SQLite Store.
func New(st *store.Store) *Engine {
	return &Engine{store: st}
}

// IngestSnapshot εισάγει ατομικά ένα ολοκληρωμένο αρχείο εξόδου (π.χ. nmap XML, ffuf JSON).
// Αν το SHA-256 hash έχει ήδη επεξεργαστεί για το ίδιο εργαλείο, τερματίζει σε O(1).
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
			return IngestResult{}, fmt.Errorf("έλεγχος idempotency evidence: %w", err)
		}
	}

	mutations, err := parseFn(raw, meta)
	if err != nil {
		return IngestResult{}, fmt.Errorf("σφάλμα parser (%s): %w", meta.ToolName, err)
	}

	evID := canon.DeterministicID("ev", meta.ToolName+":"+hashHex)
	res, err := e.commitMutations(ctx, evID, hashHex, int64(len(raw)), mutations, meta)
	if err != nil {
		return IngestResult{}, err
	}
	res.BytesProcessed = len(raw)
	return res, nil
}

// IngestStreamingJSONL εισάγει αυξητικά αρχεία γραμμών (.jsonl, π.χ. nuclei)
// διαβάζοντας μόνο από το τελευταίο αποθηκευμένο byte offset (last_offset).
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
		return IngestResult{}, fmt.Errorf("ανάγνωση streaming offset: %w", err)
	}

	// Αν το αρχείο αντικαταστάθηκε με μικρότερο (νέο scan στο ίδιο path), ξεκινάμε από το 0.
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
	// Επεξεργαζόμαστε μέχρι την τελευταία πλήρη γραμμή (\n) για αποφυγή μισογραμμένου JSON,
	// εκτός αν το αρχείο τελειώνει σε '}' (ολοκληρωμένο αντικείμενο χωρίς τελικό newline).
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
		return IngestResult{}, fmt.Errorf("σφάλμα streaming parser (%s): %w", meta.ToolName, err)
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

// ApplyMutations εφαρμόζει μεταβολές γραφήματος απευθείας (π.χ. από χειροκίνητες εντολές CLI/MCP).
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
		return IngestResult{}, fmt.Errorf("έναρξη SQLite transaction: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	// Εγγραφή ή ενημέρωση του Evidence record.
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
		return IngestResult{}, fmt.Errorf("εγγραφή evidence: %w", err)
	}

	nodesTouched := 0
	edgesTouched := 0

	// 1ο Πέρασμα: Upsert όλων των κόμβων & επίλυση strong aliases (Union-Find Host Merge).
	for _, mut := range mutations {
		for _, n := range mut.Nodes {
			if err := e.upsertNodeTx(ctx, tx, n, ts); err != nil {
				return IngestResult{}, err
			}
			nodesTouched++
		}
	}

	// Αυτόματη σύνδεση HOST κόμβων με υπάρχοντα SUBNET CIDRs (IN_SUBNET).
	if err := autoLinkHostsToSubnetsTx(ctx, tx, ts, evID); err != nil {
		return IngestResult{}, err
	}

	// 2ο Πέρασμα: Upsert όλων των ακμών με εφαρμογή του State Precedence Lattice & M:N provenance.
	for _, mut := range mutations {
		for _, ed := range mut.Edges {
			if err := e.upsertEdgeTx(ctx, tx, ed, evID, ts, meta.IsManual); err != nil {
				return IngestResult{}, err
			}
			edgesTouched++
		}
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
		return errors.New("κενό CanonicalKey σε NodeInput")
	}
	label := defaultIfEmpty(in.Label, in.CanonicalKey)

	// Για κόμβους HOST, ελέγχουμε αν κάποιο ισχυρό alias (MAC, SSH key, SMB GUID) ή IP
	// δείχνει ήδη σε υπάρχοντα κόμβο HOST (Entity Resolution & Union-Find Merge).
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

	// Για κόμβους SECRET, ελέγχουμε αν κάποιο secret_hash alias υπάρχει ήδη (π.χ. hashcat.potfile O(1) lookup).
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

	// Έλεγχος αν υπάρχει ήδη κόμβος με αυτό το canonical_key.
	var existingByKeyID string
	var existingPropsRaw string
	err := tx.QueryRowContext(ctx,
		`SELECT id, properties_json FROM nodes WHERE canonical_key = ?`,
		in.CanonicalKey,
	).Scan(&existingByKeyID, &existingPropsRaw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("αναζήτηση κόμβου %s: %w", in.CanonicalKey, err)
	}

	// Αν βρέθηκε strong alias σε άλλον HOST ΚΑΙ υπήρχε ξεχωριστός κόμβος για αυτή την IP,
	// τους συγχωνεύουμε αυτόματα στον παλαιότερο/κύριο κόμβο!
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
			return fmt.Errorf("ανάκτηση ιδιοτήτων κόμβου %s: %w", nodeID, err)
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
			return fmt.Errorf("ενημέρωση κόμβου %s: %w", nodeID, err)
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
			return fmt.Errorf("εισαγωγή κόμβου %s: %w", in.CanonicalKey, err)
		}
	}

	// Αποθήκευση όλων των Aliases.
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
			return fmt.Errorf("εισαγωγή alias (%s=%s): %w", al.Type, val, err)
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
		return fmt.Errorf("επίλυση source κόμβου (%s): %w", ed.SourceKey, err)
	}
	dstID, err := resolveNodeIDTx(ctx, tx, ed.TargetKey)
	if err != nil {
		return fmt.Errorf("επίλυση target κόμβου (%s): %w", ed.TargetKey, err)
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
			return fmt.Errorf("εισαγωγή ακμής (%s -> %s): %w", ed.SourceKey, ed.TargetKey, err)
		}
	} else if err != nil {
		return fmt.Errorf("αναζήτηση ακμής: %w", err)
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
			return fmt.Errorf("ενημέρωση ακμής %s: %w", edgeID, err)
		}
	}

	// Καταχώριση M:N provenance στον πίνακα edge_evidence.
	_, err = tx.ExecContext(ctx, `
		INSERT INTO edge_evidence (edge_id, evidence_id, observed_at)
		VALUES (?, ?, ?)
		ON CONFLICT(edge_id, evidence_id) DO UPDATE SET observed_at = excluded.observed_at
	`, edgeID, evID, ts)
	if err != nil {
		return fmt.Errorf("εισαγωγή edge_evidence: %w", err)
	}

	return nil
}

// UpdateEdgeStatus επιτρέπει στον αναλυτή (manual action) να αλλάξει την κατάσταση μιας ακμής
// (π.χ. σε VERIFIED, FALSE_POSITIVE ή OUT_OF_SCOPE) με πλήρη καταγραφή provenance.
func (e *Engine) UpdateEdgeStatus(ctx context.Context, edgeID string, newStatus model.EdgeStatus, note string) error {
	if !model.IsValidStatus(newStatus) {
		return fmt.Errorf("μη έγκυρη κατάσταση: %s", newStatus)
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
		return fmt.Errorf("δεν βρέθηκε ακμή με ID %s", edgeID)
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

// MergeHosts συγχωνεύει ρητά δύο κόμβους HOST (Union-Find merge) μεταφέροντας ακμές & aliases στον κύριο κόμβο.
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
	// Αν ο κόμβος ήταν HOST που συγχωνεύθηκε σε άλλον, ψάχνουμε την IP του στα aliases!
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
	return "", fmt.Errorf("ο κόμβος %q δεν υπάρχει στη βάση", canonicalKey)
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

func mergeHostNodesTx(ctx context.Context, tx *sql.Tx, primaryID, secondaryID string) error {
	if primaryID == secondaryID {
		return nil
	}

	// 1. Συγχώνευση properties_json.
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

	// 2. Μεταφορά όλων των aliases (συμπεριλαμβανομένης της IP του secondary host).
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

	// 3. Μεταφορά εξερχόμενων και εισερχόμενων ακμών με αποφυγή διπλοτύπων UNIQUE(source_id, target_id, relation_type).
	if err := rewireEdgesTx(ctx, tx, primaryID, secondaryID, true); err != nil {
		return err
	}
	if err := rewireEdgesTx(ctx, tx, primaryID, secondaryID, false); err != nil {
		return err
	}

	// 4. Διαγραφή του δευτερεύοντος κόμβου.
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
		id       string
		otherID  string
		rel      string
		status   string
		rank     int
		conf     int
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
			// Μεταφορά provenance στον υπάρχοντα κόμβο και διατήρηση της υψηλότερης βαθμίδας status.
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

// mergeNodeProperties συγχωνεύει μη-καταστροφικά τις ιδιότητες κόμβου/ακμής:
// - Προστατεύει το access_level ώστε να μην υποβαθμίζεται (NONE < USER < ADMIN).
// - Συγχωνεύει bounded λίστες samples_by_status (έως 5 δείγματα URL ανά HTTP status code).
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
		base[k] = v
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
