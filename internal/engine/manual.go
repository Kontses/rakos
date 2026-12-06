package engine

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Kontses/rakos/internal/canon"
	"github.com/Kontses/rakos/internal/model"
)

// ResolveTargetKey accepts a node ID (e.g., "svc_..."), a canonical_key,
// a bare IP ("10.10.10.5"), or an FQDN ("api.corp.local") and returns its canonical_key.
func (e *Engine) ResolveTargetKey(ctx context.Context, input string) (string, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return "", errors.New("empty target")
	}

	var key string
	// 1. Check if a direct node ID was provided (e.g., host_..., svc_..., ep_..., find_...).
	err := e.store.DB().QueryRowContext(ctx, `SELECT canonical_key FROM nodes WHERE id = ?`, trimmed).Scan(&key)
	if err == nil && key != "" {
		return key, nil
	}

	// 2. Check if a full canonical_key was already provided.
	err = e.store.DB().QueryRowContext(ctx, `SELECT canonical_key FROM nodes WHERE canonical_key = ?`, trimmed).Scan(&key)
	if err == nil && key != "" {
		return key, nil
	}

	// 3. If it is an IP address -> check aliases (e.g., merged host) or return host:{ip}.
	if canon.IsIPAddress(trimmed) {
		normIP := canon.NormalizeHost(trimmed)
		var hostID string
		if aErr := e.store.DB().QueryRowContext(ctx,
			`SELECT node_id FROM aliases WHERE alias_type = 'ip' AND alias_value = ?`, normIP,
		).Scan(&hostID); aErr == nil && hostID != "" {
			if kErr := e.store.DB().QueryRowContext(ctx, `SELECT canonical_key FROM nodes WHERE id = ?`, hostID).Scan(&key); kErr == nil {
				return key, nil
			}
		}
		return canon.HostKey(normIP), nil
	}

	// 4. If it is a CIDR (e.g., 172.16.10.0/24).
	if strings.Contains(trimmed, "/") {
		if subKey, _, cErr := canon.SubnetKey(trimmed); cErr == nil {
			return subKey, nil
		}
	}

	// 5. If it already has a known prefix (host:, vhost:, subnet:, svc:, ep:, ident:, sec:, cred:, find:, art:).
	for _, p := range []string{"host:", "vhost:", "subnet:", "svc:", "ep:", "ident:", "sec:", "cred:", "find:", "art:"} {
		if strings.HasPrefix(trimmed, p) {
			return trimmed, nil
		}
	}

	// 6. Otherwise treat it as a domain / VHost.
	return canon.VHostKey(trimmed), nil
}

// SetStatusByID updates the status of either a specific edge (ed_...)
// or all incoming edges of a node (e.g., find_..., svc_..., ep_...).
func (e *Engine) SetStatusByID(ctx context.Context, id string, newStatus model.EdgeStatus, note string) (int, error) {
	trimmed := strings.TrimSpace(id)
	if trimmed == "" {
		return 0, errors.New("edge or finding ID is required")
	}
	if !model.IsValidStatus(newStatus) {
		return 0, fmt.Errorf("invalid edge status: %s", newStatus)
	}

	// If an Edge ID was provided, call UpdateEdgeStatus directly.
	var existingEdgeID string
	err := e.store.DB().QueryRowContext(ctx, `SELECT id FROM edges WHERE id = ?`, trimmed).Scan(&existingEdgeID)
	if err == nil && existingEdgeID != "" {
		if err := e.UpdateEdgeStatus(ctx, existingEdgeID, newStatus, note); err != nil {
			return 0, err
		}
		return 1, nil
	}

	// Otherwise look up incoming edges targeting the node (e.g., HAS_FINDING on find_...).
	rows, err := e.store.DB().QueryContext(ctx, `SELECT id FROM edges WHERE target_id = ?`, trimmed)
	if err != nil {
		return 0, err
	}
	var edgeIDs []string
	for rows.Next() {
		var eid string
		if sErr := rows.Scan(&eid); sErr != nil {
			rows.Close()
			return 0, sErr
		}
		edgeIDs = append(edgeIDs, eid)
	}
	rows.Close()

	if len(edgeIDs) == 0 {
		return 0, fmt.Errorf("no edge or node found with ID %q", trimmed)
	}

	for _, eid := range edgeIDs {
		if err := e.UpdateEdgeStatus(ctx, eid, newStatus, note); err != nil {
			return 0, err
		}
	}
	return len(edgeIDs), nil
}

// SetHostAccessLevel manually updates the access level (NONE, USER, ADMIN) of a HOST.
// Unlike automated parsers, it also allows downward adjustments if the analyst made a mistake.
func (e *Engine) SetHostAccessLevel(ctx context.Context, hostRef string, level string) error {
	upperLvl := strings.ToUpper(strings.TrimSpace(level))
	switch upperLvl {
	case "NONE", "USER", "USER_SHELL", "ADMIN", "LOCAL_ADMIN", "ROOT", "SYSTEM", "SYSTEM_ROOT":
	default:
		return fmt.Errorf("invalid access_level %q (allowed: NONE, USER_SHELL, LOCAL_ADMIN, SYSTEM_ROOT, USER, ADMIN)", level)
	}

	hostKey, err := e.ResolveTargetKey(ctx, hostRef)
	if err != nil {
		return err
	}
	if strings.HasPrefix(hostKey, "vhost:") {
		if mapped := e.lookupResolvedHostForVHost(ctx, hostKey); mapped != "" {
			hostKey = mapped
		}
	}

	tx, err := e.store.DB().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	hostID, err := resolveNodeIDTx(ctx, tx, hostKey)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) || strings.Contains(err.Error(), "does not exist") {
			return fmt.Errorf("host %q not found in database", hostRef)
		}
		return err
	}

	var rawProps string
	if err := tx.QueryRowContext(ctx, `SELECT properties_json FROM nodes WHERE id = ?`, hostID).Scan(&rawProps); err != nil {
		return err
	}
	props := make(map[string]any)
	_ = json.Unmarshal([]byte(rawProps), &props)
	props["access_level"] = upperLvl
	newProps, err := json.Marshal(props)
	if err != nil {
		return err
	}

	ts := normalizeTimestamp(time.Now().UTC())
	if _, err := tx.ExecContext(ctx, `UPDATE nodes SET properties_json = ?, last_seen = ? WHERE id = ?`, string(newProps), ts, hostID); err != nil {
		return err
	}
	return tx.Commit()
}

// RemoveHost διαγράφει με ασφάλεια έναν stale HOST (π.χ. παλιά IP μετά από reset μηχανήματος)
// μαζί με τα αποκλειστικά δικά του SERVICE, ENDPOINT και FINDING nodes μέσα σε μία συναλλαγή.
func (e *Engine) RemoveHost(ctx context.Context, hostRef string) (string, int, error) {
	hostKey, err := e.ResolveTargetKey(ctx, hostRef)
	if err != nil {
		return "", 0, err
	}

	tx, err := e.store.DB().BeginTx(ctx, nil)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = tx.Rollback() }()

	hostID, err := resolveNodeIDTx(ctx, tx, hostKey)
	if err != nil {
		return "", 0, fmt.Errorf("host %q not found in database", hostRef)
	}

	var nodeType, hostLabel string
	if err := tx.QueryRowContext(ctx, `SELECT type, label FROM nodes WHERE id = ?`, hostID).Scan(&nodeType, &hostLabel); err != nil {
		return "", 0, err
	}
	if nodeType != string(model.NodeHost) {
		return "", 0, fmt.Errorf("node %q (%s) is of type %s, not HOST", hostLabel, hostID, nodeType)
	}

	// Συλλογή των child SERVICES και ENDPOINTS που ανήκουν σε αυτόν τον HOST
	toDelete := map[string]bool{hostID: true}

	svcRows, err := tx.QueryContext(ctx, `
		SELECT target_id FROM edges WHERE source_id = ? AND relation_type = 'EXPOSES'
	`, hostID)
	if err != nil {
		return "", 0, err
	}
	var svcIDs []string
	for svcRows.Next() {
		var sid string
		if sErr := svcRows.Scan(&sid); sErr == nil && sid != "" {
			svcIDs = append(svcIDs, sid)
			toDelete[sid] = true
		}
	}
	svcRows.Close()

	for _, sid := range svcIDs {
		epRows, eErr := tx.QueryContext(ctx, `
			SELECT target_id FROM edges WHERE source_id = ? AND relation_type = 'HAS_ENDPOINT'
		`, sid)
		if eErr == nil {
			for epRows.Next() {
				var epid string
				if epRows.Scan(&epid) == nil && epid != "" {
					toDelete[epid] = true
				}
			}
			epRows.Close()
		}
	}

	// Εύρεση FINDING nodes που κρέμονται αποκλειστικά από τους κόμβους που διαγράφονται
	var parentIDs []string
	for id := range toDelete {
		parentIDs = append(parentIDs, id)
	}
	for _, pid := range parentIDs {
		fRows, fErr := tx.QueryContext(ctx, `
			SELECT target_id FROM edges WHERE source_id = ? AND relation_type = 'HAS_FINDING'
		`, pid)
		if fErr == nil {
			var candFindings []string
			for fRows.Next() {
				var fid string
				if fRows.Scan(&fid) == nil && fid != "" {
					candFindings = append(candFindings, fid)
				}
			}
			fRows.Close()
			for _, fid := range candFindings {
				var otherLinks int
				_ = tx.QueryRowContext(ctx, `
					SELECT COUNT(*) FROM edges WHERE target_id = ? AND relation_type = 'HAS_FINDING' AND source_id != ?
				`, fid, pid).Scan(&otherLinks)
				if otherLinks == 0 {
					toDelete[fid] = true
				}
			}
		}
	}

	deletedCount := 0
	for nid := range toDelete {
		if res, dErr := tx.ExecContext(ctx, `DELETE FROM nodes WHERE id = ?`, nid); dErr == nil {
			if aff, _ := res.RowsAffected(); aff > 0 {
				deletedCount += int(aff)
			}
		} else {
			return "", 0, dErr
		}
	}

	if err := tx.Commit(); err != nil {
		return "", 0, err
	}
	return hostLabel, deletedCount, nil
}
