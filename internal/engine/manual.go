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
