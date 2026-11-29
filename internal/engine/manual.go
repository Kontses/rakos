package engine

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Kontses/SecMind/internal/canon"
	"github.com/Kontses/SecMind/internal/model"
)

// ResolveTargetKey δέχεται είτε node ID (π.χ. "svc_..."), είτε canonical_key,
// είτε σκέτη IP ("10.10.10.5") ή FQDN ("api.corp.local") και επιστρέφει το canonical_key.
func (e *Engine) ResolveTargetKey(ctx context.Context, input string) (string, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return "", errors.New("κενός στόχος (target)")
	}

	var key string
	// 1. Έλεγχος αν δόθηκε απευθείας node ID (π.χ. host_..., svc_..., ep_..., find_...).
	err := e.store.DB().QueryRowContext(ctx, `SELECT canonical_key FROM nodes WHERE id = ?`, trimmed).Scan(&key)
	if err == nil && key != "" {
		return key, nil
	}

	// 2. Έλεγχος αν δόθηκε ήδη πλήρες canonical_key.
	err = e.store.DB().QueryRowContext(ctx, `SELECT canonical_key FROM nodes WHERE canonical_key = ?`, trimmed).Scan(&key)
	if err == nil && key != "" {
		return key, nil
	}

	// 3. Αν είναι IP διεύθυνση -> έλεγχος στα aliases (π.χ. merged host) ή επιστροφή host:{ip}.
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

	// 4. Αν είναι CIDR (π.χ. 172.16.10.0/24).
	if strings.Contains(trimmed, "/") {
		if subKey, _, cErr := canon.SubnetKey(trimmed); cErr == nil {
			return subKey, nil
		}
	}

	// 5. Αν έχει ήδη γνωστό prefix (host:, vhost:, subnet:, svc:, ep:, ident:, sec:, cred:, find:, art:).
	for _, p := range []string{"host:", "vhost:", "subnet:", "svc:", "ep:", "ident:", "sec:", "cred:", "find:", "art:"} {
		if strings.HasPrefix(trimmed, p) {
			return trimmed, nil
		}
	}

	// 5. Αλλιώς το αντιμετωπίζουμε ως domain / VHost.
	return canon.VHostKey(trimmed), nil
}

// SetStatusByID ενημερώνει την κατάσταση είτε συγκεκριμένης ακμής (ed_...)
// είτε όλων των εισερχόμενων ακμών ενός κόμβου (π.χ. find_..., svc_..., ep_...).
func (e *Engine) SetStatusByID(ctx context.Context, id string, newStatus model.EdgeStatus, note string) (int, error) {
	trimmed := strings.TrimSpace(id)
	if trimmed == "" {
		return 0, errors.New("απαιτείται ID ακμής ή ευρήματος")
	}
	if !model.IsValidStatus(newStatus) {
		return 0, fmt.Errorf("μη έγκυρη κατάσταση: %s", newStatus)
	}

	// Αν πρόκειται για Edge ID, χρησιμοποιούμε το UpdateEdgeStatus απευθείας.
	var existingEdgeID string
	err := e.store.DB().QueryRowContext(ctx, `SELECT id FROM edges WHERE id = ?`, trimmed).Scan(&existingEdgeID)
	if err == nil && existingEdgeID != "" {
		if err := e.UpdateEdgeStatus(ctx, existingEdgeID, newStatus, note); err != nil {
			return 0, err
		}
		return 1, nil
	}

	// Αλλιώς ψάχνουμε εισερχόμενες ακμές στον κόμβο (π.χ. HAS_FINDING πάνω σε find_...).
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
		return 0, fmt.Errorf("δεν βρέθηκε ακμή ή κόμβος με ID %q", trimmed)
	}

	for _, eid := range edgeIDs {
		if err := e.UpdateEdgeStatus(ctx, eid, newStatus, note); err != nil {
			return 0, err
		}
	}
	return len(edgeIDs), nil
}

// SetHostAccessLevel ενημερώνει χειροκίνητα το επίπεδο πρόσβασης (NONE, USER, ADMIN) ενός HOST.
// Σε αντίθεση με τους αυτόματους parsers, επιτρέπει και διόρθωση προς τα κάτω αν ο χρήστης έκανε λάθος.
func (e *Engine) SetHostAccessLevel(ctx context.Context, hostRef string, level string) error {
	upperLvl := strings.ToUpper(strings.TrimSpace(level))
	switch upperLvl {
	case "NONE", "USER", "USER_SHELL", "ADMIN", "LOCAL_ADMIN", "ROOT", "SYSTEM", "SYSTEM_ROOT":
	default:
		return fmt.Errorf("μη έγκυρο access_level %q (επιτρεπτά: NONE, USER_SHELL, LOCAL_ADMIN, SYSTEM_ROOT, USER, ADMIN)", level)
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
		if errors.Is(err, sql.ErrNoRows) || strings.Contains(err.Error(), "δεν υπάρχει") {
			return fmt.Errorf("δεν βρέθηκε ο host %q στη βάση", hostRef)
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
