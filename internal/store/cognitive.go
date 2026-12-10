package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"
)

// GuardrailRow αναπαριστά έναν αποθηκευμένο κανόνα εμπλοκής / scope guardrail στη SQLite.
type GuardrailRow struct {
	Key       string `json:"key"`
	Value     string `json:"value"`
	UpdatedAt string `json:"updated_at"`
}

// IntentRow αναπαριστά μια ενεργή ή ολοκληρωμένη υπόθεση εργασίας (Hypothesis / Intent) του αναλυτή.
type IntentRow struct {
	ID             string `json:"id"`
	TargetNodeID   string `json:"target_node_id,omitempty"`
	TargetRef      string `json:"target_ref,omitempty"`
	TargetLabel    string `json:"target_label"`
	TargetType     string `json:"target_type,omitempty"`
	Hypothesis     string `json:"hypothesis"`
	Status         string `json:"status"`
	Priority       string `json:"priority"`
	ResolutionNote string `json:"resolution_note,omitempty"`
	CreatedAt      string `json:"created_at"`
	UpdatedAt      string `json:"updated_at"`
}

var embeddedIPv4Regex = regexp.MustCompile(`\b(\d{1,3}(?:\.\d{1,3}){3})\b`)

// OutOfScopeMatcher αξιολογεί ντετερμινιστικά αν μια IP, CIDR ή FQDN εμπίπτει στους κανόνες out_of_scope.
type OutOfScopeMatcher struct {
	cidrs     []*net.IPNet
	exactIPs  map[string]bool
	exactFQDN map[string]bool
	wildcards []string // π.χ. ".prod.corp.local" από "*.prod.corp.local"
}

// NewOutOfScopeMatcher κατασκευάζει έναν ντετερμινιστικό matcher από το string του guardrail `out_of_scope`.
func NewOutOfScopeMatcher(rawSpec string) *OutOfScopeMatcher {
	m := &OutOfScopeMatcher{
		exactIPs:  make(map[string]bool),
		exactFQDN: make(map[string]bool),
	}
	for _, tok := range splitScopeTokens(rawSpec) {
		lower := strings.ToLower(strings.TrimSpace(tok))
		if lower == "" {
			continue
		}
		if strings.Contains(lower, "/") {
			if _, ipNet, err := net.ParseCIDR(lower); err == nil && ipNet != nil {
				m.cidrs = append(m.cidrs, ipNet)
				continue
			}
		}
		if parsed := net.ParseIP(lower); parsed != nil {
			m.exactIPs[parsed.String()] = true
			continue
		}
		if strings.HasPrefix(lower, "*.") && len(lower) > 2 {
			m.wildcards = append(m.wildcards, lower[1:]) // κρατάμε ".domain.tld"
			m.exactFQDN[lower[2:]] = true
			continue
		}
		m.exactFQDN[strings.TrimSuffix(lower, ".")] = true
	}
	return m
}

func splitScopeTokens(raw string) []string {
	return strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r' || r == '\t' || r == ' '
	})
}

// IsEmpty επιστρέφει true αν δεν έχει οριστεί κανένας κανόνας out-of-scope.
func (m *OutOfScopeMatcher) IsEmpty() bool {
	if m == nil {
		return true
	}
	return len(m.cidrs) == 0 && len(m.exactIPs) == 0 && len(m.exactFQDN) == 0 && len(m.wildcards) == 0
}

// Matches ελέγχει αν ένα canonical_key, label ή hostname/IP εμπίπτει σε out_of_scope κανόνα.
func (m *OutOfScopeMatcher) Matches(inputs ...string) bool {
	if m.IsEmpty() {
		return false
	}
	for _, raw := range inputs {
		s := strings.ToLower(strings.TrimSpace(raw))
		if s == "" {
			continue
		}
		// 1. Έλεγχος όλων των ενσωματωμένων IPv4 διευθύνσεων (π.χ. host:10.10.99.5, svc:host:10.10.99.5:tcp:80)
		for _, ipStr := range embeddedIPv4Regex.FindAllString(s, -1) {
			parsed := net.ParseIP(ipStr)
			if parsed == nil {
				continue
			}
			norm := parsed.String()
			if m.exactIPs[norm] {
				return true
			}
			for _, ipNet := range m.cidrs {
				if ipNet.Contains(parsed) {
					return true
				}
			}
		}

		// 2. Έλεγχος FQDNs / VHosts μέσα σε canonical keys ή labels
		for _, part := range strings.FieldsFunc(s, func(r rune) bool {
			return r == ':' || r == '/' || r == ' ' || r == '(' || r == ')' || r == '[' || r == ']'
		}) {
			cand := strings.TrimSuffix(strings.TrimSpace(part), ".")
			if cand == "" || !strings.Contains(cand, ".") || net.ParseIP(cand) != nil {
				continue
			}
			if m.exactFQDN[cand] {
				return true
			}
			for _, suffix := range m.wildcards {
				if strings.HasSuffix(cand, suffix) {
					return true
				}
			}
		}
	}
	return false
}

// LoadOutOfScopeMatcher φορτώνει τον τρέχοντα matcher από τον πίνακα guardrails.
func (s *Store) LoadOutOfScopeMatcher(ctx context.Context) *OutOfScopeMatcher {
	var val string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM guardrails WHERE key = 'out_of_scope'`).Scan(&val)
	if err != nil || strings.TrimSpace(val) == "" {
		return &OutOfScopeMatcher{}
	}
	return NewOutOfScopeMatcher(val)
}

// SetGuardrail αποθηκεύει ή ενημερώνει έναν κανόνα εμπλοκής (RoE / Scope Guardrail).
func (s *Store) SetGuardrail(ctx context.Context, key, value string) error {
	k := normalizeGuardrailKey(key)
	v := strings.TrimSpace(value)
	if k == "" {
		return errors.New("guardrail key is required")
	}
	if v == "" {
		return errors.New("guardrail value cannot be empty (use 'guardrail rm <key>' to delete)")
	}
	now := time.Now().UTC().Format(time.RFC3339)
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO guardrails (key, value, updated_at)
		VALUES (?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
	`, k, v, now)
	return err
}

// DeleteGuardrail διαγράφει έναν συγκεκριμένο κανόνα guardrail.
func (s *Store) DeleteGuardrail(ctx context.Context, key string) (bool, error) {
	k := normalizeGuardrailKey(key)
	res, err := s.db.ExecContext(ctx, `DELETE FROM guardrails WHERE key = ?`, k)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ClearGuardrails διαγράφει όλους τους κανόνες guardrails.
func (s *Store) ClearGuardrails(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM guardrails`)
	return err
}

// ListGuardrails επιστρέφει όλους τους αποθηκευμένους κανόνες guardrails ταξινομημένους.
func (s *Store) ListGuardrails(ctx context.Context) ([]GuardrailRow, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT key, value, updated_at FROM guardrails ORDER BY key ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []GuardrailRow
	for rows.Next() {
		var r GuardrailRow
		if err := rows.Scan(&r.Key, &r.Value, &r.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GuardrailsMap επιστρέφει τους κανόνες εμπλοκής ως map[key]value για άμεσο pinning στα MCP responses.
func (s *Store) GuardrailsMap(ctx context.Context) (map[string]string, error) {
	list, err := s.ListGuardrails(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(list))
	for _, r := range list {
		out[r.Key] = r.Value
	}
	return out, nil
}

func normalizeGuardrailKey(raw string) string {
	k := strings.ToLower(strings.TrimSpace(raw))
	k = strings.ReplaceAll(k, "-", "_")
	switch k {
	case "oos", "outofscope":
		return "out_of_scope"
	case "inscope", "scope":
		return "in_scope"
	case "lockout", "auth_policy":
		return "lockout_policy"
	case "rate", "ratelimit":
		return "rate_limit"
	case "roe", "note", "notes":
		return "rules"
	default:
		return k
	}
}

// AddIntent δημιουργεί μια νέα ενεργή υπόθεση εργασίας (Intent) συνδεδεμένη προαιρετικά με κόμβο του γράφου.
func (s *Store) AddIntent(ctx context.Context, targetNodeID, targetRef, hypothesis, priority string) (IntentRow, error) {
	hyp := strings.TrimSpace(hypothesis)
	if hyp == "" {
		return IntentRow{}, errors.New("intent hypothesis text is required")
	}
	prio := strings.ToLower(strings.TrimSpace(priority))
	switch prio {
	case "", "normal", "medium":
		prio = "normal"
	case "high", "critical":
		prio = "high"
	case "low":
		prio = "low"
	default:
		return IntentRow{}, fmt.Errorf("invalid priority %q (expected: high, normal, low)", priority)
	}

	now := time.Now().UTC().Format(time.RFC3339)
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%d", targetNodeID, targetRef, hyp, time.Now().UnixNano())))
	id := "int_" + hex.EncodeToString(sum[:4])

	var nodeIDArg any
	if strings.TrimSpace(targetNodeID) != "" {
		nodeIDArg = strings.TrimSpace(targetNodeID)
	}

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO intents (id, target_node_id, target_ref, hypothesis, status, priority, resolution_note, created_at, updated_at)
		VALUES (?, ?, ?, ?, 'ACTIVE', ?, '', ?, ?)
	`, id, nodeIDArg, strings.TrimSpace(targetRef), hyp, prio, now, now)
	if err != nil {
		return IntentRow{}, err
	}
	got, err := s.GetIntent(ctx, id)
	if err != nil {
		return IntentRow{}, err
	}
	return *got, nil
}

// UpdateIntentStatus ενημερώνει την κατάσταση μιας υπόθεσης (ACTIVE, BLOCKED, PROVEN, DROPPED) με υποστήριξη ID prefix.
func (s *Store) UpdateIntentStatus(ctx context.Context, idOrPrefix, newStatus, note string) (IntentRow, error) {
	stUpper := strings.ToUpper(strings.TrimSpace(newStatus))
	switch stUpper {
	case "ACTIVE", "BLOCKED", "PROVEN", "DROPPED":
	default:
		return IntentRow{}, fmt.Errorf("invalid intent status %q (expected: ACTIVE, BLOCKED, PROVEN, DROPPED)", newStatus)
	}

	existing, err := s.GetIntent(ctx, idOrPrefix)
	if err != nil {
		return IntentRow{}, err
	}

	now := time.Now().UTC().Format(time.RFC3339)
	effNote := strings.TrimSpace(note)
	if effNote == "" {
		effNote = existing.ResolutionNote
	}
	if _, err := s.db.ExecContext(ctx, `
		UPDATE intents SET status = ?, resolution_note = ?, updated_at = ? WHERE id = ?
	`, stUpper, effNote, now, existing.ID); err != nil {
		return IntentRow{}, err
	}

	updated, err := s.GetIntent(ctx, existing.ID)
	if err != nil {
		return IntentRow{}, err
	}
	return *updated, nil
}

// GetIntent ανακτά μια υπόθεση εργασίας με ακριβές ID ή μοναδικό πρόθεμα (π.χ. int_a1b2).
func (s *Store) GetIntent(ctx context.Context, idOrPrefix string) (*IntentRow, error) {
	q := strings.TrimSpace(idOrPrefix)
	if q == "" {
		return nil, errors.New("intent ID is required")
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT
			i.id,
			COALESCE(i.target_node_id, ''),
			i.target_ref,
			COALESCE(n.label, NULLIF(i.target_ref, ''), '(engagement)'),
			COALESCE(n.type, ''),
			i.hypothesis,
			i.status,
			i.priority,
			i.resolution_note,
			i.created_at,
			i.updated_at
		FROM intents i
		LEFT JOIN nodes n ON n.id = i.target_node_id
		WHERE i.id = ? OR i.id LIKE ?
		ORDER BY i.created_at DESC
	`, q, q+"%")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var matches []IntentRow
	for rows.Next() {
		var r IntentRow
		if err := rows.Scan(
			&r.ID, &r.TargetNodeID, &r.TargetRef, &r.TargetLabel, &r.TargetType,
			&r.Hypothesis, &r.Status, &r.Priority, &r.ResolutionNote, &r.CreatedAt, &r.UpdatedAt,
		); err != nil {
			return nil, err
		}
		if strings.EqualFold(r.ID, q) {
			return &r, nil
		}
		matches = append(matches, r)
	}
	if len(matches) == 0 {
		return nil, sql.ErrNoRows
	}
	if len(matches) > 1 {
		return nil, fmt.Errorf("ambiguous intent prefix %q matches %d intents", q, len(matches))
	}
	return &matches[0], nil
}

// ListIntents επιστρέφει τις υποθέσεις εργασίας (μόνο ACTIVE/BLOCKED by default, ή όλες αν includeClosed=true).
func (s *Store) ListIntents(ctx context.Context, includeClosed bool) ([]IntentRow, error) {
	where := `WHERE i.status IN ('ACTIVE', 'BLOCKED')`
	if includeClosed {
		where = ``
	}
	query := fmt.Sprintf(`
		SELECT
			i.id,
			COALESCE(i.target_node_id, ''),
			i.target_ref,
			COALESCE(n.label, NULLIF(i.target_ref, ''), '(engagement)'),
			COALESCE(n.type, ''),
			i.hypothesis,
			i.status,
			i.priority,
			i.resolution_note,
			i.created_at,
			i.updated_at
		FROM intents i
		LEFT JOIN nodes n ON n.id = i.target_node_id
		%s
		ORDER BY
			CASE i.status WHEN 'ACTIVE' THEN 1 WHEN 'BLOCKED' THEN 2 WHEN 'PROVEN' THEN 3 ELSE 4 END,
			CASE i.priority WHEN 'high' THEN 1 WHEN 'normal' THEN 2 ELSE 3 END,
			i.updated_at DESC
	`, where)

	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []IntentRow
	for rows.Next() {
		var r IntentRow
		if err := rows.Scan(
			&r.ID, &r.TargetNodeID, &r.TargetRef, &r.TargetLabel, &r.TargetType,
			&r.Hypothesis, &r.Status, &r.Priority, &r.ResolutionNote, &r.CreatedAt, &r.UpdatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListIntentsForTarget επιστρέφει όλες τις ACTIVE/BLOCKED υποθέσεις που αφορούν συγκεκριμένο κόμβο/στόχο.
func (s *Store) ListIntentsForTarget(ctx context.Context, nodeID, label, canonicalKey string) ([]IntentRow, error) {
	all, err := s.ListIntents(ctx, false)
	if err != nil {
		return nil, err
	}
	var out []IntentRow
	for _, it := range all {
		if (nodeID != "" && it.TargetNodeID == nodeID) ||
			(label != "" && (strings.EqualFold(it.TargetLabel, label) || strings.EqualFold(it.TargetRef, label))) ||
			(canonicalKey != "" && strings.EqualFold(it.TargetRef, canonicalKey)) {
			out = append(out, it)
		}
	}
	return out, nil
}
