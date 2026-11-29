package engine

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Kontses/SecMind/internal/canon"
	"github.com/Kontses/SecMind/internal/model"
)

// IdentitySpec περιγράφει τα στοιχεία μιας ταυτότητας (χρήστης, SPN, computer account).
type IdentitySpec struct {
	Scope    string
	Username string
	SPN      string
	Source   string
	Notes    string
}

// SecretSpec περιγράφει ένα μυστικό (password, hash, ticket, SSH key, PFX, JWT, API key).
type SecretSpec struct {
	SecretType string
	Value      string
	Scope      string
	Username   string
	LeakedFrom string
	AuthTo     string
	FailedOn   string
	Verified   bool
	Notes      string
}

// AccessSpec περιγράφει ενεργή πρόσβαση/shell σε έναν κόμβο HOST.
type AccessSpec struct {
	HostRef  string
	Level    string // NONE, USER_SHELL, LOCAL_ADMIN, SYSTEM_ROOT
	Via      string // ssh, winrm, rdp, webshell, smb
	Scope    string
	Username string
	Notes    string
}

// PivotSpec περιγράφει διαδρομή δικτυακού pivoting προς εσωτερικό υποδίκτυο (SUBNET).
type PivotSpec struct {
	SubnetCIDR string
	ViaHostRef string
	Tool       string // ligolo-ng, chisel, ssh
	Interface  string // π.χ. ligolo0
	ProxyURL   string // π.χ. socks5://127.0.0.1:1080
	Notes      string
}

// LocalPortSpec περιγράφει εσωτερική υπηρεσία που ακούει μόνο τοπικά (π.χ. 127.0.0.1:3306).
type LocalPortSpec struct {
	HostRef     string
	Port        int
	Proto       string
	ServiceName string
	BindAddr    string
	Notes       string
}

// AttachSpec περιγράφει επισύναψη raw αρχείου πειστηρίου (LinPEAS, WinPEAS, .kdbx, .env, HTB flag).
type AttachSpec struct {
	FilePath  string
	TargetRef string
	Kind      string // linpeas, winpeas, bloodhound, config, keepass, history, flag, loot
	Notes     string
}

// PromoteSpec περιγράφει προαγωγή ενός ARTIFACT σε τεκμηριωμένο εύρημα FINDING με αυτόματη μεταφορά SHA-256 provenance.
type PromoteSpec struct {
	ArtifactRef string
	TargetRef   string
	Title       string
	Category    string // PRIVESC, AD_ABUSE, VULN, MISCONFIG
	Severity    string
	Details     string
}

// AddIdentity καταχωρεί κόμβο IDENTITY (ακόμα και χωρίς γνωστό κωδικό, π.χ. από Kerbrute).
func (e *Engine) AddIdentity(ctx context.Context, spec IdentitySpec) (string, error) {
	user := strings.TrimSpace(spec.Username)
	if user == "" {
		return "", errors.New("απαιτείται username για την καταχώριση IDENTITY")
	}
	scope := strings.TrimSpace(spec.Scope)
	if scope == "" {
		scope = "local"
	}

	idKey := canon.IdentityKey(scope, user)
	label := user
	if scope != "local" {
		label = scope + `\` + user
	}
	props := map[string]any{
		"scope":    scope,
		"username": user,
	}
	if spec.SPN != "" {
		props["spn"] = spec.SPN
	}
	if spec.Source != "" {
		props["discovery_source"] = spec.Source
	}

	_, err := e.ApplyMutations(ctx, []model.GraphMutation{{
		Nodes: []model.NodeInput{{
			Type:         model.NodeIdentity,
			CanonicalKey: idKey,
			Label:        label,
			Properties:   props,
		}},
	}}, model.SourceMeta{
		ToolName: defaultIfEmpty(spec.Source, "manual"),
		IsManual: true,
		Notes:    spec.Notes,
	})
	if err != nil {
		return "", err
	}

	n, err := e.store.GetNodeByCanonicalKey(ctx, idKey)
	if err != nil {
		return idKey, nil
	}
	return n.ID, nil
}

// AddSecret καταχωρεί κόμβο SECRET, τον συνδέει προαιρετικά με IDENTITY (BELONGS_TO),
// πηγή διαρροής (LEAKED_FROM), έγκυρο στόχο (AUTHENTICATES_TO) ή αποτυχημένο στόχο (AUTH_FAILED_ON).
func (e *Engine) AddSecret(ctx context.Context, spec SecretSpec) (string, string, error) {
	val := strings.TrimSpace(spec.Value)
	if val == "" {
		return "", "", errors.New("απαιτείται τιμή μυστικού (secret value)")
	}
	sType := strings.ToLower(strings.TrimSpace(spec.SecretType))
	if sType == "" {
		sType = "password"
	}
	scope := strings.TrimSpace(spec.Scope)
	if scope == "" {
		scope = "local"
	}
	user := strings.TrimSpace(spec.Username)

	var aliases []model.AliasInput
	if strings.Contains(sType, "hash") || strings.HasPrefix(sType, "ntlm") || strings.HasPrefix(sType, "krb5") {
		aliases = append(aliases, model.AliasInput{
			Type:  model.AliasSecretHash,
			Value: canon.NormalizeHashValue(val),
		})
	}

	secKey := canon.SecretKey(sType, val)
	secLabel := sType
	var mut model.GraphMutation

	secProps := map[string]any{
		"secret_type":  sType,
		"secret_value": val,
		"scope":        scope,
	}

	if user != "" {
		idKey := canon.IdentityKey(scope, user)
		idLabel := user
		if scope != "local" {
			idLabel = scope + `\` + user
		}
		secLabel = fmt.Sprintf("%s (%s)", idLabel, sType)
		secProps["username"] = user

		mut.Nodes = append(mut.Nodes, model.NodeInput{
			Type:         model.NodeIdentity,
			CanonicalKey: idKey,
			Label:        idLabel,
			Properties:   map[string]any{"scope": scope, "username": user},
		})
		mut.Edges = append(mut.Edges, model.EdgeInput{
			SourceKey:  secKey,
			TargetKey:  idKey,
			Relation:   model.RelBelongsTo,
			Status:     model.StatusVerified,
			Confidence: 100,
		})
	}

	mut.Nodes = append(mut.Nodes, model.NodeInput{
		Type:         model.NodeSecret,
		CanonicalKey: secKey,
		Label:        secLabel,
		Properties:   secProps,
		Aliases:      aliases,
	})

	if strings.TrimSpace(spec.AuthTo) != "" {
		targetKey, err := e.ensureNodeForTargetRef(ctx, &mut, spec.AuthTo)
		if err != nil {
			return "", "", err
		}
		st := model.StatusDiscovered
		conf := 80
		if spec.Verified {
			st = model.StatusVerified
			conf = 100
		}
		mut.Edges = append(mut.Edges, model.EdgeInput{
			SourceKey:  secKey,
			TargetKey:  targetKey,
			Relation:   model.RelAuthenticatesTo,
			Status:     st,
			Confidence: conf,
		})
	}

	if strings.TrimSpace(spec.FailedOn) != "" {
		failedKey, err := e.ensureNodeForTargetRef(ctx, &mut, spec.FailedOn)
		if err != nil {
			return "", "", err
		}
		mut.Edges = append(mut.Edges, model.EdgeInput{
			SourceKey:  secKey,
			TargetKey:  failedKey,
			Relation:   model.RelAuthFailedOn,
			Status:     model.StatusVerified,
			Confidence: 100,
		})
	}

	if strings.TrimSpace(spec.LeakedFrom) != "" {
		leakKey := e.ensureArtifactOrTargetRef(ctx, &mut, spec.LeakedFrom)
		mut.Edges = append(mut.Edges, model.EdgeInput{
			SourceKey:  secKey,
			TargetKey:  leakKey,
			Relation:   model.RelLeakedFrom,
			Status:     model.StatusVerified,
			Confidence: 95,
		})
	}

	res, err := e.ApplyMutations(ctx, []model.GraphMutation{mut}, model.SourceMeta{
		ToolName: "manual",
		IsManual: true,
		Notes:    spec.Notes,
	})
	if err != nil {
		return "", "", err
	}

	secNode, err := e.store.GetNodeByCanonicalKey(ctx, secKey)
	if err != nil {
		return secKey, res.EvidenceID, nil
	}
	return secNode.ID, res.EvidenceID, nil
}

// AddAccess καταγράφει το επίπεδο πρόσβασης/shell σε έναν HOST και προαιρετικά την ακμή IDENTITY --[HAS_ACCESS]--> HOST.
func (e *Engine) AddAccess(ctx context.Context, spec AccessSpec) error {
	if strings.TrimSpace(spec.HostRef) == "" || strings.TrimSpace(spec.Level) == "" {
		return errors.New("απαιτούνται host και level")
	}

	var mut model.GraphMutation
	hostKey, err := e.ensureNodeForTargetRef(ctx, &mut, spec.HostRef)
	if err != nil {
		return err
	}

	upperLvl := strings.ToUpper(strings.TrimSpace(spec.Level))
	if strings.TrimSpace(spec.Username) != "" {
		scope := defaultIfEmpty(spec.Scope, "local")
		user := strings.TrimSpace(spec.Username)
		idKey := canon.IdentityKey(scope, user)
		idLabel := user
		if scope != "local" {
			idLabel = scope + `\` + user
		}
		mut.Nodes = append(mut.Nodes, model.NodeInput{
			Type:         model.NodeIdentity,
			CanonicalKey: idKey,
			Label:        idLabel,
			Properties:   map[string]any{"scope": scope, "username": user},
		})
		edgeProps := map[string]any{"level": upperLvl}
		if spec.Via != "" {
			edgeProps["via"] = strings.ToLower(strings.TrimSpace(spec.Via))
		}
		mut.Edges = append(mut.Edges, model.EdgeInput{
			SourceKey:  idKey,
			TargetKey:  hostKey,
			Relation:   model.RelHasAccess,
			Status:     model.StatusVerified,
			Confidence: 100,
			Properties: edgeProps,
		})
	}

	if len(mut.Nodes) > 0 || len(mut.Edges) > 0 {
		if _, err := e.ApplyMutations(ctx, []model.GraphMutation{mut}, model.SourceMeta{
			ToolName: "manual",
			IsManual: true,
			Notes:    spec.Notes,
		}); err != nil {
			return err
		}
	}

	return e.SetHostAccessLevel(ctx, hostKey, upperLvl)
}

// AddPivotRoute καταχωρεί κόμβο SUBNET και ακμή SUBNET --[REACHABLE_VIA]--> HOST,
// συνδέοντας αυτόματα όλους τους υπάρχοντες κόμβους HOST που ανήκουν στο CIDR.
func (e *Engine) AddPivotRoute(ctx context.Context, spec PivotSpec) (string, error) {
	subKey, normCIDR, err := canon.SubnetKey(spec.SubnetCIDR)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(spec.ViaHostRef) == "" {
		return "", errors.New("απαιτείται ο gateway host (--via)")
	}

	var mut model.GraphMutation
	gwKey, err := e.ensureNodeForTargetRef(ctx, &mut, spec.ViaHostRef)
	if err != nil {
		return "", err
	}

	subProps := map[string]any{"cidr": normCIDR}
	edgeProps := map[string]any{}
	if spec.Tool != "" {
		edgeProps["tool"] = strings.TrimSpace(spec.Tool)
	}
	if spec.Interface != "" {
		edgeProps["interface"] = strings.TrimSpace(spec.Interface)
	}
	if spec.ProxyURL != "" {
		edgeProps["proxy"] = strings.TrimSpace(spec.ProxyURL)
	}

	mut.Nodes = append(mut.Nodes, model.NodeInput{
		Type:         model.NodeSubnet,
		CanonicalKey: subKey,
		Label:        normCIDR,
		Properties:   subProps,
	})
	mut.Edges = append(mut.Edges, model.EdgeInput{
		SourceKey:  subKey,
		TargetKey:  gwKey,
		Relation:   model.RelReachableVia,
		Status:     model.StatusVerified,
		Confidence: 100,
		Properties: edgeProps,
	})

	if _, err := e.ApplyMutations(ctx, []model.GraphMutation{mut}, model.SourceMeta{
		ToolName: "manual",
		IsManual: true,
		Notes:    spec.Notes,
	}); err != nil {
		return "", err
	}

	subNode, err := e.store.GetNodeByCanonicalKey(ctx, subKey)
	if err != nil {
		return subKey, nil
	}
	return subNode.ID, nil
}

// AddLocalPort καταχωρεί υπηρεσία που ακούει μόνο τοπικά στον host (π.χ. 127.0.0.1:3306, exposure=LOCAL_ONLY).
func (e *Engine) AddLocalPort(ctx context.Context, spec LocalPortSpec) (string, error) {
	if strings.TrimSpace(spec.HostRef) == "" || spec.Port <= 0 {
		return "", errors.New("απαιτούνται έγκυρο host και port > 0")
	}
	proto := strings.ToLower(defaultIfEmpty(spec.Proto, "tcp"))
	bindAddr := defaultIfEmpty(spec.BindAddr, "127.0.0.1")

	var mut model.GraphMutation
	hostKey, err := e.ensureNodeForTargetRef(ctx, &mut, spec.HostRef)
	if err != nil {
		return "", err
	}

	svcKey := canon.LocalServiceKey(hostKey, proto, spec.Port, true)
	svcName := defaultIfEmpty(spec.ServiceName, "local-service")
	label := fmt.Sprintf("%s:%d/%s (%s) [LOCAL_ONLY]", bindAddr, spec.Port, proto, svcName)

	mut.Nodes = append(mut.Nodes, model.NodeInput{
		Type:         model.NodeService,
		CanonicalKey: svcKey,
		Label:        label,
		Properties: map[string]any{
			"port":      spec.Port,
			"proto":     proto,
			"service":   svcName,
			"bind_addr": bindAddr,
			"exposure":  "LOCAL_ONLY",
		},
	})
	mut.Edges = append(mut.Edges, model.EdgeInput{
		SourceKey:  hostKey,
		TargetKey:  svcKey,
		Relation:   model.RelExposes,
		Status:     model.StatusVerified,
		Confidence: 100,
	})

	if _, err := e.ApplyMutations(ctx, []model.GraphMutation{mut}, model.SourceMeta{
		ToolName: "manual",
		IsManual: true,
		Notes:    spec.Notes,
	}); err != nil {
		return "", err
	}

	n, err := e.store.GetNodeByCanonicalKey(ctx, svcKey)
	if err != nil {
		return svcKey, nil
	}
	return n.ID, nil
}

// AttachArtifact υπολογίζει το SHA-256 ενός αρχείου (LinPEAS, WinPEAS, .kdbx, .env, HTB flag)
// και το συνδέει ως κόμβο ARTIFACT + Evidence πάνω στον στόχο (Tier 3 Ingestion).
func (e *Engine) AttachArtifact(ctx context.Context, spec AttachSpec) (string, string, error) {
	if strings.TrimSpace(spec.FilePath) == "" || strings.TrimSpace(spec.TargetRef) == "" {
		return "", "", errors.New("απαιτούνται διαδρομή αρχείου και στόχος (--target)")
	}
	raw, err := os.ReadFile(spec.FilePath)
	if err != nil {
		return "", "", fmt.Errorf("ανάγνωση αρχείου %s: %w", spec.FilePath, err)
	}

	sum := sha256.Sum256(raw)
	hashHex := hex.EncodeToString(sum[:])
	cleanPath := filepath.ToSlash(spec.FilePath)
	baseName := filepath.Base(spec.FilePath)
	kind := strings.ToLower(defaultIfEmpty(spec.Kind, "loot"))

	var mut model.GraphMutation
	targetKey, err := e.ensureNodeForTargetRef(ctx, &mut, spec.TargetRef)
	if err != nil {
		return "", "", err
	}

	artKey := canon.ArtifactKey(hashHex[:16])
	props := map[string]any{
		"filename":      baseName,
		"raw_file_path": cleanPath,
		"sha256":        hashHex,
		"size_bytes":    len(raw),
		"artifact_kind": kind,
	}

	mut.Nodes = append(mut.Nodes, model.NodeInput{
		Type:         model.NodeArtifact,
		CanonicalKey: artKey,
		Label:        fmt.Sprintf("%s [%s]", baseName, kind),
		Properties:   props,
	})
	mut.Edges = append(mut.Edges, model.EdgeInput{
		SourceKey:  targetKey,
		TargetKey:  artKey,
		Relation:   model.RelHasArtifact,
		Status:     model.StatusVerified,
		Confidence: 100,
	})

	evID := canon.DeterministicID("ev", "artifact:"+hashHex)
	_, err = e.commitMutations(ctx, evID, hashHex, int64(len(raw)), []model.GraphMutation{mut}, model.SourceMeta{
		ToolName:   "artifact:" + kind,
		FilePath:   cleanPath,
		ObservedAt: time.Now().UTC(),
		IsManual:   true,
		Notes:      spec.Notes,
	})
	if err != nil {
		return "", "", err
	}

	artNode, err := e.store.GetNodeByCanonicalKey(ctx, artKey)
	if err != nil {
		return artKey, evID, nil
	}
	return artNode.ID, evID, nil
}

// PromoteArtifactToFinding προάγει ένα συνδεδεμένο ARTIFACT (π.χ. LinPEAS output) σε εύρημα FINDING
// μεταφέροντας αυτόματα τα SHA-256 evidence records του ARTIFACT πάνω στο νέο εύρημα!
func (e *Engine) PromoteArtifactToFinding(ctx context.Context, spec PromoteSpec) (string, error) {
	if strings.TrimSpace(spec.ArtifactRef) == "" || strings.TrimSpace(spec.Title) == "" {
		return "", errors.New("απαιτούνται αναφορά artifact και τίτλος ευρήματος (--title)")
	}

	artID, artKey, err := e.resolveArtifactNode(ctx, spec.ArtifactRef)
	if err != nil {
		return "", err
	}

	var mut model.GraphMutation
	var targetKey string
	if strings.TrimSpace(spec.TargetRef) != "" {
		targetKey, err = e.ensureNodeForTargetRef(ctx, &mut, spec.TargetRef)
		if err != nil {
			return "", err
		}
	} else {
		// Αυτόματος εντοπισμός του γονικού κόμβου (π.χ. HOST) από την ακμή HAS_ARTIFACT!
		err = e.store.DB().QueryRowContext(ctx, `
			SELECT p.canonical_key
			FROM edges ed
			JOIN nodes p ON p.id = ed.source_id
			WHERE ed.target_id = ? AND ed.relation_type = 'HAS_ARTIFACT'
			LIMIT 1
		`, artID).Scan(&targetKey)
		if err != nil {
			return "", fmt.Errorf("δεν βρέθηκε συνδεδεμένος στόχος για το artifact %q (δώσε ρητά --target)", spec.ArtifactRef)
		}
	}

	cat := strings.ToUpper(defaultIfEmpty(spec.Category, string(model.CategoryPrivEsc)))
	sev := strings.ToLower(defaultIfEmpty(spec.Severity, "high"))
	slug := canon.DeterministicID("promo", artKey+":"+spec.Title)
	findKey := canon.FindingKey(targetKey, slug)

	fProps := map[string]any{
		"category":    cat,
		"detector_id": "promoted-artifact",
		"severity":    sev,
		"matched_at":  targetKey,
	}
	if spec.Details != "" {
		fProps["description"] = spec.Details
	}

	mut.Nodes = append(mut.Nodes, model.NodeInput{
		Type:         model.NodeFinding,
		CanonicalKey: findKey,
		Label:        spec.Title,
		Properties:   fProps,
	})
	mut.Edges = append(mut.Edges,
		model.EdgeInput{
			SourceKey:  targetKey,
			TargetKey:  findKey,
			Relation:   model.RelHasFinding,
			Status:     model.StatusVerified,
			Confidence: 100,
		},
		model.EdgeInput{
			SourceKey:  findKey,
			TargetKey:  artKey,
			Relation:   model.RelDerivedFrom,
			Status:     model.StatusVerified,
			Confidence: 100,
		},
	)

	if _, err := e.ApplyMutations(ctx, []model.GraphMutation{mut}, model.SourceMeta{
		ToolName: "manual_promote",
		IsManual: true,
		Notes:    spec.Details,
	}); err != nil {
		return "", err
	}

	fNode, err := e.store.GetNodeByCanonicalKey(ctx, findKey)
	if err != nil {
		return "", err
	}

	// Αντιγραφή όλων των SHA-256 evidence records του ARTIFACT πάνω στην ακμή HAS_FINDING του νέου ευρήματος!
	ts := normalizeTimestamp(time.Now().UTC())
	_, _ = e.store.DB().ExecContext(ctx, `
		INSERT OR IGNORE INTO edge_evidence (edge_id, evidence_id, observed_at)
		SELECT ef.id, ee_art.evidence_id, ?
		FROM edges ef
		JOIN edges e_art ON e_art.target_id = ? AND e_art.relation_type = 'HAS_ARTIFACT'
		JOIN edge_evidence ee_art ON ee_art.edge_id = e_art.id
		WHERE ef.target_id = ? AND ef.relation_type = 'HAS_FINDING'
	`, ts, artID, fNode.ID)

	return fNode.ID, nil
}

func (e *Engine) resolveArtifactNode(ctx context.Context, ref string) (string, string, error) {
	trimmed := strings.TrimSpace(ref)
	var id, key string

	// 1. Έλεγχος με ID ή canonical_key.
	err := e.store.DB().QueryRowContext(ctx,
		`SELECT id, canonical_key FROM nodes WHERE type = 'ARTIFACT' AND (id = ? OR canonical_key = ?) LIMIT 1`,
		trimmed, trimmed,
	).Scan(&id, &key)
	if err == nil {
		return id, key, nil
	}

	// 2. Έλεγχος με path ή filename μέσα στο properties_json!
	cleanSlash := filepath.ToSlash(trimmed)
	base := filepath.Base(trimmed)
	err = e.store.DB().QueryRowContext(ctx, `
		SELECT id, canonical_key FROM nodes
		WHERE type = 'ARTIFACT'
		  AND (json_extract(properties_json, '$.raw_file_path') = ? OR json_extract(properties_json, '$.filename') = ?)
		ORDER BY last_seen DESC LIMIT 1
	`, cleanSlash, base).Scan(&id, &key)
	if err == nil {
		return id, key, nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", fmt.Errorf("δεν βρέθηκε ARTIFACT που να ταιριάζει με %q", ref)
	}
	return "", "", err
}

func (e *Engine) ensureNodeForTargetRef(ctx context.Context, mut *model.GraphMutation, rawRef string) (string, error) {
	resolvedKey, err := e.ResolveTargetKey(ctx, rawRef)
	if err != nil {
		return "", err
	}
	if _, err := e.store.GetNodeByCanonicalKey(ctx, resolvedKey); err == nil {
		return resolvedKey, nil
	}
	if strings.HasPrefix(resolvedKey, "host:") {
		ip := strings.TrimPrefix(resolvedKey, "host:")
		mut.Nodes = append(mut.Nodes, model.NodeInput{
			Type:         model.NodeHost,
			CanonicalKey: resolvedKey,
			Label:        ip,
			Properties:   map[string]any{"ip": ip, "access_level": "NONE"},
			Aliases:      []model.AliasInput{{Type: model.AliasIP, Value: ip}},
		})
		return resolvedKey, nil
	}
	if strings.HasPrefix(resolvedKey, "vhost:") {
		fqdn := strings.TrimPrefix(resolvedKey, "vhost:")
		mut.Nodes = append(mut.Nodes, model.NodeInput{
			Type:         model.NodeVHost,
			CanonicalKey: resolvedKey,
			Label:        fqdn,
			Properties:   map[string]any{"fqdn": fqdn},
		})
		return resolvedKey, nil
	}
	return "", fmt.Errorf("ο στόχος %q δεν βρέθηκε στη βάση", rawRef)
}

func (e *Engine) ensureArtifactOrTargetRef(ctx context.Context, mut *model.GraphMutation, rawRef string) string {
	if resolved, err := e.ResolveTargetKey(ctx, rawRef); err == nil {
		if _, gErr := e.store.GetNodeByCanonicalKey(ctx, resolved); gErr == nil {
			return resolved
		}
	}
	artKey := canon.ArtifactKey(rawRef)
	mut.Nodes = append(mut.Nodes, model.NodeInput{
		Type:         model.NodeArtifact,
		CanonicalKey: artKey,
		Label:        rawRef,
		Properties:   map[string]any{"source": rawRef},
	})
	return artKey
}
