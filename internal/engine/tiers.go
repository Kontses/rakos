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

	"github.com/Kontses/rakos/internal/canon"
	"github.com/Kontses/rakos/internal/model"
)

// IdentitySpec describes an identity (user, SPN, or computer account).
type IdentitySpec struct {
	Scope    string
	Username string
	SPN      string
	Source   string
	Notes    string
}

// SecretSpec describes a secret (password, hash, ticket, SSH key, PFX, JWT, API key).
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

// AccessSpec describes active shell/access on a HOST node.
type AccessSpec struct {
	HostRef  string
	Level    string // NONE, USER_SHELL, LOCAL_ADMIN, SYSTEM_ROOT
	Via      string // ssh, winrm, rdp, webshell, smb
	Scope    string
	Username string
	Notes    string
}

// PivotSpec describes a network pivot route to an internal subnet (SUBNET).
type PivotSpec struct {
	SubnetCIDR string
	ViaHostRef string
	Tool       string // ligolo-ng, chisel, ssh
	Interface  string // e.g., ligolo0
	ProxyURL   string // e.g., socks5://127.0.0.1:1080
	Notes      string
}

// LocalPortSpec describes an internal service bound only locally (e.g., 127.0.0.1:3306).
type LocalPortSpec struct {
	HostRef     string
	Port        int
	Proto       string
	ServiceName string
	BindAddr    string
	Notes       string
}

// AttachSpec describes attaching a raw evidence/loot file (LinPEAS, WinPEAS, .kdbx, .env, HTB flag).
type AttachSpec struct {
	FilePath  string
	TargetRef string
	Kind      string // linpeas, winpeas, bloodhound, config, keepass, history, flag, loot
	Notes     string
}

// PromoteSpec describes promoting an ARTIFACT to a documented FINDING with automatic SHA-256 provenance transfer.
type PromoteSpec struct {
	ArtifactRef string
	TargetRef   string
	Title       string
	Category    string // PRIVESC, AD_ABUSE, VULN, MISCONFIG
	Severity    string
	Details     string
}

// VHostSpec περιγράφει τη χειροκίνητη καταχώρηση ενός Virtual Host (π.χ. s3.thetoppers.htb)
// και την προαιρετική σύνδεσή του με έναν HOST (RESOLVES_TO) και SERVICE (SERVES_VHOST).
type VHostSpec struct {
	FQDN    string
	HostRef string
	Port    int
	Scheme  string
	Notes   string
}

// FindingSpec περιγράφει την άμεση καταχώρηση ενός ευρήματος ασφαλείας χωρίς να απαιτείται προηγούμενο ARTIFACT.
type FindingSpec struct {
	TargetRef string
	Title     string
	Category  string
	Severity  string
	CWE       string
	CVE       string
	Details   string
}

// AddIdentity registers an IDENTITY node (even without a known secret, e.g., from Kerbrute).
func (e *Engine) AddIdentity(ctx context.Context, spec IdentitySpec) (string, error) {
	user := strings.TrimSpace(spec.Username)
	if user == "" {
		return "", errors.New("username is required to register an IDENTITY")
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

// AddSecret registers a SECRET node and optionally links it to an IDENTITY (BELONGS_TO),
// a leak source (LEAKED_FROM), a valid target (AUTHENTICATES_TO), or a failed target (AUTH_FAILED_ON).
func (e *Engine) AddSecret(ctx context.Context, spec SecretSpec) (string, string, error) {
	val := strings.TrimSpace(spec.Value)
	if val == "" {
		return "", "", errors.New("secret value is required")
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

// AddAccess records the shell/access level on a HOST and optionally creates an IDENTITY --[HAS_ACCESS]--> HOST edge.
func (e *Engine) AddAccess(ctx context.Context, spec AccessSpec) error {
	if strings.TrimSpace(spec.HostRef) == "" || strings.TrimSpace(spec.Level) == "" {
		return errors.New("host and level are required")
	}

	var mut model.GraphMutation
	hostKey, err := e.ensureNodeForTargetRef(ctx, &mut, spec.HostRef)
	if err != nil {
		return err
	}
	// Αν δόθηκε όνομα VHost (π.χ. thetoppers.htb) που επιλύεται σε υπάρχοντα HOST, ενημερώνουμε τον ίδιο τον HOST.
	if strings.HasPrefix(hostKey, "vhost:") {
		if resolvedHostKey := e.lookupResolvedHostForVHost(ctx, hostKey); resolvedHostKey != "" {
			hostKey = resolvedHostKey
		}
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

// AddPivotRoute registers a SUBNET node and a SUBNET --[REACHABLE_VIA]--> HOST edge,
// automatically linking all existing HOST nodes that belong to the CIDR.
func (e *Engine) AddPivotRoute(ctx context.Context, spec PivotSpec) (string, error) {
	subKey, normCIDR, err := canon.SubnetKey(spec.SubnetCIDR)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(spec.ViaHostRef) == "" {
		return "", errors.New("gateway host (--via) is required")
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

// AddLocalPort registers a loopback-bound service on the host (e.g., 127.0.0.1:3306, exposure=LOCAL_ONLY).
func (e *Engine) AddLocalPort(ctx context.Context, spec LocalPortSpec) (string, error) {
	if strings.TrimSpace(spec.HostRef) == "" || spec.Port <= 0 {
		return "", errors.New("valid host and port > 0 are required")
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

// AttachArtifact computes the SHA-256 of a file (LinPEAS, WinPEAS, .kdbx, .env, HTB flag)
// and links it as an ARTIFACT node + Evidence record on the target (Tier 3 Ingestion).
func (e *Engine) AttachArtifact(ctx context.Context, spec AttachSpec) (string, string, error) {
	if strings.TrimSpace(spec.FilePath) == "" || strings.TrimSpace(spec.TargetRef) == "" {
		return "", "", errors.New("file path and target (--target) are required")
	}
	raw, err := os.ReadFile(spec.FilePath)
	if err != nil {
		return "", "", fmt.Errorf("read file %s: %w", spec.FilePath, err)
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

// PromoteArtifactToFinding promotes a linked ARTIFACT (e.g., LinPEAS output) to a FINDING,
// automatically copying the ARTIFACT's SHA-256 evidence records onto the new finding.
func (e *Engine) PromoteArtifactToFinding(ctx context.Context, spec PromoteSpec) (string, error) {
	if strings.TrimSpace(spec.ArtifactRef) == "" || strings.TrimSpace(spec.Title) == "" {
		return "", errors.New("artifact reference and finding title (--title) are required")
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
		// Automatically detect the parent node (e.g., HOST) from the HAS_ARTIFACT edge.
		err = e.store.DB().QueryRowContext(ctx, `
			SELECT p.canonical_key
			FROM edges ed
			JOIN nodes p ON p.id = ed.source_id
			WHERE ed.target_id = ? AND ed.relation_type = 'HAS_ARTIFACT'
			LIMIT 1
		`, artID).Scan(&targetKey)
		if err != nil {
			return "", fmt.Errorf("no linked target found for artifact %q (specify --target explicitly)", spec.ArtifactRef)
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

	// Copy all SHA-256 evidence records of the ARTIFACT onto the new finding's HAS_FINDING edge.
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

// AddVHost καταχωρεί χειροκίνητα έναν κόμβο VHOST (π.χ. s3.thetoppers.htb) και τον συνδέει
// με τον αντίστοιχο HOST (RESOLVES_TO) και προαιρετικά με το SERVICE της θύρας (SERVES_VHOST).
func (e *Engine) AddVHost(ctx context.Context, spec VHostSpec) (string, error) {
	fqdn := canon.NormalizeFQDN(spec.FQDN)
	if fqdn == "" || canon.IsIPAddress(fqdn) {
		return "", errors.New("valid domain/FQDN (--name) is required and must not be an IP address")
	}

	vhKey := canon.VHostKey(fqdn)
	var mut model.GraphMutation
	mut.Nodes = append(mut.Nodes, model.NodeInput{
		Type:         model.NodeVHost,
		CanonicalKey: vhKey,
		Label:        fqdn,
		Properties:   map[string]any{"fqdn": fqdn},
	})

	hostKey := ""
	if strings.TrimSpace(spec.HostRef) != "" {
		resolved, err := e.ensureNodeForTargetRef(ctx, &mut, spec.HostRef)
		if err != nil {
			return "", err
		}
		if strings.HasPrefix(resolved, "vhost:") {
			if mapped := e.lookupResolvedHostForVHost(ctx, resolved); mapped != "" {
				resolved = mapped
			}
		}
		if strings.HasPrefix(resolved, "host:") {
			hostKey = resolved
			mut.Edges = append(mut.Edges, model.EdgeInput{
				SourceKey:  vhKey,
				TargetKey:  hostKey,
				Relation:   model.RelResolvesTo,
				Status:     model.StatusVerified,
				Confidence: 100,
			})
		}
	}

	if spec.Port > 0 {
		scheme := strings.ToLower(strings.TrimSpace(spec.Scheme))
		if scheme == "" {
			if spec.Port == 443 || spec.Port == 8443 {
				scheme = "https"
			} else {
				scheme = "http"
			}
		}
		ownerKey := vhKey
		ownerLabel := fqdn
		if hostKey != "" {
			ownerKey = hostKey
			ownerLabel = strings.TrimPrefix(hostKey, "host:")
		}
		svcKey := canon.ServiceKey(ownerKey, "tcp", spec.Port)
		mut.Nodes = append(mut.Nodes, model.NodeInput{
			Type:         model.NodeService,
			CanonicalKey: svcKey,
			Label:        fmt.Sprintf("%s:%d/tcp (%s)", ownerLabel, spec.Port, scheme),
			Properties: map[string]any{
				"port":    spec.Port,
				"proto":   "tcp",
				"service": scheme,
			},
		})
		if hostKey != "" {
			mut.Edges = append(mut.Edges, model.EdgeInput{
				SourceKey:  hostKey,
				TargetKey:  svcKey,
				Relation:   model.RelExposes,
				Status:     model.StatusVerified,
				Confidence: 100,
			})
		}
		mut.Edges = append(mut.Edges, model.EdgeInput{
			SourceKey:  svcKey,
			TargetKey:  vhKey,
			Relation:   model.RelServesVHost,
			Status:     model.StatusVerified,
			Confidence: 100,
		})
	}

	if _, err := e.ApplyMutations(ctx, []model.GraphMutation{mut}, model.SourceMeta{
		ToolName: "manual",
		IsManual: true,
		Notes:    spec.Notes,
	}); err != nil {
		return "", err
	}

	n, err := e.store.GetNodeByCanonicalKey(ctx, vhKey)
	if err != nil {
		return vhKey, nil
	}
	return n.ID, nil
}

// AddFinding καταχωρεί απευθείας έναν κόμβο FINDING (VERIFIED) πάνω σε HOST, VHOST, SERVICE ή ENDPOINT.
func (e *Engine) AddFinding(ctx context.Context, spec FindingSpec) (string, string, error) {
	if strings.TrimSpace(spec.TargetRef) == "" || strings.TrimSpace(spec.Title) == "" {
		return "", "", errors.New("target and finding title (--title) are required")
	}

	var mut model.GraphMutation
	targetKey, err := e.ensureNodeForTargetRef(ctx, &mut, spec.TargetRef)
	if err != nil {
		return "", "", err
	}

	cat := strings.ToUpper(defaultIfEmpty(spec.Category, string(model.CategoryVuln)))
	sev := strings.ToLower(defaultIfEmpty(spec.Severity, "medium"))
	slug := canon.DeterministicID("manual", spec.Title)
	findKey := canon.FindingKey(targetKey, slug)

	props := map[string]any{
		"category":    cat,
		"detector_id": "manual-finding",
		"severity":    sev,
		"matched_at":  strings.TrimSpace(spec.TargetRef),
	}
	if strings.TrimSpace(spec.CWE) != "" {
		props["cwe"] = strings.ToUpper(strings.TrimSpace(spec.CWE))
	}
	if strings.TrimSpace(spec.CVE) != "" {
		props["cve"] = strings.ToUpper(strings.TrimSpace(spec.CVE))
	}
	if strings.TrimSpace(spec.Details) != "" {
		props["description"] = strings.TrimSpace(spec.Details)
	}

	mut.Nodes = append(mut.Nodes, model.NodeInput{
		Type:         model.NodeFinding,
		CanonicalKey: findKey,
		Label:        strings.TrimSpace(spec.Title),
		Properties:   props,
	})
	mut.Edges = append(mut.Edges, model.EdgeInput{
		SourceKey:  targetKey,
		TargetKey:  findKey,
		Relation:   model.RelHasFinding,
		Status:     model.StatusVerified,
		Confidence: 100,
	})

	if _, err := e.ApplyMutations(ctx, []model.GraphMutation{mut}, model.SourceMeta{
		ToolName: "manual",
		IsManual: true,
		Notes:    spec.Details,
	}); err != nil {
		return "", "", err
	}

	fNode, err := e.store.GetNodeByCanonicalKey(ctx, findKey)
	if err != nil {
		return findKey, targetKey, nil
	}
	return fNode.ID, targetKey, nil
}

func (e *Engine) lookupResolvedHostForVHost(ctx context.Context, vhCanonicalKey string) string {
	var hostKey string
	_ = e.store.DB().QueryRowContext(ctx, `
		SELECT h.canonical_key
		FROM nodes vh
		JOIN edges ed ON ed.source_id = vh.id AND ed.relation_type = 'RESOLVES_TO'
		JOIN nodes h ON h.id = ed.target_id AND h.type = 'HOST'
		WHERE vh.canonical_key = ?
		LIMIT 1
	`, vhCanonicalKey).Scan(&hostKey)
	return hostKey
}

func (e *Engine) resolveArtifactNode(ctx context.Context, ref string) (string, string, error) {
	trimmed := strings.TrimSpace(ref)
	var id, key string

	// 1. Match by ID or canonical_key.
	err := e.store.DB().QueryRowContext(ctx,
		`SELECT id, canonical_key FROM nodes WHERE type = 'ARTIFACT' AND (id = ? OR canonical_key = ?) LIMIT 1`,
		trimmed, trimmed,
	).Scan(&id, &key)
	if err == nil {
		return id, key, nil
	}

	// 2. Match by path or filename inside properties_json.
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
		return "", "", fmt.Errorf("no ARTIFACT found matching %q", ref)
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
	return "", fmt.Errorf("target %q not found in database", rawRef)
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
