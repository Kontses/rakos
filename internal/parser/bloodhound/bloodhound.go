package bloodhound

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/Kontses/rakos/internal/canon"
	"github.com/Kontses/rakos/internal/model"
)

const maxZipEntryBytes = 64 * 1024 * 1024

type bhDocument struct {
	Data []bhNode `json:"data"`
	Meta bhMeta   `json:"meta"`
}

type bhMeta struct {
	Type    string `json:"type"`
	Count   int    `json:"count"`
	Version int    `json:"version"`
}

type bhNode struct {
	ObjectIdentifier  string          `json:"ObjectIdentifier"`
	PrimaryGroupSID   string          `json:"PrimaryGroupSID"`
	Properties        json.RawMessage `json:"Properties"`
	AllowedToDelegate json.RawMessage `json:"AllowedToDelegate"`
	AllowedToAct      json.RawMessage `json:"AllowedToAct"`
}

type bhProps struct {
	Name                    string   `json:"name"`
	Domain                  string   `json:"domain"`
	SAMAccountName          string   `json:"samaccountname"`
	Enabled                 *bool    `json:"enabled"`
	HasSPN                  bool     `json:"hasspn"`
	ServicePrincipalNames   []string `json:"serviceprincipalnames"`
	DontReqPreAuth          bool     `json:"dontreqpreauth"`
	UnconstrainedDelegation bool     `json:"unconstraineddelegation"`
	TrustedToAuth           bool     `json:"trustedtoauth"`
	AllowedToDelegate       []string `json:"allowedtodelegate"`
	AdminCount              bool     `json:"admincount"`
	HighValue               bool     `json:"highvalue"`
	IsDC                    bool     `json:"isdc"`
	Description             string   `json:"description"`
	OperatingSystem         string   `json:"operatingsystem"`
	FunctionalLevel         string   `json:"functionallevel"`
}

// stripUTF8BOM αφαιρεί τυχόν UTF-8 BOM (συχνό σε αρχεία JSON από SharpHound σε Windows).
func stripUTF8BOM(b []byte) []byte {
	return bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})
}

// LooksLikeBloodHoundJSON ελέγχει αν ένα JSON έγγραφο προέρχεται από bloodhound-python ή SharpHound (v4/v5/CE).
func LooksLikeBloodHoundJSON(raw []byte) bool {
	trimmed := bytes.TrimSpace(stripUTF8BOM(raw))
	if len(trimmed) == 0 || trimmed[0] != '{' || !json.Valid(trimmed) {
		return false
	}
	var probe struct {
		Data json.RawMessage `json:"data"`
		Meta *bhMeta         `json:"meta"`
	}
	if err := json.Unmarshal(trimmed, &probe); err != nil || probe.Meta == nil || len(probe.Data) == 0 {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(probe.Meta.Type)) {
	case "users", "computers", "domains", "groups", "gpos", "ous", "containers":
		return true
	default:
		return false
	}
}

// InspectBloodHoundZip ελέγχει αν ένα ZIP αρχείο είναι έγκυρο/ολοκληρωμένο archive του BloodHound.
// Επιστρέφει (complete=false, matched=true) αν το αρχείο ξεκινάει με ZIP magic αλλά ακόμα γράφεται στο δίσκο.
func InspectBloodHoundZip(path string, raw []byte) (complete bool, matched bool) {
	isZipExt := strings.HasSuffix(strings.ToLower(strings.TrimSpace(path)), ".zip")
	hasMagic := len(raw) >= 4 && bytes.Equal(raw[:4], []byte{'P', 'K', 0x03, 0x04})
	if !isZipExt && !hasMagic {
		return false, false
	}
	if len(raw) < 22 || !hasMagic {
		if isZipExt {
			return false, true
		}
		return false, false
	}

	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		// Το ZIP γράφεται ακόμη (το Central Directory γράφεται στο τέλος του αρχείου).
		if isZipExt || strings.Contains(strings.ToLower(path), "bloodhound") {
			return false, true
		}
		return false, false
	}

	for _, f := range zr.File {
		if f.FileInfo().IsDir() || !strings.HasSuffix(strings.ToLower(f.Name), ".json") {
			continue
		}
		if f.UncompressedSize64 > maxZipEntryBytes {
			continue
		}
		rc, oErr := f.Open()
		if oErr != nil {
			continue
		}
		buf, rErr := io.ReadAll(io.LimitReader(rc, maxZipEntryBytes))
		rc.Close()
		if rErr == nil && LooksLikeBloodHoundJSON(buf) {
			return true, true
		}
	}
	return false, false
}

// Parse αναλύει είτε μεμονωμένο BloodHound `.json` είτε ολόκληρο `.zip` bundle,
// εξάγοντας ντετερμινιστικά Kerberoastable, AS-REP Roastable, Unconstrained/Constrained Delegation,
// RBCD, Password-in-Description, Domain Controllers και High-Value AD identities.
func Parse(raw []byte, _ model.SourceMeta) ([]model.GraphMutation, error) {
	if len(raw) >= 4 && bytes.Equal(raw[:4], []byte{'P', 'K', 0x03, 0x04}) {
		return parseZipArchive(raw)
	}
	mut, err := parseSingleJSON(raw)
	if err != nil {
		return nil, err
	}
	return []model.GraphMutation{mut}, nil
}

func parseZipArchive(raw []byte) ([]model.GraphMutation, error) {
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, fmt.Errorf("open BloodHound zip: %w", err)
	}

	// Ταξινόμηση ώστε domains -> computers -> users να εισάγονται με σταθερή σειρά.
	files := make([]*zip.File, 0, len(zr.File))
	for _, f := range zr.File {
		if !f.FileInfo().IsDir() && strings.HasSuffix(strings.ToLower(f.Name), ".json") {
			files = append(files, f)
		}
	}
	sort.Slice(files, func(i, j int) bool {
		return files[i].Name < files[j].Name
	})

	var combined model.GraphMutation
	seenNodes := make(map[string]bool)
	seenEdges := make(map[string]bool)
	parsedDocs := 0

	for _, f := range files {
		if f.UncompressedSize64 > maxZipEntryBytes {
			continue
		}
		rc, oErr := f.Open()
		if oErr != nil {
			continue
		}
		data, rErr := io.ReadAll(io.LimitReader(rc, maxZipEntryBytes))
		rc.Close()
		if rErr != nil || !LooksLikeBloodHoundJSON(data) {
			continue
		}
		mut, pErr := parseSingleJSON(data)
		if pErr != nil {
			continue
		}
		parsedDocs++
		mergeMutation(&combined, mut, seenNodes, seenEdges)
	}

	if parsedDocs == 0 {
		return nil, errors.New("no valid BloodHound JSON files found inside ZIP archive")
	}
	return []model.GraphMutation{combined}, nil
}

func parseSingleJSON(raw []byte) (model.GraphMutation, error) {
	trimmed := bytes.TrimSpace(stripUTF8BOM(raw))
	var doc bhDocument
	if err := json.Unmarshal(trimmed, &doc); err != nil {
		return model.GraphMutation{}, fmt.Errorf("BloodHound JSON unmarshal failed: %w", err)
	}

	var mut model.GraphMutation
	seenNodes := make(map[string]bool)
	seenEdges := make(map[string]bool)

	kind := strings.ToLower(strings.TrimSpace(doc.Meta.Type))
	switch kind {
	case "users":
		parseUsers(&mut, doc.Data, seenNodes, seenEdges)
	case "computers":
		parseComputers(&mut, doc.Data, seenNodes, seenEdges)
	case "domains":
		parseDomains(&mut, doc.Data, seenNodes)
	}
	return mut, nil
}

func parseUsers(mut *model.GraphMutation, items []bhNode, seenNodes, seenEdges map[string]bool) {
	// Σε μικρά AD labs (<= 40 ενεργοί χρήστες, π.χ. CPTS/HTB), εισάγουμε όλους τους ενεργούς domain users ως IDENTITY.
	// Σε μεγάλα εταιρικά domains, εισάγουμε μόνο high-signal/privileged/vulnerable accounts για αποφυγή graph bloat.
	enabledTotal := 0
	for _, item := range items {
		p := decodeProps(item.Properties)
		if isEnabled(p.Enabled) {
			enabledTotal++
		}
	}
	importAllEnabled := enabledTotal <= 40

	for _, item := range items {
		p := decodeProps(item.Properties)
		if !isEnabled(p.Enabled) {
			continue
		}
		user, domain := extractUserAndDomain(p.SAMAccountName, p.Name, p.Domain)
		if user == "" || strings.HasSuffix(user, "$") {
			continue
		}
		userLower := strings.ToLower(user)
		isKrbtgt := userLower == "krbtgt"
		delegTargets := extractDelegationTargets(p.AllowedToDelegate, item.AllowedToDelegate)

		isKerberoastable := p.HasSPN && !isKrbtgt
		isASREP := p.DontReqPreAuth && !isKrbtgt
		isUnconstrained := p.UnconstrainedDelegation && !isKrbtgt
		isConstrained := (len(delegTargets) > 0 || p.TrustedToAuth) && !isKrbtgt
		hasSuspiciousDesc := hasCredentialHintInDescription(p.Description)
		isPrivileged := (p.AdminCount || p.HighValue) && !isKrbtgt

		if !importAllEnabled && !isKerberoastable && !isASREP && !isUnconstrained && !isConstrained && !hasSuspiciousDesc && !isPrivileged {
			continue
		}
		if isKrbtgt && !isASREP {
			continue
		}

		scope := domain
		if scope == "" {
			scope = "local"
		}
		idKey := canon.IdentityKey(scope, user)
		idLabel := user
		if scope != "local" {
			idLabel = scope + `\` + user
		}

		if !seenNodes[idKey] {
			seenNodes[idKey] = true
			props := map[string]any{
				"scope":            scope,
				"username":         user,
				"discovery_source": "bloodhound",
			}
			if len(p.ServicePrincipalNames) > 0 {
				props["spn"] = strings.Join(p.ServicePrincipalNames, ", ")
			}
			if p.AdminCount {
				props["admincount"] = true
			}
			if p.HighValue {
				props["highvalue"] = true
			}
			if strings.TrimSpace(p.Description) != "" {
				props["description"] = strings.TrimSpace(p.Description)
			}
			mut.Nodes = append(mut.Nodes, model.NodeInput{
				Type:         model.NodeIdentity,
				CanonicalKey: idKey,
				Label:        idLabel,
				Properties:   props,
			})
		}

		if isKerberoastable {
			sev := "high"
			if p.AdminCount || p.HighValue {
				sev = "critical"
			}
			spnSummary := strings.Join(p.ServicePrincipalNames, ", ")
			detID := "bh-kerberoast:" + userLower
			emitFinding(mut, seenNodes, seenEdges, idKey, detID,
				fmt.Sprintf("Kerberoastable Account: %s", idLabel),
				sev, idLabel,
				fmt.Sprintf("Account has SPN(s) registered (%s). Request TGS via GetUserSPNs.py / nxc ldap --kerberoasting.", dashIfEmpty(spnSummary)),
			)
		}

		if isASREP {
			sev := "high"
			if p.AdminCount || p.HighValue {
				sev = "critical"
			}
			detID := "bh-asrep:" + userLower
			emitFinding(mut, seenNodes, seenEdges, idKey, detID,
				fmt.Sprintf("AS-REP Roastable Account (UF_DONT_REQUIRE_PREAUTH): %s", idLabel),
				sev, idLabel,
				"Kerberos pre-authentication is disabled. Extract AS-REP hash via GetNPUsers.py or kerbrute.",
			)
		}

		if isUnconstrained {
			detID := "bh-unconstrained-user:" + userLower
			emitFinding(mut, seenNodes, seenEdges, idKey, detID,
				fmt.Sprintf("Unconstrained Delegation on User Account: %s", idLabel),
				"critical", idLabel,
				"User account has TRUSTED_FOR_DELEGATION enabled (TGT capture vector).",
			)
		}

		if isConstrained {
			detID := "bh-constrained-user:" + userLower
			desc := "User account is configured for Kerberos Constrained Delegation (S4U2Self/S4U2Proxy)."
			if len(delegTargets) > 0 {
				desc += " Allowed targets: " + strings.Join(delegTargets, ", ")
			}
			emitFinding(mut, seenNodes, seenEdges, idKey, detID,
				fmt.Sprintf("Constrained Delegation on User: %s", idLabel),
				"high", idLabel, desc,
			)
		}

		if hasSuspiciousDesc {
			detID := "bh-user-desc:" + userLower
			emitFinding(mut, seenNodes, seenEdges, idKey, detID,
				fmt.Sprintf("Potential Credential/Note in AD Description: %s", idLabel),
				"medium", idLabel,
				fmt.Sprintf("AD description field: %q", strings.TrimSpace(p.Description)),
			)
		}
	}
}

func parseComputers(mut *model.GraphMutation, items []bhNode, seenNodes, seenEdges map[string]bool) {
	importedComputers := 0
	for _, item := range items {
		p := decodeProps(item.Properties)
		if !isEnabled(p.Enabled) {
			continue
		}
		fqdn := canon.NormalizeFQDN(p.Name)
		if fqdn == "" {
			continue
		}

		isDC := p.IsDC || strings.HasSuffix(strings.TrimSpace(item.PrimaryGroupSID), "-516")
		delegTargets := extractDelegationTargets(p.AllowedToDelegate, item.AllowedToDelegate)
		hasRBCD := hasNonEmptyJSONArray(item.AllowedToAct)
		isUnconstrainedNonDC := p.UnconstrainedDelegation && !isDC
		isConstrained := len(delegTargets) > 0 || p.TrustedToAuth

		// Σε τεράστια domains (>150 computers), κρατάμε όλους τους DCs και όσους έχουν delegation/highvalue.
		if importedComputers >= 150 && !isDC && !isUnconstrainedNonDC && !isConstrained && !hasRBCD && !p.HighValue {
			continue
		}
		importedComputers++

		vhKey := canon.VHostKey(fqdn)
		if !seenNodes[vhKey] {
			seenNodes[vhKey] = true
			props := map[string]any{
				"fqdn":             fqdn,
				"discovery_source": "bloodhound",
			}
			if p.Domain != "" {
				props["domain"] = strings.ToLower(strings.TrimSpace(p.Domain))
			}
			if p.OperatingSystem != "" {
				props["os"] = strings.TrimSpace(p.OperatingSystem)
			}
			if isDC {
				props["role"] = "DOMAIN_CONTROLLER"
			}
			mut.Nodes = append(mut.Nodes, model.NodeInput{
				Type:         model.NodeVHost,
				CanonicalKey: vhKey,
				Label:        fqdn,
				Properties:   props,
			})
		}

		if isUnconstrainedNonDC {
			emitFinding(mut, seenNodes, seenEdges, vhKey, "bh-unconstrained:"+fqdn,
				fmt.Sprintf("Unconstrained Delegation on Computer: %s", fqdn),
				"critical", fqdn,
				"Non-DC computer has Unconstrained Delegation enabled. Combine with Coercer/PrinterBug/ PetitPotam to capture TGTs.",
			)
		}

		if isConstrained {
			desc := "Computer account has Kerberos Constrained Delegation configured (S4U2Proxy)."
			if len(delegTargets) > 0 {
				desc += " Allowed targets: " + strings.Join(delegTargets, ", ")
			}
			emitFinding(mut, seenNodes, seenEdges, vhKey, "bh-constrained:"+fqdn,
				fmt.Sprintf("Constrained Delegation on Computer: %s", fqdn),
				"high", fqdn, desc,
			)
		}

		if hasRBCD {
			emitFinding(mut, seenNodes, seenEdges, vhKey, "bh-rbcd:"+fqdn,
				fmt.Sprintf("Resource-Based Constrained Delegation (RBCD) on %s", fqdn),
				"high", fqdn,
				"msDS-AllowedToActOnBehalfOfOtherIdentity is populated on this computer.",
			)
		}
	}
}

func parseDomains(mut *model.GraphMutation, items []bhNode, seenNodes map[string]bool) {
	for _, item := range items {
		p := decodeProps(item.Properties)
		fqdn := canon.NormalizeFQDN(p.Name)
		if fqdn == "" {
			continue
		}
		vhKey := canon.VHostKey(fqdn)
		if seenNodes[vhKey] {
			continue
		}
		seenNodes[vhKey] = true
		props := map[string]any{
			"fqdn":             fqdn,
			"role":             "AD_DOMAIN",
			"discovery_source": "bloodhound",
		}
		if p.FunctionalLevel != "" {
			props["functional_level"] = p.FunctionalLevel
		}
		mut.Nodes = append(mut.Nodes, model.NodeInput{
			Type:         model.NodeVHost,
			CanonicalKey: vhKey,
			Label:        fqdn,
			Properties:   props,
		})
	}
}

func emitFinding(
	mut *model.GraphMutation,
	seenNodes, seenEdges map[string]bool,
	anchorKey, detectorID, title, severity, matchedAt, description string,
) {
	fKey := canon.FindingKey(anchorKey, detectorID)
	if !seenNodes[fKey] {
		seenNodes[fKey] = true
		mut.Nodes = append(mut.Nodes, model.NodeInput{
			Type:         model.NodeFinding,
			CanonicalKey: fKey,
			Label:        title,
			Properties: map[string]any{
				"category":    string(model.CategoryADAbuse),
				"detector_id": detectorID,
				"severity":    severity,
				"matched_at":  matchedAt,
				"description": description,
			},
		})
	}
	edgeSig := anchorKey + "->" + fKey
	if !seenEdges[edgeSig] {
		seenEdges[edgeSig] = true
		mut.Edges = append(mut.Edges, model.EdgeInput{
			SourceKey:  anchorKey,
			TargetKey:  fKey,
			Relation:   model.RelHasFinding,
			Status:     model.StatusDiscovered,
			Confidence: 95,
		})
	}
}

func mergeMutation(dst *model.GraphMutation, src model.GraphMutation, seenNodes, seenEdges map[string]bool) {
	for _, n := range src.Nodes {
		if !seenNodes[n.CanonicalKey] {
			seenNodes[n.CanonicalKey] = true
			dst.Nodes = append(dst.Nodes, n)
		}
	}
	for _, e := range src.Edges {
		sig := fmt.Sprintf("%s->%s:%s", e.SourceKey, e.TargetKey, e.Relation)
		if !seenEdges[sig] {
			seenEdges[sig] = true
			dst.Edges = append(dst.Edges, e)
		}
	}
}

func decodeProps(raw json.RawMessage) bhProps {
	var p bhProps
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &p)
	}
	return p
}

func isEnabled(ptr *bool) bool {
	if ptr == nil {
		return true
	}
	return *ptr
}

func extractUserAndDomain(sam, upn, dom string) (string, string) {
	user := strings.TrimSpace(sam)
	domain := strings.ToLower(strings.TrimSpace(dom))
	if idx := strings.IndexByte(upn, '@'); idx > 0 {
		if user == "" {
			user = strings.TrimSpace(upn[:idx])
		}
		if domain == "" {
			domain = strings.ToLower(strings.TrimSpace(upn[idx+1:]))
		}
	}
	if user == "" {
		user = strings.TrimSpace(upn)
	}
	return user, domain
}

func extractDelegationTargets(propTargets []string, rawField json.RawMessage) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(s string) {
		t := strings.TrimSpace(s)
		if t != "" && !seen[strings.ToLower(t)] {
			seen[strings.ToLower(t)] = true
			out = append(out, t)
		}
	}
	for _, t := range propTargets {
		add(t)
	}
	if len(rawField) > 0 {
		var strList []string
		if json.Unmarshal(rawField, &strList) == nil {
			for _, t := range strList {
				add(t)
			}
		} else {
			var objList []map[string]any
			if json.Unmarshal(rawField, &objList) == nil {
				for _, obj := range objList {
					if v, ok := obj["ObjectIdentifier"].(string); ok {
						add(v)
					}
				}
			}
		}
	}
	return out
}

func hasNonEmptyJSONArray(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 3 || trimmed[0] != '[' {
		return false
	}
	var arr []json.RawMessage
	return json.Unmarshal(trimmed, &arr) == nil && len(arr) > 0
}

func hasCredentialHintInDescription(desc string) bool {
	d := strings.TrimSpace(desc)
	if d == "" {
		return false
	}
	lower := strings.ToLower(d)
	// Εξαίρεση προεπιλεγμένων περιγραφών λογαριασμών των Windows Server / AD.
	for _, builtin := range []string{
		"built-in account for",
		"key distribution center service account",
		"managed service account",
		"default account managed by the system",
		"user account for internet information services",
	} {
		if strings.HasPrefix(lower, builtin) {
			return false
		}
	}
	for _, kw := range []string{"pass", "pwd", "cred", "secret", "temp", "welcome", "login", "key", "token"} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func dashIfEmpty(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}
