package kerbrute

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"

	"github.com/Kontses/rakos/internal/canon"
	"github.com/Kontses/rakos/internal/model"
)

var (
	ansiRegex         = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)
	kdcEndpointRegex  = regexp.MustCompile(`(?m)>\s*(\d{1,3}(?:\.\d{1,3}){3}):88\b`)
	validUserRegex    = regexp.MustCompile(`(?im)\[\+\]\s*VALID USERNAME:\s*([^\s@:\r\n]+)@([^\s:\r\n]+)`)
	validLoginRegex   = regexp.MustCompile(`(?im)\[\+\]\s*VALID LOGIN(?:\s+WITH\s+HASH)?:\s*([^\s@:\r\n]+)@([^\s:\r\n]+):([^\r\n]+)`)
	asrepHashRegex    = regexp.MustCompile(`(\$krb5asrep\$[^\s)\r\n]+)`)
	asrepAccountRegex = regexp.MustCompile(`(?im)\[!\]\s*([^\s@:\r\n]+)@([^\s:\r\n]+)\s*-\s*ASREP-roastable`)
	hex32Regex        = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)
)

// LooksLikeKerbrute ελέγχει αν το περιεχόμενο προέρχεται από το kerbrute (και αν η εκτέλεση έχει ολοκληρωθεί).
func LooksLikeKerbrute(raw []byte, cmdLine string) (complete bool, matched bool) {
	clean := ansiRegex.ReplaceAllString(string(raw), "")
	lowerCmd := strings.ToLower(cmdLine)
	hasBanner := strings.Contains(clean, "Using KDC(s):") || strings.Contains(clean, "Ronnie Flathers @ropnop")
	hasValidMarker := validUserRegex.MatchString(clean) || validLoginRegex.MatchString(clean) || asrepAccountRegex.MatchString(clean)
	isKerbruteCmd := strings.Contains(lowerCmd, "kerbrute")

	if !hasBanner && !hasValidMarker && !isKerbruteCmd {
		return false, false
	}

	// Αν υπάρχει το full stdout banner του kerbrute αλλά δεν έχει τυπωθεί ακόμα το "Done!", περιμένουμε να ολοκληρωθεί.
	if hasBanner && !strings.Contains(clean, "Done!") {
		return false, true
	}
	if !hasValidMarker && !bytes.Contains(raw, []byte("Done!")) {
		return false, true
	}
	return true, true
}

// Parse μετατρέπει εξόδους του kerbrute (userenum, passwordspray, bruteuser) σε IDENTITY, SECRET και KDC SERVICE κόμβους.
func Parse(raw []byte, _ model.SourceMeta) ([]model.GraphMutation, error) {
	clean := ansiRegex.ReplaceAllString(string(raw), "")

	var mut model.GraphMutation
	seenNodes := make(map[string]bool)
	seenEdges := make(map[string]bool)

	addNode := func(n model.NodeInput) {
		if !seenNodes[n.CanonicalKey] {
			seenNodes[n.CanonicalKey] = true
			mut.Nodes = append(mut.Nodes, n)
		}
	}
	addEdge := func(e model.EdgeInput) {
		sig := fmt.Sprintf("%s->%s:%s", e.SourceKey, e.TargetKey, e.Relation)
		if !seenEdges[sig] {
			seenEdges[sig] = true
			mut.Edges = append(mut.Edges, e)
		}
	}

	// 1. Εντοπισμός KDC IP (88/tcp kerberos) αν καταγράφηκε στο header.
	kdcSvcKey := ""
	if km := kdcEndpointRegex.FindStringSubmatch(clean); km != nil && canon.IsIPAddress(km[1]) {
		ip := canon.NormalizeHost(km[1])
		hKey := canon.HostKey(ip)
		addNode(model.NodeInput{
			Type:         model.NodeHost,
			CanonicalKey: hKey,
			Label:        ip,
			Properties:   map[string]any{"ip": ip, "access_level": "NONE"},
			Aliases:      []model.AliasInput{{Type: model.AliasIP, Value: ip}},
		})
		kdcSvcKey = canon.ServiceKey(hKey, "tcp", 88)
		addNode(model.NodeInput{
			Type:         model.NodeService,
			CanonicalKey: kdcSvcKey,
			Label:        fmt.Sprintf("%s:88/tcp (kerberos)", ip),
			Properties: map[string]any{
				"port":     88,
				"proto":    "tcp",
				"service":  "kerberos",
				"exposure": "EXTERNAL",
			},
		})
		addEdge(model.EdgeInput{
			SourceKey:  hKey,
			TargetKey:  kdcSvcKey,
			Relation:   model.RelExposes,
			Status:     model.StatusDiscovered,
			Confidence: 95,
		})
	}

	ensureIdentity := func(userRaw, domRaw string) (string, string, string, string) {
		user := strings.TrimSpace(userRaw)
		scope := strings.ToLower(strings.TrimSpace(domRaw))
		if scope == "" {
			scope = "local"
		}
		idKey := canon.IdentityKey(scope, user)
		idLabel := user
		if scope != "local" {
			idLabel = scope + `\` + user
		}
		addNode(model.NodeInput{
			Type:         model.NodeIdentity,
			CanonicalKey: idKey,
			Label:        idLabel,
			Properties: map[string]any{
				"scope":            scope,
				"username":         user,
				"discovery_source": "kerbrute",
			},
		})
		return idKey, idLabel, scope, user
	}

	// 2. VALID USERNAME γραμμές (`userenum`).
	for _, m := range validUserRegex.FindAllStringSubmatch(clean, -1) {
		ensureIdentity(m[1], m[2])
	}

	// 3. VALID LOGIN / VALID LOGIN WITH HASH γραμμές (`passwordspray`, `bruteuser`, `bruteforce`).
	for _, m := range validLoginRegex.FindAllStringSubmatch(clean, -1) {
		idKey, idLabel, scope, user := ensureIdentity(m[1], m[2])
		secretVal := strings.TrimSpace(m[3])
		if secretVal == "" {
			continue
		}

		secType := "password"
		var aliases []model.AliasInput
		if hex32Regex.MatchString(secretVal) {
			secType = "ntlm_hash"
			aliases = append(aliases, model.AliasInput{
				Type:  model.AliasSecretHash,
				Value: canon.NormalizeHashValue(secretVal),
			})
		}

		secKey := canon.SecretKey(secType, secretVal)
		addNode(model.NodeInput{
			Type:         model.NodeSecret,
			CanonicalKey: secKey,
			Label:        fmt.Sprintf("%s (%s)", idLabel, secType),
			Properties: map[string]any{
				"scope":        scope,
				"username":     user,
				"secret_type":  secType,
				"secret_value": secretVal,
			},
			Aliases: aliases,
		})
		addEdge(model.EdgeInput{
			SourceKey:  secKey,
			TargetKey:  idKey,
			Relation:   model.RelBelongsTo,
			Status:     model.StatusDiscovered,
			Confidence: 95,
		})
		if kdcSvcKey != "" {
			addEdge(model.EdgeInput{
				SourceKey:  secKey,
				TargetKey:  kdcSvcKey,
				Relation:   model.RelAuthenticatesTo,
				Status:     model.StatusDiscovered,
				Confidence: 95,
				Properties: map[string]any{"source": "kerbrute"},
			})
		}
	}

	// 4. AS-REP Roastable accounts & hashes που ανιχνεύονται αυτόματα κατά το userenum.
	for _, line := range strings.Split(clean, "\n") {
		am := asrepAccountRegex.FindStringSubmatch(line)
		if am == nil {
			continue
		}
		idKey, idLabel, scope, user := ensureIdentity(am[1], am[2])
		detID := "kerbrute-asrep:" + strings.ToLower(user)
		fKey := canon.FindingKey(idKey, detID)
		addNode(model.NodeInput{
			Type:         model.NodeFinding,
			CanonicalKey: fKey,
			Label:        fmt.Sprintf("AS-REP Roastable Account: %s", idLabel),
			Properties: map[string]any{
				"category":    string(model.CategoryADAbuse),
				"detector_id": detID,
				"severity":    "high",
				"matched_at":  idLabel,
				"description": "Account does not require Kerberos pre-authentication (captured by kerbrute).",
			},
		})
		addEdge(model.EdgeInput{
			SourceKey:  idKey,
			TargetKey:  fKey,
			Relation:   model.RelHasFinding,
			Status:     model.StatusDiscovered,
			Confidence: 95,
		})

		if hm := asrepHashRegex.FindStringSubmatch(line); hm != nil {
			hashVal := strings.TrimSpace(hm[1])
			secKey := canon.SecretKey("krb5asrep_hash", hashVal)
			addNode(model.NodeInput{
				Type:         model.NodeSecret,
				CanonicalKey: secKey,
				Label:        fmt.Sprintf("%s (krb5asrep_hash)", idLabel),
				Properties: map[string]any{
					"scope":        scope,
					"username":     user,
					"secret_type":  "krb5asrep_hash",
					"secret_value": hashVal,
				},
				Aliases: []model.AliasInput{{
					Type:  model.AliasSecretHash,
					Value: canon.NormalizeHashValue(hashVal),
				}},
			})
			addEdge(model.EdgeInput{
				SourceKey:  secKey,
				TargetKey:  idKey,
				Relation:   model.RelBelongsTo,
				Status:     model.StatusDiscovered,
				Confidence: 95,
			})
		}
	}

	return []model.GraphMutation{mut}, nil
}
