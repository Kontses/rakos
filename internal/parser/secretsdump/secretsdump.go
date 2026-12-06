package secretsdump

import (
	"bufio"
	"bytes"
	"fmt"
	"regexp"
	"strings"

	"github.com/Kontses/rakos/internal/canon"
	"github.com/Kontses/rakos/internal/model"
)

const EmptyNTHash = "31d6cfe0d16ae931b73c59d7e0c089c0"

var (
	// Γραμμή SAM / NTDS.dit: [domain\]username:rid:lmhash(32hex):nthash(32hex):::
	samNTDSRegex = regexp.MustCompile(`^([^:\s]+):(\d+):([0-9a-fA-F]{32}):([0-9a-fA-F]{32}):::\s*$`)

	// Domain Cached Credentials v2 (MSCachev2): [domain/]user:$DCC2$10240#user#hash ή σκέτο $DCC2$...
	dcc2Regex = regexp.MustCompile(`^(?:([^:\s]+):)?(\$DCC2\$\d+#([^#]+)#([0-9a-fA-F]{32}))\s*$`)

	// Impacket target IP hint σε γραμμές όπως: [*] Dumping ... @10.10.10.5 ή Target: 10.10.10.5
	ipHintRegex = regexp.MustCompile(`\b(\d{1,3}(?:\.\d{1,3}){3})\b`)
)

// LooksLikeSecretsDump ελέγχει ντετερμινιστικά αν το κείμενο περιέχει γραμμές Impacket secretsdump (SAM/NTDS/DCC2),
// αποφεύγοντας false positives σε άσχετα αρχεία κειμένου.
func LooksLikeSecretsDump(raw []byte) bool {
	sample := raw
	if len(sample) > 16384 {
		sample = sample[:16384]
	}
	scanner := bufio.NewScanner(bytes.NewReader(sample))
	for i := 0; i < 80 && scanner.Scan(); i++ {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if samNTDSRegex.MatchString(line) || dcc2Regex.MatchString(line) {
			return true
		}
	}
	return false
}

// Parse μετατρέπει εξόδους Impacket secretsdump (SAM, NTDS.dit, DCC2) σε καθαρά GraphMutations
// με AliasSecretHash ώστε τυχόν μελλοντικά hashcat potfiles να κάνουν αυτόματα upgrade σε [CRACKED].
func Parse(raw []byte, _ model.SourceMeta) ([]model.GraphMutation, error) {
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)

	var mut model.GraphMutation
	seenNodes := make(map[string]bool)
	seenEdges := make(map[string]bool)

	targetHostKey := ""
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		// Εντοπισμός προαιρετικού target IP από τις ενημερωτικές γραμμές [*] του secretsdump
		if strings.HasPrefix(line, "[*]") && targetHostKey == "" {
			if m := ipHintRegex.FindStringSubmatch(line); m != nil && canon.IsIPAddress(m[1]) {
				ip := canon.NormalizeHost(m[1])
				targetHostKey = canon.HostKey(ip)
				seenNodes[targetHostKey] = true
				mut.Nodes = append(mut.Nodes, model.NodeInput{
					Type:         model.NodeHost,
					CanonicalKey: targetHostKey,
					Label:        ip,
					Properties:   map[string]any{"ip": ip, "access_level": "NONE"},
					Aliases:      []model.AliasInput{{Type: model.AliasIP, Value: ip}},
				})
			}
			continue
		}

		// 1. Γραμμές SAM / NTDS (user:rid:lm:nt:::)
		if m := samNTDSRegex.FindStringSubmatch(line); m != nil {
			principal, rid, lmHash, ntHash := m[1], m[2], strings.ToLower(m[3]), strings.ToLower(m[4])
			scope, username := splitPrincipal(principal)
			if username == "" {
				continue
			}

			idKey := emitIdentity(&mut, seenNodes, scope, username, rid)

			// Αν το NT hash δεν είναι το κενό NTLM hash, καταγράφουμε κανονικά το SECRET node
			if !strings.EqualFold(ntHash, EmptyNTHash) {
				fullPair := lmHash + ":" + ntHash
				secKey := canon.SecretKey("ntlm_hash", ntHash)
				idLabel := formatIdentLabel(scope, username)
				if !seenNodes[secKey] {
					seenNodes[secKey] = true
					mut.Nodes = append(mut.Nodes, model.NodeInput{
						Type:         model.NodeSecret,
						CanonicalKey: secKey,
						Label:        fmt.Sprintf("%s (ntlm_hash)", idLabel),
						Properties: map[string]any{
							"scope":        scope,
							"username":     username,
							"secret_type":  "ntlm_hash",
							"secret_value": ntHash,
							"lm_nt_pair":   fullPair,
							"rid":          rid,
						},
						Aliases: []model.AliasInput{
							{Type: model.AliasSecretHash, Value: canon.NormalizeHashValue(ntHash)},
							{Type: model.AliasSecretHash, Value: canon.NormalizeHashValue(fullPair)},
						},
					})
				}
				addEdgeOnce(&mut, seenEdges, model.EdgeInput{
					SourceKey:  secKey,
					TargetKey:  idKey,
					Relation:   model.RelBelongsTo,
					Status:     model.StatusDiscovered,
					Confidence: 95,
				})
				if targetHostKey != "" {
					addEdgeOnce(&mut, seenEdges, model.EdgeInput{
						SourceKey:  secKey,
						TargetKey:  targetHostKey,
						Relation:   model.RelLeakedFrom,
						Status:     model.StatusDiscovered,
						Confidence: 95,
					})
					addEdgeOnce(&mut, seenEdges, model.EdgeInput{
						SourceKey:  secKey,
						TargetKey:  targetHostKey,
						Relation:   model.RelAuthenticatesTo,
						Status:     model.StatusDiscovered,
						Confidence: 85,
						Properties: map[string]any{"source": "secretsdump"},
					})
				}
			}
			continue
		}

		// 2. Γραμμές Domain Cached Credentials ($DCC2$)
		if m := dcc2Regex.FindStringSubmatch(line); m != nil {
			prefixPrincipal, fullDCC2, embeddedUser := m[1], m[2], m[3]
			scope := "local"
			username := embeddedUser
			if prefixPrincipal != "" {
				s, u := splitPrincipal(prefixPrincipal)
				if s != "local" {
					scope = s
				}
				if u != "" {
					username = u
				}
			}
			if username == "" {
				continue
			}

			idKey := emitIdentity(&mut, seenNodes, scope, username, "")
			normHash := canon.NormalizeHashValue(fullDCC2)
			secKey := canon.SecretKey("dcc2", normHash)
			idLabel := formatIdentLabel(scope, username)
			if !seenNodes[secKey] {
				seenNodes[secKey] = true
				mut.Nodes = append(mut.Nodes, model.NodeInput{
					Type:         model.NodeSecret,
					CanonicalKey: secKey,
					Label:        fmt.Sprintf("%s (dcc2)", idLabel),
					Properties: map[string]any{
						"scope":        scope,
						"username":     username,
						"secret_type":  "dcc2",
						"secret_value": fullDCC2,
					},
					Aliases: []model.AliasInput{
						{Type: model.AliasSecretHash, Value: normHash},
					},
				})
			}
			addEdgeOnce(&mut, seenEdges, model.EdgeInput{
				SourceKey:  secKey,
				TargetKey:  idKey,
				Relation:   model.RelBelongsTo,
				Status:     model.StatusDiscovered,
				Confidence: 95,
			})
			if targetHostKey != "" {
				addEdgeOnce(&mut, seenEdges, model.EdgeInput{
					SourceKey:  secKey,
					TargetKey:  targetHostKey,
					Relation:   model.RelLeakedFrom,
					Status:     model.StatusDiscovered,
					Confidence: 95,
				})
			}
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("error reading secretsdump output: %w", err)
	}
	if len(mut.Nodes) == 0 && len(mut.Edges) == 0 {
		return nil, nil
	}
	return []model.GraphMutation{mut}, nil
}

func splitPrincipal(principal string) (scope, username string) {
	scope = "local"
	username = strings.TrimSpace(principal)
	if idx := strings.IndexAny(username, `\/`); idx > 0 {
		scope = username[:idx]
		username = username[idx+1:]
	}
	return scope, username
}

func formatIdentLabel(scope, username string) string {
	if scope != "" && scope != "local" {
		return scope + `\` + username
	}
	return username
}

func emitIdentity(mut *model.GraphMutation, seen map[string]bool, scope, username, rid string) string {
	idKey := canon.IdentityKey(scope, username)
	if !seen[idKey] {
		seen[idKey] = true
		props := map[string]any{
			"scope":    scope,
			"username": username,
		}
		if rid != "" {
			props["rid"] = rid
		}
		mut.Nodes = append(mut.Nodes, model.NodeInput{
			Type:         model.NodeIdentity,
			CanonicalKey: idKey,
			Label:        formatIdentLabel(scope, username),
			Properties:   props,
		})
	}
	return idKey
}

func addEdgeOnce(mut *model.GraphMutation, seen map[string]bool, ed model.EdgeInput) {
	sig := fmt.Sprintf("%s->%s:%s", ed.SourceKey, ed.TargetKey, ed.Relation)
	if seen[sig] {
		return
	}
	seen[sig] = true
	mut.Edges = append(mut.Edges, ed)
}
