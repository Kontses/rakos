package potfile

import (
	"bufio"
	"bytes"
	"fmt"
	"strings"

	"github.com/Kontses/rakos/internal/canon"
	"github.com/Kontses/rakos/internal/model"
)

// LooksLikePotfile checks whether a file looks like a hashcat.potfile or john.pot file.
func LooksLikePotfile(path string, raw []byte) bool {
	lowerPath := strings.ToLower(path)
	if strings.HasSuffix(lowerPath, ".potfile") || strings.HasSuffix(lowerPath, ".pot") {
		return len(bytes.TrimSpace(raw)) > 0
	}
	return false
}

// Parse reads hashcat.potfile / john.pot lines (hash:cleartext) and emits SECRET nodes
// with cracked=true and AliasSecretHash so the Graph Engine automatically upgrades existing hashes in O(1).
func Parse(raw []byte, _ model.SourceMeta) ([]model.GraphMutation, error) {
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)

	var mut model.GraphMutation
	seen := make(map[string]bool)

	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r\n")
		if strings.TrimSpace(line) == "" {
			continue
		}

		rawHash, cleartext, hashKind, scope, username, ok := splitPotfileLine(line)
		if !ok || rawHash == "" {
			continue
		}

		normHash := canon.NormalizeHashValue(rawHash)
		secKey := canon.SecretKey("hash", normHash)
		if !seen[secKey] {
			seen[secKey] = true
			mut.Nodes = append(mut.Nodes, model.NodeInput{
				Type:         model.NodeSecret,
				CanonicalKey: secKey,
				Label:        fmt.Sprintf("%s [CRACKED]", hashKind),
				Properties: map[string]any{
					"secret_type":     hashKind,
					"secret_value":    rawHash,
					"cleartext_value": cleartext,
					"cracked":         true,
				},
				Aliases: []model.AliasInput{{
					Type:  model.AliasSecretHash,
					Value: normHash,
				}},
			})
		}

		// If the hash format embeds user identity metadata (e.g. Kerberoast $krb5tgs$ or NetNTLMv2 user::domain:...),
		// automatically emit the IDENTITY node and BELONGS_TO edge as well.
		if username != "" {
			if scope == "" {
				scope = "local"
			}
			idKey := canon.IdentityKey(scope, username)
			idLabel := username
			if scope != "local" {
				idLabel = scope + `\` + username
			}
			if !seen[idKey] {
				seen[idKey] = true
				mut.Nodes = append(mut.Nodes, model.NodeInput{
					Type:         model.NodeIdentity,
					CanonicalKey: idKey,
					Label:        idLabel,
					Properties: map[string]any{
						"scope":    scope,
						"username": username,
					},
				})
			}
			edgeSig := secKey + "->" + idKey
			if !seen[edgeSig] {
				seen[edgeSig] = true
				mut.Edges = append(mut.Edges, model.EdgeInput{
					SourceKey:  secKey,
					TargetKey:  idKey,
					Relation:   model.RelBelongsTo,
					Status:     model.StatusVerified,
					Confidence: 100,
				})
			}
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("error reading potfile: %w", err)
	}
	if len(mut.Nodes) == 0 {
		return nil, nil
	}
	return []model.GraphMutation{mut}, nil
}

func splitPotfileLine(line string) (rawHash, plain, hashKind, scope, username string, ok bool) {
	// 1. Kerberoast ($krb5tgs$), AS-REP ($krb5asrep$), or crypt ($...$): cleartext follows the last ':'.
	if strings.HasPrefix(line, "$krb5tgs$") || strings.HasPrefix(line, "$krb5asrep$") || strings.HasPrefix(line, "$") {
		lastColon := strings.LastIndexByte(line, ':')
		if lastColon <= 0 {
			return "", "", "", "", "", false
		}
		rawHash = line[:lastColon]
		plain = line[lastColon+1:]
		hashKind = "hash"
		if strings.HasPrefix(rawHash, "$krb5tgs$") {
			hashKind = "krb5tgs"
			scope, username = extractKrb5TGSIdentity(rawHash)
		} else if strings.HasPrefix(rawHash, "$krb5asrep$") {
			hashKind = "krb5asrep"
			scope, username = extractKrb5ASREPIdentity(rawHash)
		}
		return rawHash, plain, hashKind, scope, username, true
	}

	// 2. NetNTLMv2 (user::domain:challenge:ntproofstr:blob:plaintext -> >= 5 colons).
	if strings.Contains(line, "::") && strings.Count(line, ":") >= 5 {
		lastColon := strings.LastIndexByte(line, ':')
		rawHash = line[:lastColon]
		plain = line[lastColon+1:]
		parts := strings.SplitN(rawHash, ":", 4)
		if len(parts) >= 3 {
			username = strings.TrimSpace(parts[0])
			scope = strings.TrimSpace(parts[2])
		}
		return rawHash, plain, "netntlmv2", scope, username, true
	}

	// 3. Raw hex hashes (e.g. 32-hex NTLM, 40-hex SHA1, 64-hex SHA256) or LM:NT:plaintext.
	firstColon := strings.IndexByte(line, ':')
	if firstColon <= 0 {
		return "", "", "", "", "", false
	}
	prefix := line[:firstColon]
	rest := line[firstColon+1:]

	// Check for LM:NT:plaintext (32-hex : 32-hex : plaintext).
	if len(prefix) == 32 && isHex(prefix) && len(rest) > 33 && rest[32] == ':' && isHex(rest[:32]) {
		return prefix + ":" + rest[:32], rest[33:], "ntlm_hash", "", "", true
	}

	if isHex(prefix) && (len(prefix) == 32 || len(prefix) == 40 || len(prefix) == 64 || len(prefix) == 128) {
		kind := "hash"
		if len(prefix) == 32 {
			kind = "ntlm_hash"
		}
		return prefix, rest, kind, "", "", true
	}

	return prefix, rest, "hash", "", "", true
}

func extractKrb5TGSIdentity(h string) (scope, user string) {
	// Format: $krb5tgs$23$*user$REALM$spn*$...
	starIdx := strings.IndexByte(h, '*')
	if starIdx < 0 {
		return "", ""
	}
	sub := h[starIdx+1:]
	parts := strings.SplitN(sub, "$", 4)
	if len(parts) >= 2 {
		return strings.ToLower(parts[1]), parts[0]
	}
	return "", ""
}

func extractKrb5ASREPIdentity(h string) (scope, user string) {
	// Format: $krb5asrep$23$user@REALM:checksum$...
	parts := strings.SplitN(h, "$", 5)
	if len(parts) < 4 {
		return "", ""
	}
	principal := parts[3]
	if colon := strings.IndexByte(principal, ':'); colon > 0 {
		principal = principal[:colon]
	}
	if at := strings.IndexByte(principal, '@'); at > 0 {
		return strings.ToLower(principal[at+1:]), principal[:at]
	}
	return "", principal
}

func isHex(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}
