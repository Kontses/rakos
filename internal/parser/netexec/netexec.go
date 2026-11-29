package netexec

import (
	"bufio"
	"bytes"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/tas/secmind/internal/canon"
	"github.com/tas/secmind/internal/model"
)

var (
	// Αφαίρεση χρωματικών κωδικών ANSI (\x1b[...m) από logs τερματικού.
	ansiRegex = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`)

	// Αναγνώριση γραμμής NetExec / CrackMapExec (με ή χωρίς προηγούμενο timestamp από --log).
	lineRegex = regexp.MustCompile(`(?i)(?:^|\s)(SMB|WINRM|LDAP|LDAPS|MSSQL|SSH|RDP|FTP|WMI|VNC)\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(\d+)\s+(\S+)\s+(.*)$`)

	// Εξαγωγή μεταδεδομένων banner: (name:APP01) (domain:corp.local) (signing:False) (SMBv1:True).
	kvParenRegex = regexp.MustCompile(`\(([a-zA-Z0-9_-]+):([^)]+)\)`)

	// Αναγνώριση γραμμής SMB Share με δικαιώματα READ / WRITE.
	shareLineRegex = regexp.MustCompile(`^([^\s]+)\s+(READ(?:,\s*WRITE)?|WRITE(?:,\s*READ)?)\s*(.*)$`)

	// Έλεγχος NTLM hash (LM:NT ή σκέτο NT 32-hex).
	ntlmPairRegex   = regexp.MustCompile(`^[0-9a-fA-F]{32}:[0-9a-fA-F]{32}$`)
	ntlmSingleRegex = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)
)

// LooksLikeNetExec ελέγχει γρήγορα αν ένα αρχείο κειμένου περιέχει δομημένες γραμμές NetExec / CrackMapExec.
func LooksLikeNetExec(raw []byte) bool {
	sample := raw
	if len(sample) > 8192 {
		sample = sample[:8192]
	}
	scanner := bufio.NewScanner(bytes.NewReader(sample))
	for i := 0; i < 30 && scanner.Scan(); i++ {
		clean := ansiRegex.ReplaceAllString(scanner.Text(), "")
		if lineRegex.MatchString(strings.TrimSpace(clean)) {
			return true
		}
	}
	return false
}

// Parse μετατρέπει έξοδο NetExec / CrackMapExec σε GraphMutations (hosts, VHosts, services, creds, shares & findings).
func Parse(raw []byte, _ model.SourceMeta) ([]model.GraphMutation, error) {
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)

	var mut model.GraphMutation
	seenNodes := make(map[string]bool)
	seenEdges := make(map[string]bool)

	for scanner.Scan() {
		cleanLine := strings.TrimSpace(ansiRegex.ReplaceAllString(scanner.Text(), ""))
		if cleanLine == "" {
			continue
		}

		m := lineRegex.FindStringSubmatch(cleanLine)
		if m == nil {
			continue
		}

		protoMod := strings.ToUpper(m[1])
		ipStr := m[2]
		portNum, err := strconv.Atoi(m[3])
		if err != nil || portNum <= 0 || !canon.IsIPAddress(ipStr) {
			continue
		}
		nbName := strings.TrimSpace(m[4])
		body := strings.TrimSpace(m[5])

		ip := canon.NormalizeHost(ipStr)
		hostKey := canon.HostKey(ip)
		if !seenNodes[hostKey] {
			seenNodes[hostKey] = true
			mut.Nodes = append(mut.Nodes, model.NodeInput{
				Type:         model.NodeHost,
				CanonicalKey: hostKey,
				Label:        ip,
				Properties:   map[string]any{"ip": ip, "access_level": "NONE"},
				Aliases:      []model.AliasInput{{Type: model.AliasIP, Value: ip}},
			})
		}

		svcName := strings.ToLower(protoMod)
		svcKey := canon.ServiceKey(hostKey, "tcp", portNum)
		if !seenNodes[svcKey] {
			seenNodes[svcKey] = true
			mut.Nodes = append(mut.Nodes, model.NodeInput{
				Type:         model.NodeService,
				CanonicalKey: svcKey,
				Label:        fmt.Sprintf("%s:%d/tcp (%s)", ip, portNum, svcName),
				Properties: map[string]any{
					"port":    portNum,
					"proto":   "tcp",
					"service": svcName,
				},
			})
		}
		addEdgeOnce(&mut, seenEdges, model.EdgeInput{
			SourceKey:  hostKey,
			TargetKey:  svcKey,
			Relation:   model.RelExposes,
			Status:     model.StatusDiscovered,
			Confidence: 95,
		})

		switch {
		case strings.HasPrefix(body, "[*]"):
			parseBannerLine(&mut, seenNodes, seenEdges, hostKey, ip, nbName, strings.TrimSpace(body[3:]))

		case strings.HasPrefix(body, "[+]"):
			parseSuccessLine(&mut, seenNodes, seenEdges, svcKey, strings.TrimSpace(body[3:]))

		case protoMod == "SMB":
			parseShareLine(&mut, seenNodes, seenEdges, svcKey, ip, body)
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("σφάλμα ανάγνωσης NetExec log: %w", err)
	}

	if len(mut.Nodes) == 0 && len(mut.Edges) == 0 {
		return nil, nil
	}
	return []model.GraphMutation{mut}, nil
}

func parseBannerLine(
	mut *model.GraphMutation,
	seenNodes map[string]bool,
	seenEdges map[string]bool,
	hostKey, ip, nbName, banner string,
) {
	// Αγνοούμε απλά ενημερωτικά μηνύματα όπως "Enumerated shares".
	if !strings.Contains(banner, "(") {
		return
	}

	osPart := banner
	if idx := strings.IndexByte(banner, '('); idx > 0 {
		osPart = strings.TrimSpace(banner[:idx])
	}

	kvPairs := make(map[string]string)
	for _, match := range kvParenRegex.FindAllStringSubmatch(banner, -1) {
		kvPairs[strings.ToLower(match[1])] = strings.TrimSpace(match[2])
	}

	if osPart != "" {
		mut.Nodes = append(mut.Nodes, model.NodeInput{
			Type:         model.NodeHost,
			CanonicalKey: hostKey,
			Label:        ip,
			Properties:   map[string]any{"os": osPart},
		})
	}

	// Κατασκευή FQDN VHost από (name:APP01) + (domain:corp.local).
	hostShort := kvPairs["name"]
	if hostShort == "" && nbName != "" && nbName != "-" && !canon.IsIPAddress(nbName) {
		hostShort = nbName
	}
	domain := kvPairs["domain"]
	if hostShort != "" && domain != "" && !strings.EqualFold(hostShort, domain) {
		fqdn := canon.NormalizeFQDN(hostShort + "." + domain)
		if fqdn != "" && !canon.IsIPAddress(fqdn) {
			vhKey := canon.VHostKey(fqdn)
			if !seenNodes[vhKey] {
				seenNodes[vhKey] = true
				mut.Nodes = append(mut.Nodes, model.NodeInput{
					Type:         model.NodeVHost,
					CanonicalKey: vhKey,
					Label:        fqdn,
					Properties:   map[string]any{"fqdn": fqdn, "domain": domain},
				})
			}
			addEdgeOnce(mut, seenEdges, model.EdgeInput{
				SourceKey:  vhKey,
				TargetKey:  hostKey,
				Relation:   model.RelResolvesTo,
				Status:     model.StatusDiscovered,
				Confidence: 95,
			})
		}
	}

	// Έλεγχος SMB Signing disabled -> ίδιο canonical_key με το Nmap NSE script για αυτόματο M:N provenance!
	if strings.EqualFold(kvPairs["signing"], "false") {
		fKey := canon.FindingKey(hostKey, "smb-signing-not-required")
		if !seenNodes[fKey] {
			seenNodes[fKey] = true
			mut.Nodes = append(mut.Nodes, model.NodeInput{
				Type:         model.NodeFinding,
				CanonicalKey: fKey,
				Label:        "SMB Message Signing Not Required",
				Properties: map[string]any{
					"detector_id": "smb-signing-not-required",
					"severity":    "medium",
					"matched_at":  ip,
				},
			})
		}
		addEdgeOnce(mut, seenEdges, model.EdgeInput{
			SourceKey:  hostKey,
			TargetKey:  fKey,
			Relation:   model.RelHasFinding,
			Status:     model.StatusDiscovered,
			Confidence: 95,
		})
	}

	if strings.EqualFold(kvPairs["smbv1"], "true") {
		fKey := canon.FindingKey(hostKey, "smbv1-enabled")
		if !seenNodes[fKey] {
			seenNodes[fKey] = true
			mut.Nodes = append(mut.Nodes, model.NodeInput{
				Type:         model.NodeFinding,
				CanonicalKey: fKey,
				Label:        "SMBv1 Protocol Enabled",
				Properties: map[string]any{
					"detector_id": "smbv1-enabled",
					"severity":    "high",
					"matched_at":  ip,
				},
			})
		}
		addEdgeOnce(mut, seenEdges, model.EdgeInput{
			SourceKey:  hostKey,
			TargetKey:  fKey,
			Relation:   model.RelHasFinding,
			Status:     model.StatusDiscovered,
			Confidence: 95,
		})
	}
}

func parseSuccessLine(
	mut *model.GraphMutation,
	seenNodes map[string]bool,
	seenEdges map[string]bool,
	svcKey, content string,
) {
	isPwn3d := false
	cleaned := content
	for _, marker := range []string{"(Pwn3d!)", "(pwn3d!)", "(admin)"} {
		if strings.Contains(cleaned, marker) {
			isPwn3d = true
			cleaned = strings.TrimSpace(strings.ReplaceAll(cleaned, marker, ""))
		}
	}

	colonIdx := strings.IndexByte(cleaned, ':')
	if colonIdx <= 0 {
		return
	}

	principal := strings.TrimSpace(cleaned[:colonIdx])
	secret := strings.TrimSpace(cleaned[colonIdx+1:])
	if principal == "" || secret == "" {
		return
	}
	// Αποφυγή ψευδών matches σε μηνύματα τύπου "Enumerated shares: ...".
	if strings.Contains(principal, " ") {
		return
	}

	scope := "local"
	username := principal
	if slashIdx := strings.IndexAny(principal, `\/`); slashIdx > 0 {
		scope = principal[:slashIdx]
		username = principal[slashIdx+1:]
	}
	if username == "" {
		return
	}

	secretType := "password"
	if ntlmPairRegex.MatchString(secret) || ntlmSingleRegex.MatchString(secret) {
		secretType = "ntlm_hash"
	}

	credKey := canon.CredentialKey(scope, username, secret)
	label := username
	if scope != "local" {
		label = scope + `\` + username
	}

	if !seenNodes[credKey] {
		seenNodes[credKey] = true
		mut.Nodes = append(mut.Nodes, model.NodeInput{
			Type:         model.NodeCredential,
			CanonicalKey: credKey,
			Label:        label,
			Properties: map[string]any{
				"scope":        scope,
				"username":     username,
				"secret_type":  secretType,
				"secret_value": secret,
			},
		})
	}

	edgeProps := map[string]any{
		"verified_by": "netexec",
	}
	if isPwn3d {
		edgeProps["pwn3d"] = true
	}

	addEdgeOnce(mut, seenEdges, model.EdgeInput{
		SourceKey:  credKey,
		TargetKey:  svcKey,
		Relation:   model.RelAuthenticatesTo,
		Status:     model.StatusDiscovered,
		Confidence: 95,
		Properties: edgeProps,
	})
}

func parseShareLine(
	mut *model.GraphMutation,
	seenNodes map[string]bool,
	seenEdges map[string]bool,
	svcKey, ip, body string,
) {
	m := shareLineRegex.FindStringSubmatch(body)
	if m == nil {
		return
	}
	shareName := strings.TrimSpace(m[1])
	perms := strings.ReplaceAll(strings.ToUpper(m[2]), " ", "")
	remark := strings.TrimSpace(m[3])

	if strings.EqualFold(shareName, "Share") || strings.HasPrefix(shareName, "---") {
		return
	}

	epKey, _ := canon.EndpointKey(svcKey, ip, "SMB", "/"+shareName)
	label := fmt.Sprintf(`SMB \\%s\%s [%s]`, ip, shareName, perms)

	if !seenNodes[epKey] {
		seenNodes[epKey] = true
		mut.Nodes = append(mut.Nodes, model.NodeInput{
			Type:         model.NodeEndpoint,
			CanonicalKey: epKey,
			Label:        label,
			Properties: map[string]any{
				"method":      "SMB",
				"share_name":  shareName,
				"permissions": perms,
				"remark":      remark,
			},
		})
	}
	addEdgeOnce(mut, seenEdges, model.EdgeInput{
		SourceKey:  svcKey,
		TargetKey:  epKey,
		Relation:   model.RelHasEndpoint,
		Status:     model.StatusDiscovered,
		Confidence: 95,
	})

	// Αν μη-προεπιλεγμένο share έχει δικαίωμα εγγραφής (WRITE), καταγράφεται ως αξιοποιήσιμο εύρημα!
	upperShare := strings.ToUpper(shareName)
	if strings.Contains(perms, "WRITE") && upperShare != "IPC$" && upperShare != "PRINT$" {
		fKey := canon.FindingKey(epKey, "writable-smb-share")
		if !seenNodes[fKey] {
			seenNodes[fKey] = true
			mut.Nodes = append(mut.Nodes, model.NodeInput{
				Type:         model.NodeFinding,
				CanonicalKey: fKey,
				Label:        fmt.Sprintf("Writable SMB Share: %s", shareName),
				Properties: map[string]any{
					"detector_id": "writable-smb-share",
					"severity":    "medium",
					"matched_at":  fmt.Sprintf(`\\%s\%s`, ip, shareName),
					"permissions": perms,
				},
			})
		}
		addEdgeOnce(mut, seenEdges, model.EdgeInput{
			SourceKey:  epKey,
			TargetKey:  fKey,
			Relation:   model.RelHasFinding,
			Status:     model.StatusDiscovered,
			Confidence: 90,
		})
	}
}

func addEdgeOnce(mut *model.GraphMutation, seen map[string]bool, ed model.EdgeInput) {
	sig := fmt.Sprintf("%s->%s:%s", ed.SourceKey, ed.TargetKey, ed.Relation)
	if seen[sig] {
		return
	}
	seen[sig] = true
	mut.Edges = append(mut.Edges, ed)
}
