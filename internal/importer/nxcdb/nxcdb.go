package nxcdb

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/Kontses/rakos/internal/canon"
	"github.com/Kontses/rakos/internal/engine"
	"github.com/Kontses/rakos/internal/model"
	_ "modernc.org/sqlite"
)

// Filter περιορίζει τα imports από τις global βάσεις του NetExec (~/.nxc/workspaces/*/*.db)
// αυστηρά στο scope του ενεργού engagement ώστε να μη μολύνεται ο γράφος από παλιά labs.
type Filter struct {
	SubnetCIDR  string
	HostIP      string
	AllowedIPs  []string
	AllowedNets []string
}

var iniWorkspaceRegex = regexp.MustCompile(`(?im)^\s*workspace\s*=\s*([^\s#;]+)`)

// DiscoverWorkspaceDBs εντοπίζει αυτόματα το ενεργό workspace του NetExec (~/.nxc/nxc.conf -> ~/.nxc/workspaces/<ws>/*.db).
func DiscoverWorkspaceDBs(nxcRoot, explicitWorkspace string) (string, []string, error) {
	root := strings.TrimSpace(nxcRoot)
	if root == "" {
		if envRoot := strings.TrimSpace(os.Getenv("NXC_HOME")); envRoot != "" {
			root = envRoot
		} else if home, err := os.UserHomeDir(); err == nil && home != "" {
			root = filepath.Join(home, ".nxc")
		}
	}
	if root == "" {
		return "", nil, fmt.Errorf("could not locate ~/.nxc directory")
	}

	ws := strings.TrimSpace(explicitWorkspace)
	if ws == "" {
		ws = "default"
		if confBytes, err := os.ReadFile(filepath.Join(root, "nxc.conf")); err == nil {
			if m := iniWorkspaceRegex.FindStringSubmatch(string(confBytes)); m != nil && strings.TrimSpace(m[1]) != "" {
				ws = strings.TrimSpace(m[1])
			}
		}
	}

	wsDir := filepath.Join(root, "workspaces", ws)
	entries, err := os.ReadDir(wsDir)
	if err != nil {
		return ws, nil, fmt.Errorf("NetExec workspace directory %s not found: %w", wsDir, err)
	}

	var dbs []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		nameLower := strings.ToLower(e.Name())
		if strings.HasSuffix(nameLower, ".db") {
			dbs = append(dbs, filepath.Join(wsDir, e.Name()))
		}
	}
	sort.Strings(dbs)
	if len(dbs) == 0 {
		return ws, nil, fmt.Errorf("no SQLite .db files found inside %s", wsDir)
	}
	return ws, dbs, nil
}

// ImportResult summarizes the items imported from a NetExec SQLite database.
type ImportResult struct {
	HostsImported  int    `json:"hosts_imported"`
	UsersImported  int    `json:"users_imported"`
	SharesImported int    `json:"shares_imported"`
	EvidenceID     string `json:"evidence_id"`
}

// Import reads a NetExec SQLite database (e.g. smb.db, winrm.db, ldap.db) in read-only mode,
// dynamically inspecting available tables and columns across nxc versions.
func Import(ctx context.Context, eng *engine.Engine, nxcDBPath string, filter Filter) (ImportResult, error) {
	var allowedNets []*net.IPNet
	addCIDR := func(raw string) error {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return nil
		}
		_, parsedNet, err := net.ParseCIDR(trimmed)
		if err != nil {
			return fmt.Errorf("invalid CIDR %q: %w", trimmed, err)
		}
		allowedNets = append(allowedNets, parsedNet)
		return nil
	}
	if err := addCIDR(filter.SubnetCIDR); err != nil {
		return ImportResult{}, err
	}
	for _, c := range filter.AllowedNets {
		if err := addCIDR(c); err != nil {
			return ImportResult{}, err
		}
	}

	allowedIPSet := make(map[string]bool)
	addIP := func(raw string) error {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return nil
		}
		if !canon.IsIPAddress(trimmed) {
			return fmt.Errorf("invalid IP %q", trimmed)
		}
		allowedIPSet[canon.NormalizeHost(trimmed)] = true
		return nil
	}
	if err := addIP(filter.HostIP); err != nil {
		return ImportResult{}, err
	}
	for _, ip := range filter.AllowedIPs {
		if err := addIP(ip); err != nil {
			return ImportResult{}, err
		}
	}

	dsn := fmt.Sprintf("file:%s?mode=ro&_pragma=busy_timeout(3000)", filepath.ToSlash(nxcDBPath))
	if strings.Contains(nxcDBPath, "?") {
		dsn = nxcDBPath + "&" + url.Values{"mode": {"ro"}}.Encode()
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return ImportResult{}, fmt.Errorf("opening nxc SQLite (%s): %w", nxcDBPath, err)
	}
	defer db.Close()

	protoName, defaultPort := inferProtoFromFilename(nxcDBPath)

	var mut model.GraphMutation
	seenNodes := make(map[string]bool)
	seenEdges := make(map[string]bool)

	hostKeyByDBID := make(map[int64]string)
	hostIPByDBID := make(map[int64]string)
	svcKeyByDBID := make(map[int64]string)

	var res ImportResult

	// 1. Read hosts table (if present).
	if hasTable(ctx, db, "hosts") {
		cols := tableColumns(ctx, db, "hosts")
		ipCol := pickCol(cols, "ip", "host")
		if ipCol != "" {
			idExpr := pickColOrLiteral(cols, "0", "id")
			hnExpr := pickColOrEmpty(cols, "hostname", "name")
			domExpr := pickColOrEmpty(cols, "domain")
			osExpr := pickColOrEmpty(cols, "os")
			signExpr := pickColOrEmpty(cols, "signing")
			smbv1Expr := pickColOrEmpty(cols, "smbv1")

			q := fmt.Sprintf("SELECT %s, COALESCE(%s,''), %s, %s, %s, %s, %s FROM hosts",
				idExpr, ipCol, hnExpr, domExpr, osExpr, signExpr, smbv1Expr)
			rows, qErr := db.QueryContext(ctx, q)
			if qErr == nil {
				for rows.Next() {
					var hid int64
					var ipRaw, hn, dom, osStr, signing, smbv1 string
					if err := rows.Scan(&hid, &ipRaw, &hn, &dom, &osStr, &signing, &smbv1); err != nil {
						continue
					}
					if !canon.IsIPAddress(ipRaw) {
						continue
					}
					ip := canon.NormalizeHost(ipRaw)
					if !matchesScope(ip, allowedIPSet, allowedNets) {
						continue
					}

					hKey := canon.HostKey(ip)
					hostKeyByDBID[hid] = hKey
					hostIPByDBID[hid] = ip

					if !seenNodes[hKey] {
						seenNodes[hKey] = true
						res.HostsImported++
						props := map[string]any{"ip": ip, "access_level": "NONE"}
						if osStr != "" {
							props["os"] = osStr
						}
						mut.Nodes = append(mut.Nodes, model.NodeInput{
							Type:         model.NodeHost,
							CanonicalKey: hKey,
							Label:        ip,
							Properties:   props,
							Aliases:      []model.AliasInput{{Type: model.AliasIP, Value: ip}},
						})
					}

					svcKey := canon.ServiceKey(hKey, "tcp", defaultPort)
					svcKeyByDBID[hid] = svcKey
					if !seenNodes[svcKey] {
						seenNodes[svcKey] = true
						mut.Nodes = append(mut.Nodes, model.NodeInput{
							Type:         model.NodeService,
							CanonicalKey: svcKey,
							Label:        fmt.Sprintf("%s:%d/tcp (%s)", ip, defaultPort, protoName),
							Properties: map[string]any{
								"port":     defaultPort,
								"proto":    "tcp",
								"service":  protoName,
								"exposure": "EXTERNAL",
							},
						})
					}
					addEdge(&mut, seenEdges, model.EdgeInput{
						SourceKey:  hKey,
						TargetKey:  svcKey,
						Relation:   model.RelExposes,
						Status:     model.StatusDiscovered,
						Confidence: 95,
					})

					if hn != "" && dom != "" && !canon.IsIPAddress(hn) {
						fqdn := canon.NormalizeFQDN(hn + "." + dom)
						vhKey := canon.VHostKey(fqdn)
						if !seenNodes[vhKey] {
							seenNodes[vhKey] = true
							mut.Nodes = append(mut.Nodes, model.NodeInput{
								Type:         model.NodeVHost,
								CanonicalKey: vhKey,
								Label:        fqdn,
								Properties:   map[string]any{"fqdn": fqdn, "domain": dom},
							})
						}
						addEdge(&mut, seenEdges, model.EdgeInput{
							SourceKey:  vhKey,
							TargetKey:  hKey,
							Relation:   model.RelResolvesTo,
							Status:     model.StatusDiscovered,
							Confidence: 95,
						})
					}

					if isFalsyFlag(signing) {
						fKey := canon.FindingKey(hKey, "smb-signing-not-required")
						if !seenNodes[fKey] {
							seenNodes[fKey] = true
							mut.Nodes = append(mut.Nodes, model.NodeInput{
								Type:         model.NodeFinding,
								CanonicalKey: fKey,
								Label:        "SMB Message Signing Not Required",
								Properties: map[string]any{
									"category":    string(model.CategoryMisconfig),
									"detector_id": "smb-signing-not-required",
									"severity":    "medium",
									"matched_at":  ip,
								},
							})
						}
						addEdge(&mut, seenEdges, model.EdgeInput{
							SourceKey:  hKey,
							TargetKey:  fKey,
							Relation:   model.RelHasFinding,
							Status:     model.StatusDiscovered,
							Confidence: 95,
						})
					}

					if isTruthyFlag(smbv1) {
						fKey := canon.FindingKey(hKey, "smbv1-enabled")
						if !seenNodes[fKey] {
							seenNodes[fKey] = true
							mut.Nodes = append(mut.Nodes, model.NodeInput{
								Type:         model.NodeFinding,
								CanonicalKey: fKey,
								Label:        "SMBv1 Protocol Enabled",
								Properties: map[string]any{
									"category":    string(model.CategoryMisconfig),
									"detector_id": "smbv1-enabled",
									"severity":    "high",
									"matched_at":  ip,
								},
							})
						}
						addEdge(&mut, seenEdges, model.EdgeInput{
							SourceKey:  hKey,
							TargetKey:  fKey,
							Relation:   model.RelHasFinding,
							Status:     model.StatusDiscovered,
							Confidence: 95,
						})
					}
				}
				rows.Close()
			}
		}
	}

	// 2. Read users / credentials table (if present).
	secKeyByUserDBID := make(map[int64]string)
	identKeyByUserDBID := make(map[int64]string)
	hasScopeFilter := len(allowedIPSet) > 0 || len(allowedNets) > 0

	// If a scope filter is active, preload which user IDs link to in-scope hosts (admin_relations / loggedin_relations).
	allowedUserIDs := make(map[int64]int64) // userID -> hostID
	for _, relTable := range []string{"admin_relations", "loggedin_relations"} {
		if hasTable(ctx, db, relTable) {
			rCols := tableColumns(ctx, db, relTable)
			uCol := pickCol(rCols, "userid", "user_id")
			hCol := pickCol(rCols, "hostid", "host_id")
			if uCol != "" && hCol != "" {
				q := fmt.Sprintf("SELECT %s, %s FROM %s", uCol, hCol, relTable)
				if rRows, rErr := db.QueryContext(ctx, q); rErr == nil {
					for rRows.Next() {
						var uid, hid int64
						if rRows.Scan(&uid, &hid) == nil {
							if _, ok := hostKeyByDBID[hid]; ok {
								allowedUserIDs[uid] = hid
							}
						}
					}
					rRows.Close()
				}
			}
		}
	}

	if hasTable(ctx, db, "users") {
		uCols := tableColumns(ctx, db, "users")
		userCol := pickCol(uCols, "username", "user")
		if userCol != "" {
			idExpr := pickColOrLiteral(uCols, "0", "id")
			domExpr := pickColOrEmpty(uCols, "domain")
			pwdExpr := pickColOrEmpty(uCols, "password")
			credTypeExpr := pickColOrEmpty(uCols, "credtype", "cred_type")

			q := fmt.Sprintf("SELECT %s, %s, COALESCE(%s,''), %s, %s FROM users",
				idExpr, domExpr, userCol, pwdExpr, credTypeExpr)
			if uRows, uErr := db.QueryContext(ctx, q); uErr == nil {
				for uRows.Next() {
					var uid int64
					var dom, username, pwd, credType string
					if err := uRows.Scan(&uid, &dom, &username, &pwd, &credType); err != nil {
						continue
					}
					username = strings.TrimSpace(username)
					if username == "" {
						continue
					}
					if hasScopeFilter {
						if _, linked := allowedUserIDs[uid]; !linked {
							continue
						}
					}

					scope := strings.TrimSpace(dom)
					if scope == "" {
						scope = "local"
					}
					idKey := canon.IdentityKey(scope, username)
					identKeyByUserDBID[uid] = idKey
					idLabel := username
					if scope != "local" {
						idLabel = scope + `\` + username
					}
					if !seenNodes[idKey] {
						seenNodes[idKey] = true
						res.UsersImported++
						mut.Nodes = append(mut.Nodes, model.NodeInput{
							Type:         model.NodeIdentity,
							CanonicalKey: idKey,
							Label:        idLabel,
							Properties:   map[string]any{"scope": scope, "username": username},
						})
					}

					pwd = strings.TrimSpace(pwd)
					if pwd != "" {
						sType := "password"
						var aliases []model.AliasInput
						if strings.Contains(strings.ToLower(credType), "hash") || isLikelyNTLM(pwd) {
							sType = "ntlm_hash"
							aliases = append(aliases, model.AliasInput{
								Type:  model.AliasSecretHash,
								Value: canon.NormalizeHashValue(pwd),
							})
						}
						secKey := canon.SecretKey(sType, pwd)
						secKeyByUserDBID[uid] = secKey
						if !seenNodes[secKey] {
							seenNodes[secKey] = true
							mut.Nodes = append(mut.Nodes, model.NodeInput{
								Type:         model.NodeSecret,
								CanonicalKey: secKey,
								Label:        fmt.Sprintf("%s (%s)", idLabel, sType),
								Properties: map[string]any{
									"scope":        scope,
									"username":     username,
									"secret_type":  sType,
									"secret_value": pwd,
								},
								Aliases: aliases,
							})
						}
						addEdge(&mut, seenEdges, model.EdgeInput{
							SourceKey:  secKey,
							TargetKey:  idKey,
							Relation:   model.RelBelongsTo,
							Status:     model.StatusDiscovered,
							Confidence: 95,
						})

						if linkedHostID, ok := allowedUserIDs[uid]; ok {
							if targetSvc, sOk := svcKeyByDBID[linkedHostID]; sOk {
								addEdge(&mut, seenEdges, model.EdgeInput{
									SourceKey:  secKey,
									TargetKey:  targetSvc,
									Relation:   model.RelAuthenticatesTo,
									Status:     model.StatusDiscovered,
									Confidence: 95,
									Properties: map[string]any{"pwn3d": true, "source": "nxcdb"},
								})
							}
						}
					}
				}
				uRows.Close()
			}
		}
	}

	// Link admin_relations when no scope filter was set (so they were not already linked above).
	if !hasScopeFilter {
		for uid, hid := range allowedUserIDs {
			if secKey, ok := secKeyByUserDBID[uid]; ok {
				if svcKey, sOk := svcKeyByDBID[hid]; sOk {
					addEdge(&mut, seenEdges, model.EdgeInput{
						SourceKey:  secKey,
						TargetKey:  svcKey,
						Relation:   model.RelAuthenticatesTo,
						Status:     model.StatusDiscovered,
						Confidence: 95,
						Properties: map[string]any{"pwn3d": true, "source": "nxcdb"},
					})
				}
			}
		}
	}

	// 3. Read shares table (if present).
	if hasTable(ctx, db, "shares") {
		sCols := tableColumns(ctx, db, "shares")
		nameCol := pickCol(sCols, "name")
		hCol := pickCol(sCols, "hostid", "host_id")
		if nameCol != "" && hCol != "" {
			uExpr := pickColOrLiteral(sCols, "0", "userid", "user_id")
			readExpr := pickColOrEmpty(sCols, "read")
			writeExpr := pickColOrEmpty(sCols, "write")
			remExpr := pickColOrEmpty(sCols, "remark")

			q := fmt.Sprintf("SELECT %s, %s, COALESCE(%s,''), %s, %s, %s FROM shares",
				hCol, uExpr, nameCol, readExpr, writeExpr, remExpr)
			if sRows, sErr := db.QueryContext(ctx, q); sErr == nil {
				for sRows.Next() {
					var hid, uid int64
					var shName, canR, canW, remark string
					if err := sRows.Scan(&hid, &uid, &shName, &canR, &canW, &remark); err != nil {
						continue
					}
					svcKey, ok := svcKeyByDBID[hid]
					if !ok || strings.TrimSpace(shName) == "" {
						continue
					}
					ip := hostIPByDBID[hid]
					var perms []string
					if isTruthyFlag(canR) {
						perms = append(perms, "READ")
					}
					if isTruthyFlag(canW) {
						perms = append(perms, "WRITE")
					}
					if len(perms) == 0 {
						continue
					}
					permStr := strings.Join(perms, ",")
					epKey, _ := canon.EndpointKey(svcKey, ip, "SMB", "/"+shName)
					if !seenNodes[epKey] {
						seenNodes[epKey] = true
						res.SharesImported++
						mut.Nodes = append(mut.Nodes, model.NodeInput{
							Type:         model.NodeEndpoint,
							CanonicalKey: epKey,
							Label:        fmt.Sprintf(`SMB \\%s\%s [%s]`, ip, shName, permStr),
							Properties: map[string]any{
								"method":      "SMB",
								"share_name":  shName,
								"permissions": permStr,
								"remark":      remark,
							},
						})
					}
					addEdge(&mut, seenEdges, model.EdgeInput{
						SourceKey:  svcKey,
						TargetKey:  epKey,
						Relation:   model.RelHasEndpoint,
						Status:     model.StatusDiscovered,
						Confidence: 95,
					})
					if idKey, hasIdent := identKeyByUserDBID[uid]; hasIdent {
						addEdge(&mut, seenEdges, model.EdgeInput{
							SourceKey:  idKey,
							TargetKey:  epKey,
							Relation:   model.RelCanAccessResource,
							Status:     model.StatusDiscovered,
							Confidence: 95,
							Properties: map[string]any{"permissions": permStr},
						})
					}
				}
				sRows.Close()
			}
		}
	}

	ingRes, err := eng.ApplyMutations(ctx, []model.GraphMutation{mut}, model.SourceMeta{
		ToolName: "nxcdb",
		FilePath: filepath.ToSlash(nxcDBPath),
		IsManual: false,
		Notes:    fmt.Sprintf("Scoped import (subnet=%s, host=%s)", filter.SubnetCIDR, filter.HostIP),
	})
	if err != nil {
		return ImportResult{}, err
	}
	res.EvidenceID = ingRes.EvidenceID
	return res, nil
}

func inferProtoFromFilename(path string) (string, int) {
	base := strings.ToLower(filepath.Base(path))
	switch {
	case strings.Contains(base, "winrm"):
		return "winrm", 5985
	case strings.Contains(base, "ldap"):
		return "ldap", 389
	case strings.Contains(base, "mssql"):
		return "mssql", 1433
	case strings.Contains(base, "ssh"):
		return "ssh", 22
	case strings.Contains(base, "rdp"):
		return "rdp", 3389
	default:
		return "smb", 445
	}
}

func matchesScope(ipStr string, allowedIPs map[string]bool, allowedNets []*net.IPNet) bool {
	if len(allowedIPs) == 0 && len(allowedNets) == 0 {
		return true
	}
	if allowedIPs[ipStr] {
		return true
	}
	parsed := net.ParseIP(ipStr)
	if parsed != nil {
		for _, n := range allowedNets {
			if n.Contains(parsed) {
				return true
			}
		}
	}
	return false
}

func hasTable(ctx context.Context, db *sql.DB, name string) bool {
	var found string
	err := db.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND lower(name)=lower(?)`, name).Scan(&found)
	return err == nil && found != ""
}

func tableColumns(ctx context.Context, db *sql.DB, table string) map[string]string {
	out := make(map[string]string)
	rows, err := db.QueryContext(ctx, fmt.Sprintf("PRAGMA table_info(%s)", table))
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull int
		var dflt any
		var pk int
		if rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk) == nil {
			out[strings.ToLower(name)] = name
		}
	}
	return out
}

func pickCol(cols map[string]string, candidates ...string) string {
	for _, c := range candidates {
		if actual, ok := cols[strings.ToLower(c)]; ok {
			return actual
		}
	}
	return ""
}

func pickColOrEmpty(cols map[string]string, candidates ...string) string {
	if c := pickCol(cols, candidates...); c != "" {
		return fmt.Sprintf("CAST(COALESCE(%s,'') AS TEXT)", c)
	}
	return "''"
}

func pickColOrLiteral(cols map[string]string, literal string, candidates ...string) string {
	if c := pickCol(cols, candidates...); c != "" {
		return fmt.Sprintf("COALESCE(%s, %s)", c, literal)
	}
	return literal
}

func isTruthyFlag(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

func isFalsyFlag(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "0", "false", "no":
		return true
	default:
		return false
	}
}

func isLikelyNTLM(s string) bool {
	t := strings.TrimSpace(s)
	if len(t) == 32 && isAllHex(t) {
		return true
	}
	if len(t) == 65 && t[32] == ':' && isAllHex(t[:32]) && isAllHex(t[33:]) {
		return true
	}
	return false
}

func isAllHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return len(s) > 0
}

func addEdge(mut *model.GraphMutation, seen map[string]bool, ed model.EdgeInput) {
	sig := fmt.Sprintf("%s->%s:%s", ed.SourceKey, ed.TargetKey, ed.Relation)
	if seen[sig] {
		return
	}
	seen[sig] = true
	mut.Edges = append(mut.Edges, ed)
}
