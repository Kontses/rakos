package ui

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/Kontses/rakos/internal/model"
	"github.com/Kontses/rakos/internal/store"
)

// GraphNode αναπαριστά έναν κόμβο πάνω στον οπτικό καμβά (10–35 κόμβοι, μηδέν θόρυβος).
type GraphNode struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Label    string `json:"label"`
	Sublabel string `json:"sublabel,omitempty"`
	Badge    string `json:"badge,omitempty"`
	Severity string `json:"severity,omitempty"`
	Layer    int    `json:"layer"`
}

// GraphEdge αναπαριστά μια οπτική ακμή με σημασιολογικό στυλ (valid, failed, untested, pivot, attack, normal).
type GraphEdge struct {
	ID       string `json:"id"`
	Source   string `json:"source"`
	Target   string `json:"target"`
	Label    string `json:"label"`
	Kind     string `json:"kind"` // valid (πράσινη), failed (κόκκινη), untested (γκρι διακεκομμένη), pivot, attack, normal
	Status   string `json:"status,omitempty"`
}

// LensGraph είναι η απόκριση κάθε οπτικού φακού (Lens).
type LensGraph struct {
	Lens        string      `json:"lens"`
	Title       string      `json:"title"`
	Description string      `json:"description"`
	FocusNodeID string      `json:"focus_node_id,omitempty"`
	Nodes       []GraphNode `json:"nodes"`
	Edges       []GraphEdge `json:"edges"`
}

// SearchItem είναι ένα αποτέλεσμα στη μπάρα Instant Search / Autocomplete.
type SearchItem struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Label    string `json:"label"`
	Subtitle string `json:"subtitle,omitempty"`
}

// NodeDetail περιέχει όλες τις λεπτομέρειες που ανοίγουν στο δεξί Side-Panel (ports, endpoints, findings, evidence).
type NodeDetail struct {
	ID           string              `json:"id"`
	Type         string              `json:"type"`
	CanonicalKey string              `json:"canonical_key"`
	Label        string              `json:"label"`
	Properties   map[string]any      `json:"properties"`
	FirstSeen    string              `json:"first_seen"`
	LastSeen     string              `json:"last_seen"`
	Services     []ServiceItem       `json:"services,omitempty"`
	Endpoints    []EndpointItem      `json:"endpoints,omitempty"`
	Findings     []store.FindingRow  `json:"findings,omitempty"`
	Artifacts    []ArtifactItem      `json:"artifacts,omitempty"`
	Relations    []RelationItem      `json:"relations,omitempty"`
	Evidence     []store.EvidenceRow `json:"evidence,omitempty"`
}

// RelationItem συνοψίζει μια εισερχόμενη ή εξερχόμενη ακμή ενός κόμβου στο Side-Panel.
type RelationItem struct {
	Direction string `json:"direction"` // "->" ή "<-"
	Relation  string `json:"relation"`
	PeerID    string `json:"peer_id"`
	PeerType  string `json:"peer_type"`
	PeerLabel string `json:"peer_label"`
	Status    string `json:"status"`
}

// ServiceItem συνοψίζει μια υπηρεσία στο Side-Panel ενός HOST.
type ServiceItem struct {
	ID       string `json:"id"`
	Port     int    `json:"port"`
	Proto    string `json:"proto"`
	Service  string `json:"service"`
	Product  string `json:"product,omitempty"`
	Version  string `json:"version,omitempty"`
	Exposure string `json:"exposure"`
}

// EndpointItem συνοψίζει ένα web endpoint ή SMB share στο Side-Panel.
type EndpointItem struct {
	ID         string `json:"id"`
	Label      string `json:"label"`
	StatusCode int    `json:"status_code,omitempty"`
	Perms      string `json:"permissions,omitempty"`
}

// ArtifactItem συνοψίζει ένα συνδεδεμένο αρχείο loot/flag/linpeas στο Side-Panel.
type ArtifactItem struct {
	ID       string `json:"id"`
	Label    string `json:"label"`
	Kind     string `json:"kind"`
	SHA256   string `json:"sha256"`
	FilePath string `json:"file_path"`
}

// SearchNodes εκτελεί ακαριαία αναζήτηση (< 5ms) πάνω στους κόμβους υψηλής σημασίας (εξαιρώντας θορυβώδη endpoints/ports).
func SearchNodes(ctx context.Context, st *store.Store, query string, limit int) ([]SearchItem, error) {
	if limit <= 0 || limit > 30 {
		limit = 20
	}
	q := strings.TrimSpace(query)

	var rows *sql.Rows
	var err error
	if q == "" {
		rows, err = st.DB().QueryContext(ctx, `
			SELECT id, type, label, properties_json
			FROM nodes
			WHERE type IN ('HOST', 'IDENTITY', 'SECRET', 'SUBNET', 'VHOST', 'FINDING')
			ORDER BY CASE type
				WHEN 'HOST' THEN 1
				WHEN 'IDENTITY' THEN 2
				WHEN 'SUBNET' THEN 3
				WHEN 'SECRET' THEN 4
				WHEN 'FINDING' THEN 5
				ELSE 6
			END, label ASC
			LIMIT ?
		`, limit)
	} else {
		like := "%" + strings.ToLower(q) + "%"
		rows, err = st.DB().QueryContext(ctx, `
			SELECT id, type, label, properties_json
			FROM nodes
			WHERE type IN ('HOST', 'IDENTITY', 'SECRET', 'SUBNET', 'VHOST', 'FINDING', 'ARTIFACT')
			  AND (lower(label) LIKE ? OR lower(canonical_key) LIKE ?)
			ORDER BY CASE type
				WHEN 'HOST' THEN 1
				WHEN 'IDENTITY' THEN 2
				WHEN 'SECRET' THEN 3
				WHEN 'SUBNET' THEN 4
				WHEN 'VHOST' THEN 5
				ELSE 6
			END, label ASC
			LIMIT ?
		`, like, like, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []SearchItem
	for rows.Next() {
		var item SearchItem
		var rawProps string
		if err := rows.Scan(&item.ID, &item.Type, &item.Label, &rawProps); err != nil {
			return nil, err
		}
		var props map[string]any
		_ = json.Unmarshal([]byte(rawProps), &props)
		item.Subtitle = buildSearchSubtitle(item.Type, props)
		out = append(out, item)
	}
	return out, rows.Err()
}

func buildSearchSubtitle(nodeType string, props map[string]any) string {
	switch nodeType {
	case "HOST":
		osStr, _ := props["os"].(string)
		acc, _ := props["access_level"].(string)
		if osStr != "" {
			return fmt.Sprintf("%s • Access: %s", osStr, defaultStr(acc, "NONE"))
		}
		return "Access: " + defaultStr(acc, "NONE")
	case "IDENTITY":
		sc, _ := props["scope"].(string)
		return "Domain/Scope: " + defaultStr(sc, "local")
	case "SECRET":
		st, _ := props["secret_type"].(string)
		if cracked, _ := props["cracked"].(bool); cracked {
			return st + " [CRACKED]"
		}
		return st
	case "FINDING":
		sev, _ := props["severity"].(string)
		cat, _ := props["category"].(string)
		return strings.ToUpper(defaultStr(sev, "info")) + " • " + defaultStr(cat, "VULN")
	default:
		return nodeType
	}
}

// BuildTopologyLens κατασκευάζει την Όψη 1: Τοπολογία Δικτύου & Διαδρομές Pivoting.
func BuildTopologyLens(ctx context.Context, st *store.Store) (LensGraph, error) {
	graph := LensGraph{
		Lens:        "topology",
		Title:       "Τοπολογία Δικτύου & Διαδρομές Pivoting",
		Description: "Εμφανίζει Dual-Homed Gateways, Τούνελ (Ligolo/Chisel/SOCKS), Εσωτερικά Subnets, Hosts και VHosts χωρίς θόρυβο πορτών.",
		Nodes:       []GraphNode{},
		Edges:       []GraphEdge{},
	}

	nodeMap := make(map[string]GraphNode)
	gatewayHostIDs := make(map[string]bool)
	hostsInSubnets := make(map[string]bool)

	// 1. Φόρτωση όλων των HOST κόμβων.
	hosts, err := st.ListNodesByType(ctx, model.NodeHost)
	if err != nil {
		return graph, err
	}
	for _, h := range hosts {
		acc := strProp(h.Properties, "access_level", "NONE")
		osName := strProp(h.Properties, "os", "")
		nodeMap[h.ID] = GraphNode{
			ID:       h.ID,
			Type:     "HOST",
			Label:    h.Label,
			Sublabel: truncateStr(osName, 28),
			Badge:    acc,
			Layer:    1,
		}
	}

	// 2. Φόρτωση όλων των SUBNET κόμβων.
	subnets, err := st.ListNodesByType(ctx, model.NodeSubnet)
	if err != nil {
		return graph, err
	}
	for _, s := range subnets {
		nodeMap[s.ID] = GraphNode{
			ID:    s.ID,
			Type:  "SUBNET",
			Label: s.Label,
			Badge: "SUBNET",
			Layer: 2,
		}
	}

	// 3. Φόρτωση VHOST κόμβων (έως 15 για καθαρότητα καμβά).
	vhosts, err := st.ListNodesByType(ctx, model.NodeVHost)
	if err != nil {
		return graph, err
	}
	for i, vh := range vhosts {
		if i >= 15 {
			break
		}
		nodeMap[vh.ID] = GraphNode{
			ID:       vh.ID,
			Type:     "VHOST",
			Label:    vh.Label,
			Sublabel: strProp(vh.Properties, "role", "DNS / VHost"),
			Layer:    0,
		}
	}

	// 4. Φόρτωση ακμών REACHABLE_VIA, IN_SUBNET, RESOLVES_TO.
	allEdges, err := st.ListEdges(ctx)
	if err != nil {
		return graph, err
	}
	for _, ed := range allEdges {
		switch ed.RelationType {
		case model.RelReachableVia:
			// SUBNET --[REACHABLE_VIA]--> Gateway HOST: οπτικά δείχνουμε Gateway HOST -> SUBNET!
			subNode, okSub := nodeMap[ed.SourceID]
			gwNode, okGW := nodeMap[ed.TargetID]
			if okSub && okGW {
				gatewayHostIDs[gwNode.ID] = true
				lbl := buildPivotEdgeLabel(ed.Properties)
				graph.Edges = append(graph.Edges, GraphEdge{
					ID:     ed.ID,
					Source: gwNode.ID,
					Target: subNode.ID,
					Label:  lbl,
					Kind:   "pivot",
					Status: string(ed.Status),
				})
			}

		case model.RelInSubnet:
			// HOST --[IN_SUBNET]--> SUBNET: οπτικά δείχνουμε SUBNET -> Εσωτερικός HOST!
			hostNode, okH := nodeMap[ed.SourceID]
			subNode, okS := nodeMap[ed.TargetID]
			if okH && okS && !gatewayHostIDs[hostNode.ID] {
				hostsInSubnets[hostNode.ID] = true
				graph.Edges = append(graph.Edges, GraphEdge{
					ID:     ed.ID,
					Source: subNode.ID,
					Target: hostNode.ID,
					Label:  "IN_SUBNET",
					Kind:   "normal",
				})
			}

		case model.RelResolvesTo:
			if _, okVH := nodeMap[ed.SourceID]; okVH {
				if _, okH := nodeMap[ed.TargetID]; okH {
					graph.Edges = append(graph.Edges, GraphEdge{
						ID:     ed.ID,
						Source: ed.SourceID,
						Target: ed.TargetID,
						Label:  "RESOLVES_TO",
						Kind:   "normal",
					})
				}
			}
		}
	}

	// Ανάθεση επιπέδων (Layers) για καθαρό Left-to-Right DAG:
	// Layer 0: VHosts, Layer 1: Άμεσα προσβάσιμοι / Gateway Hosts, Layer 2: Εσωτερικά Subnets, Layer 3: Εσωτερικοί Hosts!
	for id, n := range nodeMap {
		if n.Type == "HOST" && hostsInSubnets[id] && !gatewayHostIDs[id] {
			n.Layer = 3
			nodeMap[id] = n
		}
	}

	graph.Nodes = sortedMapValues(nodeMap)
	return graph, nil
}

func buildPivotEdgeLabel(props map[string]any) string {
	var parts []string
	if tool := strProp(props, "tool", ""); tool != "" {
		parts = append(parts, tool)
	}
	if iface := strProp(props, "interface", ""); iface != "" {
		parts = append(parts, iface)
	}
	if proxy := strProp(props, "proxy", ""); proxy != "" {
		parts = append(parts, proxy)
	}
	if len(parts) == 0 {
		return "PIVOT_VIA"
	}
	return strings.Join(parts, " • ")
}

// BuildBlastRadiusLens κατασκευάζει την Όψη 2: Ακτίνα Πρόσβασης ενός Credential / Identity
// με Πράσινες (VALID), Κόκκινες (FAILED) και δυναμικές Γκρι Διακεκομμένες (UNTESTED) ακμές!
func BuildBlastRadiusLens(ctx context.Context, st *store.Store, targetID string) (LensGraph, error) {
	graph := LensGraph{
		Lens:        "blast-radius",
		Title:       "Ακτίνα Πρόσβασης Διαπιστευτηρίων (Credential Blast Radius)",
		Description: "Πράσινο = Επιβεβαιωμένη πρόσβαση • Κόκκινο = Απέτυχε • Γκρι Διακεκομμένο = Ανοιχτή υπηρεσία όπου ΔΕΝ έχει δοκιμαστεί ακόμα.",
		Nodes:       []GraphNode{},
		Edges:       []GraphEdge{},
	}

	// Αν δεν δόθηκε ID, επιλέγουμε αυτόματα το πρώτο διαθέσιμο IDENTITY ή SECRET ή CREDENTIAL.
	focusID := strings.TrimSpace(targetID)
	if focusID == "" {
		err := st.DB().QueryRowContext(ctx, `
			SELECT id FROM nodes
			WHERE type IN ('IDENTITY', 'SECRET', 'CREDENTIAL')
			ORDER BY CASE type WHEN 'IDENTITY' THEN 1 WHEN 'SECRET' THEN 2 ELSE 3 END, first_seen ASC
			LIMIT 1
		`).Scan(&focusID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return graph, nil
			}
			return graph, err
		}
	}

	focusNode, err := st.GetNodeByID(ctx, focusID)
	if err != nil {
		// Δοκιμή και με canonical_key ή username search.
		items, sErr := SearchNodes(ctx, st, focusID, 5)
		if sErr == nil {
			for _, it := range items {
				if it.Type == "IDENTITY" || it.Type == "SECRET" || it.Type == "CREDENTIAL" {
					focusNode, err = st.GetNodeByID(ctx, it.ID)
					break
				}
			}
		}
		if err != nil || focusNode == nil {
			return graph, fmt.Errorf("δεν βρέθηκε ταυτότητα ή μυστικό για %q", targetID)
		}
	}
	graph.FocusNodeID = focusNode.ID

	nodeMap := make(map[string]GraphNode)
	secretIDs := make(map[string]bool)
	var primaryIdentID string

	switch focusNode.Type {
	case model.NodeIdentity:
		primaryIdentID = focusNode.ID
		nodeMap[focusNode.ID] = GraphNode{
			ID:       focusNode.ID,
			Type:     "IDENTITY",
			Label:    focusNode.Label,
			Sublabel: "Scope: " + strProp(focusNode.Properties, "scope", "local"),
			Layer:    1,
		}
		// Εύρεση όλων των SECRET κόμβων που ανήκουν σε αυτή την ταυτότητα (BELONGS_TO).
		rows, qErr := st.DB().QueryContext(ctx, `
			SELECT s.id, s.label, s.properties_json
			FROM edges e
			JOIN nodes s ON s.id = e.source_id AND s.type = 'SECRET'
			WHERE e.target_id = ? AND e.relation_type = 'BELONGS_TO'
		`, focusNode.ID)
		if qErr == nil {
			for rows.Next() {
				var sid, slbl, spropsRaw string
				if rows.Scan(&sid, &slbl, &spropsRaw) == nil {
					var sprops map[string]any
					_ = json.Unmarshal([]byte(spropsRaw), &sprops)
					secretIDs[sid] = true
					badge := strProp(sprops, "secret_type", "secret")
					if cracked, _ := sprops["cracked"].(bool); cracked {
						badge = "CRACKED"
					}
					nodeMap[sid] = GraphNode{
						ID:       sid,
						Type:     "SECRET",
						Label:    slbl,
						Sublabel: strProp(sprops, "secret_type", ""),
						Badge:    strings.ToUpper(badge),
						Layer:    2,
					}
					graph.Edges = append(graph.Edges, GraphEdge{
						ID:     "bl_" + sid + "_" + focusNode.ID,
						Source: focusNode.ID,
						Target: sid,
						Label:  "HAS_SECRET",
						Kind:   "normal",
					})
				}
			}
			rows.Close()
		}

	case model.NodeSecret, model.NodeCredential:
		secretIDs[focusNode.ID] = true
		badge := strProp(focusNode.Properties, "secret_type", "secret")
		if cracked, _ := focusNode.Properties["cracked"].(bool); cracked {
			badge = "CRACKED"
		}
		nodeMap[focusNode.ID] = GraphNode{
			ID:       focusNode.ID,
			Type:     string(focusNode.Type),
			Label:    focusNode.Label,
			Sublabel: strProp(focusNode.Properties, "secret_type", ""),
			Badge:    strings.ToUpper(badge),
			Layer:    2,
		}
		// Αν συνδέεται με IDENTITY, την προσθέτουμε στο Layer 1.
		var idNodeID, idLbl, idPropsRaw string
		if st.DB().QueryRowContext(ctx, `
			SELECT i.id, i.label, i.properties_json
			FROM edges e
			JOIN nodes i ON i.id = e.target_id AND i.type = 'IDENTITY'
			WHERE e.source_id = ? AND e.relation_type = 'BELONGS_TO' LIMIT 1
		`, focusNode.ID).Scan(&idNodeID, &idLbl, &idPropsRaw) == nil && idNodeID != "" {
			primaryIdentID = idNodeID
			nodeMap[idNodeID] = GraphNode{
				ID:    idNodeID,
				Type:  "IDENTITY",
				Label: idLbl,
				Layer: 1,
			}
			graph.Edges = append(graph.Edges, GraphEdge{
				ID:     "bl_" + idNodeID + "_" + focusNode.ID,
				Source: idNodeID,
				Target: focusNode.ID,
				Label:  "HAS_SECRET",
				Kind:   "normal",
			})
		}
	default:
		return BuildHostFocusLens(ctx, st, focusNode.ID)
	}

	testedHostIDs := make(map[string]bool)

	// 2. Εξέταση όλων των ακμών των secrets & της identity (LEAKED_FROM, AUTHENTICATES_TO, AUTH_FAILED_ON, HAS_ACCESS, CAN_ACCESS_RESOURCE).
	allEdges, err := st.ListEdges(ctx)
	if err != nil {
		return graph, err
	}

	for _, ed := range allEdges {
		if secretIDs[ed.SourceID] {
			switch ed.RelationType {
			case model.RelLeakedFrom:
				if srcNode, gErr := st.GetNodeByID(ctx, ed.TargetID); gErr == nil {
					nodeMap[srcNode.ID] = GraphNode{
						ID:       srcNode.ID,
						Type:     string(srcNode.Type),
						Label:    srcNode.Label,
						Sublabel: "Πηγή Διαρροής",
						Layer:    0,
					}
					graph.Edges = append(graph.Edges, GraphEdge{
						ID:     ed.ID,
						Source: srcNode.ID,
						Target: ed.SourceID,
						Label:  "LEAKED_FROM",
						Kind:   "attack",
					})
				}

			case model.RelAuthenticatesTo, model.RelAuthFailedOn:
				hostNode, viaSvcLabel := resolveParentHostForTarget(ctx, st, ed.TargetID)
				if hostNode != nil {
					testedHostIDs[hostNode.ID] = true
					acc := strProp(hostNode.Properties, "access_level", "NONE")
					nodeMap[hostNode.ID] = GraphNode{
						ID:       hostNode.ID,
						Type:     "HOST",
						Label:    hostNode.Label,
						Sublabel: viaSvcLabel,
						Badge:    acc,
						Layer:    3,
					}
					kind := "valid"
					edgeLbl := "VALID"
					if viaSvcLabel != "" {
						edgeLbl = "VALID (" + viaSvcLabel + ")"
					}
					if pwn, _ := ed.Properties["pwn3d"].(bool); pwn {
						edgeLbl += " [Pwn3d!]"
					}
					if ed.RelationType == model.RelAuthFailedOn {
						kind = "failed"
						edgeLbl = "FAILED"
						if viaSvcLabel != "" {
							edgeLbl = "FAILED (" + viaSvcLabel + ")"
						}
					}
					graph.Edges = append(graph.Edges, GraphEdge{
						ID:     ed.ID,
						Source: ed.SourceID,
						Target: hostNode.ID,
						Label:  edgeLbl,
						Kind:   kind,
					})
				}
			}
		}

		if primaryIdentID != "" && ed.SourceID == primaryIdentID {
			if ed.RelationType == model.RelHasAccess {
				if hNode, gErr := st.GetNodeByID(ctx, ed.TargetID); gErr == nil {
					testedHostIDs[hNode.ID] = true
					acc := strProp(hNode.Properties, "access_level", "NONE")
					nodeMap[hNode.ID] = GraphNode{
						ID:       hNode.ID,
						Type:     "HOST",
						Label:    hNode.Label,
						Badge:    acc,
						Layer:    3,
					}
					anchorSrc := primaryIdentID
					for sid := range secretIDs {
						anchorSrc = sid
						break
					}
					via := strProp(ed.Properties, "via", "shell")
					lvl := strProp(ed.Properties, "level", acc)
					graph.Edges = append(graph.Edges, GraphEdge{
						ID:     ed.ID,
						Source: anchorSrc,
						Target: hNode.ID,
						Label:  fmt.Sprintf("SHELL (%s / %s)", lvl, via),
						Kind:   "valid",
					})
				}
			}
		}
	}

	// 3. Δυναμικός Υπολογισμός UNTESTED Hosts (Γκρι Διακεκομμένες Ακμές!):
	// Εντοπίζουμε όλους τους hosts που έχουν ανοιχτές υπηρεσίες αυθεντικοποίησης (SSH, SMB, WinRM, RDP, MSSQL, FTP, LDAP)
	// όπου το συγκεκριμένο secret ΔΕΝ έχει δοκιμαστεί ακόμα (ούτε VALID ούτε FAILED)!
	if len(secretIDs) > 0 {
		var primarySecretID string
		for sid := range secretIDs {
			primarySecretID = sid
			break
		}

		uRows, uErr := st.DB().QueryContext(ctx, `
			SELECT h.id, h.label, h.properties_json,
			       GROUP_CONCAT(DISTINCT COALESCE(json_extract(svc.properties_json, '$.service'), '') || ':' || CAST(COALESCE(json_extract(svc.properties_json, '$.port'), 0) AS TEXT))
			FROM nodes h
			JOIN edges es ON es.source_id = h.id AND es.relation_type = 'EXPOSES'
			JOIN nodes svc ON svc.id = es.target_id AND svc.type = 'SERVICE'
			WHERE h.type = 'HOST'
			  AND COALESCE(json_extract(svc.properties_json, '$.exposure'), 'EXTERNAL') = 'EXTERNAL'
			  AND (
			      lower(COALESCE(json_extract(svc.properties_json, '$.service'), '')) IN ('ssh', 'smb', 'microsoft-ds', 'winrm', 'wsman', 'rdp', 'ms-wbt-server', 'mssql', 'ms-sql-s', 'ftp', 'ldap', 'ldaps')
			      OR CAST(COALESCE(json_extract(svc.properties_json, '$.port'), 0) AS INTEGER) IN (21, 22, 389, 445, 1433, 3389, 5985, 5986)
			  )
			GROUP BY h.id
			LIMIT 15
		`)
		if uErr == nil {
			for uRows.Next() {
				var hid, hlbl, hpropsRaw, svcList string
				if uRows.Scan(&hid, &hlbl, &hpropsRaw, &svcList) == nil {
					if testedHostIDs[hid] {
						continue
					}
					var hprops map[string]any
					_ = json.Unmarshal([]byte(hpropsRaw), &hprops)
					nodeMap[hid] = GraphNode{
						ID:       hid,
						Type:     "HOST",
						Label:    hlbl,
						Sublabel: svcList,
						Badge:    strProp(hprops, "access_level", "NONE"),
						Layer:    3,
					}
					graph.Edges = append(graph.Edges, GraphEdge{
						ID:     "untested_" + primarySecretID + "_" + hid,
						Source: primarySecretID,
						Target: hid,
						Label:  "UNTESTED (" + truncateStr(svcList, 24) + ")",
						Kind:   "untested",
					})
				}
			}
			uRows.Close()
		}
	}

	graph.Nodes = sortedMapValues(nodeMap)
	return graph, nil
}

func resolveParentHostForTarget(ctx context.Context, st *store.Store, targetID string) (*store.StoredNode, string) {
	n, err := st.GetNodeByID(ctx, targetID)
	if err != nil || n == nil {
		return nil, ""
	}
	if n.Type == model.NodeHost {
		return n, ""
	}
	if n.Type == model.NodeService {
		port, _ := n.Properties["port"].(float64)
		svc, _ := n.Properties["service"].(string)
		svcShort := fmt.Sprintf("%s:%d", defaultStr(svc, "tcp"), int(port))
		var parentHostID string
		if st.DB().QueryRowContext(ctx, `
			SELECT source_id FROM edges WHERE target_id = ? AND relation_type = 'EXPOSES' LIMIT 1
		`, n.ID).Scan(&parentHostID) == nil && parentHostID != "" {
			if hNode, hErr := st.GetNodeByID(ctx, parentHostID); hErr == nil {
				return hNode, svcShort
			}
		}
	}
	return nil, ""
}

// BuildAttackPathLens κατασκευάζει την Όψη 3: Καθαρή Αλυσίδα Επίθεσης (Attack Path / Kill-Chain)
// έτοιμη για εξαγωγή PNG μέσα στο evidence/ και ενσωμάτωση στο τελικό Report!
func BuildAttackPathLens(ctx context.Context, st *store.Store, optionalHostID string) (LensGraph, error) {
	graph := LensGraph{
		Lens:        "attack-path",
		Title:       "Αλυσίδα Επίθεσης (Attack Path & Compromise Chain)",
		Description: "Απεικονίζει μόνο τα επιβεβαιωμένα/κρίσιμα βήματα από το αρχικό εύρημα ή credential μέχρι το τελικό Shell / PrivEsc.",
		Nodes:       []GraphNode{},
		Edges:       []GraphEdge{},
	}

	nodeMap := make(map[string]GraphNode)
	addedEdge := make(map[string]bool)
	addEd := func(e GraphEdge) {
		if addedEdge[e.ID] {
			return
		}
		addedEdge[e.ID] = true
		graph.Edges = append(graph.Edges, e)
	}

	// 1. Επιλογή κόμβων HOST (είτε ο ζητούμενος, είτε όλοι οι hosts που έχουν ευρήματα/πρόσβαση).
	hosts, err := st.ListNodesByType(ctx, model.NodeHost)
	if err != nil {
		return graph, err
	}
	for _, h := range hosts {
		if optionalHostID != "" && h.ID != optionalHostID && h.Label != optionalHostID {
			continue
		}
		acc := strProp(h.Properties, "access_level", "NONE")
		nodeMap[h.ID] = GraphNode{
			ID:       h.ID,
			Type:     "HOST",
			Label:    h.Label,
			Sublabel: truncateStr(strProp(h.Properties, "os", ""), 26),
			Badge:    acc,
			Layer:    2,
		}
		// Αν έχουμε αποκτήσει πρόσβαση (USER / ADMIN / SYSTEM), προσθέτουμε τελικό κόμβο Στόχου στο Layer 4!
		if acc != "" && acc != "NONE" {
			goalID := "goal_" + h.ID
			nodeMap[goalID] = GraphNode{
				ID:       goalID,
				Type:     "GOAL",
				Label:    acc,
				Sublabel: "Compromised " + h.Label,
				Badge:    "COMPROMISED",
				Severity: "critical",
				Layer:    4,
			}
			addEd(GraphEdge{
				ID:     "ed_goal_" + h.ID,
				Source: h.ID,
				Target: goalID,
				Label:  "ACHIEVED_ACCESS",
				Kind:   "valid",
			})
		}
	}

	// 2. Προσθήκη υψηλής αξίας Ευρημάτων (VERIFIED ή CRITICAL/HIGH) και Artifacts (π.χ. LinPEAS).
	findings, err := st.ListFindings(ctx)
	if err == nil {
		for _, f := range findings {
			if f.Status == "FALSE_POSITIVE" || f.Status == "OUT_OF_SCOPE" {
				continue
			}
			sevLower := strings.ToLower(f.Severity)
			if f.Status != "VERIFIED" && sevLower != "critical" && sevLower != "high" && f.Category != "PRIVESC" && f.Category != "AD_ABUSE" {
				continue
			}
			hostID := findHostIDForFinding(ctx, st, f.EdgeID)
			if hostID == "" {
				continue
			}
			if _, ok := nodeMap[hostID]; !ok {
				continue
			}

			layer := 1
			if strings.EqualFold(f.Category, "PRIVESC") || strings.EqualFold(f.Category, "AD_ABUSE") {
				layer = 3
			}
			nodeMap[f.FindingID] = GraphNode{
				ID:       f.FindingID,
				Type:     "FINDING",
				Label:    truncateStr(f.Title, 38),
				Sublabel: f.TargetLabel,
				Badge:    strings.ToUpper(f.Category),
				Severity: sevLower,
				Layer:    layer,
			}

			if layer == 1 {
				// Αρχικό vector -> οδηγεί στον Host!
				addEd(GraphEdge{
					ID:     f.EdgeID,
					Source: f.FindingID,
					Target: hostID,
					Label:  strings.ToUpper(f.Severity) + " (" + f.Status + ")",
					Kind:   "attack",
				})
			} else {
				// Post-exploitation / PrivEsc πάνω στον Host -> οδηγεί προς το τελικό Goal αν υπάρχει!
				addEd(GraphEdge{
					ID:     f.EdgeID,
					Source: hostID,
					Target: f.FindingID,
					Label:  f.Category,
					Kind:   "attack",
				})
				goalID := "goal_" + hostID
				if _, hasGoal := nodeMap[goalID]; hasGoal {
					addEd(GraphEdge{
						ID:     "ed_privesc_goal_" + f.FindingID,
						Source: f.FindingID,
						Target: goalID,
						Label:  "ESCALATES_TO",
						Kind:   "valid",
					})
				}
			}
		}
	}

	// 3. Προσθήκη έγκυρων Credentials / Secrets που οδήγησαν στους Hosts (Layer 1 -> Layer 2).
	allEdges, _ := st.ListEdges(ctx)
	for _, ed := range allEdges {
		if ed.RelationType == model.RelAuthenticatesTo && ed.Status != model.StatusFalsePositive {
			hNode, svcShort := resolveParentHostForTarget(ctx, st, ed.TargetID)
			if hNode == nil {
				continue
			}
			if _, ok := nodeMap[hNode.ID]; !ok {
				continue
			}
			if secNode, gErr := st.GetNodeByID(ctx, ed.SourceID); gErr == nil {
				badge := strProp(secNode.Properties, "secret_type", "cred")
				if cracked, _ := secNode.Properties["cracked"].(bool); cracked {
					badge = "CRACKED"
				}
				nodeMap[secNode.ID] = GraphNode{
					ID:       secNode.ID,
					Type:     string(secNode.Type),
					Label:    secNode.Label,
					Badge:    strings.ToUpper(badge),
					Layer:    1,
				}
				lbl := "AUTHENTICATES_TO"
				if svcShort != "" {
					lbl = "AUTH (" + svcShort + ")"
				}
				addEd(GraphEdge{
					ID:     ed.ID,
					Source: secNode.ID,
					Target: hNode.ID,
					Label:  lbl,
					Kind:   "valid",
				})

				// Έλεγχος αν αυτό το secret διέρρευσε από κάποιο Artifact/Endpoint (Layer 0 -> Layer 1).
				for _, leakEd := range allEdges {
					if leakEd.SourceID == secNode.ID && leakEd.RelationType == model.RelLeakedFrom {
						if leakSrc, lErr := st.GetNodeByID(ctx, leakEd.TargetID); lErr == nil {
							nodeMap[leakSrc.ID] = GraphNode{
								ID:    leakSrc.ID,
								Type:  string(leakSrc.Type),
								Label: leakSrc.Label,
								Badge: "LEAK_SOURCE",
								Layer: 0,
							}
							addEd(GraphEdge{
								ID:     leakEd.ID,
								Source: leakSrc.ID,
								Target: secNode.ID,
								Label:  "LEAKED_SECRET",
								Kind:   "attack",
							})
						}
					}
				}
			}
		}
	}

	graph.Nodes = sortedMapValues(nodeMap)
	return graph, nil
}

func findHostIDForFinding(ctx context.Context, st *store.Store, findingEdgeID string) string {
	var srcID, srcType string
	err := st.DB().QueryRowContext(ctx, `
		SELECT n.id, n.type FROM edges e JOIN nodes n ON n.id = e.source_id WHERE e.id = ?
	`, findingEdgeID).Scan(&srcID, &srcType)
	if err != nil {
		return ""
	}
	switch srcType {
	case "HOST":
		return srcID
	case "VHOST":
		var hid string
		_ = st.DB().QueryRowContext(ctx, `SELECT target_id FROM edges WHERE source_id = ? AND relation_type = 'RESOLVES_TO' LIMIT 1`, srcID).Scan(&hid)
		if hid != "" {
			return hid
		}
		// Fallback στον πρώτο διαθέσιμο host αν το VHost (π.χ. Certipy CA) δεν είχε ξεχωριστή εγγραφή IP.
		_ = st.DB().QueryRowContext(ctx, `SELECT id FROM nodes WHERE type = 'HOST' LIMIT 1`).Scan(&hid)
		return hid
	case "SERVICE":
		var hid string
		_ = st.DB().QueryRowContext(ctx, `SELECT source_id FROM edges WHERE target_id = ? AND relation_type = 'EXPOSES' LIMIT 1`, srcID).Scan(&hid)
		return hid
	case "ENDPOINT":
		var svcID, hid string
		_ = st.DB().QueryRowContext(ctx, `SELECT source_id FROM edges WHERE target_id = ? AND relation_type = 'HAS_ENDPOINT' LIMIT 1`, srcID).Scan(&svcID)
		if svcID != "" {
			_ = st.DB().QueryRowContext(ctx, `SELECT source_id FROM edges WHERE target_id = ? AND relation_type = 'EXPOSES' LIMIT 1`, svcID).Scan(&hid)
		}
		return hid
	}
	return ""
}

// BuildHostFocusLens κατασκευάζει την Όψη 4: Εστίαση σε συγκεκριμένο HOST (10–25 κόμβοι υψηλής σημασίας).
// Οι θορυβώδεις λεπτομέρειες (όλα τα ports, banners, endpoints) εμφανίζονται στο δεξί Side-Panel!
func BuildHostFocusLens(ctx context.Context, st *store.Store, targetRef string) (LensGraph, error) {
	graph := LensGraph{
		Lens:        "host-focus",
		Title:       "Εστίαση Συστήματος (Host Context Subgraph)",
		Description: "Δείχνει VHosts, Subnets, Credentials, Artifacts και Findings του Host. Κάνε κλικ στον Host για όλα τα Ports & Endpoints στο Side-Panel.",
		Nodes:       []GraphNode{},
		Edges:       []GraphEdge{},
	}

	var hostNode *store.StoredNode
	var err error
	trimmed := strings.TrimSpace(targetRef)
	if trimmed == "" {
		var firstID string
		if st.DB().QueryRowContext(ctx, `SELECT id FROM nodes WHERE type = 'HOST' ORDER BY first_seen ASC LIMIT 1`).Scan(&firstID) == nil && firstID != "" {
			hostNode, err = st.GetNodeByID(ctx, firstID)
		}
	} else {
		hostNode, err = st.GetNodeByID(ctx, trimmed)
		if err != nil {
			hostNode, err = st.GetNodeByCanonicalKey(ctx, "host:"+trimmed)
		}
	}
	if err != nil || hostNode == nil {
		return graph, fmt.Errorf("δεν βρέθηκε ο κόμβος %q", targetRef)
	}
	if hostNode.Type != model.NodeHost {
		// Αν δόθηκε VHost ή Subnet, επιστρέφουμε γενική τοπολογία ή γύρω κόμβους.
		return BuildTopologyLens(ctx, st)
	}

	graph.FocusNodeID = hostNode.ID
	graph.Title = "Εστίαση Συστήματος: " + hostNode.Label

	nodeMap := make(map[string]GraphNode)
	nodeMap[hostNode.ID] = GraphNode{
		ID:       hostNode.ID,
		Type:     "HOST",
		Label:    hostNode.Label,
		Sublabel: strProp(hostNode.Properties, "os", ""),
		Badge:    strProp(hostNode.Properties, "access_level", "NONE"),
		Layer:    1,
	}

	// 1. VHosts & Subnets (Layer 0)
	allEdges, _ := st.ListEdges(ctx)
	svcIDs := make(map[string]string) // svcID -> shortLabel
	for _, ed := range allEdges {
		if ed.TargetID == hostNode.ID && ed.RelationType == model.RelResolvesTo {
			if vh, gErr := st.GetNodeByID(ctx, ed.SourceID); gErr == nil {
				nodeMap[vh.ID] = GraphNode{ID: vh.ID, Type: "VHOST", Label: vh.Label, Layer: 0}
				graph.Edges = append(graph.Edges, GraphEdge{ID: ed.ID, Source: vh.ID, Target: hostNode.ID, Label: "RESOLVES_TO", Kind: "normal"})
			}
		}
		if ed.SourceID == hostNode.ID && ed.RelationType == model.RelInSubnet {
			if sub, gErr := st.GetNodeByID(ctx, ed.TargetID); gErr == nil {
				nodeMap[sub.ID] = GraphNode{ID: sub.ID, Type: "SUBNET", Label: sub.Label, Badge: "SUBNET", Layer: 0}
				graph.Edges = append(graph.Edges, GraphEdge{ID: ed.ID, Source: sub.ID, Target: hostNode.ID, Label: "IN_SUBNET", Kind: "pivot"})
			}
		}
		if ed.SourceID == hostNode.ID && ed.RelationType == model.RelExposes {
			if svc, gErr := st.GetNodeByID(ctx, ed.TargetID); gErr == nil {
				p, _ := svc.Properties["port"].(float64)
				sName := strProp(svc.Properties, "service", "tcp")
				svcIDs[svc.ID] = fmt.Sprintf("%s:%d", sName, int(p))
			}
		}
		if ed.SourceID == hostNode.ID && ed.RelationType == model.RelHasArtifact {
			if art, gErr := st.GetNodeByID(ctx, ed.TargetID); gErr == nil {
				nodeMap[art.ID] = GraphNode{
					ID:    art.ID,
					Type:  "ARTIFACT",
					Label: art.Label,
					Badge: strings.ToUpper(strProp(art.Properties, "artifact_kind", "LOOT")),
					Layer: 2,
				}
				graph.Edges = append(graph.Edges, GraphEdge{ID: ed.ID, Source: hostNode.ID, Target: art.ID, Label: "HAS_ARTIFACT", Kind: "normal"})
			}
		}
	}

	// 2. Credentials που συνδέονται στον Host ή στις υπηρεσίες του (Layer 0)
	for _, ed := range allEdges {
		_, isSvc := svcIDs[ed.TargetID]
		if ed.TargetID != hostNode.ID && !isSvc {
			continue
		}
		if ed.RelationType == model.RelAuthenticatesTo || ed.RelationType == model.RelAuthFailedOn {
			if sec, gErr := st.GetNodeByID(ctx, ed.SourceID); gErr == nil {
				nodeMap[sec.ID] = GraphNode{
					ID:    sec.ID,
					Type:  string(sec.Type),
					Label: sec.Label,
					Badge: strings.ToUpper(strProp(sec.Properties, "secret_type", "SECRET")),
					Layer: 0,
				}
				kind := "valid"
				lbl := "VALID"
				if ed.RelationType == model.RelAuthFailedOn {
					kind = "failed"
					lbl = "FAILED"
				}
				if svcLbl, ok := svcIDs[ed.TargetID]; ok {
					lbl += " (" + svcLbl + ")"
				}
				graph.Edges = append(graph.Edges, GraphEdge{ID: ed.ID, Source: sec.ID, Target: hostNode.ID, Label: lbl, Kind: kind})
			}
		}
	}

	// 3. Findings του Host (Layer 2, έως 12)
	findings, _ := st.ListFindings(ctx)
	fCount := 0
	for _, f := range findings {
		if f.Status == "FALSE_POSITIVE" || f.Status == "OUT_OF_SCOPE" {
			continue
		}
		if findHostIDForFinding(ctx, st, f.EdgeID) != hostNode.ID {
			continue
		}
		fCount++
		if fCount > 12 {
			break
		}
		nodeMap[f.FindingID] = GraphNode{
			ID:       f.FindingID,
			Type:     "FINDING",
			Label:    truncateStr(f.Title, 36),
			Sublabel: f.TargetLabel,
			Badge:    strings.ToUpper(f.Category),
			Severity: strings.ToLower(f.Severity),
			Layer:    2,
		}
		graph.Edges = append(graph.Edges, GraphEdge{
			ID:     f.EdgeID,
			Source: hostNode.ID,
			Target: f.FindingID,
			Label:  strings.ToUpper(f.Severity) + " • " + f.Status,
			Kind:   "attack",
		})
	}

	graph.Nodes = sortedMapValues(nodeMap)
	return graph, nil
}

// GetNodeInspectorDetail φορτώνει όλες τις λεπτομέρειες ενός κόμβου για το δεξί Side-Panel
// (με OpSec Secret Redaction εξ ορισμού).
func GetNodeInspectorDetail(ctx context.Context, st *store.Store, nodeID string, includeRawSecrets bool) (*NodeDetail, error) {
	if strings.HasPrefix(nodeID, "goal_") {
		nodeID = strings.TrimPrefix(nodeID, "goal_")
	}
	n, err := st.GetNodeByID(ctx, nodeID)
	if err != nil {
		return nil, err
	}

	propsCopy := make(map[string]any, len(n.Properties))
	for k, v := range n.Properties {
		propsCopy[k] = v
	}
	if !includeRawSecrets && (n.Type == model.NodeSecret || n.Type == model.NodeCredential) {
		if _, ok := propsCopy["secret_value"]; ok {
			propsCopy["secret_value"] = fmt.Sprintf("[REDACTED:%s]", n.ID)
		}
		if _, ok := propsCopy["cleartext_value"]; ok {
			propsCopy["cleartext_value"] = fmt.Sprintf("[REDACTED:%s]", n.ID)
		}
	}

	detail := &NodeDetail{
		ID:           n.ID,
		Type:         string(n.Type),
		CanonicalKey: n.CanonicalKey,
		Label:        n.Label,
		Properties:   propsCopy,
		FirstSeen:    n.FirstSeen,
		LastSeen:     n.LastSeen,
	}

	ev, _ := st.GetEvidenceByIDOrRef(ctx, n.ID)
	detail.Evidence = ev

	// Φόρτωση άμεσων σχέσεων (ακμών) του κόμβου (εξαιρώντας τα μαζικά EXPOSES/HAS_ENDPOINT που δείχνονται ξεχωριστά στον HOST).
	relRows, rErr := st.DB().QueryContext(ctx, `
		SELECT
			CASE WHEN e.source_id = ? THEN '->' ELSE '<-' END AS dir,
			e.relation_type,
			peer.id,
			peer.type,
			peer.label,
			e.status
		FROM edges e
		JOIN nodes peer ON peer.id = (CASE WHEN e.source_id = ? THEN e.target_id ELSE e.source_id END)
		WHERE (e.source_id = ? OR e.target_id = ?)
		  AND NOT (? = 'HOST' AND e.relation_type = 'EXPOSES')
		LIMIT 25
	`, n.ID, n.ID, n.ID, n.ID, string(n.Type))
	if rErr == nil {
		for relRows.Next() {
			var ri RelationItem
			if relRows.Scan(&ri.Direction, &ri.Relation, &ri.PeerID, &ri.PeerType, &ri.PeerLabel, &ri.Status) == nil {
				detail.Relations = append(detail.Relations, ri)
			}
		}
		relRows.Close()
	}

	if n.Type == model.NodeHost {
		// 1. Φόρτωση όλων των Services (EXTERNAL & LOCAL_ONLY) του Host.
		sRows, sErr := st.DB().QueryContext(ctx, `
			SELECT svc.id, svc.properties_json
			FROM edges e
			JOIN nodes svc ON svc.id = e.target_id AND svc.type = 'SERVICE'
			WHERE e.source_id = ? AND e.relation_type = 'EXPOSES'
		`, n.ID)
		var svcIDList []string
		if sErr == nil {
			for sRows.Next() {
				var sid, rawP string
				if sRows.Scan(&sid, &rawP) == nil {
					svcIDList = append(svcIDList, sid)
					var p map[string]any
					_ = json.Unmarshal([]byte(rawP), &p)
					portNum, _ := p["port"].(float64)
					detail.Services = append(detail.Services, ServiceItem{
						ID:       sid,
						Port:     int(portNum),
						Proto:    strProp(p, "proto", "tcp"),
						Service:  strProp(p, "service", ""),
						Product:  strProp(p, "product", ""),
						Version:  strProp(p, "version", ""),
						Exposure: strProp(p, "exposure", "EXTERNAL"),
					})
				}
			}
			sRows.Close()
		}
		sort.Slice(detail.Services, func(i, j int) bool {
			return detail.Services[i].Port < detail.Services[j].Port
		})

		// 2. Φόρτωση έως 25 σημαντικών Endpoints / SMB Shares του Host.
		for _, sid := range svcIDList {
			epRows, epErr := st.DB().QueryContext(ctx, `
				SELECT ep.id, ep.label, ep.properties_json
				FROM edges e
				JOIN nodes ep ON ep.id = e.target_id AND ep.type = 'ENDPOINT'
				WHERE e.source_id = ? AND e.relation_type = 'HAS_ENDPOINT'
				LIMIT 25
			`, sid)
			if epErr == nil {
				for epRows.Next() {
					if len(detail.Endpoints) >= 25 {
						break
					}
					var epid, eplbl, epRaw string
					if epRows.Scan(&epid, &eplbl, &epRaw) == nil {
						var p map[string]any
						_ = json.Unmarshal([]byte(epRaw), &p)
						code, _ := p["status_code"].(float64)
						detail.Endpoints = append(detail.Endpoints, EndpointItem{
							ID:         epid,
							Label:      eplbl,
							StatusCode: int(code),
							Perms:      strProp(p, "permissions", ""),
						})
					}
				}
				epRows.Close()
			}
		}

		// 3. Φόρτωση Findings & Artifacts του Host.
		allF, _ := st.ListFindings(ctx)
		for _, f := range allF {
			if findHostIDForFinding(ctx, st, f.EdgeID) == n.ID {
				detail.Findings = append(detail.Findings, f)
			}
		}

		artRows, aErr := st.DB().QueryContext(ctx, `
			SELECT a.id, a.label, a.properties_json
			FROM edges e
			JOIN nodes a ON a.id = e.target_id AND a.type = 'ARTIFACT'
			WHERE e.source_id = ? AND e.relation_type = 'HAS_ARTIFACT'
		`, n.ID)
		if aErr == nil {
			for artRows.Next() {
				var aid, albl, aRaw string
				if artRows.Scan(&aid, &albl, &aRaw) == nil {
					var p map[string]any
					_ = json.Unmarshal([]byte(aRaw), &p)
					detail.Artifacts = append(detail.Artifacts, ArtifactItem{
						ID:       aid,
						Label:    albl,
						Kind:     strProp(p, "artifact_kind", "loot"),
						SHA256:   strProp(p, "sha256", ""),
						FilePath: strProp(p, "raw_file_path", ""),
					})
				}
			}
			artRows.Close()
		}
	}

	return detail, nil
}

func sortedMapValues(m map[string]GraphNode) []GraphNode {
	out := make([]GraphNode, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Layer != out[j].Layer {
			return out[i].Layer < out[j].Layer
		}
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		return out[i].Label < out[j].Label
	})
	return out
}

func strProp(m map[string]any, key, fallback string) string {
	if m == nil {
		return fallback
	}
	if s, ok := m[key].(string); ok && strings.TrimSpace(s) != "" {
		return strings.TrimSpace(s)
	}
	return fallback
}

func defaultStr(s, fb string) string {
	if strings.TrimSpace(s) == "" {
		return fb
	}
	return s
}

func truncateStr(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-1] + "…"
}
