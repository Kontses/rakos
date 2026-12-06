package ui

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/Kontses/rakos/internal/engine"
	"github.com/Kontses/rakos/internal/model"
	"github.com/Kontses/rakos/internal/store"
)

// GraphNode represents a node on the visual canvas (10–35 nodes, zero clutter).
type GraphNode struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Label    string `json:"label"`
	Sublabel string `json:"sublabel,omitempty"`
	Badge    string `json:"badge,omitempty"`
	Severity string `json:"severity,omitempty"`
	Layer    int    `json:"layer"`
}

// GraphEdge represents a visual edge with semantic styling (valid, failed, untested, pivot, attack, normal).
type GraphEdge struct {
	ID     string `json:"id"`
	Source string `json:"source"`
	Target string `json:"target"`
	Label  string `json:"label"`
	Kind   string `json:"kind"` // valid (green), failed (red), untested (gray dashed), pivot, attack, normal
	Status string `json:"status,omitempty"`
}

// LensGraph is the response payload of each visual Lens.
type LensGraph struct {
	Lens        string      `json:"lens"`
	Title       string      `json:"title"`
	Description string      `json:"description"`
	FocusNodeID string      `json:"focus_node_id,omitempty"`
	Nodes       []GraphNode `json:"nodes"`
	Edges       []GraphEdge `json:"edges"`
}

// SearchItem is a single result in the Instant Search / Autocomplete bar.
type SearchItem struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Label    string `json:"label"`
	Subtitle string `json:"subtitle,omitempty"`
}

// NodeDetail holds all details displayed in the right Side-Panel (ports, endpoints, findings, route, evidence).
type NodeDetail struct {
	ID            string              `json:"id"`
	Type          string              `json:"type"`
	CanonicalKey  string              `json:"canonical_key"`
	Label         string              `json:"label"`
	Properties    map[string]any      `json:"properties"`
	FindingStatus string              `json:"finding_status,omitempty"`
	FindingEdgeID string              `json:"finding_edge_id,omitempty"`
	Route         *engine.RoutePlan   `json:"route,omitempty"`
	FirstSeen     string              `json:"first_seen"`
	LastSeen      string              `json:"last_seen"`
	Services      []ServiceItem       `json:"services,omitempty"`
	Endpoints     []EndpointItem      `json:"endpoints,omitempty"`
	Findings      []store.FindingRow  `json:"findings,omitempty"`
	Artifacts     []ArtifactItem      `json:"artifacts,omitempty"`
	Relations     []RelationItem      `json:"relations,omitempty"`
	Evidence      []store.EvidenceRow `json:"evidence,omitempty"`
}

// RelationItem summarizes an incoming or outgoing edge of a node in the Side-Panel.
type RelationItem struct {
	Direction string `json:"direction"` // "->" or "<-"
	Relation  string `json:"relation"`
	PeerID    string `json:"peer_id"`
	PeerType  string `json:"peer_type"`
	PeerLabel string `json:"peer_label"`
	Status    string `json:"status"`
}

// ServiceItem summarizes a service in a HOST's Side-Panel.
type ServiceItem struct {
	ID       string `json:"id"`
	Port     int    `json:"port"`
	Proto    string `json:"proto"`
	Service  string `json:"service"`
	Product  string `json:"product,omitempty"`
	Version  string `json:"version,omitempty"`
	Exposure string `json:"exposure"`
}

// EndpointItem summarizes a web endpoint or SMB share in the Side-Panel.
type EndpointItem struct {
	ID         string `json:"id"`
	Label      string `json:"label"`
	StatusCode int    `json:"status_code,omitempty"`
	Perms      string `json:"permissions,omitempty"`
}

// ArtifactItem summarizes a linked loot/flag/linpeas file in the Side-Panel.
type ArtifactItem struct {
	ID       string `json:"id"`
	Label    string `json:"label"`
	Kind     string `json:"kind"`
	SHA256   string `json:"sha256"`
	FilePath string `json:"file_path"`
}

// SearchNodes executes sub-5ms instant search across high-value nodes (excluding noisy endpoints/ports).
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

// BuildTopologyLens builds Lens 1: Network Topology & Pivoting Routes.
func BuildTopologyLens(ctx context.Context, st *store.Store) (LensGraph, error) {
	graph := LensGraph{
		Lens:        "topology",
		Title:       "Network Topology & Pivoting Routes",
		Description: "Displays dual-homed gateways, tunnels (Ligolo/Chisel/SOCKS), internal subnets, hosts, and VHosts without port clutter.",
		Nodes:       []GraphNode{},
		Edges:       []GraphEdge{},
	}

	nodeMap := make(map[string]GraphNode)
	subnetGateway := make(map[string]string) // subnetID -> gatewayHostID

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

	// 3. Φόρτωση VHOST κόμβων (έως 15 για καθαρό καμβά).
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

	allEdges, err := st.ListEdges(ctx)
	if err != nil {
		return graph, err
	}

	// Πέρασμα 1: REACHABLE_VIA (Gateway HOST -> SUBNET) ώστε να ξέρουμε ποιος gateway ανοίγει ποιο subnet.
	dagAdj := make(map[string][]string)
	inDegree := make(map[string]int)
	for _, ed := range allEdges {
		if ed.RelationType != model.RelReachableVia {
			continue
		}
		subNode, okSub := nodeMap[ed.SourceID]
		gwNode, okGW := nodeMap[ed.TargetID]
		if okSub && okGW {
			subnetGateway[subNode.ID] = gwNode.ID
			lbl := buildPivotEdgeLabel(ed.Properties)
			graph.Edges = append(graph.Edges, GraphEdge{
				ID:     ed.ID,
				Source: gwNode.ID,
				Target: subNode.ID,
				Label:  lbl,
				Kind:   "pivot",
				Status: string(ed.Status),
			})
			dagAdj[gwNode.ID] = append(dagAdj[gwNode.ID], subNode.ID)
			inDegree[subNode.ID]++
		}
	}

	// Πέρασμα 2: IN_SUBNET (SUBNET -> Internal HOST, συμπεριλαμβανομένων downstream dual-homed gateways!) & RESOLVES_TO.
	vhostTargets := make(map[string]string)
	for _, ed := range allEdges {
		switch ed.RelationType {
		case model.RelInSubnet:
			hostNode, okH := nodeMap[ed.SourceID]
			subNode, okS := nodeMap[ed.TargetID]
			// Αποφεύγουμε μόνο τον άμεσο κύκλο όπου ο ίδιος ο gateway του subnet ανήκει και στο ίδιο το subnet που ανοίγει
			if okH && okS && subnetGateway[subNode.ID] != hostNode.ID {
				graph.Edges = append(graph.Edges, GraphEdge{
					ID:     ed.ID,
					Source: subNode.ID,
					Target: hostNode.ID,
					Label:  "IN_SUBNET",
					Kind:   "normal",
				})
				dagAdj[subNode.ID] = append(dagAdj[subNode.ID], hostNode.ID)
				inDegree[hostNode.ID]++
			}

		case model.RelResolvesTo:
			if _, okVH := nodeMap[ed.SourceID]; okVH {
				if _, okH := nodeMap[ed.TargetID]; okH {
					vhostTargets[ed.SourceID] = ed.TargetID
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

	// Πέρασμα 3: Δυναμικός υπολογισμός Multi-Hop Layer (BFS / Longest-Path με όριο βάθους για αποφυγή κύκλων)
	// ώστε αλυσίδες Host1 -> Subnet1 -> Host2 -> Subnet2 -> Host3(DC) να ξεδιπλώνονται σε Layers 1..N!
	layerByID := make(map[string]int, len(nodeMap))
	for id, n := range nodeMap {
		switch n.Type {
		case "VHOST":
			layerByID[id] = 0
		case "HOST":
			layerByID[id] = 1
		case "SUBNET":
			layerByID[id] = 2
		}
	}

	maxIter := len(nodeMap) + 2
	if maxIter > 16 {
		maxIter = 16
	}
	for iter := 0; iter < maxIter; iter++ {
		changed := false
		for srcID, targets := range dagAdj {
			srcLayer := layerByID[srcID]
			if srcLayer >= 14 {
				continue
			}
			for _, dstID := range targets {
				if layerByID[dstID] < srcLayer+1 {
					layerByID[dstID] = srcLayer + 1
					changed = true
				}
			}
		}
		if !changed {
			break
		}
	}

	// Τοποθέτηση κάθε VHOST ακριβώς μία στήλη αριστερά από τον HOST στον οποίο κάνει resolve
	for vhID, hostID := range vhostTargets {
		if hLayer, ok := layerByID[hostID]; ok && hLayer > 0 {
			layerByID[vhID] = hLayer - 1
		}
	}

	for id, n := range nodeMap {
		if l, ok := layerByID[id]; ok {
			n.Layer = l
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

// BuildBlastRadiusLens builds Lens 2: Credential / Identity Blast Radius
// with Green (VALID), Red (FAILED), and dynamic Gray Dashed (UNTESTED) edges.
func BuildBlastRadiusLens(ctx context.Context, st *store.Store, targetID string) (LensGraph, error) {
	graph := LensGraph{
		Lens:        "blast-radius",
		Title:       "Credential Blast Radius",
		Description: "Green = Verified access • Red = Failed auth • Gray Dashed = Open auth service not yet tested.",
		Nodes:       []GraphNode{},
		Edges:       []GraphEdge{},
	}

	// If no ID was given, automatically select the first available IDENTITY, SECRET, or CREDENTIAL.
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
		// Fall back to canonical_key or username search.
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
			return graph, fmt.Errorf("no identity or secret found for %q", targetID)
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
		// Find all SECRET nodes belonging to this identity (BELONGS_TO).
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
		// If linked to an IDENTITY, add it to Layer 1.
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

	// 2. Inspect all edges of secrets & identity (LEAKED_FROM, AUTHENTICATES_TO, AUTH_FAILED_ON, HAS_ACCESS, CAN_ACCESS_RESOURCE).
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
						Sublabel: "Leak Source",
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
						ID:    hNode.ID,
						Type:  "HOST",
						Label: hNode.Label,
						Badge: acc,
						Layer: 3,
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

	// 3. Dynamically compute UNTESTED hosts (Gray Dashed Edges):
	// Identify all hosts exposing authentication services (SSH, SMB, WinRM, RDP, MSSQL, FTP, LDAP)
	// where this secret has NOT been tested yet (neither VALID nor FAILED).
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

// BuildAttackPathLens builds Lens 3: Clean Attack Path / Kill-Chain
// ready for PNG export into evidence/ and inclusion in the final report.
func BuildAttackPathLens(ctx context.Context, st *store.Store, optionalHostID string) (LensGraph, error) {
	graph := LensGraph{
		Lens:        "attack-path",
		Title:       "Attack Path & Compromise Chain",
		Description: "Visualizes only verified/critical steps from initial finding or credential to final Shell / PrivEsc.",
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

	// 1. Select HOST nodes (either the requested one or all hosts with findings/access).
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
		// If access has been achieved (USER / ADMIN / SYSTEM), add a terminal Goal node at Layer 4.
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

	// 2. Add high-value Findings (VERIFIED or CRITICAL/HIGH) and Artifacts (e.g., LinPEAS).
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
				// Initial vector -> leads into the Host.
				addEd(GraphEdge{
					ID:     f.EdgeID,
					Source: f.FindingID,
					Target: hostID,
					Label:  strings.ToUpper(f.Severity) + " (" + f.Status + ")",
					Kind:   "attack",
				})
			} else {
				// Post-exploitation / PrivEsc on the Host -> leads to the terminal Goal if present.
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

	// 3. Add valid Credentials / Secrets leading into Hosts (Layer 1 -> Layer 2).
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
					ID:    secNode.ID,
					Type:  string(secNode.Type),
					Label: secNode.Label,
					Badge: strings.ToUpper(badge),
					Layer: 1,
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

				// Check if this secret was leaked from an Artifact/Endpoint (Layer 0 -> Layer 1).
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
		// Fall back to the first available host if the VHost (e.g., Certipy CA) has no separate IP record.
		_ = st.DB().QueryRowContext(ctx, `SELECT id FROM nodes WHERE type = 'HOST' LIMIT 1`).Scan(&hid)
		return hid
	case "SERVICE":
		return resolveHostFromServiceID(ctx, st, srcID)
	case "ENDPOINT":
		var svcID string
		_ = st.DB().QueryRowContext(ctx, `SELECT source_id FROM edges WHERE target_id = ? AND relation_type = 'HAS_ENDPOINT' LIMIT 1`, srcID).Scan(&svcID)
		if svcID != "" {
			return resolveHostFromServiceID(ctx, st, svcID)
		}
		return ""
	}
	return ""
}

func resolveHostFromServiceID(ctx context.Context, st *store.Store, svcID string) string {
	var hid string
	_ = st.DB().QueryRowContext(ctx, `SELECT source_id FROM edges WHERE target_id = ? AND relation_type = 'EXPOSES' LIMIT 1`, svcID).Scan(&hid)
	if hid != "" {
		return hid
	}
	// Αν η υπηρεσία δημιουργήθηκε πάνω σε VHOST (π.χ. s3.thetoppers.htb), ακολουθούμε SERVES_VHOST -> VHOST -> RESOLVES_TO -> HOST
	_ = st.DB().QueryRowContext(ctx, `
		SELECT er.target_id
		FROM edges es
		JOIN edges er ON er.source_id = es.target_id AND er.relation_type = 'RESOLVES_TO'
		WHERE es.source_id = ? AND es.relation_type = 'SERVES_VHOST'
		LIMIT 1
	`, svcID).Scan(&hid)
	return hid
}

// BuildHostFocusLens builds Lens 4: Single-HOST Focus (10–25 high-signal nodes).
// Noisy details (all ports, banners, endpoints) are shown in the right Side-Panel.
func BuildHostFocusLens(ctx context.Context, st *store.Store, targetRef string) (LensGraph, error) {
	graph := LensGraph{
		Lens:        "host-focus",
		Title:       "Host Context Subgraph",
		Description: "Shows VHosts, Subnets, Credentials, Artifacts, and Findings for this Host. Click the Host to inspect all Ports & Endpoints in the Side-Panel.",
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
		return graph, fmt.Errorf("node %q not found", targetRef)
	}
	if hostNode.Type != model.NodeHost {
		// If a VHost or Subnet was given, fall back to the general topology view.
		return BuildTopologyLens(ctx, st)
	}

	graph.FocusNodeID = hostNode.ID
	graph.Title = "Host Focus: " + hostNode.Label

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

	// 2. Credentials authenticating to the Host or its services (Layer 0)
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

	// 3. Findings on the Host (Layer 2, up to 12)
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

// GetNodeInspectorDetail loads comprehensive details for a node in the right Side-Panel
// (with OpSec Secret Redaction enabled by default).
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

	// Load direct relations (edges) for the node (excluding bulk EXPOSES/HAS_ENDPOINT shown separately on HOST).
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

	if n.Type == model.NodeFinding {
		_ = st.DB().QueryRowContext(ctx, `
			SELECT id, status FROM edges
			WHERE target_id = ? AND relation_type = 'HAS_FINDING'
			LIMIT 1
		`, n.ID).Scan(&detail.FindingEdgeID, &detail.FindingStatus)
	}

	if n.Type == model.NodeHost {
		// Υπολογισμός multi-hop διαδρομής & έτοιμων εντολών proxychains/nmap για τον Host
		eng := engine.New(st)
		if rp, rErr := eng.ResolveRouteToTarget(ctx, n.Label); rErr == nil {
			detail.Route = &rp
		}

		// 1. Load all Services (EXTERNAL & LOCAL_ONLY) of the Host.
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

		// 2. Load up to 25 notable Endpoints / SMB Shares / S3 Buckets of the Host (including VHost-backed services).
		vhostSvcRows, vsErr := st.DB().QueryContext(ctx, `
			SELECT DISTINCT es.source_id
			FROM edges er
			JOIN edges es ON es.target_id = er.source_id AND es.relation_type = 'SERVES_VHOST'
			WHERE er.target_id = ? AND er.relation_type = 'RESOLVES_TO'
		`, n.ID)
		if vsErr == nil {
			seenSvc := make(map[string]bool, len(svcIDList))
			for _, existing := range svcIDList {
				seenSvc[existing] = true
			}
			for vhostSvcRows.Next() {
				var vsid string
				if vhostSvcRows.Scan(&vsid) == nil && vsid != "" && !seenSvc[vsid] {
					seenSvc[vsid] = true
					svcIDList = append(svcIDList, vsid)
				}
			}
			vhostSvcRows.Close()
		}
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

		// 3. Load Findings & Artifacts of the Host.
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
