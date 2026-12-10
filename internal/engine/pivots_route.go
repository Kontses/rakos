package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/Kontses/rakos/internal/canon"
	"github.com/Kontses/rakos/internal/model"
	"github.com/Kontses/rakos/internal/store"
)

// RouteHop περιγράφει ένα επιμέρους βήμα (hop) σε μια αλυσίδα multi-hop pivoting,
// διαχωρίζοντας τη μόνιμη τοπολογία (SUBNET -> VIA_HOST) από την εφήμερη υγεία του tunnel (TunnelStatus).
type RouteHop struct {
	HopNumber    int      `json:"hop_number"`
	SubnetID     string   `json:"subnet_id"`
	SubnetCIDR   string   `json:"subnet_cidr"`
	ViaHostID    string   `json:"via_host_id"`
	ViaHost      string   `json:"via_host"`
	ViaHostIPs   []string `json:"via_host_ips,omitempty"`
	Tool         string   `json:"tool,omitempty"`
	Interface    string   `json:"interface,omitempty"`
	ProxyURL     string   `json:"proxy_url,omitempty"`
	TunnelStatus string   `json:"tunnel_status,omitempty"` // "UP", "DOWN", ή "TOPOLOGY_ONLY"
	TunnelDetail string   `json:"tunnel_detail,omitempty"`
}

// RoutePlan περιγράφει την πλήρη διαδρομή από τον Attacker μέχρι μια εσωτερική IP (ακόμα και 3+ pivots βαθιά).
type RoutePlan struct {
	Target             string     `json:"target"`
	TargetIP           string     `json:"target_ip"`
	Direct             bool       `json:"direct"`
	Hops               []RouteHop `json:"hops,omitempty"`
	ChainSummary       string     `json:"chain_summary"`
	ProxychainsEntries []string   `json:"proxychains_entries,omitempty"`
	TunnelWarnings     []string   `json:"tunnel_warnings,omitempty"`
	RecommendedNmap    string     `json:"recommended_nmap"`
	RecommendedNXC     string     `json:"recommended_nxc"`
}

type graphSubnetEdge struct {
	subnetID   string
	cidr       string
	ipNet      *net.IPNet
	prefixBits int
	viaHostID  string
	viaLabel   string
	tool       string
	iface      string
	proxyURL   string
}

// AttachHostIPAlias συνδέει μια επιπλέον εσωτερική IP (dual-homed NIC) πάνω σε υπάρχοντα HOST κόμβο
// (ή κάνει Union-Find merge αν είχε ήδη δημιουργηθεί ξεχωριστός HOST κόμβος για τη δεύτερη IP).
func (e *Engine) AttachHostIPAlias(ctx context.Context, primaryHostRef, secondaryIPRaw string) error {
	secIP := canon.NormalizeHost(secondaryIPRaw)
	if !canon.IsIPAddress(secIP) {
		return fmt.Errorf("invalid secondary IP address: %q", secondaryIPRaw)
	}
	primKey, err := e.ResolveTargetKey(ctx, primaryHostRef)
	if err != nil {
		return err
	}
	secKey := canon.HostKey(secIP)
	if primKey == secKey {
		return nil
	}

	// Αν υπάρχει ήδη ξεχωριστός κόμβος για το secKey, κάνουμε πλήρες MergeHosts (μεταφέροντας όλα τα edges/aliases).
	if _, err := e.store.GetNodeByCanonicalKey(ctx, secKey); err == nil {
		if _, pErr := e.store.GetNodeByCanonicalKey(ctx, primKey); pErr == nil {
			return e.MergeHosts(ctx, primKey, secKey)
		}
	}

	// Διαφορετικά καταχωρούμε τη δεύτερη IP ως alias πάνω στον primary HOST κόμβο (ώστε το autoLinkHostsToSubnetsTx να τον συνδέσει και στα δύο subnets).
	mut := model.GraphMutation{
		Nodes: []model.NodeInput{{
			Type:         model.NodeHost,
			CanonicalKey: primKey,
			Label:        strings.TrimPrefix(primKey, "host:"),
			Aliases: []model.AliasInput{
				{Type: model.AliasIP, Value: strings.TrimPrefix(primKey, "host:")},
				{Type: model.AliasIP, Value: secIP},
			},
		}},
	}
	_, err = e.ApplyMutations(ctx, []model.GraphMutation{mut}, model.SourceMeta{
		ToolName: "pivot_dual_homed",
		IsManual: true,
		Notes:    fmt.Sprintf("Dual-homed IP %s attached to %s", secIP, primKey),
	})
	return err
}

// ResolveRouteToTarget υπολογίζει ολόκληρη την multi-hop αλυσίδα pivoting προς έναν στόχο (IP ή VHost/Host ID),
// χωρίς να «ισοπεδώνει» τα ενδιάμεσα subnets, και παράγει έτοιμες εντολές proxychains / nmap / nxc.
func (e *Engine) ResolveRouteToTarget(ctx context.Context, targetRef string) (RoutePlan, error) {
	trimmed := strings.TrimSpace(targetRef)
	if trimmed == "" {
		return RoutePlan{}, errors.New("target IP or host is required")
	}

	targetIP := ""
	if canon.IsIPAddress(trimmed) {
		targetIP = canon.NormalizeHost(trimmed)
	} else {
		// Δοκιμή επίλυσης από VHOST (RESOLVES_TO) ή HOST ID
		key, err := e.ResolveTargetKey(ctx, trimmed)
		if err == nil {
			if strings.HasPrefix(key, "host:") {
				cand := strings.TrimPrefix(key, "host:")
				if canon.IsIPAddress(cand) {
					targetIP = cand
				}
			} else if strings.HasPrefix(key, "vhost:") {
				_ = e.store.DB().QueryRowContext(ctx, `
					SELECT h.label
					FROM nodes vh
					JOIN edges ed ON ed.source_id = vh.id AND ed.relation_type = 'RESOLVES_TO'
					JOIN nodes h ON h.id = ed.target_id AND h.type = 'HOST'
					WHERE vh.canonical_key = ? LIMIT 1
				`, key).Scan(&targetIP)
			}
		}
	}

	if targetIP == "" || net.ParseIP(targetIP) == nil {
		return RoutePlan{}, fmt.Errorf("could not resolve %q to an IPv4/IPv6 address", targetRef)
	}

	subnets, hostIPsMap, err := e.loadPivotTopology(ctx)
	if err != nil {
		return RoutePlan{}, err
	}

	// Αναδρομική εύρεση διαδρομής από τον στόχο προς τα πίσω (προς τον Attacker) με προστασία κύκλων
	var reverseHops []RouteHop
	visitedSubnets := make(map[string]bool)
	visitedHosts := make(map[string]bool)

	curIPs := []string{targetIP}
	for depth := 0; depth < 12; depth++ {
		matchedSub := findBestContainingSubnet(curIPs, subnets, visitedSubnets)
		if matchedSub == nil || matchedSub.viaHostID == "" {
			break
		}
		visitedSubnets[matchedSub.subnetID] = true
		if visitedHosts[matchedSub.viaHostID] {
			break
		}
		visitedHosts[matchedSub.viaHostID] = true

		viaIPs := hostIPsMap[matchedSub.viaHostID]
		reverseHops = append(reverseHops, RouteHop{
			SubnetID:   matchedSub.subnetID,
			SubnetCIDR: matchedSub.cidr,
			ViaHostID:  matchedSub.viaHostID,
			ViaHost:    matchedSub.viaLabel,
			ViaHostIPs: viaIPs,
			Tool:       matchedSub.tool,
			Interface:  matchedSub.iface,
			ProxyURL:   matchedSub.proxyURL,
		})

		// Για να βρούμε πώς προσεγγίζεται ο ίδιος ο gateway host (matchedSub.viaHostID),
		// εξετάζουμε τις υπόλοιπες IPs του (εκτός του τρέχοντος subnet) που βρίσκονται πιο κοντά στον Attacker!
		var upstreamIPs []string
		for _, vip := range viaIPs {
			parsed := net.ParseIP(vip)
			if parsed != nil && !matchedSub.ipNet.Contains(parsed) {
				upstreamIPs = append(upstreamIPs, vip)
			}
		}
		if len(upstreamIPs) == 0 && canon.IsIPAddress(matchedSub.viaLabel) {
			parsed := net.ParseIP(matchedSub.viaLabel)
			if parsed != nil && !matchedSub.ipNet.Contains(parsed) {
				upstreamIPs = append(upstreamIPs, matchedSub.viaLabel)
			}
		}
		if len(upstreamIPs) == 0 {
			break
		}
		curIPs = upstreamIPs
	}

	// Αναστροφή ώστε το Hop 1 να είναι το πρώτο pivot μετά το Kali και το Hop N το τελικό subnet του στόχου
	hops := make([]RouteHop, len(reverseHops))
	var tunnelWarnings []string
	for i := range reverseHops {
		h := reverseHops[len(reverseHops)-1-i]
		h.HopNumber = i + 1
		h.TunnelStatus, h.TunnelDetail = CheckTunnelHealth(h.Interface, h.ProxyURL)
		if h.TunnelStatus == "DOWN" {
			tunnelWarnings = append(tunnelWarnings, fmt.Sprintf("Hop #%d (%s via %s): %s", h.HopNumber, h.SubnetCIDR, h.ViaHost, h.TunnelDetail))
		}
		hops[i] = h
	}

	plan := RoutePlan{
		Target:         trimmed,
		TargetIP:       targetIP,
		Direct:         len(hops) == 0,
		Hops:           hops,
		TunnelWarnings: tunnelWarnings,
	}

	if len(hops) == 0 {
		plan.ChainSummary = fmt.Sprintf("Attacker -> %s (direct)", targetIP)
		plan.RecommendedNmap = fmt.Sprintf("rakos run -- nmap -sC -sV %s", targetIP)
		plan.RecommendedNXC = fmt.Sprintf("rakos run -- nxc smb %s", targetIP)
		return plan, nil
	}

	var chainParts []string
	chainParts = append(chainParts, "Attacker")
	var proxyLines []string
	usesProxy := false

	for _, h := range hops {
		viaDesc := h.ViaHost
		if h.Interface != "" {
			viaDesc += fmt.Sprintf(" [%s:%s]", defaultIfEmpty(h.Tool, "tun"), h.Interface)
		} else if h.ProxyURL != "" {
			viaDesc += fmt.Sprintf(" [%s]", h.ProxyURL)
		} else if h.Tool != "" {
			viaDesc += fmt.Sprintf(" [%s]", h.Tool)
		}
		chainParts = append(chainParts, fmt.Sprintf("%s -> (%s)", viaDesc, h.SubnetCIDR))

		if pEntry := formatProxychainsLine(h.ProxyURL); pEntry != "" {
			proxyLines = append(proxyLines, pEntry)
			usesProxy = true
		}
	}
	chainParts = append(chainParts, targetIP)
	plan.ChainSummary = strings.Join(chainParts, " -> ")
	plan.ProxychainsEntries = proxyLines

	if usesProxy {
		plan.RecommendedNmap = fmt.Sprintf("rakos run -- proxychains4 -q nmap --unprivileged -sT -Pn %s", targetIP)
		plan.RecommendedNXC = fmt.Sprintf("rakos run -- proxychains4 -q nxc smb %s", targetIP)
	} else {
		plan.RecommendedNmap = fmt.Sprintf("rakos run -- nmap -sT -Pn -sV %s", targetIP)
		plan.RecommendedNXC = fmt.Sprintf("rakos run -- nxc smb %s", targetIP)
	}

	return plan, nil
}

func (e *Engine) loadPivotTopology(ctx context.Context) ([]graphSubnetEdge, map[string][]string, error) {
	hostIPs := make(map[string][]string)
	aRows, err := e.store.DB().QueryContext(ctx, `SELECT node_id, alias_value FROM aliases WHERE alias_type = 'ip' ORDER BY alias_value`)
	if err != nil {
		return nil, nil, err
	}
	for aRows.Next() {
		var nid, ip string
		if aRows.Scan(&nid, &ip) == nil {
			hostIPs[nid] = appendUniqueString(hostIPs[nid], ip)
		}
	}
	aRows.Close()

	rows, err := e.store.DB().QueryContext(ctx, `
		SELECT
			sub.id,
			sub.label,
			COALESCE(gw.id, ''),
			COALESCE(gw.label, ''),
			COALESCE(er.properties_json, '{}')
		FROM nodes sub
		LEFT JOIN edges er ON er.source_id = sub.id AND er.relation_type = 'REACHABLE_VIA'
		LEFT JOIN nodes gw ON gw.id = er.target_id
		WHERE sub.type = 'SUBNET'
	`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()

	var list []graphSubnetEdge
	for rows.Next() {
		var sid, cidr, gwID, gwLabel, rawProps string
		if err := rows.Scan(&sid, &cidr, &gwID, &gwLabel, &rawProps); err != nil {
			continue
		}
		_, ipNet, pErr := net.ParseCIDR(strings.TrimSpace(cidr))
		if pErr != nil {
			continue
		}
		ones, _ := ipNet.Mask.Size()
		var props map[string]any
		_ = json.Unmarshal([]byte(rawProps), &props)
		tool, _ := props["tool"].(string)
		iface, _ := props["interface"].(string)
		proxy, _ := props["proxy"].(string)

		list = append(list, graphSubnetEdge{
			subnetID:   sid,
			cidr:       cidr,
			ipNet:      ipNet,
			prefixBits: ones,
			viaHostID:  gwID,
			viaLabel:   gwLabel,
			tool:       tool,
			iface:      iface,
			proxyURL:   proxy,
		})
	}

	// Ταξινόμηση από το πιο ειδικό subnet (π.χ. /24) προς το πιο γενικό (/16)
	sort.Slice(list, func(i, j int) bool {
		if list[i].prefixBits != list[j].prefixBits {
			return list[i].prefixBits > list[j].prefixBits
		}
		return list[i].cidr < list[j].cidr
	})
	return list, hostIPs, nil
}

func findBestContainingSubnet(ips []string, subnets []graphSubnetEdge, visited map[string]bool) *graphSubnetEdge {
	for _, ipStr := range ips {
		parsed := net.ParseIP(strings.TrimSpace(ipStr))
		if parsed == nil {
			continue
		}
		for i := range subnets {
			s := &subnets[i]
			if visited[s.subnetID] || s.viaHostID == "" {
				continue
			}
			if s.ipNet.Contains(parsed) {
				return s
			}
		}
	}
	return nil
}

func formatProxychainsLine(proxyURL string) string {
	raw := strings.TrimSpace(proxyURL)
	if raw == "" {
		return ""
	}
	proto := "socks5"
	rest := raw
	if idx := strings.Index(raw, "://"); idx > 0 {
		proto = strings.ToLower(raw[:idx])
		rest = raw[idx+3:]
	}
	if proto == "socks5h" {
		proto = "socks5"
	}
	host, port, err := net.SplitHostPort(rest)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%s %s %s", proto, host, port)
}

// CheckTunnelHealth ελέγχει δυναμικά (σε πραγματικό χρόνο) αν το εφήμερο κανάλι ενός pivot
// (local TUN/Ligolo interface ή SOCKS/HTTP listener) είναι ενεργό ("UP"), νεκρό ("DOWN")
// ή αν έχει καταγραφεί μόνο η μόνιμη τοπολογία δικτύου ("TOPOLOGY_ONLY").
func CheckTunnelHealth(ifaceName, proxyURL string) (status string, detail string) {
	cleanIf := strings.TrimSpace(ifaceName)
	cleanProxy := strings.TrimSpace(proxyURL)
	if cleanIf == "" && cleanProxy == "" {
		return "TOPOLOGY_ONLY", "known internal subnet route (no ephemeral tunnel bound)"
	}

	if cleanIf != "" {
		iface, err := net.InterfaceByName(cleanIf)
		if err != nil || iface == nil {
			return "DOWN", fmt.Sprintf("tunnel interface %q not present on host", cleanIf)
		}
		if iface.Flags&net.FlagUp == 0 {
			return "DOWN", fmt.Sprintf("tunnel interface %q is DOWN", cleanIf)
		}
	}

	if cleanProxy != "" {
		hostPort := extractHostPortFromProxy(cleanProxy)
		if hostPort == "" {
			return "DOWN", fmt.Sprintf("invalid proxy endpoint %q", cleanProxy)
		}
		conn, err := net.DialTimeout("tcp", hostPort, 80*time.Millisecond)
		if err != nil {
			return "DOWN", fmt.Sprintf("proxy listener %s is unreachable", hostPort)
		}
		_ = conn.Close()
	}

	var parts []string
	if cleanIf != "" {
		parts = append(parts, "iface:"+cleanIf)
	}
	if cleanProxy != "" {
		parts = append(parts, cleanProxy)
	}
	return "UP", strings.Join(parts, " + ") + " active"
}

func extractHostPortFromProxy(proxyURL string) string {
	raw := strings.TrimSpace(proxyURL)
	if idx := strings.Index(raw, "://"); idx > 0 {
		raw = raw[idx+3:]
	}
	if idx := strings.IndexByte(raw, '/'); idx >= 0 {
		raw = raw[:idx]
	}
	if _, _, err := net.SplitHostPort(raw); err == nil {
		return raw
	}
	return ""
}

// EnrichPivotRoutesWithHealth εμπλουτίζει τις γραμμές του v_pivots με ζωντανή κατάσταση tunnel (UP / DOWN / TOPOLOGY_ONLY).
func EnrichPivotRoutesWithHealth(rows []store.PivotRouteRow) []store.PivotRouteRow {
	for i := range rows {
		rows[i].TunnelStatus, rows[i].TunnelDetail = CheckTunnelHealth(rows[i].TunnelIface, rows[i].ProxyURL)
	}
	return rows
}

// ClearPivotTunnelSession καθαρίζει τις εφήμερες παραμέτρους συνεδρίας (interface, proxy, tool) από τις ακμές REACHABLE_VIA
// (για ένα συγκεκριμένο CIDR ή για όλα αν cidrOrAll == "" / "all"), διατηρώντας ανέπαφη τη μόνιμη τοπολογία SUBNET -> HOST!
func (e *Engine) ClearPivotTunnelSession(ctx context.Context, cidrOrAll string) (int, error) {
	targetCIDR := strings.TrimSpace(cidrOrAll)
	clearAll := targetCIDR == "" || strings.EqualFold(targetCIDR, "all") || strings.EqualFold(targetCIDR, "--all")
	if !clearAll {
		if _, ipNet, err := net.ParseCIDR(targetCIDR); err == nil && ipNet != nil {
			targetCIDR = ipNet.String()
		}
	}

	rows, err := e.store.DB().QueryContext(ctx, `
		SELECT er.id, sub.label, er.properties_json
		FROM edges er
		JOIN nodes sub ON sub.id = er.source_id AND sub.type = 'SUBNET'
		WHERE er.relation_type = 'REACHABLE_VIA'
	`)
	if err != nil {
		return 0, err
	}
	type edgePatch struct {
		id    string
		props string
	}
	var patches []edgePatch
	for rows.Next() {
		var eid, cidr, rawProps string
		if rows.Scan(&eid, &cidr, &rawProps) != nil {
			continue
		}
		if !clearAll && !strings.EqualFold(cidr, targetCIDR) {
			continue
		}
		var m map[string]any
		_ = json.Unmarshal([]byte(rawProps), &m)
		if m == nil {
			continue
		}
		_, hasIf := m["interface"]
		_, hasPx := m["proxy"]
		_, hasTl := m["tool"]
		if !hasIf && !hasPx && !hasTl {
			continue
		}
		delete(m, "interface")
		delete(m, "proxy")
		delete(m, "tool")
		enc, _ := json.Marshal(m)
		patches = append(patches, edgePatch{id: eid, props: string(enc)})
	}
	rows.Close()

	now := time.Now().UTC().Format(time.RFC3339)
	updated := 0
	for _, p := range patches {
		if _, uErr := e.store.DB().ExecContext(ctx, `UPDATE edges SET properties_json = ?, last_seen = ? WHERE id = ?`, p.props, now, p.id); uErr == nil {
			updated++
		}
	}
	return updated, nil
}
