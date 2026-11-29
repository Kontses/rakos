package nmap

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"strings"

	"github.com/Kontses/SecMind/internal/canon"
	"github.com/Kontses/SecMind/internal/model"
)

type nmapRun struct {
	XMLName xml.Name   `xml:"nmaprun"`
	Hosts   []nmapHost `xml:"host"`
}

type nmapHost struct {
	Status    nmapStatus    `xml:"status"`
	Addresses []nmapAddress `xml:"address"`
	Hostnames []nmapHostname `xml:"hostnames>hostname"`
	Ports     []nmapPort    `xml:"ports>port"`
	OSMatches []nmapOSMatch `xml:"os>osmatch"`
	Scripts   []nmapScript  `xml:"hostscript>script"`
}

type nmapStatus struct {
	State string `xml:"state,attr"`
}

type nmapAddress struct {
	Addr     string `xml:"addr,attr"`
	AddrType string `xml:"addrtype,attr"`
	Vendor   string `xml:"vendor,attr"`
}

type nmapHostname struct {
	Name string `xml:"name,attr"`
	Type string `xml:"type,attr"`
}

type nmapPort struct {
	Protocol string      `xml:"protocol,attr"`
	PortID   int         `xml:"portid,attr"`
	State    nmapState   `xml:"state"`
	Service  nmapService `xml:"service"`
	Scripts  []nmapScript `xml:"script"`
}

type nmapState struct {
	State  string `xml:"state,attr"`
	Reason string `xml:"reason,attr"`
}

type nmapService struct {
	Name      string `xml:"name,attr"`
	Product   string `xml:"product,attr"`
	Version   string `xml:"version,attr"`
	ExtraInfo string `xml:"extrainfo,attr"`
	Tunnel    string `xml:"tunnel,attr"`
}

type nmapOSMatch struct {
	Name     string `xml:"name,attr"`
	Accuracy int    `xml:"accuracy,attr"`
}

type nmapScript struct {
	ID     string `xml:"id,attr"`
	Output string `xml:"output,attr"`
}

// Parse μετατρέπει έξοδο Nmap XML (-oX) σε καθαρά GraphMutations χωρίς καμία επαφή με SQL.
func Parse(raw []byte, _ model.SourceMeta) ([]model.GraphMutation, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("κενό αρχείο Nmap XML")
	}
	// Έλεγχος δομικής πληρότητας (Settling/Integrity check για μη-ολοκληρωμένα scans).
	if !bytes.Contains(trimmed, []byte("</nmaprun>")) {
		return nil, errors.New("μη ολοκληρωμένο Nmap XML (λείπει το </nmaprun>)")
	}

	var run nmapRun
	if err := xml.Unmarshal(trimmed, &run); err != nil {
		return nil, fmt.Errorf("αποτυχία XML unmarshal: %w", err)
	}

	var mut model.GraphMutation

	for _, h := range run.Hosts {
		hasOpenPort := false
		for _, p := range h.Ports {
			if strings.EqualFold(p.State.State, "open") {
				hasOpenPort = true
				break
			}
		}
		if !strings.EqualFold(h.Status.State, "up") && !hasOpenPort {
			continue
		}

		var primaryIP, macAddr, macVendor string
		var aliases []model.AliasInput
		for _, addr := range h.Addresses {
			switch strings.ToLower(addr.AddrType) {
			case "ipv4", "ipv6":
				if primaryIP == "" {
					primaryIP = canon.NormalizeHost(addr.Addr)
				}
				aliases = append(aliases, model.AliasInput{
					Type:  model.AliasIP,
					Value: addr.Addr,
				})
			case "mac":
				macAddr = strings.ToLower(strings.TrimSpace(addr.Addr))
				macVendor = strings.TrimSpace(addr.Vendor)
				if macAddr != "" {
					aliases = append(aliases, model.AliasInput{
						Type:  model.AliasMAC,
						Value: macAddr,
					})
				}
			}
		}
		if primaryIP == "" {
			continue
		}

		hostKey := canon.HostKey(primaryIP)
		hostProps := map[string]any{
			"ip":           primaryIP,
			"access_level": "NONE",
		}
		if macAddr != "" {
			hostProps["mac"] = macAddr
		}
		if macVendor != "" {
			hostProps["mac_vendor"] = macVendor
		}
		if bestOS := pickBestOS(h.OSMatches); bestOS != "" {
			hostProps["os"] = bestOS
		}

		// Εξαγωγή ισχυρών αναγνωριστικών από NSE scripts (π.χ. ssh-hostkey) για Union-Find merge.
		for _, p := range h.Ports {
			for _, sc := range p.Scripts {
				if sc.ID == "ssh-hostkey" {
					if fp := extractFirstSSHKeyLine(sc.Output); fp != "" {
						aliases = append(aliases, model.AliasInput{
							Type:  model.AliasSSHHostKey,
							Value: fp,
						})
					}
				}
			}
		}

		mut.Nodes = append(mut.Nodes, model.NodeInput{
			Type:         model.NodeHost,
			CanonicalKey: hostKey,
			Label:        primaryIP,
			Properties:   hostProps,
			Aliases:      aliases,
		})

		// Hostnames -> ξεχωριστοί κόμβοι VHOST με ακμή RESOLVES_TO (προστασία Virtual Hosting).
		seenVHosts := make(map[string]bool)
		for _, hn := range h.Hostnames {
			fqdn := canon.NormalizeFQDN(hn.Name)
			if fqdn == "" || canon.IsIPAddress(fqdn) {
				continue
			}
			vhKey := canon.VHostKey(fqdn)
			if seenVHosts[vhKey] {
				continue
			}
			seenVHosts[vhKey] = true

			mut.Nodes = append(mut.Nodes, model.NodeInput{
				Type:         model.NodeVHost,
				CanonicalKey: vhKey,
				Label:        fqdn,
				Properties: map[string]any{
					"fqdn":        fqdn,
					"record_type": hn.Type,
				},
			})
			mut.Edges = append(mut.Edges, model.EdgeInput{
				SourceKey:  vhKey,
				TargetKey:  hostKey,
				Relation:   model.RelResolvesTo,
				Status:     model.StatusDiscovered,
				Confidence: 90,
			})
		}

		// Ανοιχτές πόρτες -> SERVICE κόμβοι & πιθανά ευρήματα από NSE scripts.
		for _, p := range h.Ports {
			if !strings.EqualFold(p.State.State, "open") {
				continue
			}
			proto := strings.ToLower(p.Protocol)
			if proto == "" {
				proto = "tcp"
			}
			svcKey := canon.ServiceKey(hostKey, proto, p.PortID)
			svcName := p.Service.Name
			if p.Service.Tunnel == "ssl" && svcName == "http" {
				svcName = "https"
			}
			svcLabel := fmt.Sprintf("%s:%d/%s", primaryIP, p.PortID, proto)
			if svcName != "" {
				svcLabel = fmt.Sprintf("%s:%d/%s (%s)", primaryIP, p.PortID, proto, svcName)
			}

			svcProps := map[string]any{
				"port":    p.PortID,
				"proto":   proto,
				"service": svcName,
			}
			if p.Service.Product != "" {
				svcProps["product"] = p.Service.Product
			}
			if p.Service.Version != "" {
				svcProps["version"] = p.Service.Version
			}
			if p.Service.ExtraInfo != "" {
				svcProps["extrainfo"] = p.Service.ExtraInfo
			}
			if p.Service.Tunnel != "" {
				svcProps["tunnel"] = p.Service.Tunnel
			}

			mut.Nodes = append(mut.Nodes, model.NodeInput{
				Type:         model.NodeService,
				CanonicalKey: svcKey,
				Label:        svcLabel,
				Properties:   svcProps,
			})
			mut.Edges = append(mut.Edges, model.EdgeInput{
				SourceKey:  hostKey,
				TargetKey:  svcKey,
				Relation:   model.RelExposes,
				Status:     model.StatusDiscovered,
				Confidence: 95,
			})

			// Έλεγχος NSE scripts πάνω στην υπηρεσία (π.χ. SMB signing disabled).
			for _, sc := range p.Scripts {
				if fNode, fEdge, ok := findingFromPortScript(svcKey, primaryIP, p.PortID, sc); ok {
					mut.Nodes = append(mut.Nodes, fNode)
					mut.Edges = append(mut.Edges, fEdge)
				}
			}
		}

		// Έλεγχος host-level NSE scripts (π.χ. smb2-security-mode).
		for _, sc := range h.Scripts {
			if fNode, fEdge, ok := findingFromHostScript(hostKey, primaryIP, sc); ok {
				mut.Nodes = append(mut.Nodes, fNode)
				mut.Edges = append(mut.Edges, fEdge)
			}
		}
	}

	return []model.GraphMutation{mut}, nil
}

func pickBestOS(matches []nmapOSMatch) string {
	bestName := ""
	bestAcc := -1
	for _, m := range matches {
		if m.Accuracy > bestAcc && strings.TrimSpace(m.Name) != "" {
			bestAcc = m.Accuracy
			bestName = strings.TrimSpace(m.Name)
		}
	}
	return bestName
}

func extractFirstSSHKeyLine(output string) string {
	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func findingFromPortScript(svcKey, ip string, port int, sc nmapScript) (model.NodeInput, model.EdgeInput, bool) {
	outLower := strings.ToLower(sc.Output)
	if sc.ID == "ftp-anon" && strings.Contains(outLower, "anonymous ftp login allowed") {
		fKey := canon.FindingKey(svcKey, "nmap-ftp-anon")
		node := model.NodeInput{
			Type:         model.NodeFinding,
			CanonicalKey: fKey,
			Label:        "Anonymous FTP Login Allowed",
			Properties: map[string]any{
				"detector_id": "nmap-ftp-anon",
				"severity":    "medium",
				"matched_at":  fmt.Sprintf("%s:%d", ip, port),
				"raw_output":  strings.TrimSpace(sc.Output),
			},
		}
		edge := model.EdgeInput{
			SourceKey:  svcKey,
			TargetKey:  fKey,
			Relation:   model.RelHasFinding,
			Status:     model.StatusDiscovered,
			Confidence: 90,
		}
		return node, edge, true
	}
	return model.NodeInput{}, model.EdgeInput{}, false
}

func findingFromHostScript(hostKey, ip string, sc nmapScript) (model.NodeInput, model.EdgeInput, bool) {
	outLower := strings.ToLower(sc.Output)
	if sc.ID == "smb2-security-mode" && strings.Contains(outLower, "enabled but not required") {
		fKey := canon.FindingKey(hostKey, "smb-signing-not-required")
		node := model.NodeInput{
			Type:         model.NodeFinding,
			CanonicalKey: fKey,
			Label:        "SMB Message Signing Not Required",
			Properties: map[string]any{
				"detector_id": "smb-signing-not-required",
				"severity":    "medium",
				"matched_at":  ip,
				"raw_output":  strings.TrimSpace(sc.Output),
			},
		}
		edge := model.EdgeInput{
			SourceKey:  hostKey,
			TargetKey:  fKey,
			Relation:   model.RelHasFinding,
			Status:     model.StatusDiscovered,
			Confidence: 90,
		}
		return node, edge, true
	}
	return model.NodeInput{}, model.EdgeInput{}, false
}
