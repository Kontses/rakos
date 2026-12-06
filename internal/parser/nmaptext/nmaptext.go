package nmaptext

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/Kontses/rakos/internal/canon"
	"github.com/Kontses/rakos/internal/model"
)

var (
	// Γραμμή "Nmap scan report for app.corp.local (10.10.10.5)" ή "Nmap scan report for 10.10.10.5"
	normalReportRegex = regexp.MustCompile(`^Nmap scan report for\s+(?:([^\s()]+)\s+\((\d{1,3}(?:\.\d{1,3}){3})\)|(\d{1,3}(?:\.\d{1,3}){3}))\s*$`)
	// Γραμμή θύρας: "22/tcp   open  ssh     OpenSSH 8.9p1 Ubuntu..."
	normalPortRegex = regexp.MustCompile(`^(\d+)/(tcp|udp)\s+open\s+(\S+)(?:\s+(.*))?$`)
	// Grepable Nmap (-oG): "Host: 10.10.10.5 (app.corp.local)	Ports: 22/open/tcp//ssh//OpenSSH 8.9/, 80/open/tcp//http//nginx/"
	gnmapHostRegex = regexp.MustCompile(`^Host:\s+(\d{1,3}(?:\.\d{1,3}){3})\s+\(([^)]*)\)\s+(.*)$`)
)

// LooksLikeNmapText αναγνωρίζει εξόδους Nmap Normal (-oN / stdout) και Grepable (-oG / .gnmap).
func LooksLikeNmapText(raw []byte) (isComplete bool, matched bool) {
	sample := raw
	if len(sample) > 8192 {
		sample = sample[:8192]
	}
	hasHeader := bytes.Contains(sample, []byte("# Nmap ")) || bytes.Contains(sample, []byte("Nmap scan report for "))
	if !hasHeader {
		return false, false
	}
	// Έλεγχος ολοκλήρωσης ("Nmap done:" ή "# Nmap done") ώστε ο watcher να μην κάνει πρόωρο ingest
	tail := raw
	if len(tail) > 4096 {
		tail = tail[len(tail)-4096:]
	}
	done := bytes.Contains(tail, []byte("Nmap done:")) || bytes.Contains(tail, []byte("# Nmap done"))
	return done, true
}

// Parse μετατρέπει Nmap Normal (-oN / stdout) ή Grepable (-oG / .gnmap) αρχεία σε GraphMutations,
// λειτουργώντας ως fallback όταν ο χρήστης δεν χρησιμοποίησε -oX / -oA.
func Parse(raw []byte, _ model.SourceMeta) ([]model.GraphMutation, error) {
	complete, matched := LooksLikeNmapText(raw)
	if !matched {
		return nil, errors.New("not a valid Nmap text/gnmap output")
	}
	if !complete {
		return nil, errors.New("incomplete Nmap text output (missing Nmap done footer)")
	}

	var mut model.GraphMutation
	seenNodes := make(map[string]bool)
	seenEdges := make(map[string]bool)

	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)

	curHostKey := ""
	curIP := ""

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		// 1. Grepable Nmap (-oG) γραμμή
		if gm := gnmapHostRegex.FindStringSubmatch(line); gm != nil {
			ip := canon.NormalizeHost(gm[1])
			hostname := strings.TrimSpace(gm[2])
			rest := gm[3]

			if strings.Contains(rest, "Status: Up") || strings.Contains(rest, "Ports:") {
				hKey := emitHostAndOptionalVHost(&mut, seenNodes, seenEdges, ip, hostname)
				if pIdx := strings.Index(rest, "Ports:"); pIdx >= 0 {
					portsSection := rest[pIdx+len("Ports:"):]
					if tabIdx := strings.IndexByte(portsSection, '\t'); tabIdx >= 0 {
						portsSection = portsSection[:tabIdx]
					}
					for _, entry := range strings.Split(portsSection, ",") {
						fields := strings.Split(strings.TrimSpace(entry), "/")
						if len(fields) >= 5 && strings.EqualFold(fields[1], "open") {
							portNum, err := strconv.Atoi(fields[0])
							if err == nil && portNum > 0 {
								proto := strings.ToLower(fields[2])
								svcName := strings.TrimSpace(fields[4])
								verInfo := ""
								if len(fields) >= 7 {
									verInfo = strings.TrimSpace(fields[6])
								}
								emitOpenService(&mut, seenNodes, seenEdges, hKey, ip, proto, portNum, svcName, verInfo)
							}
						}
					}
				}
			}
			continue
		}

		// 2. Normal Nmap (-oN / stdout) header νέου host
		if nm := normalReportRegex.FindStringSubmatch(line); nm != nil {
			hostname := strings.TrimSpace(nm[1])
			ipRaw := nm[2]
			if ipRaw == "" {
				ipRaw = nm[3]
			}
			curIP = canon.NormalizeHost(ipRaw)
			curHostKey = emitHostAndOptionalVHost(&mut, seenNodes, seenEdges, curIP, hostname)
			continue
		}

		// 3. Normal Nmap (-oN / stdout) γραμμή ανοικτής θύρας
		if curHostKey != "" {
			if pm := normalPortRegex.FindStringSubmatch(line); pm != nil {
				portNum, err := strconv.Atoi(pm[1])
				if err == nil && portNum > 0 {
					proto := strings.ToLower(pm[2])
					svcName := strings.TrimSuffix(strings.TrimSpace(pm[3]), "?")
					verInfo := strings.TrimSpace(pm[4])
					emitOpenService(&mut, seenNodes, seenEdges, curHostKey, curIP, proto, portNum, svcName, verInfo)
				}
			}
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("error scanning Nmap text output: %w", err)
	}
	if len(mut.Nodes) == 0 && len(mut.Edges) == 0 {
		return nil, nil
	}
	return []model.GraphMutation{mut}, nil
}

func emitHostAndOptionalVHost(
	mut *model.GraphMutation,
	seenNodes map[string]bool,
	seenEdges map[string]bool,
	ip, hostname string,
) string {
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

	fqdn := canon.NormalizeFQDN(hostname)
	if fqdn != "" && !canon.IsIPAddress(fqdn) {
		vhKey := canon.VHostKey(fqdn)
		if !seenNodes[vhKey] {
			seenNodes[vhKey] = true
			mut.Nodes = append(mut.Nodes, model.NodeInput{
				Type:         model.NodeVHost,
				CanonicalKey: vhKey,
				Label:        fqdn,
				Properties:   map[string]any{"fqdn": fqdn},
			})
		}
		addEdgeOnce(mut, seenEdges, model.EdgeInput{
			SourceKey:  vhKey,
			TargetKey:  hostKey,
			Relation:   model.RelResolvesTo,
			Status:     model.StatusDiscovered,
			Confidence: 90,
		})
	}
	return hostKey
}

func emitOpenService(
	mut *model.GraphMutation,
	seenNodes map[string]bool,
	seenEdges map[string]bool,
	hostKey, ip, proto string,
	port int,
	svcName, verInfo string,
) {
	if proto == "" {
		proto = "tcp"
	}
	svcKey := canon.ServiceKey(hostKey, proto, port)
	svcLabel := fmt.Sprintf("%s:%d/%s", ip, port, proto)
	if svcName != "" {
		svcLabel = fmt.Sprintf("%s:%d/%s (%s)", ip, port, proto, svcName)
	}

	props := map[string]any{
		"port":    port,
		"proto":   proto,
		"service": svcName,
	}
	if verInfo != "" {
		props["product"] = verInfo
	}

	if !seenNodes[svcKey] {
		seenNodes[svcKey] = true
		mut.Nodes = append(mut.Nodes, model.NodeInput{
			Type:         model.NodeService,
			CanonicalKey: svcKey,
			Label:        svcLabel,
			Properties:   props,
		})
	}
	addEdgeOnce(mut, seenEdges, model.EdgeInput{
		SourceKey:  hostKey,
		TargetKey:  svcKey,
		Relation:   model.RelExposes,
		Status:     model.StatusDiscovered,
		Confidence: 90,
	})
}

func addEdgeOnce(mut *model.GraphMutation, seen map[string]bool, ed model.EdgeInput) {
	sig := fmt.Sprintf("%s->%s:%s", ed.SourceKey, ed.TargetKey, ed.Relation)
	if seen[sig] {
		return
	}
	seen[sig] = true
	mut.Edges = append(mut.Edges, ed)
}
