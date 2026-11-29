package nuclei

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/Kontses/SecMind/internal/canon"
	"github.com/Kontses/SecMind/internal/model"
)

type nucleiRecord struct {
	TemplateID       string     `json:"template-id"`
	Info             nucleiInfo `json:"info"`
	Type             string     `json:"type"`
	Host             string     `json:"host"`
	Port             string     `json:"port"`
	Scheme           string     `json:"scheme"`
	URL              string     `json:"url"`
	MatchedAt        string     `json:"matched-at"`
	IP               string     `json:"ip"`
	ExtractedResults []string   `json:"extracted-results"`
	MatcherName      string     `json:"matcher-name"`
}

type nucleiInfo struct {
	Name        string   `json:"name"`
	Severity    string   `json:"severity"`
	Description string   `json:"description"`
	Tags        []string `json:"tags"`
}

// Parse διαβάζει γραμμές Nuclei JSONL (-jsonl) και παράγει κόμβους HOST, VHOST, SERVICE, ENDPOINT και FINDING.
func Parse(raw []byte, _ model.SourceMeta) ([]model.GraphMutation, error) {
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	// Αύξηση buffer στα 4MB για εγγραφές Nuclei που περιέχουν μεγάλα HTTP responses/extractions.
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)

	var mutations []model.GraphMutation
	lineNum := 0

	for scanner.Scan() {
		lineNum++
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}

		var rec nucleiRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			return nil, fmt.Errorf("μη έγκυρο Nuclei JSONL στη γραμμή %d: %w", lineNum, err)
		}
		if rec.TemplateID == "" {
			continue
		}

		mut := buildMutationFromRecord(rec)
		mutations = append(mutations, mut)
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("σφάλμα ανάγνωσης Nuclei JSONL: %w", err)
	}

	return mutations, nil
}

func buildMutationFromRecord(rec nucleiRecord) model.GraphMutation {
	var mut model.GraphMutation

	rawTarget := rec.MatchedAt
	if rawTarget == "" {
		rawTarget = rec.URL
	}
	if rawTarget == "" {
		rawTarget = rec.Host
	}

	ip := ""
	if rec.IP != "" && canon.IsIPAddress(rec.IP) {
		ip = canon.NormalizeHost(rec.IP)
	}

	fqdn, parsedPort, scheme, hasHTTPPath := inspectTarget(rawTarget, rec.Host, rec.Port, rec.Scheme, rec.Type)
	if ip == "" && canon.IsIPAddress(fqdn) {
		ip = canon.NormalizeHost(fqdn)
		fqdn = ""
	}

	var hostKey string
	if ip != "" {
		hostKey = canon.HostKey(ip)
		mut.Nodes = append(mut.Nodes, model.NodeInput{
			Type:         model.NodeHost,
			CanonicalKey: hostKey,
			Label:        ip,
			Properties:   map[string]any{"ip": ip, "access_level": "NONE"},
			Aliases:      []model.AliasInput{{Type: model.AliasIP, Value: ip}},
		})
	}

	var vhostKey string
	if fqdn != "" && !canon.IsIPAddress(fqdn) {
		vhostKey = canon.VHostKey(fqdn)
		mut.Nodes = append(mut.Nodes, model.NodeInput{
			Type:         model.NodeVHost,
			CanonicalKey: vhostKey,
			Label:        fqdn,
			Properties:   map[string]any{"fqdn": fqdn},
		})
		if hostKey != "" {
			mut.Edges = append(mut.Edges, model.EdgeInput{
				SourceKey:  vhostKey,
				TargetKey:  hostKey,
				Relation:   model.RelResolvesTo,
				Status:     model.StatusDiscovered,
				Confidence: 95,
			})
		}
	}

	serviceOwnerKey := hostKey
	serviceOwnerLabel := ip
	if serviceOwnerKey == "" {
		serviceOwnerKey = vhostKey
		serviceOwnerLabel = fqdn
	}

	// Προσδιορισμός κόμβου-στόχου στον οποίο θα κρεμαστεί το FINDING.
	findingAnchorKey := serviceOwnerKey

	if serviceOwnerKey != "" && parsedPort > 0 {
		proto := "tcp"
		if strings.EqualFold(rec.Type, "udp") || strings.EqualFold(rec.Type, "dns") {
			proto = "udp"
		}
		svcName := scheme
		if svcName == "" {
			svcName = strings.ToLower(rec.Type)
		}
		svcKey := canon.ServiceKey(serviceOwnerKey, proto, parsedPort)
		mut.Nodes = append(mut.Nodes, model.NodeInput{
			Type:         model.NodeService,
			CanonicalKey: svcKey,
			Label:        fmt.Sprintf("%s:%d/%s (%s)", serviceOwnerLabel, parsedPort, proto, svcName),
			Properties: map[string]any{
				"port":    parsedPort,
				"proto":   proto,
				"service": svcName,
			},
		})
		if hostKey != "" {
			mut.Edges = append(mut.Edges, model.EdgeInput{
				SourceKey:  hostKey,
				TargetKey:  svcKey,
				Relation:   model.RelExposes,
				Status:     model.StatusDiscovered,
				Confidence: 95,
			})
		}
		if vhostKey != "" {
			mut.Edges = append(mut.Edges, model.EdgeInput{
				SourceKey:  svcKey,
				TargetKey:  vhostKey,
				Relation:   model.RelServesVHost,
				Status:     model.StatusDiscovered,
				Confidence: 90,
			})
		}
		findingAnchorKey = svcKey

		// Αν πρόκειται για HTTP/HTTPS εύρημα σε συγκεκριμένο endpoint path, δημιουργούμε και το ENDPOINT!
		if hasHTTPPath {
			hostForEP := fqdn
			if hostForEP == "" {
				hostForEP = ip
			}
			epKey, normPath := canon.EndpointKey(svcKey, hostForEP, "GET", rawTarget)
			mut.Nodes = append(mut.Nodes, model.NodeInput{
				Type:         model.NodeEndpoint,
				CanonicalKey: epKey,
				Label:        fmt.Sprintf("GET %s%s", hostForEP, normPath),
				Properties: map[string]any{
					"method":          "GET",
					"normalized_path": normPath,
					"samples_by_status": map[string][]string{
						"matched": {rawTarget},
					},
				},
			})
			mut.Edges = append(mut.Edges, model.EdgeInput{
				SourceKey:  svcKey,
				TargetKey:  epKey,
				Relation:   model.RelHasEndpoint,
				Status:     model.StatusDiscovered,
				Confidence: 90,
			})
			findingAnchorKey = epKey
		}
	}

	if findingAnchorKey == "" {
		return mut
	}

	detectorID := rec.TemplateID
	if rec.MatcherName != "" {
		detectorID = rec.TemplateID + ":" + rec.MatcherName
	}
	fKey := canon.FindingKey(findingAnchorKey, detectorID)
	title := strings.TrimSpace(rec.Info.Name)
	if title == "" {
		title = detectorID
	}
	severity := strings.ToLower(strings.TrimSpace(rec.Info.Severity))
	if severity == "" {
		severity = "info"
	}

	fProps := map[string]any{
		"detector_id": detectorID,
		"template_id": rec.TemplateID,
		"severity":    severity,
		"matched_at":  rawTarget,
	}
	if rec.Info.Description != "" {
		fProps["description"] = rec.Info.Description
	}
	if len(rec.Info.Tags) > 0 {
		fProps["tags"] = rec.Info.Tags
	}
	if len(rec.ExtractedResults) > 0 {
		fProps["extracted_results"] = rec.ExtractedResults
	}

	mut.Nodes = append(mut.Nodes, model.NodeInput{
		Type:         model.NodeFinding,
		CanonicalKey: fKey,
		Label:        title,
		Properties:   fProps,
	})
	mut.Edges = append(mut.Edges, model.EdgeInput{
		SourceKey:  findingAnchorKey,
		TargetKey:  fKey,
		Relation:   model.RelHasFinding,
		Status:     model.StatusDiscovered,
		Confidence: 90,
	})

	return mut
}

func inspectTarget(rawTarget, rawHost, rawPort, rawScheme, recType string) (host string, port int, scheme string, hasHTTPPath bool) {
	scheme = strings.ToLower(strings.TrimSpace(rawScheme))
	if p, err := strconv.Atoi(strings.TrimSpace(rawPort)); err == nil && p > 0 {
		port = p
	}

	targetToParse := strings.TrimSpace(rawTarget)
	if strings.Contains(targetToParse, "://") {
		if u, err := url.Parse(targetToParse); err == nil {
			if scheme == "" {
				scheme = strings.ToLower(u.Scheme)
			}
			h, p := splitHostPortWithScheme(u.Host, scheme)
			host = canon.NormalizeFQDN(h)
			if port == 0 {
				port = p
			}
			if (scheme == "http" || scheme == "https" || strings.EqualFold(recType, "http")) && u.Path != "" && u.Path != "/" {
				hasHTTPPath = true
			}
			return host, port, scheme, hasHTTPPath
		}
	}

	candidate := strings.TrimSpace(rawHost)
	if candidate == "" {
		candidate = targetToParse
	}
	if strings.Contains(candidate, "://") {
		if u, err := url.Parse(candidate); err == nil {
			if scheme == "" {
				scheme = strings.ToLower(u.Scheme)
			}
			h, p := splitHostPortWithScheme(u.Host, scheme)
			host = canon.NormalizeFQDN(h)
			if port == 0 {
				port = p
			}
			return host, port, scheme, false
		}
	}

	if h, pStr, err := net.SplitHostPort(candidate); err == nil {
		host = canon.NormalizeFQDN(h)
		if port == 0 {
			if p, pErr := strconv.Atoi(pStr); pErr == nil {
				port = p
			}
		}
		return host, port, scheme, false
	}

	host = canon.NormalizeFQDN(candidate)
	if port == 0 {
		switch scheme {
		case "https":
			port = 443
		case "http":
			port = 80
		}
	}
	return host, port, scheme, false
}

func splitHostPortWithScheme(hostPort, scheme string) (string, int) {
	defPort := 0
	if scheme == "http" {
		defPort = 80
	} else if scheme == "https" {
		defPort = 443
	}
	if h, pStr, err := net.SplitHostPort(hostPort); err == nil {
		if p, pErr := strconv.Atoi(pStr); pErr == nil {
			return h, p
		}
		return h, defPort
	}
	return strings.Trim(hostPort, "[]"), defPort
}
