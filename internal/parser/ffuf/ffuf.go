package ffuf

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/Kontses/rakos/internal/canon"
	"github.com/Kontses/rakos/internal/model"
)

type ffufReport struct {
	CommandLine string       `json:"commandline"`
	Results     []ffufResult `json:"results"`
	Config      ffufConfig   `json:"config"`
}

type ffufConfig struct {
	Method  string            `json:"method"`
	Headers map[string]string `json:"headers"`
}

type ffufResult struct {
	Status           int    `json:"status"`
	Length           int    `json:"length"`
	Words            int    `json:"words"`
	Lines            int    `json:"lines"`
	ContentType      string `json:"content-type"`
	RedirectLocation string `json:"redirectlocation"`
	URL              string `json:"url"`
	Host             string `json:"host"`
}

type endpointAccumulator struct {
	canonicalKey    string
	serviceKey      string
	label           string
	method          string
	normPath        string
	bestStatus      int
	contentType     string
	redirect        string
	hitCount        int
	samplesByStatus map[string][]string
}

// Parse converts ffuf JSON (-of json) output into normalized GraphMutations.
// It collapses parameterized paths (/api/users/{int}) while retaining up to 5 samples per HTTP status code.
func Parse(raw []byte, _ model.SourceMeta) ([]model.GraphMutation, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("empty ffuf JSON file")
	}

	var report ffufReport
	if err := json.Unmarshal(trimmed, &report); err != nil {
		return nil, fmt.Errorf("ffuf JSON unmarshal failed: %w", err)
	}

	method := strings.ToUpper(strings.TrimSpace(report.Config.Method))
	if method == "" {
		method = "GET"
	}

	headerHost := ""
	for k, v := range report.Config.Headers {
		if strings.EqualFold(k, "Host") {
			headerHost = strings.TrimSpace(v)
			break
		}
	}

	var mut model.GraphMutation
	addedNodes := make(map[string]bool)
	addedEdges := make(map[string]bool)
	epBuckets := make(map[string]*endpointAccumulator)
	var epOrder []string

	for _, r := range report.Results {
		if strings.TrimSpace(r.URL) == "" {
			continue
		}
		parsedURL, err := url.Parse(r.URL)
		if err != nil || parsedURL.Host == "" {
			continue
		}

		scheme := strings.ToLower(parsedURL.Scheme)
		if scheme == "" {
			scheme = "http"
		}
		urlHost, port := splitHostAndDefaultPort(parsedURL.Host, scheme)

		// Identify effective VHost (from result.Host or Host header, e.g. VHost fuzzing against an IP).
		candidateVHost := strings.TrimSpace(r.Host)
		if candidateVHost == "" {
			candidateVHost = headerHost
		}
		if candidateVHost != "" && !strings.Contains(candidateVHost, "FUZZ") {
			candidateVHost = canon.NormalizeFQDN(candidateVHost)
		} else {
			candidateVHost = ""
		}

		var ownerKey string
		var effectiveHostLabel string

		if canon.IsIPAddress(urlHost) {
			ip := canon.NormalizeHost(urlHost)
			hostKey := canon.HostKey(ip)
			ownerKey = hostKey
			effectiveHostLabel = ip

			if !addedNodes[hostKey] {
				addedNodes[hostKey] = true
				mut.Nodes = append(mut.Nodes, model.NodeInput{
					Type:         model.NodeHost,
					CanonicalKey: hostKey,
					Label:        ip,
					Properties:   map[string]any{"ip": ip, "access_level": "NONE"},
					Aliases:      []model.AliasInput{{Type: model.AliasIP, Value: ip}},
				})
			}

			svcKey := canon.ServiceKey(hostKey, "tcp", port)
			if !addedNodes[svcKey] {
				addedNodes[svcKey] = true
				mut.Nodes = append(mut.Nodes, model.NodeInput{
					Type:         model.NodeService,
					CanonicalKey: svcKey,
					Label:        fmt.Sprintf("%s:%d/tcp (%s)", ip, port, scheme),
					Properties:   map[string]any{"port": port, "proto": "tcp", "service": scheme},
				})
			}
			exposeEdgeSig := hostKey + "->" + svcKey
			if !addedEdges[exposeEdgeSig] {
				addedEdges[exposeEdgeSig] = true
				mut.Edges = append(mut.Edges, model.EdgeInput{
					SourceKey:  hostKey,
					TargetKey:  svcKey,
					Relation:   model.RelExposes,
					Status:     model.StatusDiscovered,
					Confidence: 90,
				})
			}

			// If a VHost was discovered on the IP, link VHOST --[RESOLVES_TO]--> HOST and SERVICE --[SERVES_VHOST]--> VHOST.
			if candidateVHost != "" && !canon.IsIPAddress(candidateVHost) {
				effectiveHostLabel = candidateVHost
				vhKey := canon.VHostKey(candidateVHost)
				if !addedNodes[vhKey] {
					addedNodes[vhKey] = true
					mut.Nodes = append(mut.Nodes, model.NodeInput{
						Type:         model.NodeVHost,
						CanonicalKey: vhKey,
						Label:        candidateVHost,
						Properties:   map[string]any{"fqdn": candidateVHost},
					})
				}
				resSig := vhKey + "->" + hostKey
				if !addedEdges[resSig] {
					addedEdges[resSig] = true
					mut.Edges = append(mut.Edges, model.EdgeInput{
						SourceKey:  vhKey,
						TargetKey:  hostKey,
						Relation:   model.RelResolvesTo,
						Status:     model.StatusDiscovered,
						Confidence: 90,
					})
				}
				srvSig := svcKey + "->" + vhKey
				if !addedEdges[srvSig] {
					addedEdges[srvSig] = true
					mut.Edges = append(mut.Edges, model.EdgeInput{
						SourceKey:  svcKey,
						TargetKey:  vhKey,
						Relation:   model.RelServesVHost,
						Status:     model.StatusDiscovered,
						Confidence: 90,
					})
				}
			}
			ownerKey = svcKey
		} else {
			// URL targets an FQDN directly without a known IP in the ffuf JSON.
			fqdn := canon.NormalizeFQDN(urlHost)
			if candidateVHost != "" && !canon.IsIPAddress(candidateVHost) {
				fqdn = candidateVHost
			}
			effectiveHostLabel = fqdn
			vhKey := canon.VHostKey(fqdn)
			if !addedNodes[vhKey] {
				addedNodes[vhKey] = true
				mut.Nodes = append(mut.Nodes, model.NodeInput{
					Type:         model.NodeVHost,
					CanonicalKey: vhKey,
					Label:        fqdn,
					Properties:   map[string]any{"fqdn": fqdn},
				})
			}
			svcKey := canon.ServiceKey(vhKey, "tcp", port)
			if !addedNodes[svcKey] {
				addedNodes[svcKey] = true
				mut.Nodes = append(mut.Nodes, model.NodeInput{
					Type:         model.NodeService,
					CanonicalKey: svcKey,
					Label:        fmt.Sprintf("%s:%d/tcp (%s)", fqdn, port, scheme),
					Properties:   map[string]any{"port": port, "proto": "tcp", "service": scheme},
				})
			}
			srvSig := svcKey + "->" + vhKey
			if !addedEdges[srvSig] {
				addedEdges[srvSig] = true
				mut.Edges = append(mut.Edges, model.EdgeInput{
					SourceKey:  svcKey,
					TargetKey:  vhKey,
					Relation:   model.RelServesVHost,
					Status:     model.StatusDiscovered,
					Confidence: 85,
				})
			}
			ownerKey = svcKey
		}

		epKey, normPath := canon.EndpointKey(ownerKey, effectiveHostLabel, method, r.URL)
		acc, exists := epBuckets[epKey]
		if !exists {
			acc = &endpointAccumulator{
				canonicalKey:    epKey,
				serviceKey:      ownerKey,
				label:           fmt.Sprintf("%s %s%s", method, effectiveHostLabel, normPath),
				method:          method,
				normPath:        normPath,
				bestStatus:      r.Status,
				contentType:     r.ContentType,
				redirect:        r.RedirectLocation,
				samplesByStatus: make(map[string][]string),
			}
			epBuckets[epKey] = acc
			epOrder = append(epOrder, epKey)
		}
		acc.hitCount++
		if httpStatusPriority(r.Status) > httpStatusPriority(acc.bestStatus) {
			acc.bestStatus = r.Status
			if r.ContentType != "" {
				acc.contentType = r.ContentType
			}
			if r.RedirectLocation != "" {
				acc.redirect = r.RedirectLocation
			}
		}
		stKey := strconv.Itoa(r.Status)
		if len(acc.samplesByStatus[stKey]) < 5 {
			acc.samplesByStatus[stKey] = appendIfMissing(acc.samplesByStatus[stKey], r.URL)
		}
	}

	for _, epKey := range epOrder {
		acc := epBuckets[epKey]
		props := map[string]any{
			"method":            acc.method,
			"normalized_path":   acc.normPath,
			"status_code":       acc.bestStatus,
			"hit_count":         acc.hitCount,
			"samples_by_status": acc.samplesByStatus,
		}
		if acc.contentType != "" {
			props["content_type"] = acc.contentType
		}
		if acc.redirect != "" {
			props["redirect_location"] = acc.redirect
		}

		mut.Nodes = append(mut.Nodes, model.NodeInput{
			Type:         model.NodeEndpoint,
			CanonicalKey: acc.canonicalKey,
			Label:        acc.label,
			Properties:   props,
		})
		mut.Edges = append(mut.Edges, model.EdgeInput{
			SourceKey:  acc.serviceKey,
			TargetKey:  acc.canonicalKey,
			Relation:   model.RelHasEndpoint,
			Status:     model.StatusDiscovered,
			Confidence: 85,
		})
	}

	return []model.GraphMutation{mut}, nil
}

func splitHostAndDefaultPort(hostPort, scheme string) (string, int) {
	defaultPort := 80
	if scheme == "https" {
		defaultPort = 443
	}
	if h, pStr, err := net.SplitHostPort(hostPort); err == nil {
		if p, pErr := strconv.Atoi(pStr); pErr == nil && p > 0 {
			return h, p
		}
		return h, defaultPort
	}
	return strings.Trim(hostPort, "[]"), defaultPort
}

func httpStatusPriority(code int) int {
	switch {
	case code >= 500:
		return 60
	case code == 200 || code == 201 || code == 204:
		return 55
	case code == 401 || code == 405:
		return 50
	case code >= 300 && code < 400:
		return 40
	case code == 403:
		return 20
	case code == 404:
		return 10
	default:
		return 30
	}
}

func appendIfMissing(slice []string, s string) []string {
	for _, item := range slice {
		if item == s {
			return slice
		}
	}
	return append(slice, s)
}
