package gobuster

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/Kontses/rakos/internal/canon"
	"github.com/Kontses/rakos/internal/model"
)

var (
	ansiRegex = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`)

	// Header πεδία του Gobuster banner (`[+] Url: http://thetoppers.htb`, `[+] Method: GET`)
	bannerURLRegex    = regexp.MustCompile(`(?i)^\[\+\]\s*Url:\s*(https?://[^\s]+)`)
	bannerMethodRegex = regexp.MustCompile(`(?i)^\[\+\]\s*Method:\s*([A-Z]+)`)
	bannerDomainRegex = regexp.MustCompile(`(?i)^\[\+\]\s*Domain:\s*([a-zA-Z0-9._-]+)`)

	// Gobuster `vhost` αποτέλεσμα:
	// "Found: s3.thetoppers.htb Status: 200 [Size: 145]" ή "Found: s3.thetoppers.htb (Status: 200) [Size: 145]"
	vhostFoundRegex = regexp.MustCompile(`(?i)^Found:\s+([a-zA-Z0-9._-]+(?::\d+)?)\s+\(?Status:\s*(\d{3})\)?(?:\s+\[Size:\s*(\d+)\])?`)

	// Gobuster `dns` αποτέλεσμα:
	// "Found: s3.thetoppers.htb" ή "Found: s3.thetoppers.htb [10.129.179.48, ...]"
	dnsFoundRegex = regexp.MustCompile(`(?i)^Found:\s+([a-zA-Z0-9._-]+\.[a-zA-Z]{2,})(?:\s+\[([^\]]+)\])?\s*$`)

	// Gobuster `dir` αποτέλεσμα:
	// "/index.php            (Status: 200) [Size: 11322]"
	// "/images               (Status: 301) [Size: 313] [--> http://thetoppers.htb/images/]"
	// "http://thetoppers.htb/index.php (Status: 200) [Size: 11322]"
	dirHitRegex = regexp.MustCompile(`^(/[^\s]*|https?://[^\s]+)\s+\(Status:\s*(\d{3})\)(?:\s+\[Size:\s*(\d+)\])?(?:\s+\[-->\s*([^\]]+)\])?\s*$`)

	cmdURLFlagRegex = regexp.MustCompile(`(?:-u|--url)[=\s]+["']?(https?://[^\s"']+)["']?`)
)

type endpointAcc struct {
	canonicalKey    string
	serviceKey      string
	label           string
	method          string
	normPath        string
	bestStatus      int
	redirect        string
	hitCount        int
	samplesByStatus map[string][]string
}

// LooksLikeGobuster αναγνωρίζει ντετερμινιστικά εξόδους gobuster (vhost, dir, dns)
// είτε από πλήρες stdout/transcript (με έλεγχο ολοκλήρωσης `Finished`), είτε από αρχείο `-o`.
func LooksLikeGobuster(raw []byte, cmdLine string) (isComplete bool, matched bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return false, false
	}

	sample := trimmed
	if len(sample) > 8192 {
		sample = sample[:8192]
	}

	hasBanner := bytes.Contains(sample, []byte("Gobuster v")) ||
		(bytes.Contains(sample, []byte("[+] Url:")) && bytes.Contains(sample, []byte("[+] Wordlist:"))) ||
		(bytes.Contains(sample, []byte("[+] Domain:")) && bytes.Contains(sample, []byte("[+] Wordlist:")))

	if hasBanner {
		tail := trimmed
		if len(tail) > 4096 {
			tail = tail[len(tail)-4096:]
		}
		done := bytes.Contains(tail, []byte("Finished")) || bytes.Contains(tail, []byte("Error:"))
		return done, true
	}

	// Έλεγχος αρχείου εξόδου `-o` (χωρίς banner): επαληθεύουμε ότι οι γραμμές ακολουθούν αυστηρά τη σύνταξη gobuster
	scanner := bufio.NewScanner(bytes.NewReader(sample))
	validLines := 0
	nonEmpty := 0
	for i := 0; i < 25 && scanner.Scan(); i++ {
		line := cleanProgressLine(scanner.Text())
		if line == "" {
			continue
		}
		nonEmpty++
		if vhostFoundRegex.MatchString(line) || dirHitRegex.MatchString(line) || dnsFoundRegex.MatchString(line) {
			validLines++
		}
	}
	if nonEmpty > 0 && validLines == nonEmpty {
		return true, true
	}
	if strings.Contains(strings.ToLower(cmdLine), "gobuster") && validLines > 0 {
		return true, true
	}
	return false, false
}

// Parse μετατρέπει εξόδους gobuster (vhost, dir, dns) σε κανονικοποιημένα GraphMutations,
// χρησιμοποιώντας τα ίδια κριτήρια συμπίεσης ENDPOINT με τον ffuf parser ώστε να αποφεύγεται θόρυβος.
func Parse(raw []byte, meta model.SourceMeta) ([]model.GraphMutation, error) {
	complete, matched := LooksLikeGobuster(raw, meta.CommandLine)
	if !matched {
		return nil, errors.New("not a valid Gobuster output")
	}
	if !complete {
		return nil, errors.New("incomplete Gobuster output (scan still running)")
	}

	baseURL := ""
	method := "GET"
	if um := cmdURLFlagRegex.FindStringSubmatch(meta.CommandLine); um != nil {
		baseURL = strings.TrimSpace(um[1])
	}

	var rawLines []string
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64*1024), 2*1024*1024)
	for sc.Scan() {
		line := cleanProgressLine(sc.Text())
		if line == "" {
			continue
		}
		if bm := bannerURLRegex.FindStringSubmatch(line); bm != nil {
			baseURL = strings.TrimSpace(bm[1])
			continue
		}
		if mm := bannerMethodRegex.FindStringSubmatch(line); mm != nil {
			method = strings.ToUpper(strings.TrimSpace(mm[1]))
			continue
		}
		if dm := bannerDomainRegex.FindStringSubmatch(line); dm != nil && baseURL == "" {
			baseURL = "http://" + strings.TrimSpace(dm[1])
			continue
		}
		rawLines = append(rawLines, line)
	}

	// Αν πρόκειται για `-o` αρχείο του `gobuster dir` χωρίς banner, προσπαθούμε να εξάγουμε το baseURL από τυχόν redirect `[--> http://host/...]`
	if baseURL == "" {
		for _, line := range rawLines {
			if dm := dirHitRegex.FindStringSubmatch(line); dm != nil {
				cand := strings.TrimSpace(dm[1])
				if !strings.HasPrefix(cand, "http") {
					cand = strings.TrimSpace(dm[4])
				}
				if strings.HasPrefix(cand, "http://") || strings.HasPrefix(cand, "https://") {
					if u, err := url.Parse(cand); err == nil && u.Host != "" {
						baseURL = fmt.Sprintf("%s://%s", u.Scheme, u.Host)
						break
					}
				}
			}
		}
	}

	var mut model.GraphMutation
	addedNodes := make(map[string]bool)
	addedEdges := make(map[string]bool)
	epBuckets := make(map[string]*endpointAcc)
	var epOrder []string

	scheme := "http"
	targetHost := ""
	targetPort := 80
	if baseURL != "" {
		if u, err := url.Parse(baseURL); err == nil && u.Host != "" {
			if u.Scheme != "" {
				scheme = strings.ToLower(u.Scheme)
			}
			targetHost, targetPort = splitHostAndPort(u.Host, scheme)
		}
	}

	ensureTargetService := func(hostOrFQDN string, sc string, prt int) (svcKey string, hostKeyOrVHKey string, isIP bool) {
		if canon.IsIPAddress(hostOrFQDN) {
			ip := canon.NormalizeHost(hostOrFQDN)
			hKey := canon.HostKey(ip)
			if !addedNodes[hKey] {
				addedNodes[hKey] = true
				mut.Nodes = append(mut.Nodes, model.NodeInput{
					Type:         model.NodeHost,
					CanonicalKey: hKey,
					Label:        ip,
					Properties:   map[string]any{"ip": ip, "access_level": "NONE"},
					Aliases:      []model.AliasInput{{Type: model.AliasIP, Value: ip}},
				})
			}
			sKey := canon.ServiceKey(hKey, "tcp", prt)
			if !addedNodes[sKey] {
				addedNodes[sKey] = true
				mut.Nodes = append(mut.Nodes, model.NodeInput{
					Type:         model.NodeService,
					CanonicalKey: sKey,
					Label:        fmt.Sprintf("%s:%d/tcp (%s)", ip, prt, sc),
					Properties:   map[string]any{"port": prt, "proto": "tcp", "service": sc},
				})
			}
			addEdgeOnce(&mut, addedEdges, model.EdgeInput{
				SourceKey:  hKey,
				TargetKey:  sKey,
				Relation:   model.RelExposes,
				Status:     model.StatusDiscovered,
				Confidence: 90,
			})
			return sKey, hKey, true
		}

		fqdn := canon.NormalizeFQDN(hostOrFQDN)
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
		sKey := canon.ServiceKey(vhKey, "tcp", prt)
		if !addedNodes[sKey] {
			addedNodes[sKey] = true
			mut.Nodes = append(mut.Nodes, model.NodeInput{
				Type:         model.NodeService,
				CanonicalKey: sKey,
				Label:        fmt.Sprintf("%s:%d/tcp (%s)", fqdn, prt, sc),
				Properties:   map[string]any{"port": prt, "proto": "tcp", "service": sc},
			})
		}
		addEdgeOnce(&mut, addedEdges, model.EdgeInput{
			SourceKey:  sKey,
			TargetKey:  vhKey,
			Relation:   model.RelServesVHost,
			Status:     model.StatusDiscovered,
			Confidence: 85,
		})
		return sKey, vhKey, false
	}

	for _, line := range rawLines {
		// 1. VHost mode (`Found: s3.thetoppers.htb Status: 200 [Size: 145]`)
		if vm := vhostFoundRegex.FindStringSubmatch(line); vm != nil {
			rawVHost := vm[1]
			statusCode, _ := strconv.Atoi(vm[2])
			// Παράβλεψη καθαρών Bad Request (400) αν ξέφυγαν χωρίς φίλτρο
			if statusCode == 400 {
				continue
			}
			vhHost, vhPort := splitHostAndPort(rawVHost, scheme)
			if baseURL != "" && !strings.Contains(rawVHost, ":") {
				vhPort = targetPort
			}
			fqdn := canon.NormalizeFQDN(vhHost)
			if fqdn == "" || canon.IsIPAddress(fqdn) {
				continue
			}

			vhKey := canon.VHostKey(fqdn)
			if !addedNodes[vhKey] {
				addedNodes[vhKey] = true
				mut.Nodes = append(mut.Nodes, model.NodeInput{
					Type:         model.NodeVHost,
					CanonicalKey: vhKey,
					Label:        fqdn,
					Properties: map[string]any{
						"fqdn":        fqdn,
						"status_code": statusCode,
					},
				})
			}

			if targetHost != "" && canon.IsIPAddress(targetHost) {
				svcKey, hostKey, _ := ensureTargetService(targetHost, scheme, vhPort)
				addEdgeOnce(&mut, addedEdges, model.EdgeInput{
					SourceKey:  vhKey,
					TargetKey:  hostKey,
					Relation:   model.RelResolvesTo,
					Status:     model.StatusDiscovered,
					Confidence: 90,
				})
				addEdgeOnce(&mut, addedEdges, model.EdgeInput{
					SourceKey:  svcKey,
					TargetKey:  vhKey,
					Relation:   model.RelServesVHost,
					Status:     model.StatusDiscovered,
					Confidence: 90,
				})
			} else {
				// Δημιουργία service πάνω στο VHost — ο Engine θα συνδέσει αυτόματα το subdomain με τον parent HOST αν υπάρχει!
				_, _, _ = ensureTargetService(fqdn, scheme, vhPort)
			}
			continue
		}

		// 2. DNS mode (`Found: s3.thetoppers.htb [10.129.179.48]`)
		if dm := dnsFoundRegex.FindStringSubmatch(line); dm != nil {
			fqdn := canon.NormalizeFQDN(dm[1])
			if fqdn == "" || canon.IsIPAddress(fqdn) {
				continue
			}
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
			if strings.TrimSpace(dm[2]) != "" {
				for _, part := range strings.Split(dm[2], ",") {
					ipCand := strings.TrimSpace(part)
					if canon.IsIPAddress(ipCand) {
						ip := canon.NormalizeHost(ipCand)
						hKey := canon.HostKey(ip)
						if !addedNodes[hKey] {
							addedNodes[hKey] = true
							mut.Nodes = append(mut.Nodes, model.NodeInput{
								Type:         model.NodeHost,
								CanonicalKey: hKey,
								Label:        ip,
								Properties:   map[string]any{"ip": ip, "access_level": "NONE"},
								Aliases:      []model.AliasInput{{Type: model.AliasIP, Value: ip}},
							})
						}
						addEdgeOnce(&mut, addedEdges, model.EdgeInput{
							SourceKey:  vhKey,
							TargetKey:  hKey,
							Relation:   model.RelResolvesTo,
							Status:     model.StatusDiscovered,
							Confidence: 95,
						})
					}
				}
			}
			continue
		}

		// 3. Dir mode (`/index.php (Status: 200) [Size: 11322]`)
		if hm := dirHitRegex.FindStringSubmatch(line); hm != nil {
			pathOrURL := strings.TrimSpace(hm[1])
			statusCode, _ := strconv.Atoi(hm[2])
			redirectLoc := strings.TrimSpace(hm[4])
			if statusCode == 404 {
				continue
			}

			fullURL := pathOrURL
			effHost := targetHost
			effScheme := scheme
			effPort := targetPort

			if strings.HasPrefix(pathOrURL, "http://") || strings.HasPrefix(pathOrURL, "https://") {
				if u, err := url.Parse(pathOrURL); err == nil && u.Host != "" {
					effScheme = strings.ToLower(u.Scheme)
					effHost, effPort = splitHostAndPort(u.Host, effScheme)
				}
			} else if effHost != "" {
				if (effScheme == "http" && effPort == 80) || (effScheme == "https" && effPort == 443) {
					fullURL = fmt.Sprintf("%s://%s%s", effScheme, effHost, pathOrURL)
				} else {
					fullURL = fmt.Sprintf("%s://%s:%d%s", effScheme, effHost, effPort, pathOrURL)
				}
			} else {
				continue
			}

			svcKey, _, _ := ensureTargetService(effHost, effScheme, effPort)
			epKey, normPath := canon.EndpointKey(svcKey, effHost, method, fullURL)
			acc, exists := epBuckets[epKey]
			if !exists {
				acc = &endpointAcc{
					canonicalKey:    epKey,
					serviceKey:      svcKey,
					label:           fmt.Sprintf("%s %s%s", method, effHost, normPath),
					method:          method,
					normPath:        normPath,
					bestStatus:      statusCode,
					redirect:        redirectLoc,
					samplesByStatus: make(map[string][]string),
				}
				epBuckets[epKey] = acc
				epOrder = append(epOrder, epKey)
			}
			acc.hitCount++
			if statusPriority(statusCode) > statusPriority(acc.bestStatus) {
				acc.bestStatus = statusCode
				if redirectLoc != "" {
					acc.redirect = redirectLoc
				}
			}
			stStr := strconv.Itoa(statusCode)
			if len(acc.samplesByStatus[stStr]) < 5 {
				acc.samplesByStatus[stStr] = appendUnique(acc.samplesByStatus[stStr], fullURL)
			}

			// Αν το redirect οδηγεί σε νέο subdomain/VHost (π.χ. [--> http://s3.thetoppers.htb/]), το καταγράφουμε επίσης!
			if redirectLoc != "" && (strings.HasPrefix(redirectLoc, "http://") || strings.HasPrefix(redirectLoc, "https://")) {
				if ru, rErr := url.Parse(redirectLoc); rErr == nil && ru.Host != "" {
					rHost, _ := splitHostAndPort(ru.Host, strings.ToLower(ru.Scheme))
					rFQDN := canon.NormalizeFQDN(rHost)
					if rFQDN != "" && !canon.IsIPAddress(rFQDN) && !strings.EqualFold(rFQDN, effHost) {
						rVHKey := canon.VHostKey(rFQDN)
						if !addedNodes[rVHKey] {
							addedNodes[rVHKey] = true
							mut.Nodes = append(mut.Nodes, model.NodeInput{
								Type:         model.NodeVHost,
								CanonicalKey: rVHKey,
								Label:        rFQDN,
								Properties:   map[string]any{"fqdn": rFQDN},
							})
						}
					}
				}
			}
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

	if len(mut.Nodes) == 0 && len(mut.Edges) == 0 {
		return nil, nil
	}
	return []model.GraphMutation{mut}, nil
}

// cleanProgressLine αφαιρεί ANSI κωδικούς και τυχόν `\r` progress-bar updates του Gobuster.
func cleanProgressLine(s string) string {
	noANSI := ansiRegex.ReplaceAllString(s, "")
	noANSI = strings.TrimRight(noANSI, "\r\n ")
	if idx := strings.LastIndexByte(noANSI, '\r'); idx >= 0 {
		noANSI = noANSI[idx+1:]
	}
	trimmed := strings.TrimSpace(noANSI)
	if strings.HasPrefix(trimmed, "Progress:") || strings.HasPrefix(trimmed, "===") {
		return ""
	}
	return trimmed
}

func splitHostAndPort(hostPort, scheme string) (string, int) {
	defPort := 80
	if scheme == "https" {
		defPort = 443
	}
	if h, pStr, err := net.SplitHostPort(hostPort); err == nil {
		if p, pErr := strconv.Atoi(pStr); pErr == nil && p > 0 {
			return h, p
		}
		return h, defPort
	}
	return strings.Trim(hostPort, "[]"), defPort
}

func statusPriority(code int) int {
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
	default:
		return 30
	}
}

func appendUnique(slice []string, s string) []string {
	for _, it := range slice {
		if it == s {
			return slice
		}
	}
	return append(slice, s)
}

func addEdgeOnce(mut *model.GraphMutation, seen map[string]bool, ed model.EdgeInput) {
	sig := fmt.Sprintf("%s->%s:%s", ed.SourceKey, ed.TargetKey, ed.Relation)
	if seen[sig] {
		return
	}
	seen[sig] = true
	mut.Edges = append(mut.Edges, ed)
}
