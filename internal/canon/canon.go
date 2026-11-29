package canon

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

var (
	// Αναγνώριση τυπικού UUID (8-4-4-4-12 hex).
	uuidRegex = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	// Αναγνώριση μεγάλων hex αναγνωριστικών (π.χ. 24-char MongoDB ObjectID ή SHA hashes >= 16 chars).
	hexIDRegex = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)
)

// DeterministicID παράγει ντετερμινιστικό αναγνωριστικό (π.χ. "nd_9f86d081884c7d65")
// ώστε επαναλαμβανόμενες εισαγωγές να δίνουν πανομοιότυπο γράφημα.
func DeterministicID(prefix, seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return fmt.Sprintf("%s_%s", prefix, hex.EncodeToString(sum[:8]))
}

// IsIPAddress ελέγχει αν η συμβολοσειρά είναι έγκυρη IPv4 ή IPv6 διεύθυνση (χωρίς port).
func IsIPAddress(host string) bool {
	cleaned := strings.Trim(strings.TrimSpace(host), "[]")
	return net.ParseIP(cleaned) != nil
}

// NormalizeHost καθαρίζει IP ή αναγνωριστικό μηχανήματος.
func NormalizeHost(ipOrUID string) string {
	trimmed := strings.Trim(strings.TrimSpace(ipOrUID), "[]")
	if ip := net.ParseIP(trimmed); ip != nil {
		return ip.String()
	}
	return strings.ToLower(trimmed)
}

// HostKey επιστρέφει το κανονικό κλειδί κόμβου HOST: "host:{ip_or_uid}".
func HostKey(ipOrUID string) string {
	return "host:" + NormalizeHost(ipOrUID)
}

// NormalizeFQDN καθαρίζει domain/hostname αφαιρώντας port, κενά και τελική τελεία.
func NormalizeFQDN(fqdn string) string {
	s := strings.TrimSpace(fqdn)
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.TrimSuffix(s, ".")
	return strings.ToLower(s)
}

// VHostKey επιστρέφει το κανονικό κλειδί κόμβου VHOST: "vhost:{fqdn}".
func VHostKey(fqdn string) string {
	return "vhost:" + NormalizeFQDN(fqdn)
}

// ServiceKey επιστρέφει το κανονικό κλειδί υπηρεσίας: "svc:{host_key}:{proto}:{port}".
func ServiceKey(hostKey, proto string, port int) string {
	p := strings.ToLower(strings.TrimSpace(proto))
	if p == "" {
		p = "tcp"
	}
	return fmt.Sprintf("svc:%s:%s:%d", hostKey, p, port)
}

// NormalizeEndpointPath κανονικοποιεί URL path & query parameters:
// 1. Συμπτύσσει αριθμητικά segments (/users/102 -> /users/{int}), UUIDs ({uuid}) και μεγάλα hex IDs ({hex}).
// 2. Ταξινομεί αλφαβητικά τα κλειδιά του query string (?b=2&a=1 -> ?a&b) για αποφυγή έκρηξης κόμβων.
func NormalizeEndpointPath(rawURLOrPath string) string {
	raw := strings.TrimSpace(rawURLOrPath)
	if raw == "" {
		return "/"
	}

	var pathPart string
	var rawQuery string
	parsedAsURL := false

	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Host != "" {
			parsedAsURL = true
			pathPart = u.Path
			rawQuery = u.RawQuery
		}
	}
	if !parsedAsURL {
		if idx := strings.IndexByte(raw, '?'); idx >= 0 {
			pathPart = raw[:idx]
			rawQuery = raw[idx+1:]
		} else {
			pathPart = raw
		}
	}
	// Αφαίρεση τυχόν fragment (#...)
	if idx := strings.IndexByte(rawQuery, '#'); idx >= 0 {
		rawQuery = rawQuery[:idx]
	}
	if idx := strings.IndexByte(pathPart, '#'); idx >= 0 {
		pathPart = pathPart[:idx]
	}

	if pathPart == "" {
		pathPart = "/"
	}
	if !strings.HasPrefix(pathPart, "/") {
		pathPart = "/" + pathPart
	}

	rawSegments := strings.Split(pathPart, "/")
	normSegments := make([]string, 0, len(rawSegments))
	for _, seg := range rawSegments {
		if seg == "" {
			continue
		}
		normSegments = append(normSegments, parameterizeSegment(seg))
	}

	normPath := "/"
	if len(normSegments) > 0 {
		normPath = "/" + strings.Join(normSegments, "/")
	}

	if rawQuery == "" {
		return normPath
	}

	values, err := url.ParseQuery(rawQuery)
	if err != nil || len(values) == 0 {
		return normPath
	}

	keys := make([]string, 0, len(values))
	for k := range values {
		k = strings.TrimSpace(k)
		if k != "" {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return normPath
	}
	sort.Strings(keys)
	return normPath + "?" + strings.Join(keys, "&")
}

func parameterizeSegment(seg string) string {
	if isAllDigits(seg) {
		return "{int}"
	}
	if uuidRegex.MatchString(seg) {
		return "{uuid}"
	}
	if hexIDRegex.MatchString(seg) {
		return "{hex}"
	}
	return seg
}

func isAllDigits(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// EndpointKey επιστρέφει το κανονικό κλειδί ENDPOINT και το κανονικοποιημένο path.
func EndpointKey(serviceKey, vhostOrIP, method, rawURLOrPath string) (string, string) {
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" {
		m = "GET"
	}
	host := NormalizeFQDN(vhostOrIP)
	if IsIPAddress(host) {
		host = NormalizeHost(host)
	}
	normPath := NormalizeEndpointPath(rawURLOrPath)
	key := fmt.Sprintf("ep:%s:%s:%s:%s", serviceKey, host, m, normPath)
	return key, normPath
}

// CredentialKey παράγει κανονικό κλειδί CREDENTIAL χωρίς να εκθέτει το plaintext μυστικό στο κλειδί.
func CredentialKey(scope, username, secretValue string) string {
	sc := strings.ToLower(strings.TrimSpace(scope))
	if sc == "" {
		sc = "local"
	}
	user := strings.ToLower(strings.TrimSpace(username))
	sum := sha256.Sum256([]byte(secretValue))
	fp := hex.EncodeToString(sum[:6])
	return fmt.Sprintf("cred:%s:%s:%s", sc, user, fp)
}

// FindingKey παράγει κανονικό κλειδί FINDING για συγκεκριμένο στόχο και detector/template.
func FindingKey(targetKey, detectorID string) string {
	det := strings.ToLower(strings.TrimSpace(detectorID))
	return fmt.Sprintf("find:%s:%s", targetKey, det)
}

// ArtifactKey παράγει κανονικό κλειδί ARTIFACT.
func ArtifactKey(sha256OrSlug string) string {
	return "art:" + strings.ToLower(strings.TrimSpace(sha256OrSlug))
}
