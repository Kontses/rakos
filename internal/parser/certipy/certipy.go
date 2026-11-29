package certipy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/Kontses/SecMind/internal/canon"
	"github.com/Kontses/SecMind/internal/model"
)

type certipyOutput struct {
	CertificateAuthorities map[string]certipyCA       `json:"Certificate Authorities"`
	CertificateTemplates   map[string]certipyTemplate `json:"Certificate Templates"`
}

type certipyCA struct {
	CAName          string            `json:"CA Name"`
	DNSName         string            `json:"DNS Name"`
	WebEnrollment   any               `json:"Web Enrollment"`
	Vulnerabilities map[string]string `json:"[!] Vulnerabilities"`
}

type certipyTemplate struct {
	TemplateName           string            `json:"Template Name"`
	DisplayName            string            `json:"Display Name"`
	Enabled                bool              `json:"Enabled"`
	CertificateAuthorities []string          `json:"Certificate Authorities"`
	ClientAuthentication   bool              `json:"Client Authentication"`
	EnrolleeSuppliesSubj   bool              `json:"Enrollee Supplies Subject"`
	Vulnerabilities        map[string]string `json:"[!] Vulnerabilities"`
}

// LooksLikeCertipyJSON ελέγχει αν ένα JSON αντικείμενο προέρχεται από `certipy find -json`.
func LooksLikeCertipyJSON(raw []byte) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' || !json.Valid(trimmed) {
		return false
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &probe); err != nil {
		return false
	}
	_, hasCAs := probe["Certificate Authorities"]
	_, hasTemplates := probe["Certificate Templates"]
	return hasCAs || hasTemplates
}

// Parse μετατρέπει έξοδο `certipy find -json` σε κόμβους VHOST (CAs) και FINDING με category=AD_ABUSE (ESC1–ESC15).
func Parse(raw []byte, _ model.SourceMeta) ([]model.GraphMutation, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("κενό αρχείο Certipy JSON")
	}

	var doc certipyOutput
	if err := json.Unmarshal(trimmed, &doc); err != nil {
		return nil, fmt.Errorf("αποτυχία Certipy JSON unmarshal: %w", err)
	}

	var mut model.GraphMutation
	seenNodes := make(map[string]bool)
	caKeyByName := make(map[string]string)

	// 1. Επεξεργασία Certificate Authorities (CAs).
	for _, caKey := range sortedMapKeys(doc.CertificateAuthorities) {
		ca := doc.CertificateAuthorities[caKey]
		dns := canon.NormalizeFQDN(ca.DNSName)
		if dns == "" {
			dns = strings.ToLower(strings.TrimSpace(ca.CAName))
		}
		if dns == "" {
			continue
		}

		vhKey := canon.VHostKey(dns)
		if !seenNodes[vhKey] {
			seenNodes[vhKey] = true
			mut.Nodes = append(mut.Nodes, model.NodeInput{
				Type:         model.NodeVHost,
				CanonicalKey: vhKey,
				Label:        dns,
				Properties: map[string]any{
					"fqdn":    dns,
					"ca_name": ca.CAName,
					"role":    "ADCS_CA",
				},
			})
		}
		if ca.CAName != "" {
			caKeyByName[ca.CAName] = vhKey
		}

		for _, escCode := range sortedStringMapKeys(ca.Vulnerabilities) {
			reason := ca.Vulnerabilities[escCode]
			detID := fmt.Sprintf("certipy-%s:%s", strings.ToLower(escCode), strings.ToLower(ca.CAName))
			fKey := canon.FindingKey(vhKey, detID)
			mut.Nodes = append(mut.Nodes, model.NodeInput{
				Type:         model.NodeFinding,
				CanonicalKey: fKey,
				Label:        fmt.Sprintf("ADCS %s on CA %s", strings.ToUpper(escCode), ca.CAName),
				Properties: map[string]any{
					"category":    string(model.CategoryADAbuse),
					"detector_id": detID,
					"esc_code":    strings.ToUpper(escCode),
					"severity":    escSeverity(escCode),
					"matched_at":  dns,
					"description": reason,
				},
			})
			mut.Edges = append(mut.Edges, model.EdgeInput{
				SourceKey:  vhKey,
				TargetKey:  fKey,
				Relation:   model.RelHasFinding,
				Status:     model.StatusDiscovered,
				Confidence: 95,
			})
		}
	}

	// 2. Επεξεργασία Ευάλωτων Certificate Templates (ESC1, ESC2, ESC3, ESC4, ESC9, ESC13, ESC15 κ.λπ.).
	for _, tplIdx := range sortedMapKeys(doc.CertificateTemplates) {
		tpl := doc.CertificateTemplates[tplIdx]
		if len(tpl.Vulnerabilities) == 0 {
			continue
		}

		anchorKey := ""
		matchedAt := tpl.TemplateName
		for _, caName := range tpl.CertificateAuthorities {
			if k, ok := caKeyByName[caName]; ok {
				anchorKey = k
				matchedAt = fmt.Sprintf("%s (Template: %s)", caName, tpl.TemplateName)
				break
			}
		}
		if anchorKey == "" {
			// Fallback αν το JSON δεν περιείχε το αντίστοιχο CA αντικείμενο.
			fallbackCA := "adcs.local"
			if len(tpl.CertificateAuthorities) > 0 && tpl.CertificateAuthorities[0] != "" {
				fallbackCA = strings.ToLower(strings.ReplaceAll(tpl.CertificateAuthorities[0], " ", "-"))
			}
			anchorKey = canon.VHostKey(fallbackCA)
			if !seenNodes[anchorKey] {
				seenNodes[anchorKey] = true
				mut.Nodes = append(mut.Nodes, model.NodeInput{
					Type:         model.NodeVHost,
					CanonicalKey: anchorKey,
					Label:        fallbackCA,
					Properties:   map[string]any{"fqdn": fallbackCA, "role": "ADCS_CA"},
				})
			}
		}

		for _, escCode := range sortedStringMapKeys(tpl.Vulnerabilities) {
			reason := tpl.Vulnerabilities[escCode]
			detID := fmt.Sprintf("certipy-%s:%s", strings.ToLower(escCode), strings.ToLower(tpl.TemplateName))
			fKey := canon.FindingKey(anchorKey, detID)
			mut.Nodes = append(mut.Nodes, model.NodeInput{
				Type:         model.NodeFinding,
				CanonicalKey: fKey,
				Label:        fmt.Sprintf("ADCS %s — Vulnerable Template '%s'", strings.ToUpper(escCode), tpl.TemplateName),
				Properties: map[string]any{
					"category":                  string(model.CategoryADAbuse),
					"detector_id":               detID,
					"esc_code":                  strings.ToUpper(escCode),
					"template_name":             tpl.TemplateName,
					"enrollee_supplies_subject": tpl.EnrolleeSuppliesSubj,
					"client_authentication":     tpl.ClientAuthentication,
					"severity":                  escSeverity(escCode),
					"matched_at":                matchedAt,
					"description":               reason,
				},
			})
			mut.Edges = append(mut.Edges, model.EdgeInput{
				SourceKey:  anchorKey,
				TargetKey:  fKey,
				Relation:   model.RelHasFinding,
				Status:     model.StatusDiscovered,
				Confidence: 95,
			})
		}
	}

	return []model.GraphMutation{mut}, nil
}

func escSeverity(code string) string {
	switch strings.ToUpper(strings.TrimSpace(code)) {
	case "ESC1", "ESC2", "ESC3", "ESC4", "ESC8", "ESC9", "ESC13", "ESC15":
		return "critical"
	default:
		return "high"
	}
}

func sortedMapKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedStringMapKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
