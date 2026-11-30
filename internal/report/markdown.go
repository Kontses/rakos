package report

import (
	"bytes"
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Kontses/rakos/internal/model"
	"github.com/Kontses/rakos/internal/store"
)

// Options configures the Markdown report export parameters.
type Options struct {
	Title             string
	VerifiedOnly      bool
	IncludeRawSecrets bool
	GeneratedAt       time.Time
}

// GenerateMarkdown produces a complete, provenance-backed security assessment report in GitHub-Flavored Markdown,
// linking each finding to its exact SHA-256 evidence records from the edge_evidence table.
func GenerateMarkdown(ctx context.Context, st *store.Store, opts Options) (string, error) {
	title := strings.TrimSpace(opts.Title)
	if title == "" {
		title = "Rakos — Security Assessment Report"
	}
	genTime := opts.GeneratedAt
	if genTime.IsZero() {
		genTime = time.Now().UTC()
	}

	stats, err := st.Stats(ctx)
	if err != nil {
		return "", err
	}
	hosts, err := st.ListHostSummaries(ctx)
	if err != nil {
		return "", err
	}
	allFindings, err := st.ListFindings(ctx)
	if err != nil {
		return "", err
	}
	creds, err := st.ListCredentials(ctx)
	if err != nil {
		return "", err
	}
	pivots, err := st.ListPivots(ctx)
	if err != nil {
		return "", err
	}
	allEvidence, err := st.ListAllEvidence(ctx)
	if err != nil {
		return "", err
	}

	var activeFindings []store.FindingRow
	verifiedCount := 0
	triageExcludedCount := 0
	sevCounts := map[string]int{
		"critical": 0,
		"high":     0,
		"medium":   0,
		"low":      0,
		"info":     0,
	}

	for _, f := range allFindings {
		stUpper := strings.ToUpper(f.Status)
		if stUpper == string(model.StatusFalsePositive) || stUpper == string(model.StatusOutOfScope) {
			triageExcludedCount++
			continue
		}
		if stUpper == string(model.StatusVerified) {
			verifiedCount++
		} else if opts.VerifiedOnly {
			continue
		}
		sevKey := normalizeSeverity(f.Severity)
		sevCounts[sevKey]++
		activeFindings = append(activeFindings, f)
	}

	// Sort findings: first by severity (Critical -> Info), then VERIFIED before DISCOVERED, then alphabetically.
	sort.Slice(activeFindings, func(i, j int) bool {
		ri := severityRank(activeFindings[i].Severity)
		rj := severityRank(activeFindings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		si := model.StatusRank(model.EdgeStatus(activeFindings[i].Status))
		sj := model.StatusRank(model.EdgeStatus(activeFindings[j].Status))
		if si != sj {
			return si > sj
		}
		return activeFindings[i].Title < activeFindings[j].Title
	})

	var buf bytes.Buffer

	// 1. Title & Summary
	fmt.Fprintf(&buf, "# %s\n\n", title)
	fmt.Fprintf(&buf, "- **Generated At (UTC):** `%s`\n", genTime.UTC().Format(time.RFC3339))
	fmt.Fprintf(&buf, "- **Total Graph Nodes:** `%d` | **Total Edges:** `%d` | **Evidence Records:** `%d`\n\n",
		stats.TotalNodes, stats.TotalEdges, stats.TotalEvidence)

	buf.WriteString("## 1. Executive Summary\n\n")
	buf.WriteString("| Severity | Count |\n")
	buf.WriteString("| :--- | :---: |\n")
	fmt.Fprintf(&buf, "| **CRITICAL** | %d |\n", sevCounts["critical"])
	fmt.Fprintf(&buf, "| **HIGH** | %d |\n", sevCounts["high"])
	fmt.Fprintf(&buf, "| **MEDIUM** | %d |\n", sevCounts["medium"])
	fmt.Fprintf(&buf, "| **LOW** | %d |\n", sevCounts["low"])
	fmt.Fprintf(&buf, "| **INFO** | %d |\n\n", sevCounts["info"])
	fmt.Fprintf(&buf, "> **Triage Statistics:** Verified (`VERIFIED`): **%d** | Excluded (`FALSE_POSITIVE` / `OUT_OF_SCOPE`): **%d**\n\n",
		verifiedCount, triageExcludedCount)

	// 2. Host Inventory
	buf.WriteString("## 2. Host Inventory\n\n")
	if len(hosts) == 0 {
		buf.WriteString("_No HOST nodes recorded._\n\n")
	} else {
		buf.WriteString("| Host ID | IP Address | Operating System | Access Level | Open Services | Virtual Hosts (VHosts) |\n")
		buf.WriteString("| :--- | :--- | :--- | :---: | :---: | :--- |\n")
		for _, h := range hosts {
			fmt.Fprintf(&buf, "| `%s` | `%s` | %s | `%s` | %d | %s |\n",
				h.HostID, h.IPOrName, mdEscape(orDash(h.OS)), h.AccessLevel, h.OpenServices, mdEscape(orDash(h.VHosts)))
		}
		buf.WriteString("\n")
	}

	if len(pivots) > 0 {
		buf.WriteString("### 2.1. Internal Subnets & Pivot Routes\n\n")
		buf.WriteString("| Subnet ID | Subnet (CIDR) | Gateway Host | Tool | Interface | Proxy | Hosts in CIDR |\n")
		buf.WriteString("| :--- | :--- | :--- | :--- | :--- | :--- | :---: |\n")
		for _, p := range pivots {
			fmt.Fprintf(&buf, "| `%s` | `%s` | `%s` | `%s` | `%s` | `%s` | %d |\n",
				p.SubnetID, p.CIDR, orDash(p.ViaHost), orDash(p.PivotTool), orDash(p.TunnelIface), orDash(p.ProxyURL), p.HostsInSubnet)
		}
		buf.WriteString("\n")
	}

	// 3. Detailed Findings & Provenance
	buf.WriteString("## 3. Detailed Findings & Evidence Provenance\n\n")
	if len(activeFindings) == 0 {
		buf.WriteString("_No findings matched the export criteria._\n\n")
	} else {
		for idx, f := range activeFindings {
			catLabel := strings.ToUpper(orDash(f.Category))
			fmt.Fprintf(&buf, "### 3.%d. [%s | %s] %s\n\n", idx+1, strings.ToUpper(normalizeSeverity(f.Severity)), catLabel, f.Title)
			fmt.Fprintf(&buf, "- **Finding ID:** `%s` (Edge: `%s`)\n", f.FindingID, f.EdgeID)
			fmt.Fprintf(&buf, "- **Category:** `%s` | **Verification Status:** `%s`\n", catLabel, f.Status)
			fmt.Fprintf(&buf, "- **Target:** `%s` (%s)\n", f.TargetLabel, f.TargetType)
			if f.MatchedAt != "" {
				fmt.Fprintf(&buf, "- **Matched At:** `%s`\n", f.MatchedAt)
			}
			if f.DetectorID != "" {
				fmt.Fprintf(&buf, "- **Detector / Template ID:** `%s`\n", f.DetectorID)
			}

			if fNode, nErr := st.GetNodeByID(ctx, f.FindingID); nErr == nil && fNode != nil {
				if desc, ok := fNode.Properties["description"].(string); ok && strings.TrimSpace(desc) != "" {
					fmt.Fprintf(&buf, "\n**Technical Details / Observations:**\n\n%s\n", strings.TrimSpace(desc))
				}
			}

			evList, _ := st.GetEvidenceByIDOrRef(ctx, f.EdgeID)
			if len(evList) == 0 {
				evList, _ = st.GetEvidenceByIDOrRef(ctx, f.FindingID)
			}

			buf.WriteString("\n**Evidence Provenance Chain:**\n\n")
			if len(evList) == 0 {
				buf.WriteString("_No linked evidence records found._\n\n")
			} else {
				buf.WriteString("| Evidence ID | Tool | Source File | SHA-256 Hash | Recorded At | Notes |\n")
				buf.WriteString("| :--- | :--- | :--- | :--- | :--- | :--- |\n")
				for _, ev := range evList {
					hashDisplay := orDash(ev.SHA256Hash)
					if len(hashDisplay) > 16 {
						hashDisplay = "`" + hashDisplay[:16] + "...`"
					}
					srcFile := orDash(ev.RawFilePath)
					if srcFile != "-" {
						srcFile = "`" + srcFile + "`"
					}
					fmt.Fprintf(&buf, "| `%s` | `%s` | %s | %s | `%s` | %s |\n",
						ev.ID, ev.SourceTool, srcFile, hashDisplay, ev.IngestedAt, mdEscape(orDash(ev.Notes)))
				}
				buf.WriteString("\n")
			}
		}
	}

	// 4. Discovered Credentials Matrix
	buf.WriteString("## 4. Credentials Matrix\n\n")
	if len(creds) == 0 {
		buf.WriteString("_No credentials recorded._\n\n")
	} else {
		buf.WriteString("| Cred/Secret ID | Scope / Domain | Username | Type | Secret Value | Authenticated Targets | Failed Targets | Leaked From |\n")
		buf.WriteString("| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n")
		for _, c := range creds {
			secretOut := "-"
			if c.SecretValue != "" {
				secretOut = fmt.Sprintf("[REDACTED:%s]", c.CredID)
				if opts.IncludeRawSecrets {
					secretOut = c.SecretValue
				}
			}
			fmt.Fprintf(&buf, "| `%s` | `%s` | `%s` | `%s` | `%s` | %s | %s | %s |\n",
				c.CredID, c.Scope, c.Username, orDash(c.SecretType), mdEscape(secretOut),
				mdEscape(orDash(c.AuthenticatedTargets)), mdEscape(orDash(c.FailedTargets)), mdEscape(orDash(c.LeakedFrom)))
		}
		buf.WriteString("\n")
	}

	// 5. Full Evidence Manifest Appendix (Complete SHA-256 Hashes)
	buf.WriteString("## 5. Full Evidence Manifest\n\n")
	if len(allEvidence) == 0 {
		buf.WriteString("_No evidence recorded._\n")
	} else {
		buf.WriteString("| Evidence ID | Tool | File Path | Full SHA-256 Hash | Ingested At |\n")
		buf.WriteString("| :--- | :--- | :--- | :--- | :--- |\n")
		for _, ev := range allEvidence {
			fullHash := "-"
			if ev.SHA256Hash != "" {
				fullHash = "`" + ev.SHA256Hash + "`"
			}
			fileOut := "-"
			if ev.RawFilePath != "" {
				fileOut = "`" + ev.RawFilePath + "`"
			}
			fmt.Fprintf(&buf, "| `%s` | `%s` | %s | %s | `%s` |\n",
				ev.ID, ev.SourceTool, fileOut, fullHash, ev.IngestedAt)
		}
	}

	return buf.String(), nil
}

func normalizeSeverity(sev string) string {
	s := strings.ToLower(strings.TrimSpace(sev))
	switch s {
	case "critical", "high", "medium", "low", "info":
		return s
	default:
		return "info"
	}
}

func severityRank(sev string) int {
	switch normalizeSeverity(sev) {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	default:
		return 1
	}
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func mdEscape(s string) string {
	replaced := strings.ReplaceAll(s, "|", `\|`)
	replaced = strings.ReplaceAll(replaced, "\n", " ")
	return strings.TrimSpace(replaced)
}
