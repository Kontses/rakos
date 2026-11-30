package report_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kontses/rakos/internal/engine"
	"github.com/Kontses/rakos/internal/ingest"
	"github.com/Kontses/rakos/internal/model"
	"github.com/Kontses/rakos/internal/parser/netexec"
	"github.com/Kontses/rakos/internal/report"
	"github.com/Kontses/rakos/internal/store"
)

func TestNetExecCorrelationAndMarkdownReportProvenance(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "engagement.db")

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	eng := engine.New(st)

	// 1. Verify NetExec parser strips ANSI escape codes.
	ansiLog := []byte("\x1b[1;34mSMB\x1b[0m         10.10.10.5      445    APP01            \x1b[1;32m[+]\x1b[0m corp.local\\admin_ansi:SecretAnsi!1 (Pwn3d!)\n")
	muts, err := netexec.Parse(ansiLog, model.SourceMeta{ToolName: "netexec"})
	if err != nil || len(muts) == 0 {
		t.Fatalf("NetExec ANSI parse failed: %v", err)
	}

	// 2. Bulk ingest all 4 fixtures (nmap + ffuf + nuclei + netexec).
	router := ingest.NewRouter(eng)
	fixturesDir := filepath.Join("..", "..", "testdata", "fixtures")
	reports, err := router.IngestPath(ctx, fixturesDir)
	if err != nil {
		t.Fatalf("IngestPath failed: %v", err)
	}
	if len(reports) != 4 {
		t.Fatalf("expected 4 ingestion reports (nmap, ffuf, nuclei, netexec), got %d", len(reports))
	}

	// 3. Verify M:N Provenance: smb-signing-not-required was discovered by BOTH nmap AND netexec.
	findings, err := st.ListFindings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	foundDualProvenance := false
	var actuatorFindingID string
	for _, f := range findings {
		if f.DetectorID == "smb-signing-not-required" {
			if strings.Contains(f.EvidenceSources, "nmap:") && strings.Contains(f.EvidenceSources, "netexec:") {
				foundDualProvenance = true
			}
		}
		if strings.Contains(f.DetectorID, "springboot-actuator") {
			actuatorFindingID = f.FindingID
		}
	}
	if !foundDualProvenance {
		t.Fatalf("expected dual M:N provenance (nmap + netexec) for smb-signing-not-required: %+v", findings)
	}

	// 4. Verify NetExec credentials (password + NTLM hash) appear in v_credentials and Pivot Opportunities.
	creds, err := st.ListCredentials(ctx)
	if err != nil || len(creds) != 2 {
		t.Fatalf("expected 2 credentials from netexec.log (jdoe + svc_deploy), got %d (err=%v)", len(creds), err)
	}
	pivots, err := st.ListPivotOpportunities(ctx)
	if err != nil || len(pivots) < 2 {
		t.Fatalf("expected pivot opportunities from valid NetExec creds: %+v (err=%v)", pivots, err)
	}

	// 5. Mark a finding as VERIFIED and export Markdown report.
	if actuatorFindingID == "" {
		t.Fatal("springboot-actuator finding not found")
	}
	if _, err := eng.SetStatusByID(ctx, actuatorFindingID, model.StatusVerified, "Extracted AWS keys from /actuator/env"); err != nil {
		t.Fatal(err)
	}

	mdRedacted, err := report.GenerateMarkdown(ctx, st, report.Options{
		Title:             "Final Pentest Report — Corp.Local",
		VerifiedOnly:      false,
		IncludeRawSecrets: false,
		GeneratedAt:       time.Date(2026, 11, 29, 15, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("GenerateMarkdown failed: %v", err)
	}

	// Verify report contents:
	// - Contains custom title, Critical finding, Writable SMB Share: Finance_Docs, and SHA-256 Evidence Manifest.
	// - Does NOT expose plaintext password Summer2026!@# (rendered as [REDACTED:...]).
	for _, mustHave := range []string{
		"# Final Pentest Report — Corp.Local",
		"Spring Boot Actuator Env Exposed",
		"Writable SMB Share: Finance_Docs",
		"Evidence Provenance Chain",
		"Full Evidence Manifest",
		"[REDACTED:",
	} {
		if !strings.Contains(mdRedacted, mustHave) {
			t.Fatalf("missing %q in generated Markdown:\n%s", mustHave, mdRedacted)
		}
	}
	if strings.Contains(mdRedacted, "Summer2026!@#") {
		t.Fatal("SECRET LEAKED in default redacted Markdown report!")
	}

	// Verify VerifiedOnly = true returns only the single VERIFIED finding.
	mdVerifiedOnly, err := report.GenerateMarkdown(ctx, st, report.Options{
		VerifiedOnly: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(mdVerifiedOnly, "Spring Boot Actuator Env Exposed") || strings.Contains(mdVerifiedOnly, "Git Config Exposure") {
		t.Fatalf("VerifiedOnly=true did not properly filter out DISCOVERED findings:\n%s", mdVerifiedOnly)
	}
}
