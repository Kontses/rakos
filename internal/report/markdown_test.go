package report_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kontses/SecMind/internal/engine"
	"github.com/Kontses/SecMind/internal/ingest"
	"github.com/Kontses/SecMind/internal/model"
	"github.com/Kontses/SecMind/internal/parser/netexec"
	"github.com/Kontses/SecMind/internal/report"
	"github.com/Kontses/SecMind/internal/store"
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

	// 1. Έλεγχος NetExec parser με ANSI escape codes!
	ansiLog := []byte("\x1b[1;34mSMB\x1b[0m         10.10.10.5      445    APP01            \x1b[1;32m[+]\x1b[0m corp.local\\admin_ansi:SecretAnsi!1 (Pwn3d!)\n")
	muts, err := netexec.Parse(ansiLog, model.SourceMeta{ToolName: "netexec"})
	if err != nil || len(muts) == 0 {
		t.Fatalf("αποτυχία NetExec ANSI parse: %v", err)
	}

	// 2. Μαζική εισαγωγή όλων των 4 fixtures (nmap + ffuf + nuclei + netexec).
	router := ingest.NewRouter(eng)
	fixturesDir := filepath.Join("..", "..", "testdata", "fixtures")
	reports, err := router.IngestPath(ctx, fixturesDir)
	if err != nil {
		t.Fatalf("IngestPath απέτυχε: %v", err)
	}
	if len(reports) != 4 {
		t.Fatalf("αναμένονταν 4 αναφορές εισαγωγής (nmap, ffuf, nuclei, netexec), βρέθηκαν %d", len(reports))
	}

	// 3. Επαλήθευση M:N Provenance: Το εύρημα smb-signing-not-required βρέθηκε ΚΑΙ από το nmap ΚΑΙ από το netexec!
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
		t.Fatalf("αναμενόταν διπλό M:N provenance (nmap + netexec) για το smb-signing-not-required: %+v", findings)
	}

	// 4. Έλεγχος ότι τα credentials του NetExec (password + NTLM hash) μπήκαν κανονικά στο v_credentials & Pivot Opportunities!
	creds, err := st.ListCredentials(ctx)
	if err != nil || len(creds) != 2 {
		t.Fatalf("αναμένονταν 2 credentials από το netexec.log (jdoe + svc_deploy), βρέθηκαν %d (err=%v)", len(creds), err)
	}
	pivots, err := st.ListPivotOpportunities(ctx)
	if err != nil || len(pivots) < 2 {
		t.Fatalf("αναμένονταν pivot opportunities από τα valid NetExec creds: %+v (err=%v)", pivots, err)
	}

	// 5. Σήμανση ενός ευρήματος ως VERIFIED & ενός ως FALSE_POSITIVE, και εξαγωγή Markdown Report!
	if actuatorFindingID == "" {
		t.Fatal("δεν βρέθηκε το springboot-actuator finding")
	}
	if _, err := eng.SetStatusByID(ctx, actuatorFindingID, model.StatusVerified, "Εξήχθησαν AWS keys από /actuator/env"); err != nil {
		t.Fatal(err)
	}

	mdRedacted, err := report.GenerateMarkdown(ctx, st, report.Options{
		Title:             "Τελική Αναφορά Pentest — Corp.Local",
		VerifiedOnly:      false,
		IncludeRawSecrets: false,
		GeneratedAt:       time.Date(2026, 11, 29, 15, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("GenerateMarkdown απέτυχε: %v", err)
	}

	// Έλεγχος περιεχομένου αναφοράς:
	// - Περιέχει τίτλο, Critical εύρημα, Writable SMB Share: Finance_Docs, και SHA-256 Evidence Manifest!
	// - ΔΕΝ περιέχει το plaintext password Summer2026!@# (είναι [REDACTED:...])!
	for _, mustHave := range []string{
		"# Τελική Αναφορά Pentest — Corp.Local",
		"Spring Boot Actuator Env Exposed",
		"Writable SMB Share: Finance_Docs",
		"Αλυσίδα Πειστηρίων (Evidence Provenance)",
		"Παράρτημα Ιχνηλασιμότητας (Full Evidence Manifest)",
		"[REDACTED:",
	} {
		if !strings.Contains(mdRedacted, mustHave) {
			t.Fatalf("λείπει το %q από το παραγόμενο Markdown:\n%s", mustHave, mdRedacted)
		}
	}
	if strings.Contains(mdRedacted, "Summer2026!@#") {
		t.Fatal("ΔΙΑΡΡΟΗ ΜΥΣΤΙΚΟΥ στο default redacted Markdown report!")
	}

	// Έλεγχος VerifiedOnly = true -> επιστρέφει μόνο το 1 VERIFIED εύρημα!
	mdVerifiedOnly, err := report.GenerateMarkdown(ctx, st, report.Options{
		VerifiedOnly: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(mdVerifiedOnly, "Spring Boot Actuator Env Exposed") || strings.Contains(mdVerifiedOnly, "Git Config Exposure") {
		t.Fatalf("το VerifiedOnly=true δεν φίλτραρε σωστά τα DISCOVERED ευρήματα:\n%s", mdVerifiedOnly)
	}
}
