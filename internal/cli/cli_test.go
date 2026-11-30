package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kontses/rakos/internal/cli"
	"github.com/Kontses/rakos/internal/ingest"
	"github.com/Kontses/rakos/internal/store"
)

func runCLI(t *testing.T, dbPath string, args ...string) string {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	app := cli.NewApp(&outBuf, &errBuf)
	fullArgs := append([]string{"--db", dbPath}, args...)
	if err := app.Run(context.Background(), fullArgs); err != nil {
		t.Fatalf("CLI %v απέτυχε: %v (stderr: %s)", args, err, errBuf.String())
	}
	return outBuf.String()
}

func TestEndToEndPentestCLIWorkflow(t *testing.T) {
	wsDir := t.TempDir()
	dbPath := filepath.Join(wsDir, "engagement.db")
	fixturesDir := filepath.Join("..", "..", "testdata", "fixtures")

	// 1. Αρχικοποίηση workspace (Kali ~/Targets layout: recon/, exploits/, loot/, evidence/).
	initOut := runCLI(t, dbPath, "init", wsDir)
	if !strings.Contains(initOut, "recon/") || !strings.Contains(initOut, "exploits/") {
		t.Fatalf("μη αναμενόμενη έξοδος init: %s", initOut)
	}

	// 2. Μαζική εισαγωγή φακέλου fixtures (nmap + ffuf + nuclei + netexec).
	ingestOut := runCLI(t, dbPath, "ingest", fixturesDir)
	if !strings.Contains(ingestOut, "4 νέα/ενημερωμένα αρχεία") {
		t.Fatalf("αναμενόταν εισαγωγή 4 αρχείων: %s", ingestOut)
	}

	// 3. Προσθήκη valid credential για τον 10.10.10.5 (που ακόμα έχει access_level=NONE).
	runCLI(t, dbPath, "cred", "add",
		"--user", "jdoe",
		"--secret", "Summer2026!@#",
		"--scope", "corp.local",
		"--type", "password",
		"--auth-to", "10.10.10.5",
		"--leaked-from", "metadata_report.pdf",
		"--verified",
	)

	// 4. Έλεγχος gaps -> πρέπει να εμφανίζει το pivot opportunity στον 10.10.10.5!
	gapsBefore := runCLI(t, dbPath, "gaps")
	if !strings.Contains(gapsBefore, "corp.local\\jdoe") || !strings.Contains(gapsBefore, "10.10.10.5") {
		t.Fatalf("το gaps έπρεπε να αναδείξει την ευκαιρία pivot: %s", gapsBefore)
	}

	// 5. Μόλις ο αναλυτής πάρει shell (set-access USER), το pivot βγαίνει από τα εκκρεμή!
	runCLI(t, dbPath, "host", "set-access", "10.10.10.5", "USER")
	gapsAfter := runCLI(t, dbPath, "gaps")
	if strings.Contains(gapsAfter, "corp.local\\jdoe") {
		t.Fatalf("μετά το set-access USER δεν έπρεπε να εμφανίζεται ως εκκρεμές pivot: %s", gapsAfter)
	}

	// 6. Προσθήκη χειροκίνητης business-logic σημείωσης & σήμανση παλιού ευρήματος ως FALSE_POSITIVE.
	runCLI(t, dbPath, "note",
		"--target", "api.corp.local",
		"--title", "IDOR στο /api/v1/users/102 επιστρέφει stacktrace",
		"--severity", "high",
	)

	findingsJSON := runCLI(t, dbPath, "findings", "--json")
	var findings []store.FindingRow
	if err := json.Unmarshal([]byte(findingsJSON), &findings); err != nil {
		t.Fatalf("αποτυχία JSON unmarshal findings: %v", err)
	}
	if len(findings) != 5 {
		t.Fatalf("αναμένονταν 5 ευρήματα (4 αυτόματα + 1 manual), βρέθηκαν %d", len(findings))
	}

	var smbFindingID string
	for _, f := range findings {
		if f.DetectorID == "smb-signing-not-required" {
			smbFindingID = f.FindingID
			break
		}
	}
	if smbFindingID == "" {
		t.Fatal("δεν βρέθηκε το smb-signing-not-required finding")
	}

	runCLI(t, dbPath, "fp", smbFindingID, "-m", "Εσωτερικό VLAN εκτός πεδίου relay")

	fpOnly := runCLI(t, dbPath, "findings", "--status", "FALSE_POSITIVE")
	if !strings.Contains(fpOnly, smbFindingID) {
		t.Fatalf("το εύρημα δεν εμφανίστηκε στα FALSE_POSITIVE: %s", fpOnly)
	}

	// 7. Έλεγχος creds (ο χρήστης βλέπει το καθαρό secret) & trace (το secret κρύβεται εξ ορισμού).
	credsOut := runCLI(t, dbPath, "creds")
	if !strings.Contains(credsOut, "Summer2026!@#") {
		t.Fatalf("το CLI creds πρέπει να δείχνει στον αναλυτή το καθαρό secret: %s", credsOut)
	}

	traceJSON := runCLI(t, dbPath, "trace", "10.10.10.5", "--max-nodes", "6", "--json")
	if strings.Contains(traceJSON, "Summer2026!@#") || !strings.Contains(traceJSON, "[REDACTED:") {
		t.Fatalf("το trace JSON πρέπει εξ ορισμού να κάνει redact το secret: %s", traceJSON)
	}
}

func TestKaliTargetsWalkUpAndTargetEnvFallback(t *testing.T) {
	// 1. Fast-ignore για nmap -oA (.nmap/.gnmap) και Flameshot screenshots (.png).
	for _, ignored := range []string{"recon/init.nmap", "recon/init.gnmap", "evidence/proof.png", "notes.md"} {
		if !ingest.ShouldIgnorePath(ignored) {
			t.Fatalf("το %s έπρεπε να αγνοείται ακαριαία από το ShouldIgnorePath", ignored)
		}
	}

	tmpRoot := t.TempDir()
	targetsDir := filepath.Join(tmpRoot, "Targets")
	boxDir := filepath.Join(targetsDir, "10.129.41.106")
	dbPath := filepath.Join(boxDir, "engagement.db")

	_ = runCLI(t, dbPath, "init", boxDir, "--agy")

	// 2. Έλεγχος Git-style Walk-Up όταν ο αναλυτής βρίσκεται μέσα στον υποφάκελο exploits/!
	exploitsSubdir := filepath.Join(boxDir, "exploits")
	discoveredFromSub := cli.DiscoverDBPath(exploitsSubdir)
	if filepath.Clean(discoveredFromSub) != filepath.Clean(dbPath) {
		t.Fatalf("το Walk-Up discovery απέτυχε: βρέθηκε %q αντί %q", discoveredFromSub, dbPath)
	}

	// 3. Έλεγχος ~/Targets/$TARGET fallback όταν ο αναλυτής βρίσκεται σε άσχετο φάκελο!
	t.Setenv("RAKOS_TARGETS_DIR", targetsDir)
	t.Setenv("TARGET", "10.129.41.106")

	unrelatedDir := filepath.Join(tmpRoot, "Scripts")
	_ = os.MkdirAll(unrelatedDir, 0o755)
	discoveredViaTarget := cli.DiscoverDBPath(unrelatedDir)
	if filepath.Clean(discoveredViaTarget) != filepath.Clean(dbPath) {
		t.Fatalf("το $TARGET discovery απέτυχε: βρέθηκε %q αντί %q", discoveredViaTarget, dbPath)
	}

	// 4. Έλεγχος ότι οι εντολές CLI χρησιμοποιούν αυτόματα το $TARGET χωρίς --target / --host!
	runCLI(t, dbPath, "add", "local-port", "--port", "3306", "--service", "mysql")
	runCLI(t, dbPath, "note", "--title", "MySQL running locally on $TARGET", "--severity", "medium")
	traceOut := runCLI(t, dbPath, "trace")
	if !strings.Contains(traceOut, "10.129.41.106") || !strings.Contains(traceOut, "3306") {
		t.Fatalf("το αυτόματο $TARGET fallback σε add local-port / note / trace απέτυχε:\n%s", traceOut)
	}

	// 5. Έλεγχος --help ανά υποεντολή & ενσωματωμένης man page (rakos man).
	addHelp := runCLI(t, dbPath, "add", "--help")
	if !strings.Contains(addHelp, "rakos add identity") {
		t.Fatalf("το subcommand --help απέτυχε:\n%s", addHelp)
	}
	manOut := runCLI(t, dbPath, "man")
	if !strings.Contains(manOut, ".TH RAKOS 1") {
		t.Fatalf("το rakos man απέτυχε:\n%s", manOut)
	}
}
