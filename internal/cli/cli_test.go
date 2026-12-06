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
		t.Fatalf("CLI %v failed: %v (stderr: %s)", args, err, errBuf.String())
	}
	return outBuf.String()
}

func TestEndToEndPentestCLIWorkflow(t *testing.T) {
	wsDir := t.TempDir()
	dbPath := filepath.Join(wsDir, "engagement.db")
	fixturesDir := filepath.Join("..", "..", "testdata", "fixtures")

	// 1. Initialize workspace (Kali ~/Targets layout: recon/, exploits/, loot/, evidence/).
	initOut := runCLI(t, dbPath, "init", wsDir)
	if !strings.Contains(initOut, "recon/") || !strings.Contains(initOut, "exploits/") {
		t.Fatalf("unexpected init output: %s", initOut)
	}

	// 2. Bulk ingest fixtures directory (nmap + ffuf + nuclei + netexec).
	ingestOut := runCLI(t, dbPath, "ingest", fixturesDir)
	if !strings.Contains(ingestOut, "4 new/updated files") {
		t.Fatalf("expected 4 ingested files: %s", ingestOut)
	}

	// 3. Add a valid credential for 10.10.10.5 (which still has access_level=NONE).
	runCLI(t, dbPath, "cred", "add",
		"--user", "jdoe",
		"--secret", "Summer2026!@#",
		"--scope", "corp.local",
		"--type", "password",
		"--auth-to", "10.10.10.5",
		"--leaked-from", "metadata_report.pdf",
		"--verified",
	)

	// 4. Check gaps -> must surface the pivot opportunity on 10.10.10.5.
	gapsBefore := runCLI(t, dbPath, "gaps")
	if !strings.Contains(gapsBefore, "corp.local\\jdoe") || !strings.Contains(gapsBefore, "10.10.10.5") {
		t.Fatalf("gaps should highlight the pivot opportunity: %s", gapsBefore)
	}

	// 5. Once the analyst obtains a shell (set-access USER), the pivot is no longer pending.
	runCLI(t, dbPath, "host", "set-access", "10.10.10.5", "USER")
	gapsAfter := runCLI(t, dbPath, "gaps")
	if strings.Contains(gapsAfter, "corp.local\\jdoe") {
		t.Fatalf("after set-access USER, host should not appear as a pending pivot: %s", gapsAfter)
	}

	// 6. Add a manual business-logic note and mark a scanner finding as FALSE_POSITIVE.
	runCLI(t, dbPath, "note",
		"--target", "api.corp.local",
		"--title", "IDOR on /api/v1/users/102 leaks stacktrace",
		"--severity", "high",
	)

	findingsJSON := runCLI(t, dbPath, "findings", "--json")
	var findings []store.FindingRow
	if err := json.Unmarshal([]byte(findingsJSON), &findings); err != nil {
		t.Fatalf("failed to unmarshal findings JSON: %v", err)
	}
	if len(findings) != 5 {
		t.Fatalf("expected 5 findings (4 automated + 1 manual), got %d", len(findings))
	}

	var smbFindingID string
	for _, f := range findings {
		if f.DetectorID == "smb-signing-not-required" {
			smbFindingID = f.FindingID
			break
		}
	}
	if smbFindingID == "" {
		t.Fatal("smb-signing-not-required finding not found")
	}

	runCLI(t, dbPath, "fp", smbFindingID, "-m", "Internal VLAN out of relay scope")

	fpOnly := runCLI(t, dbPath, "findings", "--status", "FALSE_POSITIVE")
	if !strings.Contains(fpOnly, smbFindingID) {
		t.Fatalf("finding did not appear in FALSE_POSITIVE list: %s", fpOnly)
	}

	// 7. Έλεγχος creds (by default redacted, με --reveal εμφανίζεται το cleartext) & trace.
	credsDefault := runCLI(t, dbPath, "creds")
	if strings.Contains(credsDefault, "Summer2026!@#") || !strings.Contains(credsDefault, "[REDACTED:") {
		t.Fatalf("CLI creds must redact secrets by default: %s", credsDefault)
	}
	credsRevealed := runCLI(t, dbPath, "creds", "--reveal")
	if !strings.Contains(credsRevealed, "Summer2026!@#") {
		t.Fatalf("CLI creds --reveal should display plaintext secret to the analyst: %s", credsRevealed)
	}

	traceJSON := runCLI(t, dbPath, "trace", "10.10.10.5", "--max-nodes", "6", "--json")
	if strings.Contains(traceJSON, "Summer2026!@#") || !strings.Contains(traceJSON, "[REDACTED:") {
		t.Fatalf("trace JSON must redact secrets by default: %s", traceJSON)
	}
}

func TestKaliTargetsWalkUpAndTargetEnvFallback(t *testing.T) {
	// 1. Fast-ignore for nmap -oA (.nmap/.gnmap) and screenshot files (.png).
	for _, ignored := range []string{"recon/init.nmap", "recon/init.gnmap", "evidence/proof.png", "notes.md"} {
		if !ingest.ShouldIgnorePath(ignored) {
			t.Fatalf("%s should be fast-ignored by ShouldIgnorePath", ignored)
		}
	}

	tmpRoot := t.TempDir()
	targetsDir := filepath.Join(tmpRoot, "Targets")
	boxDir := filepath.Join(targetsDir, "10.129.41.106")
	dbPath := filepath.Join(boxDir, "engagement.db")

	_ = runCLI(t, dbPath, "init", boxDir, "--agy")

	// 2. Verify Git-style walk-up when the analyst is inside the exploits/ subdirectory.
	exploitsSubdir := filepath.Join(boxDir, "exploits")
	discoveredFromSub := cli.DiscoverDBPath(exploitsSubdir)
	if filepath.Clean(discoveredFromSub) != filepath.Clean(dbPath) {
		t.Fatalf("walk-up discovery failed: got %q, want %q", discoveredFromSub, dbPath)
	}

	// 3. Verify ~/Targets/$TARGET fallback when the analyst is in an unrelated directory.
	t.Setenv("RAKOS_TARGETS_DIR", targetsDir)
	t.Setenv("TARGET", "10.129.41.106")

	unrelatedDir := filepath.Join(tmpRoot, "Scripts")
	_ = os.MkdirAll(unrelatedDir, 0o755)
	discoveredViaTarget := cli.DiscoverDBPath(unrelatedDir)
	if filepath.Clean(discoveredViaTarget) != filepath.Clean(dbPath) {
		t.Fatalf("$TARGET discovery failed: got %q, want %q", discoveredViaTarget, dbPath)
	}

	// 4. Verify CLI commands automatically fall back to $TARGET when --target / --host is omitted.
	runCLI(t, dbPath, "add", "local-port", "--port", "3306", "--service", "mysql")
	runCLI(t, dbPath, "note", "--title", "MySQL running locally on $TARGET", "--severity", "medium")
	traceOut := runCLI(t, dbPath, "trace")
	if !strings.Contains(traceOut, "10.129.41.106") || !strings.Contains(traceOut, "3306") {
		t.Fatalf("automatic $TARGET fallback in add local-port / note / trace failed:\n%s", traceOut)
	}

	// 5. Verify per-subcommand --help and embedded man page (rakos man).
	addHelp := runCLI(t, dbPath, "add", "--help")
	if !strings.Contains(addHelp, "rakos add identity") {
		t.Fatalf("subcommand --help failed:\n%s", addHelp)
	}
	manOut := runCLI(t, dbPath, "man")
	if !strings.Contains(manOut, ".TH RAKOS 1") {
		t.Fatalf("rakos man failed:\n%s", manOut)
	}
}

func TestPathAwareMkTargetSetTargetAndShellHook(t *testing.T) {
	tmpRoot := t.TempDir()
	targetsDir := filepath.Join(tmpRoot, "Targets")
	outsideDir := filepath.Join(tmpRoot, "Downloads")
	_ = os.MkdirAll(targetsDir, 0o755)
	_ = os.MkdirAll(outsideDir, 0o755)

	t.Setenv("RAKOS_TARGETS_DIR", targetsDir)
	t.Setenv("RAKOS_DB", "")

	runRaw := func(args ...string) string {
		t.Helper()
		var outBuf, errBuf bytes.Buffer
		app := cli.NewApp(&outBuf, &errBuf)
		if err := app.Run(context.Background(), args); err != nil {
			t.Fatalf("command %v failed: %v (stderr: %s)", args, err, errBuf.String())
		}
		return outBuf.String()
	}

	// 1. Mode 1: Nested relative path from anywhere (`mktarget HTB/Theory/SQLi-Lab`).
	abs1, name1, err := cli.ResolveMkTargetPath("HTB/Theory/SQLi-Lab", outsideDir, targetsDir)
	if err != nil {
		t.Fatalf("ResolveMkTargetPath failed: %v", err)
	}
	wantDir1 := filepath.Join(targetsDir, "HTB", "Theory", "SQLi-Lab")
	if filepath.Clean(abs1) != filepath.Clean(wantDir1) || name1 != "SQLi-Lab" {
		t.Fatalf("Mode 1 resolution mismatch: got (%s, %s), want (%s, SQLi-Lab)", abs1, name1, wantDir1)
	}

	// Execute `rakos target mk --shell-eval HTB/Theory/SQLi-Lab` (as invoked by mktarget).
	evalOut := runRaw("target", "mk", "--shell-eval", "HTB/Theory/SQLi-Lab")
	lines := strings.Split(strings.TrimSpace(evalOut), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 output lines from --shell-eval, got %d: %q", len(lines), evalOut)
	}
	if filepath.Clean(strings.TrimSpace(lines[0])) != filepath.Clean(wantDir1) {
		t.Fatalf("wrong target_dir: %s", lines[0])
	}
	if strings.TrimSpace(lines[1]) != "SQLi-Lab" {
		t.Fatalf("wrong clean $TARGET name: %s", lines[1])
	}

	// Confirm notes.md creation succeeds cleanly when slashes (/) are in the input path.
	notesBytes, err := os.ReadFile(filepath.Join(wantDir1, "notes.md"))
	if err != nil {
		t.Fatalf("notes.md was not created: %v", err)
	}
	if !strings.Contains(string(notesBytes), "SQLi-Lab") || !strings.Contains(string(notesBytes), "-oA recon/nmap_initial") {
		t.Fatalf("notes.md did not contain expected fields:\n%s", string(notesBytes))
	}

	// 2. Mode 2: User cd's into a category directory (`~/Targets/HTB/Theory`, no engagement.db)
	// and runs `mktarget XSS-Lab` -> should create `~/Targets/HTB/Theory/XSS-Lab`.
	categoryDir := filepath.Join(targetsDir, "HTB", "Theory")
	abs2, name2, err := cli.ResolveMkTargetPath("XSS-Lab", categoryDir, targetsDir)
	if err != nil {
		t.Fatalf("ResolveMkTargetPath (Mode 2) failed: %v", err)
	}
	wantDir2 := filepath.Join(categoryDir, "XSS-Lab")
	if filepath.Clean(abs2) != filepath.Clean(wantDir2) || name2 != "XSS-Lab" {
		t.Fatalf("Mode 2 resolution mismatch (cd inside category): got (%s, %s), want (%s, XSS-Lab)", abs2, name2, wantDir2)
	}

	// 3. Prevent nesting a target inside another target: if already inside active target SQLi-Lab
	// (with $RAKOS_DB set) and running `mktarget 10.129.41.106`, resolve under ~/Targets/10.129.41.106.
	t.Setenv("RAKOS_DB", filepath.Join(wantDir1, "engagement.db"))
	abs3, name3, err := cli.ResolveMkTargetPath("10.129.41.106", wantDir1, targetsDir)
	if err != nil {
		t.Fatalf("ResolveMkTargetPath from active target failed: %v", err)
	}
	wantDir3 := filepath.Join(targetsDir, "10.129.41.106")
	if filepath.Clean(abs3) != filepath.Clean(wantDir3) || name3 != "10.129.41.106" {
		t.Fatalf("resolution from active target mismatch: got (%s, %s), want (%s, 10.129.41.106)", abs3, name3, wantDir3)
	}
	_ = runRaw("target", "mk", "--shell-eval", wantDir3)
	if _, err := os.Stat(filepath.Join(wantDir3, "engagement.db")); err != nil {
		t.Fatalf("new engagement.db should be created at %s despite existing RAKOS_DB", wantDir3)
	}

	// 4. Recursive settarget (`rakos target set SQLi-Lab`) 3 subdirectories deep.
	setOut := runRaw("target", "set", "--shell-eval", "SQLi-Lab")
	setLines := strings.Split(strings.TrimSpace(setOut), "\n")
	if len(setLines) != 3 || filepath.Clean(strings.TrimSpace(setLines[0])) != filepath.Clean(wantDir1) {
		t.Fatalf("recursive settarget failed: %q", setOut)
	}

	// 5. Verify lstargets & shell hooks (zsh, bash, powershell).
	lsOut := runRaw("target", "list")
	if !strings.Contains(lsOut, "HTB/Theory/SQLi-Lab") || !strings.Contains(lsOut, "10.129.41.106") {
		t.Fatalf("target list did not show nested targets:\n%s", lsOut)
	}
	for _, sh := range []string{"zsh", "bash", "powershell"} {
		hook := runRaw("shell", sh)
		if !strings.Contains(hook, "mktarget") || !strings.Contains(hook, "settarget") || !strings.Contains(hook, "lstargets") {
			t.Fatalf("rakos shell %s did not emit expected functions:\n%s", sh, hook)
		}
	}

	// 6. Verify category folder autocomplete (Clients/Acme/, HTB/Theory/) without suggesting leaf target workspaces.
	_ = os.MkdirAll(filepath.Join(targetsDir, "Clients", "Acme"), 0o755)
	dirsOut := runRaw("target", "dirs")
	if !strings.Contains(dirsOut, "Clients/Acme/") || !strings.Contains(dirsOut, "HTB/Theory/") {
		t.Fatalf("target dirs should return all category directories:\n%s", dirsOut)
	}
	if strings.Contains(dirsOut, "SQLi-Lab/") {
		t.Fatalf("target dirs must NOT suggest leaf target workspace as a category:\n%s", dirsOut)
	}

	// 7. Verify ANSI colorized --help (when --color is requested vs plain text in a pipe/buffer) & update --help.
	plainHelp := runRaw("--help")
	if strings.Contains(plainHelp, "\033[") {
		t.Fatalf("in non-TTY buffer, --help must not contain ANSI escape codes")
	}
	coloredHelp := runRaw("--help", "--color")
	if !strings.Contains(coloredHelp, "\033[") {
		t.Fatalf("with --color, --help should contain ANSI colors")
	}
	updHelp := runRaw("update", "--help", "--color")
	if !strings.Contains(updHelp, "rakos update") || !strings.Contains(updHelp, "\033[") {
		t.Fatalf("rakos update --help failed:\n%s", updHelp)
	}
}
