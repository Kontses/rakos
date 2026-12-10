package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Kontses/rakos/internal/cli"
)

func TestBuildRunPlanFlagInjectionAndWrappers(t *testing.T) {
	fixedTime := time.Date(2026, 12, 6, 19, 50, 0, 0, time.UTC)
	outDir := filepath.Join("recon")

	// 1. Nmap πίσω από sudo + proxychains4 -q -f custom.conf χωρίς output flags -> auto-inject -oX
	p1 := cli.BuildRunPlan(
		[]string{"sudo", "-E", "proxychains4", "-q", "-f", "/etc/proxychains.conf", "nmap", "-sT", "-Pn", "172.16.10.5"},
		outDir, false, false, fixedTime,
	)
	if p1.PrimaryTool != "nmap" {
		t.Fatalf("expected PrimaryTool=nmap, got %q", p1.PrimaryTool)
	}
	if len(p1.InjectedArgs) != 2 || p1.InjectedArgs[0] != "-oX" {
		t.Fatalf("expected injected -oX, got %v", p1.InjectedArgs)
	}

	// 2. Nmap που έχει ΗΔΗ -oA -> ΔΕΝ κάνει inject δεύτερο flag, αλλά κρατάει το .xml ως ExpectedFile
	p2 := cli.BuildRunPlan(
		[]string{"nmap", "-sV", "-oA", "recon/init", "10.10.10.5"},
		outDir, false, false, fixedTime,
	)
	if len(p2.InjectedArgs) != 0 {
		t.Fatalf("must not inject flags when -oA is already present: %v", p2.InjectedArgs)
	}
	if len(p2.ExpectedFiles) != 1 || p2.ExpectedFiles[0] != "recon/init.xml" {
		t.Fatalf("expected recon/init.xml in ExpectedFiles, got %v", p2.ExpectedFiles)
	}

	// 3. ffuf, nuclei, nxc, certipy find
	pFfuf := cli.BuildRunPlan([]string{"ffuf", "-u", "http://10.10.10.5/FUZZ", "-w", "w.txt"}, outDir, false, false, fixedTime)
	if len(pFfuf.InjectedArgs) != 4 || pFfuf.InjectedArgs[0] != "-of" || pFfuf.InjectedArgs[1] != "json" {
		t.Fatalf("unexpected ffuf injected args: %v", pFfuf.InjectedArgs)
	}

	pNuc := cli.BuildRunPlan([]string{"nuclei", "-u", "http://10.10.10.5"}, outDir, false, false, fixedTime)
	if len(pNuc.InjectedArgs) != 3 || pNuc.InjectedArgs[0] != "-jsonl" {
		t.Fatalf("unexpected nuclei injected args: %v", pNuc.InjectedArgs)
	}

	pNxc := cli.BuildRunPlan([]string{"proxychains", "nxc", "smb", "172.16.10.0/24", "-u", "bob", "-p", "Pass!"}, outDir, false, false, fixedTime)
	if pNxc.PrimaryTool != "nxc" || len(pNxc.InjectedArgs) != 2 || pNxc.InjectedArgs[0] != "--log" {
		t.Fatalf("unexpected nxc plan: %+v", pNxc)
	}

	pCert := cli.BuildRunPlan([]string{"certipy", "find", "-u", "bob@corp.local", "-p", "Pass!"}, outDir, false, false, fixedTime)
	if len(pCert.InjectedArgs) != 3 || pCert.InjectedArgs[0] != "-json" {
		t.Fatalf("unexpected certipy plan: %+v", pCert)
	}

	// 4. Όταν ο χρήστης ζητάει --help του εργαλείου (`nmap --help`), ΔΕΝ κάνουμε inject output flags
	pHelp := cli.BuildRunPlan([]string{"nmap", "--help"}, outDir, false, false, fixedTime)
	if len(pHelp.InjectedArgs) != 0 {
		t.Fatalf("must not inject output flags when --help is passed to tool: %v", pHelp.InjectedArgs)
	}
}

func TestRakosRunLiveStdoutCaptureAndAutoIngest(t *testing.T) {
	wsDir := t.TempDir()
	dbPath := filepath.Join(wsDir, "engagement.db")
	_ = runCLI(t, dbPath, "init", wsDir)

	// Προσομοίωση εντολής που εκτυπώνει NetExec stdout μόνο στο τερματικό (χωρίς αρχείο εξόδου),
	// αποδεικνύοντας ότι το `rakos run` κάνει tee το stdout, το κάνει ingest στο γράφο και γράφει στο commands.jsonl.
	nxcStdoutLine := "SMB         172.16.20.15    445    PIVOT01          [+] corp.local\\svc_backup:Winter2026! (Pwn3d!)"

	var cmdArgs []string
	if runtime.GOOS == "windows" {
		cmdArgs = []string{"run", "--", "cmd", "/c", "echo " + nxcStdoutLine}
	} else {
		cmdArgs = []string{"run", "--", "sh", "-c", "printf '%s\\n' '" + nxcStdoutLine + "'"}
	}

	var outBuf, errBuf bytes.Buffer
	app := cli.NewApp(&outBuf, &errBuf)
	fullArgs := append([]string{"--db", dbPath}, cmdArgs...)
	if err := app.Run(context.Background(), fullArgs); err != nil {
		t.Fatalf("rakos run failed: %v (stderr: %s)", err, errBuf.String())
	}

	if !strings.Contains(outBuf.String(), "172.16.20.15") {
		t.Fatalf("expected live stdout passthrough, got: %s", outBuf.String())
	}
	if !strings.Contains(errBuf.String(), "[rakos] + ingested [netexec]") {
		t.Fatalf("expected automatic ingestion notice on stderr, got: %s", errBuf.String())
	}

	// Επιβεβαίωση ότι ο host 172.16.20.15 και το pivot opportunity μπήκαν αυτόματα στο engagement.db!
	hostsOut := runCLI(t, dbPath, "hosts")
	if !strings.Contains(hostsOut, "172.16.20.15") {
		t.Fatalf("host from stdout was not ingested into DB:\n%s", hostsOut)
	}
	gapsOut := runCLI(t, dbPath, "gaps")
	if !strings.Contains(gapsOut, "172.16.20.15") || !strings.Contains(gapsOut, "svc_backup") {
		t.Fatalf("gaps should show pivot opportunity from captured nxc stdout:\n%s", gapsOut)
	}

	// Επιβεβαίωση ότι γράφτηκε το CommandEvent στο recon/commands.jsonl
	journalBytes, err := os.ReadFile(filepath.Join(wsDir, "recon", "commands.jsonl"))
	if err != nil {
		t.Fatalf("commands.jsonl was not written: %v", err)
	}
	var ev cli.CommandEvent
	if err := json.Unmarshal(bytes.TrimSpace(journalBytes), &ev); err != nil {
		t.Fatalf("invalid commands.jsonl entry: %v (%s)", err, string(journalBytes))
	}
	if ev.NodesTouched == 0 || len(ev.IngestedFiles) == 0 {
		t.Fatalf("expected non-zero nodes_touched in command event: %+v", ev)
	}
}

func TestMultilineSSHKeyRedactionAndShellWrapHook(t *testing.T) {
	wsDir := t.TempDir()
	dbPath := filepath.Join(wsDir, "engagement.db")
	_ = runCLI(t, dbPath, "init", wsDir)

	fakeKey := "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ==\n-----END OPENSSH PRIVATE KEY-----"
	keyFile := filepath.Join(wsDir, "loot", "id_ed25519")
	if err := os.WriteFile(keyFile, []byte(fakeKey), 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}

	runCLI(t, dbPath, "add", "secret", "--type", "ssh_key", "--value", "@"+keyFile, "--user", "root", "--auth-to", "10.10.10.5")

	// 1. Default `rakos creds` δεν πρέπει ΠΟΤΕ να τυπώνει το raw PEM key
	masked := runCLI(t, dbPath, "creds")
	if strings.Contains(masked, "BEGIN OPENSSH PRIVATE KEY") || !strings.Contains(masked, "[REDACTED:ssh_key") {
		t.Fatalf("SSH key was not safely redacted in default creds output:\n%s", masked)
	}

	// 2. Με `--reveal`, ο πίνακας μένει ευθυγραμμισμένος και το κλειδί τυπώνεται καθαρά από κάτω
	revealed := runCLI(t, dbPath, "creds", "--reveal")
	if !strings.Contains(revealed, "<multiline ") || !strings.Contains(revealed, "BEGIN OPENSSH PRIVATE KEY") {
		t.Fatalf("expected clean multiline block in creds --reveal:\n%s", revealed)
	}

	// 3. Έλεγχος `rakos shell zsh`: πρέπει να εκπέμπει το ρητό `rk()` χωρίς επικίνδυνα tool wrappers (ακόμα κι αν περαστεί legacy --wrap)
	zshHook := runCLI(t, dbPath, "shell", "zsh")
	if !strings.Contains(zshHook, "rk()") || strings.Contains(zshHook, "_rakos_has_active_workspace") || strings.Contains(zshHook, "aws()") {
		t.Fatalf("shell hook must expose explicit rk() and NEVER hijack nmap/aws:\n%s", zshHook)
	}
	var legacyOut, legacyErr bytes.Buffer
	legacyApp := cli.NewApp(&legacyOut, &legacyErr)
	if err := legacyApp.Run(context.Background(), []string{"shell", "zsh", "--wrap"}); err != nil {
		t.Fatalf("legacy --wrap flag should degrade gracefully without breaking .zshrc startup: %v", err)
	}
	if strings.Contains(legacyOut.String(), "nmap()") || strings.Contains(legacyOut.String(), "aws()") {
		t.Fatalf("legacy --wrap must NOT emit tool wrapper hijacks:\n%s", legacyOut.String())
	}
}
