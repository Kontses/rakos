package cli_test

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kontses/rakos/internal/cli"
)

func TestV110GuardrailsIntentsLiveTunnelsAndResume(t *testing.T) {
	wsDir := t.TempDir()
	dbPath := filepath.Join(wsDir, "engagement.db")
	_ = runCLI(t, dbPath, "init", wsDir)

	// 1. Ingest 2 hosts: 10.10.10.5 (In-Scope) & 10.10.99.25 (Out-Of-Scope subnet 10.10.99.0/24) + VHost pay.prod.corp.local
	nmapScan := `# Nmap 7.94 scan initiated
Nmap scan report for app.corp.local (10.10.10.5)
22/tcp open ssh OpenSSH 8.9p1
8080/tcp open http nginx 1.24.0
Nmap scan report for pay.prod.corp.local (10.10.99.25)
443/tcp open https nginx 1.24.0
8443/tcp open https-alt nginx 1.24.0
# Nmap done at Thu Dec 10 -- 2 IP addresses (2 hosts up) scanned
`
	scanFile := filepath.Join(wsDir, "recon", "initial.nmap")
	if err := os.WriteFile(scanFile, []byte(nmapScan), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = runCLI(t, dbPath, "ingest", scanFile)
	_ = runCLI(t, dbPath, "add", "vhost", "--name", "pay.prod.corp.local", "--host", "10.10.99.25", "--port", "443")

	// Πριν το guardrail, ο 10.10.99.25 εμφανίζεται στα gaps
	gapsBefore := runCLI(t, dbPath, "gaps")
	if !strings.Contains(gapsBefore, "10.10.99.25") || !strings.Contains(gapsBefore, "10.10.10.5") {
		t.Fatalf("expected both hosts in gaps before guardrail:\n%s", gapsBefore)
	}

	// 2. Ορισμός Pinned Guardrails (out_of_scope + lockout_policy) -> ντετερμινιστική εξαίρεση του 10.10.99.0/24 από τα gaps!
	_ = runCLI(t, dbPath, "guardrail", "set",
		"--in-scope", "10.10.10.0/24, 172.16.10.0/24",
		"--out-of-scope", "10.10.99.0/24, *.prod.corp.local",
		"--lockout", "Max 3 failed logins / 30m — NO password spraying",
	)

	gapsAfter := runCLI(t, dbPath, "gaps")
	if strings.Contains(gapsAfter, "10.10.99.25") {
		t.Fatalf("out-of-scope host 10.10.99.25 must be deterministically excluded from gaps:\n%s", gapsAfter)
	}
	if !strings.Contains(gapsAfter, "10.10.10.5") || !strings.Contains(gapsAfter, "NO password spraying") {
		t.Fatalf("expected in-scope 10.10.10.5 and lockout guardrail banner in gaps:\n%s", gapsAfter)
	}

	// 3. Intents Lifecycle: add -> εμφανίζεται σε gaps & resume -> done --promote -> γίνεται VERIFIED CRITICAL finding!
	addIntOut := runCLI(t, dbPath, "intent", "add", "Test SSRF on /webhook to query internal metadata", "--target", "10.10.10.5", "--priority", "high")
	if !strings.Contains(addIntOut, "int_") {
		t.Fatalf("expected intent ID in output: %s", addIntOut)
	}
	var intentsList []struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(runCLI(t, dbPath, "intent", "list", "--json")), &intentsList); err != nil || len(intentsList) != 1 {
		t.Fatalf("expected 1 active intent in JSON list: %v", err)
	}
	intentPrefix := intentsList[0].ID[:7] // δοκιμή prefix resolution!

	// 4. Live Ephemeral Tunnel Health (UP -> DOWN -> clear-tunnel -> TOPOLOGY_ONLY)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxyAddr := ln.Addr().String()

	_ = runCLI(t, dbPath, "add", "pivot", "--subnet", "172.16.10.0/24", "--via", "10.10.10.5", "--tool", "chisel", "--proxy", "socks5://"+proxyAddr)

	// Όσο ο listener είναι ανοιχτός -> TUNNEL_STATUS = UP
	pivotsUp := runCLI(t, dbPath, "pivots")
	if !strings.Contains(pivotsUp, "UP") {
		ln.Close()
		t.Fatalf("expected live tunnel status UP while SOCKS listener is active:\n%s", pivotsUp)
	}

	// Κλείνουμε τον listener (προσομοίωση επόμενης μέρας / νεκρού Chisel session) -> TUNNEL_STATUS = DOWN!
	_ = ln.Close()

	routeDown := runCLI(t, dbPath, "route", "172.16.10.20")
	if !strings.Contains(routeDown, "DOWN") || !strings.Contains(routeDown, "Stale / Dead Ephemeral Tunnel Warning") {
		t.Fatalf("expected route to flag dead tunnel as DOWN:\n%s", routeDown)
	}

	// `rakos resume` πρέπει να δείχνει Guardrails, Active Intent, DOWN tunnel warning & Recommended Next Actions!
	resumeOut := runCLI(t, dbPath, "resume")
	for _, want := range []string{
		"Pinned Guardrails",
		"NO password spraying",
		"[DOWN]",
		"Test SSRF on /webhook",
		"Recommended Next Actions",
	} {
		if !strings.Contains(resumeOut, want) {
			t.Fatalf("rakos resume missing expected section %q:\n%s", want, resumeOut)
		}
	}

	// Καθαρισμός του νεκρού εφήμερου tunnel χωρίς απώλεια της μόνιμης τοπολογίας SUBNET -> VIA_HOST!
	_ = runCLI(t, dbPath, "pivot", "clear-tunnel", "172.16.10.0/24")
	pivotsCleared := runCLI(t, dbPath, "pivots")
	if !strings.Contains(pivotsCleared, "172.16.10.0/24") || !strings.Contains(pivotsCleared, "10.10.10.5") || !strings.Contains(pivotsCleared, "TOPOLOGY_ONLY") {
		t.Fatalf("expected permanent subnet route preserved as TOPOLOGY_ONLY after clear-tunnel:\n%s", pivotsCleared)
	}

	// 5. Επίλυση Intent με `--promote` -> μετατροπή σε VERIFIED CRITICAL finding + δοκιμή `rakos triage`
	doneOut := runCLI(t, dbPath, "intent", "done", intentPrefix, "--promote", "--category", "VULN", "--severity", "critical", "-m", "Confirmed SSRF RCE")
	if !strings.Contains(doneOut, "PROVEN") || !strings.Contains(doneOut, "Promoted intent") {
		t.Fatalf("expected intent done --promote to create VERIFIED finding:\n%s", doneOut)
	}

	var findings []struct {
		FindingID string `json:"FindingID"`
		Title     string `json:"Title"`
		Status    string `json:"Status"`
	}
	_ = json.Unmarshal([]byte(runCLI(t, dbPath, "findings", "--json")), &findings)
	if len(findings) != 1 || findings[0].Status != "VERIFIED" {
		t.Fatalf("expected 1 VERIFIED promoted finding, got: %+v", findings)
	}

	// Unified `rakos triage` subcommand
	triageOut := runCLI(t, dbPath, "triage", "oos", findings[0].FindingID, "-m", "Moved out of scope by client")
	if !strings.Contains(triageOut, "OUT_OF_SCOPE") {
		t.Fatalf("expected unified triage command to update status to OUT_OF_SCOPE: %s", triageOut)
	}
}

func TestPackageManagedBinaryPathDetection(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{"/usr/bin/rakos", true},
		{"/usr/local/bin/rakos", false},
		{"/home/kali/.local/bin/rakos", false},
	}
	for _, tc := range cases {
		if got := cli.IsPackageManagedBinaryPath(tc.path); got != tc.want {
			t.Fatalf("IsPackageManagedBinaryPath(%q) = %v, want %v", tc.path, got, fmt.Sprint(tc.want))
		}
	}
}
