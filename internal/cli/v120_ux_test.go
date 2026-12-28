package cli_test

import (
	"archive/zip"
	"bytes"
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kontses/rakos/internal/cli"
	_ "modernc.org/sqlite"
)

func TestV120BareRakosDashboardInteractiveAcceptHarvestAndAutoNXC(t *testing.T) {
	wsDir := t.TempDir()
	dbPath := filepath.Join(wsDir, "engagement.db")

	// 1. Εκτός ενεργού workspace, το σκέτο `rakos` δείχνει το --help.
	t.Setenv("RAKOS_DB", filepath.Join(wsDir, "nonexistent.db"))
	t.Setenv("TARGET", "")
	var helpOut, helpErr bytes.Buffer
	helpApp := cli.NewApp(&helpOut, &helpErr)
	if err := helpApp.Run(context.Background(), nil); err != nil {
		t.Fatalf("bare rakos outside workspace failed: %v", err)
	}
	if !strings.Contains(helpOut.String(), "Daily Core Workflow") {
		t.Fatalf("expected grouped help output when no engagement.db exists, got:\n%s", helpOut.String())
	}

	// 2. Εντός ενεργού workspace ($RAKOS_DB), το σκέτο `rakos` δείχνει αυτόματα το Compact Dashboard!
	_ = runCLI(t, dbPath, "init", wsDir)
	t.Setenv("RAKOS_DB", dbPath)
	t.Setenv("TARGET", "10.10.10.5")

	var dashOut, dashErr bytes.Buffer
	dashApp := cli.NewApp(&dashOut, &dashErr)
	if err := dashApp.Run(context.Background(), nil); err != nil {
		t.Fatalf("bare rakos inside active workspace failed: %v", err)
	}
	for _, want := range []string{
		"Live Workspace :",
		"Rakos Session Resume",
		"Quick Commands :",
	} {
		if !strings.Contains(dashOut.String(), want) {
			t.Fatalf("bare rakos dashboard missing %q:\n%s", want, dashOut.String())
		}
	}

	// 3. Δοκιμή Interactive `rakos accept` χωρίς IDs ([y/n/a/q])!
	if err := os.WriteFile(filepath.Join(wsDir, "loot", "user.txt"), []byte("HTB{interactive_flag_1234}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "loot", ".env"), []byte("DB_PASSWORD=SuperSecretEnv2026!\nAPI_TOKEN=tok_noise_9999\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Δίνουμε "n\na\n" στο stdin: το 1ο απορρίπτεται, τα υπόλοιπα 2 γίνονται accept!
	var accOut, accErr bytes.Buffer
	accApp := cli.NewApp(&accOut, &accErr)
	accApp.In = strings.NewReader("n\na\n")
	if err := accApp.Run(context.Background(), []string{"--db", dbPath, "accept"}); err != nil {
		t.Fatalf("interactive rakos accept failed: %v (stderr: %s)", err, accErr.String())
	}
	if !strings.Contains(accOut.String(), "Review summary: 2 accepted, 1 rejected, 0 skipped.") {
		t.Fatalf("unexpected interactive review summary:\n%s", accOut.String())
	}

	// 4. Δοκιμή ANSI-clean `rakos harvest` (με ANSI codes, \r spinners, whoami /priv, SAM hashdump, Mimikatz & zero FP σε source code).
	rawTmuxLog := strings.Join([]string{
		"Downloading... 10%\rDownloading... 55%\r\x1b[32m*Evil-WinRM*\x1b[0m PS C:\\Users\\svc_iis> whoami /priv",
		"Privilege Name                Description                               State",
		"============================= ========================================= ========",
		"\x1b[1;33mSeImpersonatePrivilege\x1b[0m        Impersonate a client after authentication Enabled",
		"SeChangeNotifyPrivilege       Bypass traverse checking                  Enabled",
		"// C# source snippet that must NOT trigger whoami /priv regex: string p = \"SeDebugPrivilege\";",
		"Administrator:500:aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c:::",
		"Guest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::",
		"\t * Username : svc_mssql",
		"\t * Domain   : CORP",
		"\t * NTLM     : 11223344556677889900aabbccddeeff",
		"CPTS{tmux_harvested_proof_9876}",
	}, "\n")
	tmuxLogFile := filepath.Join(t.TempDir(), "pane_10.10.10.5.log")
	if err := os.WriteFile(tmuxLogFile, []byte(rawTmuxLog), 0o600); err != nil {
		t.Fatal(err)
	}

	harvestOut := runCLI(t, dbPath, "harvest", tmuxLogFile)
	if !strings.Contains(harvestOut, "4 new suggestion(s) queued") {
		t.Fatalf("expected exactly 4 high-confidence items (SeImpersonate, Admin NTLM, Mimikatz NTLM, CPTS flag), got:\n%s", harvestOut)
	}
	_ = runCLI(t, dbPath, "accept", "--all", "--target", "10.10.10.5")

	findingsOut := runCLI(t, dbPath, "findings")
	if !strings.Contains(findingsOut, "SeImpersonatePrivilege") || strings.Contains(findingsOut, "SeDebugPrivilege") {
		t.Fatalf("expected SeImpersonatePrivilege finding and NO source-code SeDebugPrivilege false positive:\n%s", findingsOut)
	}
	credsReveal := runCLI(t, dbPath, "creds", "--reveal")
	if !strings.Contains(credsReveal, "8846f7eaee8fb117ad06bdd830b7586c") || !strings.Contains(credsReveal, "11223344556677889900aabbccddeeff") {
		t.Fatalf("expected harvested SAM & Mimikatz NTLM hashes in creds:\n%s", credsReveal)
	}

	// 5. Δοκιμή Auto-Scoped `rakos import-nxc` (προστασία από cross-engagement pollution του ~/.nxc/workspaces/default).
	fakeNXCRoot := filepath.Join(t.TempDir(), ".nxc")
	fakeWsDir := filepath.Join(fakeNXCRoot, "workspaces", "cpts_lab")
	if err := os.MkdirAll(fakeWsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fakeNXCRoot, "nxc.conf"), []byte("[nxc]\nworkspace = cpts_lab\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	smbDBPath := filepath.Join(fakeWsDir, "smb.db")
	seedFakeNXCDB(t, smbDBPath)
	t.Setenv("NXC_HOME", fakeNXCRoot)

	// 5a. Σε εντελώς άδεια βάση χωρίς IP scope, το auto import-nxc πρέπει να αρνηθεί ευγενικά αντί να μολύνει τη βάση!
	emptyWS := t.TempDir()
	emptyDB := filepath.Join(emptyWS, "engagement.db")
	t.Setenv("TARGET", "ForestBox")
	_ = runCLI(t, emptyDB, "init", emptyWS)

	var errAppOut, errAppErr bytes.Buffer
	errApp := cli.NewApp(&errAppOut, &errAppErr)
	if err := errApp.Run(context.Background(), []string{"--db", emptyDB, "import-nxc"}); err == nil {
		t.Fatal("expected bare import-nxc on empty unscoped engagement to refuse unscoped global dump")
	}

	// 5b. Στο ενεργό engagement μας (όπου το 10.10.10.5 είναι ήδη γνωστό), το σκέτο `rakos import-nxc`
	// τραβάει ΜΟΝΟ το 10.10.10.5 & corp\nxc_admin και αγνοεί το παλιό 192.168.250.99!
	t.Setenv("TARGET", "10.10.10.5")
	nxcOut := runCLI(t, dbPath, "import-nxc")
	if !strings.Contains(nxcOut, "hosts: 1") {
		t.Fatalf("expected auto-scoped import-nxc to import strictly 1 in-scope host:\n%s", nxcOut)
	}
	hostsOut := runCLI(t, dbPath, "hosts")
	if strings.Contains(hostsOut, "192.168.250.99") || !strings.Contains(hostsOut, "10.10.10.5") {
		t.Fatalf("cross-engagement pollution detected in hosts:\n%s", hostsOut)
	}

	// 6. Έλεγχος BloodHound .zip ingest & BuildRunPlan για kerbrute.
	var bhZip bytes.Buffer
	zw := zip.NewWriter(&bhZip)
	zf, _ := zw.Create("users.json")
	_, _ = zf.Write([]byte(`{"data":[{"Properties":{"name":"BH_SVC@CORP.LOCAL","samaccountname":"bh_svc","domain":"CORP.LOCAL","enabled":true,"hasspn":true,"serviceprincipalnames":["HTTP/web.corp.local"]}}],"meta":{"type":"users","count":1,"version":5}}`))
	_ = zw.Close()
	bhZipPath := filepath.Join(wsDir, "recon", "bloodhound.zip")
	if err := os.WriteFile(bhZipPath, bhZip.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	ingOut := runCLI(t, dbPath, "ingest", bhZipPath)
	if !strings.Contains(ingOut, "[bloodhound]") {
		t.Fatalf("expected bloodhound zip ingestion:\n%s", ingOut)
	}

	kbPlan := cli.BuildRunPlan([]string{"kerbrute", "userenum", "-d", "corp.local", "users.txt"}, "recon", false, true, time.Now())
	if kbPlan.PrimaryTool != "kerbrute" || len(kbPlan.InjectedArgs) != 2 || kbPlan.InjectedArgs[0] != "-o" {
		t.Fatalf("expected BuildRunPlan to inject -o for kerbrute, got: %+v", kbPlan)
	}
}

func seedFakeNXCDB(t *testing.T, path string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	stmts := []string{
		`CREATE TABLE hosts (id INTEGER PRIMARY KEY, ip TEXT, hostname TEXT, domain TEXT, os TEXT, signing TEXT, smbv1 TEXT)`,
		`CREATE TABLE users (id INTEGER PRIMARY KEY, domain TEXT, username TEXT, password TEXT, credtype TEXT)`,
		`CREATE TABLE admin_relations (userid INTEGER, hostid INTEGER)`,
		`INSERT INTO hosts VALUES (1, '10.10.10.5', 'DC01', 'corp.local', 'Windows Server 2022', 'False', 'False')`,
		`INSERT INTO hosts VALUES (2, '192.168.250.99', 'OLDLAB', 'old.local', 'Windows 10', 'True', 'False')`,
		`INSERT INTO users VALUES (10, 'corp.local', 'nxc_admin', 'PwnedViaNXC!', 'plaintext')`,
		`INSERT INTO users VALUES (20, 'old.local', 'stale_user', 'StalePass123!', 'plaintext')`,
		`INSERT INTO admin_relations VALUES (10, 1)`,
		`INSERT INTO admin_relations VALUES (20, 2)`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("seed fake nxc db: %v", err)
		}
	}
}
