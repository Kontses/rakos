package engine_test

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kontses/rakos/internal/engine"
	"github.com/Kontses/rakos/internal/importer/nxcdb"
	"github.com/Kontses/rakos/internal/ingest"
	"github.com/Kontses/rakos/internal/model"
	"github.com/Kontses/rakos/internal/parser/netexec"
	"github.com/Kontses/rakos/internal/parser/potfile"
	"github.com/Kontses/rakos/internal/report"
	_ "modernc.org/sqlite"
)

func TestV05PotfileAutoCrackAndNegativeAuth(t *testing.T) {
	ctx := context.Background()
	st, eng := openTestEngine(t)

	// 1. Ingest NetExec log containing a valid LM:NT hash AND a failed password attempt [-].
	nxcSample := []byte(`
SMB         10.10.10.5      445    APP01            [+] corp.local\svc_deploy:aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c (Pwn3d!)
SMB         10.10.10.5      445    APP01            [-] corp.local\jdoe:WrongAttempt!1 STATUS_LOGON_FAILURE
`)
	if _, err := eng.IngestSnapshot(ctx, nxcSample, model.SourceMeta{ToolName: "netexec", FilePath: "scans/nxc.log"}, netexec.Parse); err != nil {
		t.Fatalf("ingest netexec: %v", err)
	}

	// 2. Ingest hashcat.potfile (containing only the 32-hex NT part + a Kerberoast $krb5tgs$ hash).
	potSample := []byte("8846f7eaee8fb117ad06bdd830b7586c:DeployMaster#2026\n" +
		"$krb5tgs$23$*svc_sql$CORP.LOCAL$MSSQLSvc/db01:1433*$11223344556677889900aabbccddeeff$01020304:SqlProdPass!\n")
	if _, err := eng.IngestSnapshot(ctx, potSample, model.SourceMeta{ToolName: "potfile", FilePath: "loot/hashcat.potfile"}, potfile.Parse); err != nil {
		t.Fatalf("ingest potfile: %v", err)
	}

	creds, err := st.ListCredentials(ctx)
	if err != nil {
		t.Fatal(err)
	}

	foundCrackedNTLM := false
	foundFailedAttempt := false
	foundKerberoast := false
	for _, c := range creds {
		if c.Username == "svc_deploy" && strings.Contains(c.SecretType, "[CRACKED]") && c.SecretValue == "DeployMaster#2026" {
			foundCrackedNTLM = true
		}
		if c.Username == "jdoe" && c.SecretValue == "WrongAttempt!1" && strings.Contains(c.FailedTargets, "10.10.10.5:445") {
			foundFailedAttempt = true
		}
		if c.Username == "svc_sql" && c.SecretValue == "SqlProdPass!" {
			foundKerberoast = true
		}
	}
	if !foundCrackedNTLM {
		t.Fatalf("potfile did not upgrade svc_deploy's existing NTLM hash in O(1): %+v", creds)
	}
	if !foundFailedAttempt {
		t.Fatalf("AUTH_FAILED_ON edge was not recorded for failed login attempt: %+v", creds)
	}
	if !foundKerberoast {
		t.Fatalf("identity and cleartext password were not extracted from Kerberoast potfile: %+v", creds)
	}
}

func TestV05CertipyScopedNXCDBPivotsAndArtifactPromotion(t *testing.T) {
	ctx := context.Background()
	st, eng := openTestEngine(t)
	tmpDir := t.TempDir()

	// 1. Verify Certipy JSON (ADCS ESC1 & ESC8 -> category=AD_ABUSE, severity=critical).
	certipyJSON := []byte(`{
	  "Certificate Authorities": {
	    "0": {
	      "CA Name": "CORP-DC01-CA",
	      "DNS Name": "dc01.corp.local",
	      "[!] Vulnerabilities": {
	        "ESC8": "Web Enrollment is enabled over HTTP."
	      }
	    }
	  },
	  "Certificate Templates": {
	    "0": {
	      "Template Name": "SubCA_Vuln",
	      "Enabled": true,
	      "Certificate Authorities": ["CORP-DC01-CA"],
	      "Client Authentication": true,
	      "Enrollee Supplies Subject": true,
	      "[!] Vulnerabilities": {
	        "ESC1": "Domain Users can enroll and supply arbitrary subjectAltName."
	      }
	    }
	  }
	}`)
	certFile := filepath.Join(tmpDir, "certipy_out.json")
	if err := os.WriteFile(certFile, certipyJSON, 0o644); err != nil {
		t.Fatal(err)
	}
	router := ingest.NewRouter(eng)
	if _, err := router.IngestFile(ctx, certFile); err != nil {
		t.Fatalf("Certipy JSON auto-detect failed: %v", err)
	}

	// 2. Verify Scoped NetExec SQLite DB Import (excluding hosts from unrelated old labs).
	mockNXCDB := filepath.Join(tmpDir, "smb.db")
	rawDB, err := sql.Open("sqlite", mockNXCDB)
	if err != nil {
		t.Fatal(err)
	}
	_, err = rawDB.Exec(`
		CREATE TABLE hosts (id INTEGER PRIMARY KEY, ip TEXT, hostname TEXT, domain TEXT, os TEXT, signing TEXT, smbv1 TEXT);
		CREATE TABLE users (id INTEGER PRIMARY KEY, domain TEXT, username TEXT, password TEXT, credtype TEXT);
		CREATE TABLE admin_relations (id INTEGER PRIMARY KEY, userid INTEGER, hostid INTEGER);
		CREATE TABLE shares (id INTEGER PRIMARY KEY, hostid INTEGER, userid INTEGER, name TEXT, read TEXT, write TEXT, remark TEXT);

		-- In scope (172.16.10.25)
		INSERT INTO hosts VALUES (1, '172.16.10.25', 'SQL01', 'corp.local', 'Windows Server 2019', '0', '0');
		-- Out of scope (from an old unrelated HTB lab)
		INSERT INTO hosts VALUES (2, '192.168.250.99', 'OLDLAB', 'htb.local', 'Windows 10', '0', '1');

		INSERT INTO users VALUES (10, 'corp.local', 'db_admin', 'DbPass!2026', 'plaintext');
		INSERT INTO users VALUES (20, 'htb.local', 'old_user', 'OldPass!', 'plaintext');
		INSERT INTO admin_relations VALUES (1, 10, 1);
		INSERT INTO admin_relations VALUES (2, 20, 2);
		INSERT INTO shares VALUES (1, 1, 10, 'Backups', '1', '1', 'SQL Backups');
	`)
	_ = rawDB.Close()
	if err != nil {
		t.Fatal(err)
	}

	impRes, err := nxcdb.Import(ctx, eng, mockNXCDB, nxcdb.Filter{SubnetCIDR: "172.16.10.0/24"})
	if err != nil {
		t.Fatalf("nxcdb.Import failed: %v", err)
	}
	if impRes.HostsImported != 1 || impRes.UsersImported != 1 {
		t.Fatalf("scope filter failed! Expected 1 host & 1 user, imported: %+v", impRes)
	}

	// 3. Tier 2: Register Pivot Route (172.16.10.0/24 --REACHABLE_VIA--> 10.10.10.5) & LOCAL_ONLY port.
	if _, err := eng.AddPivotRoute(ctx, engine.PivotSpec{
		SubnetCIDR: "172.16.10.0/24",
		ViaHostRef: "10.10.10.5",
		Tool:       "ligolo-ng",
		Interface:  "ligolo0",
	}); err != nil {
		t.Fatalf("AddPivotRoute failed: %v", err)
	}
	if _, err := eng.AddLocalPort(ctx, engine.LocalPortSpec{
		HostRef:     "10.10.10.5",
		Port:        3306,
		ServiceName: "mysql",
	}); err != nil {
		t.Fatalf("AddLocalPort failed: %v", err)
	}

	pivots, err := st.ListPivots(ctx)
	if err != nil || len(pivots) != 1 || pivots[0].HostsInSubnet != 1 || pivots[0].TunnelIface != "ligolo0" {
		t.Fatalf("host 172.16.10.25 should have been automatically linked to subnet 172.16.10.0/24: %+v (err=%v)", pivots, err)
	}

	// 4. Tier 3: Attach raw LinPEAS & Promote to PRIVESC finding while preserving SHA-256 provenance.
	linpeasPath := filepath.Join(tmpDir, "linpeas_10.10.10.5.txt")
	if err := os.WriteFile(linpeasPath, []byte("/usr/bin/python3.11 = cap_setuid+ep\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	artID, _, err := eng.AttachArtifact(ctx, engine.AttachSpec{
		FilePath:  linpeasPath,
		TargetRef: "10.10.10.5",
		Kind:      "linpeas",
	})
	if err != nil {
		t.Fatalf("AttachArtifact failed: %v", err)
	}

	if _, err := eng.PromoteArtifactToFinding(ctx, engine.PromoteSpec{
		ArtifactRef: artID,
		Title:       "Linux PrivEsc via python3 cap_setuid+ep",
		Category:    "PRIVESC",
		Severity:    "high",
		Details:     "python3 -c 'import os; os.setuid(0); os.system(\"/bin/sh\")'",
	}); err != nil {
		t.Fatalf("PromoteArtifactToFinding failed: %v", err)
	}

	// 5. Verify final Markdown Report for Pivots, Categories (AD_ABUSE, PRIVESC), & LinPEAS SHA-256 provenance.
	md, err := report.GenerateMarkdown(ctx, st, report.Options{
		Title: "Rakos v0.5.0 Full Ontology Verification",
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, expected := range []string{
		"172.16.10.0/24",
		"ligolo0",
		"[CRITICAL | AD_ABUSE] ADCS ESC1 — Vulnerable Template 'SubCA_Vuln'",
		"[HIGH | PRIVESC] Linux PrivEsc via python3 cap_setuid+ep",
		"linpeas_10.10.10.5.txt",
	} {
		if !strings.Contains(md, expected) {
			t.Fatalf("missing %q from generated v0.5.0 Markdown Report:\n%s", expected, md)
		}
	}
	if strings.Contains(md, "192.168.250.99") {
		t.Fatal("SCOPE CONTAMINATION: out-of-scope host 192.168.250.99 leaked into database!")
	}
}
