package engine_test

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kontses/SecMind/internal/engine"
	"github.com/Kontses/SecMind/internal/importer/nxcdb"
	"github.com/Kontses/SecMind/internal/ingest"
	"github.com/Kontses/SecMind/internal/model"
	"github.com/Kontses/SecMind/internal/parser/netexec"
	"github.com/Kontses/SecMind/internal/parser/potfile"
	"github.com/Kontses/SecMind/internal/report"
	_ "modernc.org/sqlite"
)

func TestV05PotfileAutoCrackAndNegativeAuth(t *testing.T) {
	ctx := context.Background()
	st, eng := openTestEngine(t)

	// 1. Εισαγωγή NetExec log με valid LM:NT hash ΚΑΙ αποτυχημένη δοκιμή κωδικού [-].
	nxcSample := []byte(`
SMB         10.10.10.5      445    APP01            [+] corp.local\svc_deploy:aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c (Pwn3d!)
SMB         10.10.10.5      445    APP01            [-] corp.local\jdoe:WrongAttempt!1 STATUS_LOGON_FAILURE
`)
	if _, err := eng.IngestSnapshot(ctx, nxcSample, model.SourceMeta{ToolName: "netexec", FilePath: "scans/nxc.log"}, netexec.Parse); err != nil {
		t.Fatalf("ingest netexec: %v", err)
	}

	// 2. Εισαγωγή hashcat.potfile (με μόνο το NT 32-hex μέρος + ένα Kerberoast $krb5tgs$ hash!).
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
		t.Fatalf("το potfile δεν αναβάθμισε σε O(1) το υπάρχον NTLM hash του svc_deploy: %+v", creds)
	}
	if !foundFailedAttempt {
		t.Fatalf("δεν καταγράφηκε η ακμή AUTH_FAILED_ON για την αποτυχημένη δοκιμή: %+v", creds)
	}
	if !foundKerberoast {
		t.Fatalf("δεν εξήχθη η ταυτότητα & ο κωδικός από το Kerberoast potfile: %+v", creds)
	}
}

func TestV05CertipyScopedNXCDBPivotsAndArtifactPromotion(t *testing.T) {
	ctx := context.Background()
	st, eng := openTestEngine(t)
	tmpDir := t.TempDir()

	// 1. Έλεγχος Certipy JSON (ADCS ESC1 & ESC8 -> category=AD_ABUSE, severity=critical).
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
		t.Fatalf("auto-detect Certipy JSON απέτυχε: %v", err)
	}

	// 2. Έλεγχος Scoped NetExec SQLite DB Import (αποκλεισμός hosts από παλιά labs!).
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

		-- Εντός scope (172.16.10.25)
		INSERT INTO hosts VALUES (1, '172.16.10.25', 'SQL01', 'corp.local', 'Windows Server 2019', '0', '0');
		-- Εκτός scope (από παλιό άσχετο HTB lab!)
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
		t.Fatalf("nxcdb.Import απέτυχε: %v", err)
	}
	if impRes.HostsImported != 1 || impRes.UsersImported != 1 {
		t.Fatalf("το φίλτρο scope απέτυχε! Αναμενόταν 1 host & 1 user, εισήχθησαν: %+v", impRes)
	}

	// 3. Tier 2: Καταχώριση Pivot Route (172.16.10.0/24 --REACHABLE_VIA--> 10.10.10.5) & LOCAL_ONLY port.
	if _, err := eng.AddPivotRoute(ctx, engine.PivotSpec{
		SubnetCIDR: "172.16.10.0/24",
		ViaHostRef: "10.10.10.5",
		Tool:       "ligolo-ng",
		Interface:  "ligolo0",
	}); err != nil {
		t.Fatalf("AddPivotRoute απέτυχε: %v", err)
	}
	if _, err := eng.AddLocalPort(ctx, engine.LocalPortSpec{
		HostRef:     "10.10.10.5",
		Port:        3306,
		ServiceName: "mysql",
	}); err != nil {
		t.Fatalf("AddLocalPort απέτυχε: %v", err)
	}

	pivots, err := st.ListPivots(ctx)
	if err != nil || len(pivots) != 1 || pivots[0].HostsInSubnet != 1 || pivots[0].TunnelIface != "ligolo0" {
		t.Fatalf("ο host 172.16.10.25 έπρεπε να συνδεθεί αυτόματα στο subnet 172.16.10.0/24: %+v (err=%v)", pivots, err)
	}

	// 4. Tier 3: Attach raw LinPEAS & Promote σε PRIVESC finding με διατήρηση SHA-256 provenance!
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
		t.Fatalf("AttachArtifact απέτυχε: %v", err)
	}

	if _, err := eng.PromoteArtifactToFinding(ctx, engine.PromoteSpec{
		ArtifactRef: artID,
		Title:       "Linux PrivEsc via python3 cap_setuid+ep",
		Category:    "PRIVESC",
		Severity:    "high",
		Details:     "python3 -c 'import os; os.setuid(0); os.system(\"/bin/sh\")'",
	}); err != nil {
		t.Fatalf("PromoteArtifactToFinding απέτυχε: %v", err)
	}

	// 5. Έλεγχος τελικού Markdown Report για Pivots, Categories (AD_ABUSE, PRIVESC) & LinPEAS SHA-256 provenance!
	md, err := report.GenerateMarkdown(ctx, st, report.Options{
		Title: "SecMind v0.5.0 Full Ontology Verification",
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
			t.Fatalf("λείπει το %q από το παραγόμενο Markdown Report v0.5.0:\n%s", expected, md)
		}
	}
	if strings.Contains(md, "192.168.250.99") {
		t.Fatal("ΜΟΛΥΝΣΗ SCOPE: ο εκτός-scope host 192.168.250.99 πέρασε στη βάση!")
	}
}
