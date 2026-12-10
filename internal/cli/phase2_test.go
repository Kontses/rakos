package cli_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kontses/rakos/internal/cli"
	"github.com/Kontses/rakos/internal/engine"
	"github.com/Kontses/rakos/internal/ingest"
	"github.com/Kontses/rakos/internal/store"
	"github.com/Kontses/rakos/internal/ui"
	"github.com/Kontses/rakos/internal/watcher"
)

func TestSecretsDumpAndNXCSAMCorrelationWithPotfile(t *testing.T) {
	wsDir := t.TempDir()
	dbPath := filepath.Join(wsDir, "engagement.db")
	_ = runCLI(t, dbPath, "init", wsDir)

	// 1. Ingest NetExec --sam output (που προηγουμένως έμενε εκτός γράφου)
	nxcSAM := strings.Join([]string{
		"SMB         172.16.10.20    445    WINPIVOT         [*] Windows 10.0 Build 19045 (name:WINPIVOT) (domain:corp.local)",
		"SMB         172.16.10.20    445    WINPIVOT         localadmin:500:aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c:::",
		"SMB         172.16.10.20    445    WINPIVOT         Guest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::",
	}, "\n")
	nxcPath := filepath.Join(wsDir, "recon", "nxc_sam.log")
	if err := os.WriteFile(nxcPath, []byte(nxcSAM), 0o600); err != nil {
		t.Fatalf("write nxc_sam.log: %v", err)
	}
	runCLI(t, dbPath, "ingest", nxcPath)

	// Το `rakos gaps` πρέπει ΑΜΕΣΩΣ να εμφανίζει το WINPIVOT (172.16.10.20) με τον localadmin ως Pivot Opportunity!
	gapsOut := runCLI(t, dbPath, "gaps")
	if !strings.Contains(gapsOut, "172.16.10.20") || !strings.Contains(gapsOut, "localadmin") {
		t.Fatalf("expected pivot opportunity from nxc --sam dump:\n%s", gapsOut)
	}

	// 2. Ingest standalone Impacket secretsdump output + hashcat potfile correlation
	sdOut := strings.Join([]string{
		"[*] Dumping Domain Credentials (domain\\uid:rid:lmhash:nthash) @172.16.20.10",
		"corp.local\\krbtgt:502:aad3b435b51404eeaad3b435b51404ee:11223344556677889900aabbccddeeff:::",
		"corp.local/svc_mssql:$DCC2$10240#svc_mssql#fedcba9876543210fedcba9876543210",
	}, "\n")
	sdPath := filepath.Join(wsDir, "recon", "dc_secretsdump.txt")
	if err := os.WriteFile(sdPath, []byte(sdOut), 0o600); err != nil {
		t.Fatalf("write secretsdump: %v", err)
	}
	ingOut := runCLI(t, dbPath, "ingest", sdPath)
	if !strings.Contains(ingOut, "[secretsdump]") {
		t.Fatalf("expected secretsdump format detection:\n%s", ingOut)
	}

	// Σπάσιμο του NT hash του localadmin μέσω potfile -> αυτόματο upgrade σε [CRACKED]!
	potPath := filepath.Join(wsDir, "loot", "hashcat.potfile")
	if err := os.WriteFile(potPath, []byte("8846f7eaee8fb117ad06bdd830b7586c:P@ssw0rdPivot!\n"), 0o600); err != nil {
		t.Fatalf("write potfile: %v", err)
	}
	runCLI(t, dbPath, "ingest", potPath)

	credsRev := runCLI(t, dbPath, "creds", "--reveal")
	if !strings.Contains(credsRev, "[CRACKED]") || !strings.Contains(credsRev, "P@ssw0rdPivot!") {
		t.Fatalf("expected cracked SAM hash in creds --reveal:\n%s", credsRev)
	}
}

func TestFallbackNmapTextAndSiblingXMLDeduplication(t *testing.T) {
	wsDir := t.TempDir()
	dbPath := filepath.Join(wsDir, "engagement.db")
	_ = runCLI(t, dbPath, "init", wsDir)

	// 1. Orphan .nmap (-oN χωρίς .xml) πρέπει να γίνεται κανονικά ingest!
	orphanNmap := strings.Join([]string{
		"# Nmap 7.94SVN scan initiated as: nmap -sV -oN recon/orphan.nmap 172.16.30.5",
		"Nmap scan report for dc01.corp.local (172.16.30.5)",
		"Host is up (0.041s latency).",
		"PORT    STATE SERVICE VERSION",
		"88/tcp  open  kerberos-sec Microsoft Windows Kerberos",
		"445/tcp open  microsoft-ds?",
		"# Nmap done at Sun Dec  6 19:55:00 2026 -- 1 IP address (1 host up) scanned in 6.12 seconds",
	}, "\n")
	orphanPath := filepath.Join(wsDir, "recon", "orphan.nmap")
	if err := os.WriteFile(orphanPath, []byte(orphanNmap), 0o644); err != nil {
		t.Fatalf("write orphan.nmap: %v", err)
	}

	ingOut := runCLI(t, dbPath, "ingest", filepath.Join(wsDir, "recon"))
	if !strings.Contains(ingOut, "[nmap_text]") {
		t.Fatalf("orphan .nmap without .xml should be ingested as nmap_text:\n%s", ingOut)
	}

	hostsOut := runCLI(t, dbPath, "hosts")
	if !strings.Contains(hostsOut, "172.16.30.5") || !strings.Contains(hostsOut, "dc01.corp.local") {
		t.Fatalf("expected host & vhost from orphan .nmap:\n%s", hostsOut)
	}

	// 2. Grepable .gnmap χωρίς .xml
	gnmap := strings.Join([]string{
		"# Nmap 7.94SVN scan initiated",
		"Host: 172.16.30.9 (filesrv.corp.local)\tPorts: 22/open/tcp//ssh//OpenSSH 9.2/, 445/open/tcp//microsoft-ds///",
		"# Nmap done at Sun Dec  6 19:56:00 2026 -- 1 IP address",
	}, "\n")
	gnmapPath := filepath.Join(wsDir, "recon", "sweep.gnmap")
	if err := os.WriteFile(gnmapPath, []byte(gnmap), 0o644); err != nil {
		t.Fatalf("write sweep.gnmap: %v", err)
	}
	runCLI(t, dbPath, "ingest", gnmapPath)
	hostsOut2 := runCLI(t, dbPath, "hosts")
	if !strings.Contains(hostsOut2, "172.16.30.9") {
		t.Fatalf("expected 172.16.30.9 from .gnmap:\n%s", hostsOut2)
	}

	// 3. Αν υπάρχει sibling .xml (από -oA), το HasSiblingNmapXML επιστρέφει true και το .nmap παραλείπεται
	sibXML := filepath.Join(wsDir, "recon", "withxml.xml")
	sibNmap := filepath.Join(wsDir, "recon", "withxml.nmap")
	_ = os.WriteFile(sibXML, []byte("<?xml version=\"1.0\"?><nmaprun></nmaprun>"), 0o644)
	_ = os.WriteFile(sibNmap, []byte(orphanNmap), 0o644)
	if !ingest.ShouldSkipIngestionPath(sibNmap) {
		t.Fatalf("expected sibling .nmap to be skipped when .xml exists")
	}
}

func TestDoctorDiagnosticsWatcherIgnoredCallbackAndUIHealth(t *testing.T) {
	wsDir := t.TempDir()
	dbPath := filepath.Join(wsDir, "engagement.db")
	_ = runCLI(t, dbPath, "init", wsDir)

	// 1. Προσθήκη ενός identity χωρίς secret + ενός άγνωστου αρχείου στο recon/
	runCLI(t, dbPath, "add", "identity", "--user", "orphan_user", "--scope", "corp.local")
	unknownRecon := filepath.Join(wsDir, "recon", "ping_raw_notes.txt")
	if err := os.WriteFile(unknownRecon, []byte("64 bytes from 10.10.10.5: icmp_seq=1 ttl=63\n"), 0o644); err != nil {
		t.Fatalf("write unknown file: %v", err)
	}

	// 2. Έλεγχος `rakos doctor --json`
	docJSON := runCLI(t, dbPath, "doctor", "--json")
	var rep cli.DoctorReport
	if err := json.Unmarshal([]byte(docJSON), &rep); err != nil {
		t.Fatalf("unmarshal doctor JSON: %v", err)
	}
	if rep.IdentityOnlyCnt != 1 {
		t.Fatalf("expected 1 identity_only in doctor report, got %d", rep.IdentityOnlyCnt)
	}
	if len(rep.UnparsedFiles) != 1 || !strings.HasSuffix(rep.UnparsedFiles[0], "ping_raw_notes.txt") {
		t.Fatalf("expected ping_raw_notes.txt in UnparsedFiles, got %v", rep.UnparsedFiles)
	}

	// 3. Έλεγχος Watcher OnIgnored callback (μηδενική σιωπηλή αγνόηση σε live events)
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	var mu sync.Mutex
	var ignoredPaths []string
	w := watcher.New(ingest.NewRouter(engine.New(st)), watcher.Config{
		RootDir:      wsDir,
		SettleWindow: 80 * time.Millisecond,
		TickInterval: 30 * time.Millisecond,
		OnIgnored: func(path string) {
			mu.Lock()
			ignoredPaths = append(ignoredPaths, path)
			mu.Unlock()
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	doneCh := make(chan error, 1)
	go func() { doneCh <- w.Run(ctx) }()

	time.Sleep(80 * time.Millisecond)
	liveUnsupported := filepath.Join(wsDir, "recon", "custom_banner.txt")
	_ = os.WriteFile(liveUnsupported, []byte("220 FTP Server ready\n"), 0o644)

	deadline := time.Now().Add(1500 * time.Millisecond)
	foundIgnored := false
	for time.Now().Before(deadline) {
		mu.Lock()
		for _, p := range ignoredPaths {
			if strings.HasSuffix(filepath.ToSlash(p), "custom_banner.txt") {
				foundIgnored = true
			}
		}
		mu.Unlock()
		if foundIgnored {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	cancel()
	<-doneCh

	if !foundIgnored {
		t.Fatalf("expected watcher OnIgnored callback to fire for unsupported file in recon/")
	}

	// 4. Έλεγχος /api/health endpoint στο Graph UI
	srv := ui.NewServer(ui.Config{DBPath: dbPath})
	handler, err := srv.Handler()
	if err != nil {
		t.Fatalf("UI handler error: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8484/api/health", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"ok"`) {
		t.Fatalf("unexpected /api/health response (%d): %s", rec.Code, rec.Body.String())
	}
}
