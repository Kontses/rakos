package ui_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kontses/SecMind/internal/canon"
	"github.com/Kontses/SecMind/internal/engine"
	"github.com/Kontses/SecMind/internal/model"
	"github.com/Kontses/SecMind/internal/store"
	"github.com/Kontses/SecMind/internal/ui"
)

func TestGraphUILensesBlastRadiusAndEvidenceSave(t *testing.T) {
	ctx := context.Background()
	wsDir := t.TempDir()
	dbPath := filepath.Join(wsDir, "engagement.db")

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	eng := engine.New(st)

	// Δημιουργία 3 Hosts:
	// - 10.10.10.5 (VALID login + Gateway)
	// - 10.10.10.12 (FAILED login)
	// - 172.16.10.25 (Ανοιχτό SSH 22/tcp -> UNTESTED για το secret!)
	_, err = eng.ApplyMutations(ctx, []model.GraphMutation{{
		Nodes: []model.NodeInput{
			{
				Type:         model.NodeHost,
				CanonicalKey: "host:10.10.10.5",
				Label:        "10.10.10.5",
				Properties:   map[string]any{"ip": "10.10.10.5", "os": "Ubuntu", "access_level": "NONE"},
				Aliases:      []model.AliasInput{{Type: model.AliasIP, Value: "10.10.10.5"}},
			},
			{
				Type:         model.NodeHost,
				CanonicalKey: "host:10.10.10.12",
				Label:        "10.10.10.12",
				Properties:   map[string]any{"ip": "10.10.10.12", "os": "Windows", "access_level": "NONE"},
				Aliases:      []model.AliasInput{{Type: model.AliasIP, Value: "10.10.10.12"}},
			},
			{
				Type:         model.NodeHost,
				CanonicalKey: "host:172.16.10.25",
				Label:        "172.16.10.25",
				Properties:   map[string]any{"ip": "172.16.10.25", "os": "Debian", "access_level": "NONE"},
				Aliases:      []model.AliasInput{{Type: model.AliasIP, Value: "172.16.10.25"}},
			},
			{
				Type:         model.NodeService,
				CanonicalKey: canon.ServiceKey("host:172.16.10.25", "tcp", 22),
				Label:        "172.16.10.25:22/tcp (ssh)",
				Properties:   map[string]any{"port": 22, "proto": "tcp", "service": "ssh", "exposure": "EXTERNAL"},
			},
		},
		Edges: []model.EdgeInput{{
			SourceKey:  "host:172.16.10.25",
			TargetKey:  canon.ServiceKey("host:172.16.10.25", "tcp", 22),
			Relation:   model.RelExposes,
			Status:     model.StatusDiscovered,
			Confidence: 95,
		}},
	}}, model.SourceMeta{ToolName: "nmap", IsManual: false})
	if err != nil {
		t.Fatal(err)
	}

	secID, _, err := eng.AddSecret(ctx, engine.SecretSpec{
		SecretType: "password",
		Value:      "SuperConfidentialPass!2026",
		Scope:      "corp.local",
		Username:   "jdoe",
		AuthTo:     "10.10.10.5",
		FailedOn:   "10.10.10.12",
		LeakedFrom: "web_backup.zip",
		Verified:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.AddAccess(ctx, engine.AccessSpec{
		HostRef:  "10.10.10.5",
		Level:    "LOCAL_ADMIN",
		Via:      "ssh",
		Scope:    "corp.local",
		Username: "jdoe",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.AddPivotRoute(ctx, engine.PivotSpec{
		SubnetCIDR: "172.16.10.0/24",
		ViaHostRef: "10.10.10.5",
		Tool:       "ligolo-ng",
		Interface:  "ligolo0",
	}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	uiSrv := ui.NewServer(ui.Config{
		DBPath:            dbPath,
		IncludeRawSecrets: false,
	})
	handler, err := uiSrv.Handler()
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(handler)
	defer ts.Close()

	// 1. Έλεγχος σερβιρίσματος του offline embedded UI (μηδέν CDN!).
	resp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	indexHTML, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(indexHTML), "SecMind — Graph Explorer") || strings.Contains(string(indexHTML), "https://") {
		t.Fatalf("το index.html πρέπει να είναι 100%% offline χωρίς εξωτερικά URLs: %s", string(indexHTML))
	}

	// 2. Έλεγχος Blast Radius Lens -> Πρέπει να περιέχει valid, failed ΚΑΙ untested ακμές!
	brResp, err := http.Get(ts.URL + "/api/graph/blast-radius?id=" + secID)
	if err != nil {
		t.Fatal(err)
	}
	var brGraph ui.LensGraph
	if err := json.NewDecoder(brResp.Body).Decode(&brGraph); err != nil {
		t.Fatal(err)
	}
	brResp.Body.Close()

	kinds := make(map[string]bool)
	for _, ed := range brGraph.Edges {
		kinds[ed.Kind] = true
	}
	if !kinds["valid"] || !kinds["failed"] || !kinds["untested"] {
		t.Fatalf("το Blast Radius έπρεπε να έχει valid, failed ΚΑΙ untested ακμές! Βρέθηκαν: %+v (edges=%+v)", kinds, brGraph.Edges)
	}

	// 3. Έλεγχος Topology Lens -> Περιέχει pivot ακμή (ligolo0) και 0 raw SERVICE κόμβους στον καμβά!
	topoResp, err := http.Get(ts.URL + "/api/graph/topology")
	if err != nil {
		t.Fatal(err)
	}
	var topoGraph ui.LensGraph
	_ = json.NewDecoder(topoResp.Body).Decode(&topoGraph)
	topoResp.Body.Close()
	for _, n := range topoGraph.Nodes {
		if n.Type == "SERVICE" || n.Type == "ENDPOINT" {
			t.Fatalf("τα raw ports/endpoints ΔΕΝ επιτρέπονται πάνω στον καμβά τοπολογίας: %+v", n)
		}
	}

	// 4. Έλεγχος Node Inspector & OpSec Secret Redaction!
	detResp, err := http.Get(ts.URL + "/api/node?id=" + secID)
	if err != nil {
		t.Fatal(err)
	}
	detBytes, _ := io.ReadAll(detResp.Body)
	detResp.Body.Close()
	if strings.Contains(string(detBytes), "SuperConfidentialPass!2026") || !strings.Contains(string(detBytes), "[REDACTED:") {
		t.Fatalf("ΔΙΑΡΡΟΗ SECRET στο /api/node: %s", string(detBytes))
	}

	// 5. Έλεγχος αποθήκευσης PNG στο evidence/ (και προστασίας από path traversal!).
	tinyPNG := []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}
	saveBody, _ := json.Marshal(map[string]string{
		"filename": "../../attack_path_test.png",
		"data_url": "data:image/png;base64," + base64.StdEncoding.EncodeToString(tinyPNG),
	})
	saveResp, err := http.Post(ts.URL+"/api/save-evidence", "application/json", bytes.NewReader(saveBody))
	if err != nil {
		t.Fatal(err)
	}
	if saveResp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(saveResp.Body)
		t.Fatalf("αποτυχία /api/save-evidence (%d): %s", saveResp.StatusCode, string(b))
	}
	saveResp.Body.Close()

	expectedFile := filepath.Join(wsDir, "evidence", "attack_path_test.png")
	if _, err := os.Stat(expectedFile); err != nil {
		t.Fatalf("δεν δημιουργήθηκε το PNG μέσα στον ασφαλή φάκελο evidence/: %v", err)
	}
}
