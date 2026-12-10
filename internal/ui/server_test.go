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

	"github.com/Kontses/rakos/internal/canon"
	"github.com/Kontses/rakos/internal/engine"
	"github.com/Kontses/rakos/internal/model"
	"github.com/Kontses/rakos/internal/store"
	"github.com/Kontses/rakos/internal/ui"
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

	// Seed 3 Hosts:
	// - 10.10.10.5 (VALID login + Gateway)
	// - 10.10.10.12 (FAILED login)
	// - 172.16.10.25 (Open SSH 22/tcp -> UNTESTED for the secret)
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
	tok := uiSrv.SessionToken()

	doAuthGet := func(urlStr string) (*http.Response, error) {
		req, rErr := http.NewRequest(http.MethodGet, urlStr, nil)
		if rErr != nil {
			return nil, rErr
		}
		req.Header.Set(ui.TokenHeaderName, tok)
		return http.DefaultClient.Do(req)
	}
	doAuthPost := func(urlStr string, body []byte) (*http.Response, error) {
		req, rErr := http.NewRequest(http.MethodPost, urlStr, bytes.NewReader(body))
		if rErr != nil {
			return nil, rErr
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(ui.TokenHeaderName, tok)
		return http.DefaultClient.Do(req)
	}

	// 1. Verify serving of the offline embedded UI (zero external CDNs + injected CSRF token meta tag).
	resp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	indexHTML, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(indexHTML), "Rakos — Graph Explorer") || strings.Contains(string(indexHTML), "https://") {
		t.Fatalf("index.html must be 100%% offline without external URLs: %s", string(indexHTML))
	}
	if !strings.Contains(string(indexHTML), `meta name="rakos-csrf-token"`) || !strings.Contains(string(indexHTML), tok) {
		t.Fatalf("index.html must contain the per-session CSRF token meta tag")
	}

	// 2. Verify Blast Radius Lens -> must contain valid, failed, AND untested edges.
	brResp, err := doAuthGet(ts.URL + "/api/graph/blast-radius?id=" + secID)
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
		t.Fatalf("Blast Radius should include valid, failed, AND untested edges! Got: %+v (edges=%+v)", kinds, brGraph.Edges)
	}

	// 3. Verify Topology Lens -> contains pivot edge (ligolo0) and 0 raw SERVICE nodes on the canvas.
	topoResp, err := doAuthGet(ts.URL + "/api/graph/topology")
	if err != nil {
		t.Fatal(err)
	}
	var topoGraph ui.LensGraph
	_ = json.NewDecoder(topoResp.Body).Decode(&topoGraph)
	topoResp.Body.Close()
	for _, n := range topoGraph.Nodes {
		if n.Type == "SERVICE" || n.Type == "ENDPOINT" {
			t.Fatalf("raw ports/endpoints MUST NOT appear on the topology canvas: %+v", n)
		}
	}

	// 4. Verify Node Inspector & OpSec Secret Redaction.
	detResp, err := doAuthGet(ts.URL + "/api/node?id=" + secID)
	if err != nil {
		t.Fatal(err)
	}
	detBytes, _ := io.ReadAll(detResp.Body)
	detResp.Body.Close()
	if strings.Contains(string(detBytes), "SuperConfidentialPass!2026") || !strings.Contains(string(detBytes), "[REDACTED:") {
		t.Fatalf("SECRET LEAK in /api/node: %s", string(detBytes))
	}

	// 5. Verify saving PNG into evidence/ (and path traversal protection).
	tinyPNG := []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}
	saveBody, _ := json.Marshal(map[string]string{
		"filename": "../../attack_path_test.png",
		"data_url": "data:image/png;base64," + base64.StdEncoding.EncodeToString(tinyPNG),
	})
	saveResp, err := doAuthPost(ts.URL+"/api/save-evidence", saveBody)
	if err != nil {
		t.Fatal(err)
	}
	if saveResp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(saveResp.Body)
		t.Fatalf("/api/save-evidence failed (%d): %s", saveResp.StatusCode, string(b))
	}
	saveResp.Body.Close()

	expectedFile := filepath.Join(wsDir, "evidence", "attack_path_test.png")
	if _, err := os.Stat(expectedFile); err != nil {
		t.Fatalf("PNG was not created inside safe evidence/ directory: %v", err)
	}
}

func TestMultiHopTopologyLayersLiveRevisionAndTriageAPI(t *testing.T) {
	ctx := context.Background()
	wsDir := t.TempDir()
	dbPath := filepath.Join(wsDir, "engagement.db")

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	eng := engine.New(st)

	// Δημιουργία αλυσίδας 2 pivots: Host1 (10.10.10.5 / 172.16.10.5) -> Subnet1 -> Host2 (172.16.10.20 / 10.200.50.20) -> Subnet2 -> DC (10.200.50.10)
	_, err = eng.ApplyMutations(ctx, []model.GraphMutation{{
		Nodes: []model.NodeInput{
			{
				Type:         model.NodeHost,
				CanonicalKey: "host:10.10.10.5",
				Label:        "10.10.10.5",
				Properties:   map[string]any{"ip": "10.10.10.5", "access_level": "USER_SHELL"},
				Aliases:      []model.AliasInput{{Type: model.AliasIP, Value: "10.10.10.5"}, {Type: model.AliasIP, Value: "172.16.10.5"}},
			},
			{
				Type:         model.NodeHost,
				CanonicalKey: "host:172.16.10.20",
				Label:        "172.16.10.20",
				Properties:   map[string]any{"ip": "172.16.10.20", "access_level": "NONE"},
				Aliases:      []model.AliasInput{{Type: model.AliasIP, Value: "172.16.10.20"}, {Type: model.AliasIP, Value: "10.200.50.20"}},
			},
			{
				Type:         model.NodeHost,
				CanonicalKey: "host:10.200.50.10",
				Label:        "10.200.50.10",
				Properties:   map[string]any{"ip": "10.200.50.10", "access_level": "NONE"},
				Aliases:      []model.AliasInput{{Type: model.AliasIP, Value: "10.200.50.10"}},
			},
			{
				Type:         model.NodeFinding,
				CanonicalKey: "find:host:10.200.50.10:zerologon",
				Label:        "ZeroLogon Elevation",
				Properties:   map[string]any{"category": "AD_ABUSE", "severity": "critical"},
			},
		},
		Edges: []model.EdgeInput{{
			SourceKey:  "host:10.200.50.10",
			TargetKey:  "find:host:10.200.50.10:zerologon",
			Relation:   model.RelHasFinding,
			Status:     model.StatusDiscovered,
			Confidence: 90,
		}},
	}}, model.SourceMeta{ToolName: "test", IsManual: false})
	if err != nil {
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
	if _, err := eng.AddPivotRoute(ctx, engine.PivotSpec{
		SubnetCIDR: "10.200.50.0/24",
		ViaHostRef: "172.16.10.20",
		Tool:       "chisel",
		ProxyURL:   "socks5://127.0.0.1:1080",
	}); err != nil {
		t.Fatal(err)
	}
	dcNode, _ := st.GetNodeByCanonicalKey(ctx, "host:10.200.50.10")
	findNode, _ := st.GetNodeByCanonicalKey(ctx, "find:host:10.200.50.10:zerologon")
	_ = st.Close()

	uiSrv := ui.NewServer(ui.Config{DBPath: dbPath})
	handler, err := uiSrv.Handler()
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(handler)
	defer ts.Close()
	tok := uiSrv.SessionToken()

	doGet := func(urlStr string) (*http.Response, error) {
		req, rErr := http.NewRequest(http.MethodGet, urlStr, nil)
		if rErr != nil {
			return nil, rErr
		}
		req.Header.Set(ui.TokenHeaderName, tok)
		return http.DefaultClient.Do(req)
	}
	doPost := func(urlStr string, body []byte) (*http.Response, error) {
		req, rErr := http.NewRequest(http.MethodPost, urlStr, bytes.NewReader(body))
		if rErr != nil {
			return nil, rErr
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(ui.TokenHeaderName, tok)
		return http.DefaultClient.Do(req)
	}

	// 1. Έλεγχος Multi-Hop Topology Layering: Host1 (1) < Subnet1 (2) < Host2 (3) < Subnet2 (4) < DC (5)
	topoResp, err := doGet(ts.URL + "/api/graph/topology")
	if err != nil {
		t.Fatal(err)
	}
	var topo ui.LensGraph
	_ = json.NewDecoder(topoResp.Body).Decode(&topo)
	topoResp.Body.Close()

	layerByLabel := make(map[string]int)
	for _, n := range topo.Nodes {
		layerByLabel[n.Label] = n.Layer
	}
	if !(layerByLabel["10.10.10.5"] < layerByLabel["172.16.10.0/24"] &&
		layerByLabel["172.16.10.0/24"] < layerByLabel["172.16.10.20"] &&
		layerByLabel["172.16.10.20"] < layerByLabel["10.200.50.0/24"] &&
		layerByLabel["10.200.50.0/24"] < layerByLabel["10.200.50.10"]) {
		t.Fatalf("expected strictly increasing multi-hop layers across 2 pivots, got: %+v", layerByLabel)
	}

	// 2. Έλεγχος Route Plan στο Node Inspector του DC
	detResp, err := doGet(ts.URL + "/api/node?id=" + dcNode.ID)
	if err != nil {
		t.Fatal(err)
	}
	var det ui.NodeDetail
	_ = json.NewDecoder(detResp.Body).Decode(&det)
	detResp.Body.Close()
	if det.Route == nil || len(det.Route.Hops) != 2 || !strings.Contains(det.Route.RecommendedNmap, "proxychains4") {
		t.Fatalf("expected 2-hop RoutePlan in DC NodeDetail, got: %+v", det.Route)
	}

	// 3. Έλεγχος 1-Click Triage (/api/triage) & Live Revision token (/api/meta)
	meta1Resp, _ := doGet(ts.URL + "/api/meta")
	var meta1 map[string]any
	_ = json.NewDecoder(meta1Resp.Body).Decode(&meta1)
	meta1Resp.Body.Close()
	rev1, _ := meta1["graph_revision"].(string)

	triageBody, _ := json.Marshal(map[string]string{
		"action":    "set_status",
		"target_id": findNode.ID,
		"value":     "VERIFIED",
	})
	tResp, err := doPost(ts.URL+"/api/triage", triageBody)
	if err != nil || tResp.StatusCode != http.StatusOK {
		t.Fatalf("/api/triage set_status failed: %v", err)
	}
	tResp.Body.Close()

	accBody, _ := json.Marshal(map[string]string{
		"action":    "set_access",
		"target_id": dcNode.ID,
		"value":     "SYSTEM_ROOT",
	})
	aResp, err := doPost(ts.URL+"/api/triage", accBody)
	if err != nil || aResp.StatusCode != http.StatusOK {
		t.Fatalf("/api/triage set_access failed: %v", err)
	}
	aResp.Body.Close()

	meta2Resp, _ := doGet(ts.URL + "/api/meta")
	var meta2 map[string]any
	_ = json.NewDecoder(meta2Resp.Body).Decode(&meta2)
	meta2Resp.Body.Close()
	rev2, _ := meta2["graph_revision"].(string)
	if rev1 == "" || rev2 == "" || rev1 == rev2 {
		t.Fatalf("expected graph_revision to update after triage: before=%q after=%q", rev1, rev2)
	}
}

func TestUISecurityCSRFAndDNSRebindingProtection(t *testing.T) {
	wsDir := t.TempDir()
	dbPath := filepath.Join(wsDir, "engagement.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	uiSrv := ui.NewServer(ui.Config{DBPath: dbPath})
	handler, err := uiSrv.Handler()
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(handler)
	defer ts.Close()

	// 1. /api/health επιτρέπεται χωρίς token (για το `rakos doctor`), αλλά ΜΟΝΟ σε loopback Host!
	hResp, err := http.Get(ts.URL + "/api/health")
	if err != nil || hResp.StatusCode != http.StatusOK {
		t.Fatalf("expected /api/health 200 OK on localhost, got %v", err)
	}
	hResp.Body.Close()

	// 2. DNS Rebinding επίθεση (`Host: evil-rebind.attacker.htb:8484`) -> 403 Forbidden παντού!
	rebindReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
	rebindReq.Host = "evil-rebind.attacker.htb:8484"
	rebindResp, err := http.DefaultClient.Do(rebindReq)
	if err != nil {
		t.Fatal(err)
	}
	rebindResp.Body.Close()
	if rebindResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on DNS rebinding Host header, got %d", rebindResp.StatusCode)
	}

	// 3. Cross-site read exfiltration χωρίς X-Rakos-Token -> 403 Forbidden
	unauthRead, err := http.Get(ts.URL + "/api/graph/topology")
	if err != nil {
		t.Fatal(err)
	}
	unauthRead.Body.Close()
	if unauthRead.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on /api/graph/topology without X-Rakos-Token, got %d", unauthRead.StatusCode)
	}

	// 4. CSRF POST στο /api/triage χωρίς X-Rakos-Token -> 403 Forbidden
	csrfResp, err := http.Post(ts.URL+"/api/triage", "application/json", strings.NewReader(`{"action":"set_access","target_id":"host_1","value":"NONE"}`))
	if err != nil {
		t.Fatal(err)
	}
	csrfResp.Body.Close()
	if csrfResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on CSRF /api/triage without token, got %d", csrfResp.StatusCode)
	}

	// 5. Ακόμη και αν υπήρχε token, Sec-Fetch-Site: cross-site ή ξένο Origin μπλοκάρεται με 403 Forbidden
	crossReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/triage", strings.NewReader(`{}`))
	crossReq.Header.Set(ui.TokenHeaderName, uiSrv.SessionToken())
	crossReq.Header.Set("Origin", "http://malicious-target.htb")
	crossResp, err := http.DefaultClient.Do(crossReq)
	if err != nil {
		t.Fatal(err)
	}
	crossResp.Body.Close()
	if crossResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on foreign Origin header, got %d", crossResp.StatusCode)
	}
}
