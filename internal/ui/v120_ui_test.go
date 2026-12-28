package ui_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kontses/rakos/internal/store"
	"github.com/Kontses/rakos/internal/ui"
)

func TestUISuggestionsTriageAndReportExport(t *testing.T) {
	wsDir := t.TempDir()
	dbPath := filepath.Join(wsDir, "engagement.db")
	if err := os.MkdirAll(filepath.Join(wsDir, "loot"), 0o700); err != nil {
		t.Fatal(err)
	}
	// Προσθήκη flag και .env secret ώστε να μπουν στην ουρά προτάσεων του UI.
	if err := os.WriteFile(filepath.Join(wsDir, "loot", "root.txt"), []byte("HTB{ui_triage_root_flag_777}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "loot", ".env"), []byte("APP_SECRET=TopSecretNeverLeakInJSON!\n"), 0o600); err != nil {
		t.Fatal(err)
	}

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
	tok := uiSrv.SessionToken()

	doGet := func(path string) (*http.Response, []byte) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, ts.URL+path, nil)
		req.Header.Set(ui.TokenHeaderName, tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, b
	}
	doPost := func(path string, payload any) (*http.Response, []byte) {
		t.Helper()
		raw, _ := json.Marshal(payload)
		req, _ := http.NewRequest(http.MethodPost, ts.URL+path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(ui.TokenHeaderName, tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, b
	}

	// 1. Χωρίς X-Rakos-Token, το /api/suggestions/action μπλοκάρεται με 403 Forbidden.
	unauthResp, err := http.Post(ts.URL+"/api/suggestions/action", "application/json", strings.NewReader(`{"action":"accept_all"}`))
	if err != nil {
		t.Fatal(err)
	}
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden without CSRF token, got %d", unauthResp.StatusCode)
	}

	// 2. GET /api/suggestions -> επιστρέφει 2 pending items ΧΩΡΙΣ διαρροή του plaintext APP_SECRET!
	sResp, sBytes := doGet("/api/suggestions")
	if sResp.StatusCode != http.StatusOK {
		t.Fatalf("/api/suggestions failed: %s", string(sBytes))
	}
	if strings.Contains(string(sBytes), "TopSecretNeverLeakInJSON!") {
		t.Fatalf("plaintext secret leaked in /api/suggestions response: %s", string(sBytes))
	}
	var sugData struct {
		PendingCount int `json:"pending_count"`
		Items        []struct {
			ID   string `json:"id"`
			Kind string `json:"kind"`
		} `json:"items"`
	}
	if err := json.Unmarshal(sBytes, &sugData); err != nil || sugData.PendingCount != 2 {
		t.Fatalf("expected 2 pending suggestions, got %+v (err=%v)", sugData, err)
	}

	// 3. POST /api/suggestions/action -> accept_all με target 10.10.10.5.
	aResp, aBytes := doPost("/api/suggestions/action", map[string]string{
		"action": "accept_all",
		"target": "10.10.10.5",
	})
	if aResp.StatusCode != http.StatusOK {
		t.Fatalf("accept_all failed (%d): %s", aResp.StatusCode, string(aBytes))
	}

	// 4. POST /api/export-report -> παράγει το report.md στο workspace με το Captured Flag!
	eResp, eBytes := doPost("/api/export-report", map[string]any{"verified_only": true})
	if eResp.StatusCode != http.StatusOK {
		t.Fatalf("/api/export-report failed (%d): %s", eResp.StatusCode, string(eBytes))
	}
	if !strings.Contains(string(eBytes), "Captured Flag (root.txt)") {
		t.Fatalf("exported Markdown report should include the accepted flag finding: %s", string(eBytes))
	}
	if _, err := os.Stat(filepath.Join(wsDir, "report.md")); err != nil {
		t.Fatalf("report.md was not written to workspace: %v", err)
	}
}
